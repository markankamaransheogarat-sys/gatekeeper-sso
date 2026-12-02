"""Active Directory / LDAPv3 BER protocol client, injection escaping, and recursive RBAC."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from typing import Protocol


class LdapAuthError(PermissionError):
    """Raised when LDAP bind, search, or TLS verification fails."""


def escape_ldap_filter(value: str) -> str:
    """Escapes special characters per RFC 4515 to prevent LDAP filter injection."""
    replacements = {
        "\\": r"\5c",
        "*": r"\2a",
        "(": r"\28",
        ")": r"\29",
        "\x00": r"\00",
    }
    return "".join(replacements.get(ch, ch) for ch in value)


def escape_ldap_dn(value: str) -> str:
    """Escapes special characters in RDN values per RFC 4514."""
    out: list[str] = []
    for idx, ch in enumerate(value):
        if ch in ('"', "+", ",", ";", "<", ">", "\\") or (
            idx == 0 and ch in ("#", " ")
        ):
            out.append("\\" + ch)
        elif idx == len(value) - 1 and ch == " ":
            out.append("\\ ")
        elif ch == "\x00":
            out.append(r"\00")
        else:
            out.append(ch)
    return "".join(out)


def _ber_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _ber_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(body)) + body


def _ber_int(value: int) -> bytes:
    if value == 0:
        return _ber_tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big", signed=True)
    return _ber_tlv(0x02, raw)


def _ber_octet(value: str | bytes, tag: int = 0x04) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return _ber_tlv(tag, raw)


def _read_ber_len(buf: bytes, offset: int) -> tuple[int, int]:
    first = buf[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    num_bytes = first & 0x7F
    if num_bytes == 0 or offset + num_bytes > len(buf):
        raise LdapAuthError("Malformed BER length")
    val = int.from_bytes(buf[offset : offset + num_bytes], "big")
    return val, offset + num_bytes


def _decode_ber_tlv(buf: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset >= len(buf):
        raise LdapAuthError("Unexpected end of BER stream")
    tag = buf[offset]
    length, pos = _read_ber_len(buf, offset + 1)
    end = pos + length
    if end > len(buf):
        raise LdapAuthError("Truncated BER TLV")
    return tag, buf[pos:end], end


def encode_bind_request(message_id: int, bind_dn: str, password: str) -> bytes:
    """Encodes an RFC 4511 LDAPv3 Simple BindRequest."""
    version = _ber_int(3)
    name = _ber_octet(bind_dn)
    auth = _ber_octet(password, tag=0x80)
    bind_op = _ber_tlv(0x60, version + name + auth)
    return _ber_tlv(0x30, _ber_int(message_id) + bind_op)


def encode_search_request_uid(
    message_id: int, base_dn: str, uid_attr: str, username: str
) -> bytes:
    """Encodes an RFC 4511 subtree equality SearchRequest safely escaping username."""
    safe_user = escape_ldap_filter(username)
    # EqualityMatch [3] AttributeValueAssertion { attributeDesc, assertionValue }
    eq_filter = _ber_tlv(0xA3, _ber_octet(uid_attr) + _ber_octet(safe_user))
    attrs = _ber_tlv(
        0x30, _ber_octet("memberOf") + _ber_octet("cn") + _ber_octet("mail")
    )
    body = (
        _ber_octet(base_dn)
        + _ber_tlv(0x0A, b"\x02")  # wholeSubtree (2)
        + _ber_tlv(0x0A, b"\x00")  # neverDerefAliases (0)
        + _ber_int(1)  # sizeLimit = 1
        + _ber_int(5)  # timeLimit = 5s
        + _ber_tlv(0x01, b"\x00")  # typesOnly = false
        + eq_filter
        + attrs
    )
    return _ber_tlv(0x30, _ber_int(message_id) + _ber_tlv(0x63, body))


def parse_bind_response(packet: bytes) -> tuple[int, int]:
    """Parses LDAPMessage(BindResponse), returning (message_id, result_code)."""
    tag, msg_body, _ = _decode_ber_tlv(packet, 0)
    if tag != 0x30:
        raise LdapAuthError("Expected LDAPMessage SEQUENCE")
    t1, id_bytes, off = _decode_ber_tlv(msg_body, 0)
    if t1 != 0x02:
        raise LdapAuthError("Expected messageID")
    msg_id = int.from_bytes(id_bytes, "big", signed=True)

    op_tag, op_body, _ = _decode_ber_tlv(msg_body, off)
    if op_tag != 0x61:
        raise LdapAuthError(f"Expected BindResponse (0x61), got 0x{op_tag:02x}")
    res_tag, res_bytes, _ = _decode_ber_tlv(op_body, 0)
    if res_tag != 0x0A:
        raise LdapAuthError("Expected LDAPResult ENUMERATED")
    return msg_id, int.from_bytes(res_bytes, "big")


@dataclass(frozen=True)
class LdapUser:
    username: str
    dn: str
    groups: tuple[str, ...]
    email: str | None = None


class DirectoryBackend(Protocol):
    """Abstract directory backend for production LDAP/AD or in-memory tests."""

    def authenticate(self, username: str, password: str) -> LdapUser: ...


class BerLdapClient:
    """Lightweight RFC 4511 LDAP/LDAPS client for Active Directory / OpenLDAP."""

    def __init__(
        self,
        host: str,
        port: int = 636,
        *,
        base_dn: str = "dc=corp,dc=local",
        user_rdn_attr: str = "uid",
        users_ou: str = "ou=Users",
        use_tls: bool = True,
        ca_file: str | None = None,
        timeout_sec: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.base_dn = base_dn
        self.user_rdn_attr = user_rdn_attr
        self.users_ou = users_ou
        self.use_tls = use_tls
        self.ca_file = ca_file
        self.timeout_sec = timeout_sec

    def _connect(self) -> socket.socket:
        sock = socket.create_connection(
            (self.host, self.port), timeout=self.timeout_sec
        )
        if not self.use_tls:
            return sock
        ctx = ssl.create_default_context(cafile=self.ca_file)
        return ctx.wrap_socket(sock, server_hostname=self.host)

    def authenticate(self, username: str, password: str) -> LdapUser:
        if not username or not password:
            raise LdapAuthError("Empty credentials rejected")

        safe_rdn = escape_ldap_dn(username)
        bind_dn = f"{self.user_rdn_attr}={safe_rdn},{self.users_ou},{self.base_dn}"

        with self._connect() as conn:
            conn.sendall(encode_bind_request(1, bind_dn, password))
            raw = conn.recv(4096)
            if not raw:
                raise LdapAuthError("Empty LDAP BindResponse")
            _, code = parse_bind_response(raw)
            if code != 0:
                raise LdapAuthError(f"LDAP bind failed with resultCode={code}")

            conn.sendall(
                encode_search_request_uid(2, self.base_dn, self.user_rdn_attr, username)
            )
            search_raw = conn.recv(8192)
            groups, email = self._extract_search_attrs(search_raw)

        return LdapUser(username=username, dn=bind_dn, groups=groups, email=email)

    def _extract_search_attrs(self, buf: bytes) -> tuple[tuple[str, ...], str | None]:
        groups: list[str] = []
        email: str | None = None
        offset = 0
        while offset < len(buf):
            tag, msg_body, offset = _decode_ber_tlv(buf, offset)
            if tag != 0x30:
                continue
            _, _, pos = _decode_ber_tlv(msg_body, 0)
            op_tag, op_body, _ = _decode_ber_tlv(msg_body, pos)
            if op_tag == 0x64:  # SearchResultEntry
                _, _dn, entry_pos = _decode_ber_tlv(op_body, 0)
                _, attrs_seq, _ = _decode_ber_tlv(op_body, entry_pos)
                a_pos = 0
                while a_pos < len(attrs_seq):
                    _, pa_body, a_pos = _decode_ber_tlv(attrs_seq, a_pos)
                    _, attr_type_b, v_pos = _decode_ber_tlv(pa_body, 0)
                    _, vals_set, _ = _decode_ber_tlv(pa_body, v_pos)
                    attr_name = attr_type_b.decode("utf-8", errors="ignore").lower()
                    vs_pos = 0
                    while vs_pos < len(vals_set):
                        _, val_b, vs_pos = _decode_ber_tlv(vals_set, vs_pos)
                        val_str = val_b.decode("utf-8", errors="ignore")
                        if attr_name == "memberof":
                            groups.append(val_str)
                        elif attr_name == "mail" and email is None:
                            email = val_str
        return tuple(groups), email


def resolve_rbac_roles(
    direct_groups: tuple[str, ...] | list[str],
    group_role_map: dict[str, str],
    nested_hierarchy: dict[str, list[str]] | None = None,
) -> list[str]:
    """
    Recursively resolves AD nested group memberships (`memberOf`) into service RBAC roles.
    Cycle-safe via visited set.
    """
    hierarchy = nested_hierarchy or {}
    visited: set[str] = set()
    stack = list(direct_groups)
    roles: set[str] = set()

    while stack:
        grp = stack.pop()
        if grp in visited:
            continue
        visited.add(grp)
        if grp in group_role_map:
            roles.add(group_role_map[grp])
        for parent in hierarchy.get(grp, ()):
            if parent not in visited:
                stack.append(parent)

    return sorted(roles)
