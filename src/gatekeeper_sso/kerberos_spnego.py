"""Kerberos / SPNEGO (Negotiate) GSS-API ASN.1 token inspector & ticket verifier."""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Protocol

# DER-encoded OIDs per RFC 4178 (SPNEGO) & RFC 4121 (Kerberos V5)
SPNEGO_OID_BYTES = b"\x06\x06\x2b\x06\x01\x05\x05\x02"
KRB5_OID_BYTES = b"\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02"


class KerberosAuthError(PermissionError):
    """Raised when SPNEGO Negotiate headers or Kerberos tickets are invalid."""


@dataclass(frozen=True)
class SpnegoEnvelope:
    mech_oid: str
    inner_token: bytes


@dataclass(frozen=True)
class KerberosPrincipal:
    principal: str
    realm: str
    service_principal: str


class TicketVerifier(Protocol):
    """Pluggable verifier (keytab/GSSAPI in production, HMAC-keytab in tests)."""

    def verify_spnego(self, raw_token: bytes) -> KerberosPrincipal: ...


def parse_spnego_envelope(raw_token: bytes) -> SpnegoEnvelope:
    """
    Validates GSS-API InitialContextToken header (`0x60` APPLICATION 0) and
    identifies SPNEGO (`1.3.6.1.5.5.2`) or raw Kerberos V5 (`1.2.840.113554.1.2.2`).
    """
    if len(raw_token) < 8 or raw_token[0] != 0x60:
        raise KerberosAuthError(
            "Invalid GSS-API InitialContextToken tag (expected 0x60)"
        )

    # Skip outer length byte(s)
    idx = 2 if raw_token[1] < 0x80 else 2 + (raw_token[1] & 0x7F)
    rest = raw_token[idx:]

    if rest.startswith(SPNEGO_OID_BYTES):
        return SpnegoEnvelope(
            mech_oid="1.3.6.1.5.5.2", inner_token=rest[len(SPNEGO_OID_BYTES) :]
        )
    if rest.startswith(KRB5_OID_BYTES):
        return SpnegoEnvelope(
            mech_oid="1.2.840.113554.1.2.2", inner_token=rest[len(KRB5_OID_BYTES) :]
        )
    raise KerberosAuthError(
        "Unsupported GSS-API mechanism OID (expected SPNEGO or Kerberos V5)"
    )


def extract_negotiate_token(authorization_header: str | None) -> bytes:
    """Extracts and base64-decodes the token from `Authorization: Negotiate <b64>`."""
    if not authorization_header:
        raise KerberosAuthError("Missing Authorization header")
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "negotiate":
        raise KerberosAuthError("Expected Negotiate authentication scheme")
    try:
        return base64.b64decode(parts[1].strip(), validate=True)
    except Exception as exc:
        raise KerberosAuthError("Malformed base64 SPNEGO token") from exc


def build_test_spnego_token(
    *,
    principal: str,
    service_principal: str,
    keytab_secret: bytes,
    issued_at: int | None = None,
) -> str:
    """Builds a GSS-API SPNEGO-framed test token authenticated by a shared keytab secret."""
    ts = int(time.time()) if issued_at is None else issued_at
    claims = f"{principal}|{service_principal}|{ts}".encode("utf-8")
    mac = hmac.new(keytab_secret, claims, hashlib.sha256).digest()
    payload = claims + b"|" + base64.urlsafe_b64encode(mac)
    body = SPNEGO_OID_BYTES + payload
    if len(body) < 128:
        raw = bytes([0x60, len(body)]) + body
    else:
        len_bytes = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
        raw = bytes([0x60, 0x80 | len(len_bytes)]) + len_bytes + body
    return base64.b64encode(raw).decode("ascii")


class KeytabTicketVerifier:
    """Verifies SPNEGO-framed service tickets against a service principal & realm."""

    def __init__(
        self,
        *,
        expected_realm: str,
        service_principal: str,
        keytab_secret: bytes,
        max_age_sec: int = 300,
    ) -> None:
        self.expected_realm = expected_realm
        self.service_principal = service_principal
        self.keytab_secret = keytab_secret
        self.max_age_sec = max_age_sec

    def verify_spnego(
        self, raw_token: bytes, *, now: int | None = None
    ) -> KerberosPrincipal:
        env = parse_spnego_envelope(raw_token)
        parts = env.inner_token.split(b"|")
        if len(parts) != 4:
            raise KerberosAuthError("Malformed inner Kerberos ticket structure")

        principal_b, spn_b, ts_b, mac_b = parts
        claims = b"|".join([principal_b, spn_b, ts_b])
        expected_mac = base64.urlsafe_b64encode(
            hmac.new(self.keytab_secret, claims, hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected_mac, mac_b):
            raise KerberosAuthError("Kerberos keytab MAC verification failed")

        principal = principal_b.decode("utf-8")
        spn = spn_b.decode("utf-8")
        if spn != self.service_principal:
            raise KerberosAuthError(f"Service principal mismatch: {spn}")
        if "@" not in principal or principal.rsplit("@", 1)[1] != self.expected_realm:
            raise KerberosAuthError("Kerberos realm mismatch")

        ts = int(time.time()) if now is None else now
        ticket_ts = int(ts_b.decode("ascii"))
        if abs(ts - ticket_ts) > self.max_age_sec:
            raise KerberosAuthError("Kerberos ticket expired")

        return KerberosPrincipal(
            principal=principal, realm=self.expected_realm, service_principal=spn
        )
