"""Comprehensive security and protocol test suite for Gatekeeper SSO."""

from __future__ import annotations

import base64
import datetime as dt
import socket
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from gatekeeper_sso.app import create_app
from gatekeeper_sso.config import GatekeeperConfig
from gatekeeper_sso.kerberos_spnego import (
    KeytabTicketVerifier,
    build_test_spnego_token,
    parse_spnego_envelope,
)
from gatekeeper_sso.ldap_ad import (
    BerLdapClient,
    LdapUser,
    _ber_octet,
    _ber_tlv,
    _decode_ber_tlv,
    encode_bind_request,
    escape_ldap_filter,
    resolve_rbac_roles,
)
from gatekeeper_sso.saml2 import (
    SamlSecurityError,
    SamlValidator,
    build_signed_saml_response,
)
from gatekeeper_sso.tokens import TokenError, mint_jwt, verify_jwt


def _generate_idp_keypair() -> tuple[rsa.RSAPrivateKey, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "idp.corp.local")]
    )
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.PEM)


def test_ldap_injection_escaping_and_recursive_ad_rbac() -> None:
    malicious = "admin)(|(uid=*)"
    escaped = escape_ldap_filter(malicious)
    assert "(" not in escaped and ")" not in escaped and "*" not in escaped
    assert escaped == r"admin\29\28|\28uid=\2a\29"

    role_map = {
        "CN=SRE-Platform,OU=Groups,DC=corp,DC=local": "operator",
        "CN=Prod-Admins,OU=Groups,DC=corp,DC=local": "admin",
    }
    nested = {
        "CN=Team-Backend,OU=Groups,DC=corp,DC=local": [
            "CN=SRE-Platform,OU=Groups,DC=corp,DC=local"
        ],
        "CN=SRE-Platform,OU=Groups,DC=corp,DC=local": [
            "CN=Prod-Admins,OU=Groups,DC=corp,DC=local",
            "CN=Team-Backend,OU=Groups,DC=corp,DC=local",  # cycle guard check
        ],
    }
    roles = resolve_rbac_roles(
        ["CN=Team-Backend,OU=Groups,DC=corp,DC=local"], role_map, nested
    )
    assert roles == ["admin", "operator"]


def test_ber_ldap_wire_protocol_bind_and_search() -> None:
    # Spin up an in-process RFC 4511 BER mock LDAP server over loopback TCP
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve() -> None:
        conn, _ = srv.accept()
        with conn:
            bind_pkt = conn.recv(4096)
            assert b"uid=alice,ou=Users,dc=corp,dc=local" in bind_pkt
            # LDAPMessage(msgID=1, BindResponse(resultCode=0))
            bind_ok = _ber_tlv(
                0x30, b"\x02\x01\x01" + _ber_tlv(0x61, b"\x0a\x01\x00\x04\x00\x04\x00")
            )
            conn.sendall(bind_ok)

            search_pkt = conn.recv(4096)
            assert b"alice" in search_pkt
            # SearchResultEntry with memberOf and mail
            attr_memberof = _ber_tlv(
                0x30,
                _ber_octet("memberOf")
                + _ber_tlv(
                    0x31, _ber_octet("CN=SRE-Platform,OU=Groups,DC=corp,DC=local")
                ),
            )
            attr_mail = _ber_tlv(
                0x30,
                _ber_octet("mail") + _ber_tlv(0x31, _ber_octet("alice@corp.local")),
            )
            entry = _ber_tlv(
                0x30,
                b"\x02\x01\x02"
                + _ber_tlv(
                    0x64,
                    _ber_octet("uid=alice,ou=Users,dc=corp,dc=local")
                    + _ber_tlv(0x30, attr_memberof + attr_mail),
                ),
            )
            done = _ber_tlv(
                0x30, b"\x02\x01\x02" + _ber_tlv(0x65, b"\x0a\x01\x00\x04\x00\x04\x00")
            )
            conn.sendall(entry + done)

    t = threading.Thread(target=_serve, daemon=True)
    t.start()

    client = BerLdapClient("127.0.0.1", port, use_tls=False)
    user = client.authenticate("alice", "s3cr3t!")
    assert user.username == "alice"
    assert user.email == "alice@corp.local"
    assert "CN=SRE-Platform,OU=Groups,DC=corp,DC=local" in user.groups
    srv.close()


def test_saml_valid_signature_and_xxe_xsw_replay_defenses() -> None:
    key, cert_pem = _generate_idp_keypair()
    now = int(time.time())
    audience = "https://sso.corp.local/saml/metadata"

    xml = build_signed_saml_response(
        assertion_id="_assert_001",
        subject="konstantin@corp.local",
        issuer="https://idp.corp.local",
        audience=audience,
        groups=["CN=Domain Admins,OU=Groups,DC=corp,DC=local"],
        not_before_ts=now - 60,
        not_after_ts=now + 300,
        private_key=key,
    )

    validator = SamlValidator(expected_audience=audience, idp_cert_pem=cert_pem)
    claims = validator.validate_response_xml(xml, now=now)
    assert claims.subject == "konstantin@corp.local"
    assert "CN=Domain Admins,OU=Groups,DC=corp,DC=local" in claims.groups

    # 1. Replay same assertion ID must fail
    try:
        validator.validate_response_xml(xml, now=now)
        raise AssertionError("Expected replay rejection")
    except SamlSecurityError as exc:
        assert "Replay" in str(exc)

    # 2. XXE DOCTYPE injection must fail
    xxe_xml = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' + xml
    try:
        validator.validate_response_xml(xxe_xml, now=now)
        raise AssertionError("Expected XXE rejection")
    except SamlSecurityError as exc:
        assert "XXE" in str(exc)

    # 3. XSW (XML Signature Wrapping) adding a forged second unsigned Assertion must fail
    evil_assertion = (
        '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil" Version="2.0">'
        "<saml:Subject><saml:NameID>evil-admin@corp.local</saml:NameID></saml:Subject>"
        "</saml:Assertion>"
    )
    xsw_xml = xml.replace("</samlp:Response>", evil_assertion + "</samlp:Response>")
    try:
        validator.validate_response_xml(xsw_xml, now=now)
        raise AssertionError("Expected XSW rejection")
    except SamlSecurityError as exc:
        assert "XSW" in str(exc)

    # 4. Tampered Subject NameID after signing must fail digest check
    xml_new_id = build_signed_saml_response(
        assertion_id="_assert_002",
        subject="user@corp.local",
        issuer="https://idp.corp.local",
        audience=audience,
        groups=[],
        not_before_ts=now - 60,
        not_after_ts=now + 300,
        private_key=key,
    ).replace("user@corp.local", "root@corp.local")
    try:
        validator.validate_response_xml(xml_new_id, now=now)
        raise AssertionError("Expected digest mismatch")
    except SamlSecurityError as exc:
        assert "digest mismatch" in str(exc)


def test_kerberos_spnego_and_fastapi_nginx_auth_request() -> None:
    key, cert_pem = _generate_idp_keypair()
    now = int(time.time())
    cfg = GatekeeperConfig(jwt_secret="test-ephemeral-secret-32-bytes-minimum")
    keytab_secret = b"keytab-test-material"
    krb_verifier = KeytabTicketVerifier(
        expected_realm="CORP.LOCAL",
        service_principal="HTTP/sso.corp.local@CORP.LOCAL",
        keytab_secret=keytab_secret,
    )
    saml_validator = SamlValidator(
        expected_audience=cfg.saml_entity_id, idp_cert_pem=cert_pem
    )

    class _FakeDir:
        def authenticate(self, username: str, password: str) -> LdapUser:
            if username == "alice" and password == "pass123":
                return LdapUser(
                    username="alice",
                    dn="uid=alice,ou=Users,dc=corp,dc=local",
                    groups=("CN=SRE-Platform,OU=Groups,DC=corp,DC=local",),
                )
            from gatekeeper_sso.ldap_ad import LdapAuthError

            raise LdapAuthError("Bad credentials")

    app = create_app(
        config=cfg,
        directory=_FakeDir(),
        saml_validator=saml_validator,
        kerberos_verifier=krb_verifier,
    )
    client = TestClient(app)

    # 1. LDAP login -> JWT -> Nginx auth_request /auth/verify
    r_ldap = client.post(
        "/auth/ldap/login", json={"username": "alice", "password": "pass123"}
    )
    assert r_ldap.status_code == 200
    token = r_ldap.json()["access_token"]
    assert r_ldap.json()["roles"] == ["operator"]

    r_verify = client.get(
        "/auth/verify",
        headers={"Authorization": f"Bearer {token}", "X-Required-Role": "operator"},
    )
    assert r_verify.status_code == 200
    assert r_verify.headers["X-Auth-User"] == "alice"
    assert r_verify.headers["X-Auth-Roles"] == "operator"

    # Insufficient role -> 403
    r_forbid = client.get(
        "/auth/verify",
        headers={"Authorization": f"Bearer {token}", "X-Required-Role": "admin"},
    )
    assert r_forbid.status_code == 403

    # 2. Kerberos SPNEGO Negotiate flow
    spnego_b64 = build_test_spnego_token(
        principal="konstantin@CORP.LOCAL",
        service_principal="HTTP/sso.corp.local@CORP.LOCAL",
        keytab_secret=keytab_secret,
        issued_at=now,
    )
    env = parse_spnego_envelope(base64.b64decode(spnego_b64))
    assert env.mech_oid == "1.3.6.1.5.5.2"

    r_krb = client.post(
        "/auth/kerberos/negotiate", headers={"Authorization": f"Negotiate {spnego_b64}"}
    )
    assert r_krb.status_code == 200
    assert r_krb.json()["principal"] == "konstantin@CORP.LOCAL"

    # 3. SAML 2.0 ACS flow
    saml_xml = build_signed_saml_response(
        assertion_id="_assert_http_1",
        subject="lead@corp.local",
        issuer="https://idp.corp.local",
        audience=cfg.saml_entity_id,
        groups=["CN=Domain Admins,OU=Groups,DC=corp,DC=local"],
        not_before_ts=now - 30,
        not_after_ts=now + 300,
        private_key=key,
    )
    r_saml = client.post(
        "/auth/saml/acs",
        json={"saml_response": base64.b64encode(saml_xml.encode()).decode("ascii")},
    )
    assert r_saml.status_code == 200
    assert r_saml.json()["roles"] == ["admin"]

    # 4. Metrics & JWT expiration check
    r_metrics = client.get("/metrics")
    assert r_metrics.status_code == 200
    assert (
        'gatekeeper_auth_events_total{protocol="ldap",outcome="allow"} 1'
        in r_metrics.text
    )

    expired_jwt = mint_jwt(
        subject="bob",
        roles=["developer"],
        auth_method="ldap",
        secret="s",
        ttl_seconds=10,
        now=1000,
    )
    try:
        verify_jwt(expired_jwt, secret="s", now=2000)
        raise AssertionError("Expected expiry")
    except TokenError as exc:
        assert "expired" in str(exc)

    # Sanity check bind BER helper
    assert encode_bind_request(1, "cn=admin", "pw").startswith(b"\x30")
    tag, _, _ = _decode_ber_tlv(encode_bind_request(1, "cn=admin", "pw"))
    assert tag == 0x30
