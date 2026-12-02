"""Hardened SAML 2.0 Service Provider validator (XXE, XSW, Replay & RSA-SHA256)."""

from __future__ import annotations

import base64
import hashlib
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
SAMLP_NS = "urn:oasis:names:tc:SAML:2.0:protocol"
DS_NS = "http://www.w3.org/2000/09/xmldsig#"

ET.register_namespace("saml", SAML_NS)
ET.register_namespace("samlp", SAMLP_NS)
ET.register_namespace("ds", DS_NS)


class SamlSecurityError(PermissionError):
    """Raised on XXE, XML Signature Wrapping (XSW), replay, or signature mismatch."""


@dataclass(frozen=True)
class SamlAssertionClaims:
    assertion_id: str
    subject: str
    issuer: str
    audience: str
    groups: tuple[str, ...]
    not_on_or_after: int


class SamlReplayCache:
    """Bounded in-memory AssertionID replay guard."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}

    def check_and_store(self, assertion_id: str, expires_at: int, now: int) -> None:
        expired = [aid for aid, exp in self._seen.items() if exp <= now]
        for aid in expired:
            del self._seen[aid]

        if assertion_id in self._seen:
            raise SamlSecurityError(
                f"Replay detected for SAML Assertion ID={assertion_id}"
            )
        self._seen[assertion_id] = expires_at


def _reject_xxe(raw_xml: str) -> None:
    upper = raw_xml.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise SamlSecurityError(
            "XML DTD/ENTITY declarations are forbidden (XXE protection)"
        )


def _canonical_elem_bytes(elem: ET.Element) -> bytes:
    # Normalize XML via round-trip parse + C14N so prefix/attribute order matches verification
    xml_str = ET.tostring(elem, encoding="unicode")
    return ET.canonicalize(xml_str).encode("utf-8")


def _canonical_assertion_digest(assertion_elem: ET.Element) -> bytes:
    # Remove any embedded <ds:Signature> before computing deterministic canonical digest
    clone = ET.fromstring(ET.tostring(assertion_elem, encoding="utf-8"))
    for sig in list(clone.findall(f"{{{DS_NS}}}Signature")):
        clone.remove(sig)
    return hashlib.sha256(_canonical_elem_bytes(clone)).digest()


def _parse_iso_utc(ts: str) -> int:
    # Supports standard SAML2 UTC timestamps like 2026-12-02T12:00:00Z
    from datetime import datetime, timezone

    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def build_signed_saml_response(
    *,
    assertion_id: str,
    subject: str,
    issuer: str,
    audience: str,
    groups: list[str],
    not_before_ts: int,
    not_after_ts: int,
    private_key: rsa.RSAPrivateKey,
) -> str:
    """Builds a real RSA-SHA256 signed SAML 2.0 Response XML for IdP testing."""
    from datetime import datetime, timezone

    nb = datetime.fromtimestamp(not_before_ts, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    na = datetime.fromtimestamp(not_after_ts, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    group_xml = "".join(
        f'<saml:AttributeValue xmlns:saml="{SAML_NS}">{g}</saml:AttributeValue>'
        for g in groups
    )

    assertion_xml = (
        f'<saml:Assertion xmlns:saml="{SAML_NS}" ID="{assertion_id}" IssueInstant="{nb}" Version="2.0">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f"<saml:Subject><saml:NameID>{subject}</saml:NameID></saml:Subject>"
        f'<saml:Conditions NotBefore="{nb}" NotOnOrAfter="{na}">'
        f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"
        f"</saml:Conditions>"
        f'<saml:AttributeStatement><saml:Attribute Name="groups">{group_xml}</saml:Attribute></saml:AttributeStatement>'
        f"</saml:Assertion>"
    )
    assertion_elem = ET.fromstring(assertion_xml)
    digest = _canonical_assertion_digest(assertion_elem)
    digest_b64 = base64.b64encode(digest).decode("ascii")

    signed_info_xml = (
        f'<ds:SignedInfo xmlns:ds="{DS_NS}">'
        f'<ds:Reference URI="#{assertion_id}">'
        f"<ds:DigestValue>{digest_b64}</ds:DigestValue>"
        f"</ds:Reference>"
        f"</ds:SignedInfo>"
    )
    signed_info_elem = ET.fromstring(signed_info_xml)
    signed_info_canon = _canonical_elem_bytes(signed_info_elem)
    sig_bytes = private_key.sign(signed_info_canon, padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    return (
        f'<samlp:Response xmlns:samlp="{SAMLP_NS}" ID="_resp_{assertion_id}" Version="2.0" IssueInstant="{nb}">'
        f'<saml:Issuer xmlns:saml="{SAML_NS}">{issuer}</saml:Issuer>'
        f'<saml:Assertion xmlns:saml="{SAML_NS}" ID="{assertion_id}" IssueInstant="{nb}" Version="2.0">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f'<ds:Signature xmlns:ds="{DS_NS}">'
        f"{signed_info_xml}"
        f"<ds:SignatureValue>{sig_b64}</ds:SignatureValue>"
        f"</ds:Signature>"
        f"<saml:Subject><saml:NameID>{subject}</saml:NameID></saml:Subject>"
        f'<saml:Conditions NotBefore="{nb}" NotOnOrAfter="{na}">'
        f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"
        f"</saml:Conditions>"
        f'<saml:AttributeStatement><saml:Attribute Name="groups">{group_xml}</saml:Attribute></saml:AttributeStatement>'
        f"</saml:Assertion>"
        f"</samlp:Response>"
    )


class SamlValidator:
    """Strict SAML 2.0 validator blocking XXE, XML Signature Wrapping (XSW), and replays."""

    def __init__(
        self,
        *,
        expected_audience: str,
        idp_cert_pem: bytes,
        clock_skew_sec: int = 120,
        replay_cache: SamlReplayCache | None = None,
    ) -> None:
        self.expected_audience = expected_audience
        cert = x509.load_pem_x509_certificate(idp_cert_pem)
        pub = cert.public_key()
        if not isinstance(pub, rsa.RSAPublicKey):
            raise TypeError("Only RSA IdP certificates are supported")
        self.idp_public_key = pub
        self.clock_skew_sec = clock_skew_sec
        self.replay_cache = replay_cache or SamlReplayCache()

    def validate_response_b64(
        self, saml_response_b64: str, *, now: int | None = None
    ) -> SamlAssertionClaims:
        try:
            raw_xml = base64.b64decode(saml_response_b64, validate=True).decode("utf-8")
        except Exception as exc:
            raise SamlSecurityError("Invalid base64 SAMLResponse") from exc
        return self.validate_response_xml(raw_xml, now=now)

    def validate_response_xml(
        self, raw_xml: str, *, now: int | None = None
    ) -> SamlAssertionClaims:
        _reject_xxe(raw_xml)
        try:
            root = ET.fromstring(raw_xml)
        except ET.ParseError as exc:
            raise SamlSecurityError("Malformed SAML XML") from exc

        if root.tag != f"{{{SAMLP_NS}}}Response":
            raise SamlSecurityError("Root element must be samlp:Response")

        # Anti-XSW invariant: reject multiple Assertions anywhere inside the Response
        all_assertions = root.findall(f".//{{{SAML_NS}}}Assertion")
        direct_assertions = root.findall(f"./{{{SAML_NS}}}Assertion")
        if len(all_assertions) != 1 or len(direct_assertions) != 1:
            raise SamlSecurityError(
                "XSW violation: expected exactly one direct saml:Assertion"
            )

        assertion = direct_assertions[0]
        assertion_id = assertion.attrib.get("ID", "")
        if not assertion_id:
            raise SamlSecurityError("Missing Assertion ID")

        signatures = assertion.findall(f"./{{{DS_NS}}}Signature")
        if len(signatures) != 1:
            raise SamlSecurityError("Expected single ds:Signature inside Assertion")

        sig_elem = signatures[0]
        signed_info = sig_elem.find(f"./{{{DS_NS}}}SignedInfo")
        sig_value = sig_elem.find(f"./{{{DS_NS}}}SignatureValue")
        if signed_info is None or sig_value is None or not sig_value.text:
            raise SamlSecurityError("Incomplete XML Signature")

        refs = signed_info.findall(f"./{{{DS_NS}}}Reference")
        if len(refs) != 1 or refs[0].attrib.get("URI") != f"#{assertion_id}":
            raise SamlSecurityError(
                "XSW violation: Reference URI does not match direct Assertion ID"
            )

        digest_elem = refs[0].find(f"./{{{DS_NS}}}DigestValue")
        if digest_elem is None or not digest_elem.text:
            raise SamlSecurityError("Missing DigestValue")

        # 1. Verify RSA-SHA256 signature over canonical SignedInfo
        signed_info_canon = _canonical_elem_bytes(signed_info)
        try:
            sig_bytes = base64.b64decode(sig_value.text.strip(), validate=True)
            self.idp_public_key.verify(
                sig_bytes, signed_info_canon, padding.PKCS1v15(), hashes.SHA256()
            )
        except (InvalidSignature, ValueError) as exc:
            raise SamlSecurityError("Invalid SAML RSA-SHA256 signature") from exc

        # 2. Verify SHA-256 DigestValue matches the actual Assertion XML
        actual_digest = base64.b64encode(_canonical_assertion_digest(assertion)).decode(
            "ascii"
        )
        if actual_digest != digest_elem.text.strip():
            raise SamlSecurityError(
                "SAML Assertion digest mismatch (post-signing tampering)"
            )

        # 3. Validate Conditions (Audience + Time Window) and Replay Cache
        conditions = assertion.find(f"./{{{SAML_NS}}}Conditions")
        if conditions is None:
            raise SamlSecurityError("Missing Conditions")

        ts = int(time.time()) if now is None else now
        not_before = _parse_iso_utc(conditions.attrib["NotBefore"])
        not_on_or_after = _parse_iso_utc(conditions.attrib["NotOnOrAfter"])
        if (
            ts + self.clock_skew_sec < not_before
            or ts - self.clock_skew_sec >= not_on_or_after
        ):
            raise SamlSecurityError("SAML Assertion outside validity time window")

        audience_elem = conditions.find(
            f"./{{{SAML_NS}}}AudienceRestriction/{{{SAML_NS}}}Audience"
        )
        if (
            audience_elem is None
            or (audience_elem.text or "").strip() != self.expected_audience
        ):
            raise SamlSecurityError("SAML AudienceRestriction mismatch")

        self.replay_cache.check_and_store(
            assertion_id, not_on_or_after + self.clock_skew_sec, ts
        )

        name_id = assertion.find(f"./{{{SAML_NS}}}Subject/{{{SAML_NS}}}NameID")
        issuer_elem = assertion.find(f"./{{{SAML_NS}}}Issuer")
        if (
            name_id is None
            or not name_id.text
            or issuer_elem is None
            or not issuer_elem.text
        ):
            raise SamlSecurityError("Missing Subject NameID or Issuer")

        groups = tuple(
            (el.text or "").strip()
            for el in assertion.findall(
                f".//{{{SAML_NS}}}Attribute[@Name='groups']/{{{SAML_NS}}}AttributeValue"
            )
            if el.text
        )

        return SamlAssertionClaims(
            assertion_id=assertion_id,
            subject=name_id.text.strip(),
            issuer=issuer_elem.text.strip(),
            audience=self.expected_audience,
            groups=groups,
            not_on_or_after=not_on_or_after,
        )
