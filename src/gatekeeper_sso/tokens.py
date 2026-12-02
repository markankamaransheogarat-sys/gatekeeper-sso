"""Short-lived HMAC-SHA256 JWT minting and verification for Nginx auth_request."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any


class TokenError(ValueError):
    """Raised when a bearer token is malformed, expired, or has an invalid signature."""


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


@dataclass(frozen=True)
class SessionClaims:
    sub: str
    roles: tuple[str, ...]
    auth_method: str
    iss: str
    iat: int
    exp: int
    jti: str


def mint_jwt(
    *,
    subject: str,
    roles: list[str] | tuple[str, ...],
    auth_method: str,
    secret: str,
    issuer: str = "gatekeeper-sso",
    ttl_seconds: int = 900,
    now: int | None = None,
) -> str:
    """Issues a compact HS256 JWT containing identity, mapped RBAC roles, and auth source."""
    ts = int(time.time()) if now is None else now
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "roles": sorted(set(roles)),
        "auth_method": auth_method,
        "iss": issuer,
        "iat": ts,
        "exp": ts + ttl_seconds,
        "jti": secrets.token_hex(12),
    }
    signing_input = (
        f"{_b64u_encode(json.dumps(header, separators=(',', ':')).encode())}."
        f"{_b64u_encode(json.dumps(payload, separators=(',', ':')).encode())}"
    )
    sig = hmac.new(
        secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{signing_input}.{_b64u_encode(sig)}"


def verify_jwt(
    token: str, *, secret: str, issuer: str = "gatekeeper-sso", now: int | None = None
) -> SessionClaims:
    """Validates HS256 JWT signature, issuer, and expiration with constant-time compare."""
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("Malformed JWT structure")

    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(
        secret.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()

    try:
        provided_sig = _b64u_decode(sig_b64)
        header: dict[str, Any] = json.loads(_b64u_decode(header_b64))
        payload: dict[str, Any] = json.loads(_b64u_decode(payload_b64))
    except Exception as exc:
        raise TokenError("Invalid JWT encoding") from exc

    if header.get("alg") != "HS256":
        raise TokenError("Unsupported JWT algorithm")
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise TokenError("Invalid JWT signature")
    if payload.get("iss") != issuer:
        raise TokenError("Invalid JWT issuer")

    ts = int(time.time()) if now is None else now
    exp = int(payload.get("exp", 0))
    if exp <= ts:
        raise TokenError("JWT expired")

    return SessionClaims(
        sub=str(payload["sub"]),
        roles=tuple(payload.get("roles", [])),
        auth_method=str(payload.get("auth_method", "unknown")),
        iss=str(payload["iss"]),
        iat=int(payload.get("iat", 0)),
        exp=exp,
        jti=str(payload.get("jti", "")),
    )
