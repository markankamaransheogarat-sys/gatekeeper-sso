"""FastAPI Enterprise Auth Bridge: AD/LDAP, SAML 2.0, Kerberos SPNEGO & Nginx auth_request."""

from __future__ import annotations

import logging
from collections import Counter

from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

from .config import GatekeeperConfig
from .kerberos_spnego import KerberosAuthError, TicketVerifier, extract_negotiate_token
from .ldap_ad import BerLdapClient, DirectoryBackend, LdapAuthError, resolve_rbac_roles
from .saml2 import SamlSecurityError, SamlValidator
from .tokens import TokenError, mint_jwt, verify_jwt

audit_log = logging.getLogger("gatekeeper.audit")


class LdapLoginRequest(BaseModel):
    username: str
    password: str


class SamlAcsRequest(BaseModel):
    saml_response: str


def create_app(
    *,
    config: GatekeeperConfig | None = None,
    directory: DirectoryBackend | None = None,
    saml_validator: SamlValidator | None = None,
    kerberos_verifier: TicketVerifier | None = None,
    nested_groups: dict[str, list[str]] | None = None,
) -> FastAPI:
    cfg = config or GatekeeperConfig.from_env()
    dir_backend: DirectoryBackend = directory or BerLdapClient(
        host=cfg.ldap_host,
        port=cfg.ldap_port,
        base_dn=cfg.ldap_base_dn,
        use_tls=cfg.ldap_use_tls,
    )
    metrics: Counter[str] = Counter()

    app = FastAPI(title="Gatekeeper SSO", version="0.1.0")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/metrics")
    def prometheus_metrics() -> Response:
        lines = [
            "# HELP gatekeeper_auth_events_total Authentication decisions by protocol and outcome",
            "# TYPE gatekeeper_auth_events_total counter",
        ]
        for key, val in sorted(metrics.items()):
            proto, outcome = key.split(":", 1)
            lines.append(
                f'gatekeeper_auth_events_total{{protocol="{proto}",outcome="{outcome}"}} {val}'
            )
        return Response(
            content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4"
        )

    @app.post("/auth/ldap/login")
    def ldap_login(body: LdapLoginRequest) -> dict[str, object]:
        try:
            user = dir_backend.authenticate(body.username, body.password)
        except LdapAuthError as exc:
            metrics["ldap:deny"] += 1
            audit_log.warning("ldap_login_denied user=%s reason=%s", body.username, exc)
            raise HTTPException(
                status_code=401, detail="Invalid LDAP/AD credentials"
            ) from exc

        roles = resolve_rbac_roles(user.groups, cfg.group_role_map, nested_groups)
        token = mint_jwt(
            subject=user.username,
            roles=roles,
            auth_method="ldap",
            secret=cfg.jwt_secret,
            issuer=cfg.jwt_issuer,
            ttl_seconds=cfg.jwt_ttl_seconds,
        )
        metrics["ldap:allow"] += 1
        return {
            "access_token": token,
            "token_type": "Bearer",
            "subject": user.username,
            "roles": roles,
        }

    @app.post("/auth/saml/acs")
    def saml_acs(body: SamlAcsRequest) -> dict[str, object]:
        if saml_validator is None:
            raise HTTPException(
                status_code=503, detail="SAML IdP certificate not configured"
            )
        try:
            claims = saml_validator.validate_response_b64(body.saml_response)
        except SamlSecurityError as exc:
            metrics["saml:deny"] += 1
            audit_log.warning("saml_acs_denied reason=%s", exc)
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        roles = resolve_rbac_roles(claims.groups, cfg.group_role_map, nested_groups)
        token = mint_jwt(
            subject=claims.subject,
            roles=roles,
            auth_method="saml2",
            secret=cfg.jwt_secret,
            issuer=cfg.jwt_issuer,
            ttl_seconds=cfg.jwt_ttl_seconds,
        )
        metrics["saml:allow"] += 1
        return {
            "access_token": token,
            "token_type": "Bearer",
            "subject": claims.subject,
            "assertion_id": claims.assertion_id,
            "roles": roles,
        }

    @app.post("/auth/kerberos/negotiate")
    def kerberos_negotiate(
        authorization: str | None = Header(default=None),
    ) -> dict[str, object]:
        if kerberos_verifier is None:
            raise HTTPException(
                status_code=503, detail="Kerberos keytab verifier not configured"
            )
        try:
            raw_token = extract_negotiate_token(authorization)
            krb = kerberos_verifier.verify_spnego(raw_token)
        except KerberosAuthError as exc:
            metrics["kerberos:deny"] += 1
            raise HTTPException(
                status_code=401,
                detail=str(exc),
                headers={"WWW-Authenticate": "Negotiate"},
            ) from exc

        token = mint_jwt(
            subject=krb.principal,
            roles=["domain-user"],
            auth_method="kerberos",
            secret=cfg.jwt_secret,
            issuer=cfg.jwt_issuer,
            ttl_seconds=cfg.jwt_ttl_seconds,
        )
        metrics["kerberos:allow"] += 1
        return {
            "access_token": token,
            "token_type": "Bearer",
            "principal": krb.principal,
            "realm": krb.realm,
        }

    @app.get("/auth/verify")
    def nginx_auth_request(
        response: Response,
        authorization: str | None = Header(default=None),
        x_required_role: str | None = Header(default=None),
    ) -> dict[str, object]:
        """Nginx `auth_request` subrequest endpoint injecting upstream identity headers."""
        if not authorization or not authorization.lower().startswith("bearer "):
            metrics["verify:deny"] += 1
            raise HTTPException(status_code=401, detail="Missing Bearer token")

        bearer = authorization.split(" ", 1)[1].strip()
        try:
            claims = verify_jwt(bearer, secret=cfg.jwt_secret, issuer=cfg.jwt_issuer)
        except TokenError as exc:
            metrics["verify:deny"] += 1
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        if x_required_role and x_required_role not in claims.roles:
            metrics["verify:forbidden"] += 1
            raise HTTPException(
                status_code=403, detail=f"Missing required role: {x_required_role}"
            )

        metrics["verify:allow"] += 1
        response.headers["X-Auth-User"] = claims.sub
        response.headers["X-Auth-Roles"] = ",".join(claims.roles)
        response.headers["X-Auth-Method"] = claims.auth_method
        return {"ok": True, "subject": claims.sub, "roles": list(claims.roles)}

    return app


app = create_app()
