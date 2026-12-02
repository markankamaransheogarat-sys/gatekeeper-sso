"""Runtime configuration with fail-fast security invariants."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field


@dataclass(frozen=True)
class GatekeeperConfig:
    """Configuration for LDAP/AD, SAML 2.0, Kerberos, and JWT issuance."""

    jwt_secret: str
    jwt_issuer: str = "gatekeeper-sso"
    jwt_ttl_seconds: int = 900
    ldap_host: str = "openldap"
    ldap_port: int = 636
    ldap_use_tls: bool = True
    ldap_base_dn: str = "dc=corp,dc=local"
    saml_entity_id: str = "https://sso.corp.local/saml/metadata"
    saml_clock_skew_sec: int = 120
    kerberos_realm: str = "CORP.LOCAL"
    kerberos_service_principal: str = "HTTP/sso.corp.local@CORP.LOCAL"
    group_role_map: dict[str, str] = field(
        default_factory=lambda: {
            "CN=Domain Admins,OU=Groups,DC=corp,DC=local": "admin",
            "CN=SRE-Platform,OU=Groups,DC=corp,DC=local": "operator",
            "CN=Developers,OU=Groups,DC=corp,DC=local": "developer",
        }
    )

    @classmethod
    def from_env(cls) -> "GatekeeperConfig":
        secret = os.getenv("GATEKEEPER_JWT_SECRET", "").strip()
        env = os.getenv("GATEKEEPER_ENV", "dev").lower()
        if not secret:
            if env == "prod":
                raise RuntimeError("GATEKEEPER_JWT_SECRET must be set in prod mode")
            secret = secrets.token_urlsafe(32)
        return cls(
            jwt_secret=secret,
            ldap_host=os.getenv("GATEKEEPER_LDAP_HOST", "openldap"),
            ldap_port=int(os.getenv("GATEKEEPER_LDAP_PORT", "636")),
            ldap_use_tls=os.getenv("GATEKEEPER_LDAP_TLS", "1") == "1",
            ldap_base_dn=os.getenv("GATEKEEPER_LDAP_BASE_DN", "dc=corp,dc=local"),
            saml_entity_id=os.getenv(
                "GATEKEEPER_SAML_ENTITY_ID", "https://sso.corp.local/saml/metadata"
            ),
            kerberos_realm=os.getenv("GATEKEEPER_KRB_REALM", "CORP.LOCAL"),
        )
