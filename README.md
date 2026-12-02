# Gatekeeper SSO (`gatekeeper-sso`)

**Zero-Trust Enterprise Authentication Bridge for Active Directory / LDAPS, SAML 2.0 (XXE & XSW-hardened), Kerberos SPNEGO (`Negotiate`), and Nginx `auth_request`.**

---

## Capabilities

1. **Active Directory & LDAPv3 (`src/gatekeeper_sso/ldap_ad.py`)**
   - Pure-Python RFC 4511 ASN.1 BER `BindRequest` & `SearchRequest` client over TLS (`LDAPS`).
   - RFC 4515 search-filter escaping & RFC 4514 DN escaping to block LDAP injection.
   - Cycle-safe recursive AD `memberOf` group resolution into service RBAC roles.
2. **SAML 2.0 Service Provider (`src/gatekeeper_sso/saml2.py`)**
   - Rejects DTD/ENTITY declarations (`XXE` protection).
   - Enforces single-Assertion topology & exact `Reference URI="#AssertionID"` binding (**XML Signature Wrapping / XSW defense**).
   - Verifies X.509 RSA-SHA256 signatures, SHA-256 canonical digests, clock-skew validity windows, and `AssertionID` replay cache.
3. **Kerberos / SPNEGO (`src/gatekeeper_sso/kerberos_spnego.py`)**
   - Parses GSS-API `0x60` headers and SPNEGO (`1.3.6.1.5.5.2`) / Kerberos V5 (`1.2.840.113554.1.2.2`) OID envelopes.
   - Validates `Authorization: Negotiate` tickets against service principal (`HTTP/...`) and realm.
4. **Nginx `auth_request` & Prometheus (`src/gatekeeper_sso/app.py`)**
   - Issues short-lived HS256 JWTs and validates requests at `/auth/verify`, injecting `X-Auth-User`, `X-Auth-Roles`, and `X-Auth-Method` headers for downstream services.

---

## Reproducible Docker Lab (OpenLDAP + Kerberos KDC + Keycloak IdP)

```bash
docker compose -f deploy/docker-compose.yml up -d
```

## Run Tests

```bash
PYTHONPATH=src pytest -v
```
