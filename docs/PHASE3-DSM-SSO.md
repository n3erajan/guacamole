# Phase 3 — DSM End-to-End SSO Deployment (ssovm)

Date: 2026-12-17. Target host: `ssovm` (`192.168.8.6`), Guacamole stack in
`/opt/guacamole`, Synology DSM at `https://192.168.10.12:5001`.

## Final architecture

- Guacamole is served at the domain root: **https://sso.insighttechintl.com/**
  (`WEBAPP_CONTEXT=ROOT`), with nginx terminating TLS on 80/443 directly.
- Guacamole uses its own PostgreSQL user database for login (JDBC extension
  only; the OpenID/Keycloak login extension was removed from the compose env).
- Guacamole is the OIDC Identity Provider for DSM:
  - Issuer: `https://sso.insighttechintl.com`
  - Discovery:
    `https://sso.insighttechintl.com/oidc/.well-known/openid-configuration`
- Keycloak is **stopped and disabled** (installed files, service unit,
  `/etc/keycloak.env`, host PostgreSQL and keycloak database preserved; service
  can be re-enabled later with `systemctl enable --now keycloak` if needed).
- JumpServer was **fully uninstalled** (containers, networks, images, installer
  and data directories removed; config/DB backups retained under
  `/opt/guacamole/backups/`).

## Result

- Existing Guacamole PostgreSQL database preserved (bind mount
  `/opt/guacamole/data`) with all existing connections/users intact:
  - `DC_Veeam` (RDP), `DC_UAT Axigen` (SSH), users `guacadmin`, `Bhusal`,
    `saskar`, `sanskar`, group `rdp_user`.
- Phase 1+2 code built on the VM (`/opt/guacamole-build`, Docker Maven) and
  deployed as local image `guacamole-insight:phase2` (based on
  `guacamole/guacamole:latest`) containing:
  - patched `guacamole-1.6.0.war` (OIDC IdP + web protocol launch)
  - patched `guacamole-auth-jdbc-postgresql.jar` (READ-only launch
    parameters, web validation, tunnel rejection)
- New Guacamole connection created in DB: `Synology DSM`
  (connection id `6`, protocol `web`, `url=https://192.168.10.12:5001`,
  `open_mode=same-tab`), full access for `guacadmin` and READ for existing
  `DC_Veeam` viewers (`Bhusal`, `saskar`, `sanskar`).

## OIDC IdP client configuration for DSM

| DSM SSO Client field | Value |
| --- | --- |
| Protocol/profile | OIDC |
| Well-known URL | `https://sso.insighttechintl.com/oidc/.well-known/openid-configuration` |
| Application ID / Client ID | `dsm` |
| Application secret | Stored only on `ssovm` at `/opt/guacamole/oidc-dsm-client-secret.txt` and in `/opt/guacamole/docker-compose.yml` |
| Redirect URI | `https://192.168.10.12:5001` (both with and without trailing slash are registered) |
| Authorization scope | `openid profile email` |
| Username claim | `preferred_username` |
| Account type | Domain/LDAP/local |
| SSO by default | Enable "Select SSO by default on the login page" |

Notes:
- ID tokens are signed RS256 using RSA key `/opt/guacamole/oidc-idp-signing.pem`
  (`kid: dsm-2026-12`; mounted into the Guacamole container at
  `/oidc-idp-signing.pem`).
- DSM local usernames must match the Guacamole username emitted as
  `preferred_username`. DSM does not auto-provision users.
- Supported: authorization code flow, PKCE S256 optional, `client_secret_basic`
  and `client_secret_post`.

## Verification performed

Using a temporary Guacamole user (removed after testing) against the root
deployment:
- `POST https://sso.insighttechintl.com/api/tokens` returned a token and set
  `GUACAMOLE_AUTH_TOKEN` with `Path=/; HttpOnly; SameSite=Lax; Secure`.
- OIDC discovery/JWKS/authorize/token/userinfo all succeeded; issuer =
  `https://sso.insighttechintl.com`, redirect =
  `https://192.168.10.12:5001/?code=...&state=...`.
- ID token claims verified (`iss`, `aud=dsm`, `preferred_username`, `nonce`);
  authorization code replay rejected (`invalid_grant`); invalid redirect URI
  rejected with HTTP 400 without redirect.
- `GET .../connections/6/launch` returned launch details for a READ-only user
  while `GET .../connections/6/parameters` remained HTTP 403.
- Public endpoints: `/` 200 (Guacamole UI), `/oidc/.well-known/...` 200,
  old `/guacamole/` 404, HTTP → HTTPS 301.

## Backups on `ssovm` (`/opt/guacamole/backups/`)

- `guacamole_db_20261217.dump` / `.sql` — pre-deployment Guacamole DB dump
- `postgres-data_20261217.tar.gz` — stopped Guacamole PGDATA snapshot
- `docker-compose.yml.orig`, `docker-compose.yml.before-phase3`,
  `docker-compose.yml.before-root`
- `etc-nginx_20261217.tar.gz`, `etc-nginx_before-root_20261217.tar.gz`
- `jumpserver_pg_20261217.sql`, `jumpserver-config.txt.bak-phase3`
  (JumpServer was uninstalled afterwards)
- Keycloak files and its database were preserved and only the service was
  stopped/disabled.

## Next steps (DSM side, user-owned)

1. On DSM enable SSO Client → OIDC with the values above and enable SSO by
   default.
2. Ensure DSM local user names match Guacamole usernames
   (`guacadmin`, `bhusal`, `saskar`, `sanskar`; case-insensitive).
3. Log into Guacamole at `https://sso.insighttechintl.com/` → click
   **Synology DSM**; DSM should authenticate via the Guacamole IdP without a
   DSM password prompt.
