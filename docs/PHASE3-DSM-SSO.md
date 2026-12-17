# Phase 3 — DSM End-to-End SSO Deployment (ssovm)

Date: 2026-12-17. Target host: `ssovm` (`192.168.8.6`), Guacamole stack in
`/opt/guacamole`, Synology DSM at `https://192.168.10.12:5001`.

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
- Guacamole OIDC IdP enabled at issuer
  `https://sso.insighttechintl.com/guacamole`.
- New Guacamole connection created in DB: `Synology DSM`
  (connection id `6`, protocol `web`, `url=https://192.168.10.12:5001`,
  `open_mode=same-tab`), full access for `guacadmin` and READ for existing
  `DC_Veeam` viewers (`Bhusal`, `saskar`, `sanskar`).

## OIDC IdP client configuration for DSM

| DSM SSO Client field | Value |
| --- | --- |
| Protocol/profile | OIDC |
| Well-known URL | `https://sso.insighttechintl.com/guacamole/oidc/.well-known/openid-configuration` |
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
- DSM local usernames must match the Guacamole/Keycloak username emitted as
  `preferred_username`. DSM does not auto-provision users.
- Supported: authorization code flow, PKCE S256 optional, `client_secret_basic`
  and `client_secret_post`.

## Verification performed

Using a temporary Guacamole user (removed after testing):
- OIDC discovery, JWKS, authorize redirect, token exchange, userinfo all
  succeeded.
- Authorization endpoint reused the `GUACAMOLE_AUTH_TOKEN` HttpOnly cookie and
  returned `https://192.168.10.12:5001/?code=...&state=...`.
- ID token claims verified (`iss`, `aud=dsm`, `preferred_username`, `nonce`);
  authorization code single-use replay rejected (`invalid_grant`); invalid
  redirect URI rejected with HTTP 400 without redirect.
- `GET .../connections/6/launch` returned launch details for a READ-only user
  while `GET .../connections/6/parameters` remained forbidden (HTTP 403).

## Host changes required to restore/public endpoints

While installing JumpServer on the same host, it had taken ports 80/443 and
displaced host PostgreSQL/Keycloak. To keep both JumpServer and
`sso.insighttechintl.com/guacamole/` working:

1. JumpServer web ports moved to loopback: `127.0.0.1:9444->443` and
   `127.0.0.1:9080->80`
   (`/opt/jumpserver-installer-v5.2.1/compose/web.{https,http}.yml`).
2. JumpServer PostgreSQL host port moved to `127.0.0.1:5433`
   (`POSTGRESQL_EXPOSE_PORT=5433` in `/opt/jumpserver/config/config.txt`);
   JumpServer internal networking unchanged.
3. Host PostgreSQL 16 service restarted on `127.0.0.1:5432` so Keycloak
   reconnects to its existing `keycloak` database.
4. Host nginx restarted with SNI stream multiplexer on `:443`:
   - `sso.insighttechintl.com` → `127.0.0.1:9443` (host nginx TLS with
     Let's Encrypt certificate; routes `/guacamole/` → Guacamole,
     `/realms/`, `/resources/`, `/admin/` → Keycloak, `/` → JumpServer HTTPS
     on `127.0.0.1:9444`).
   - default → `127.0.0.1:9444` (JumpServer; preserves IP/no-SNI access).
   - Port 80 redirects HTTP to HTTPS (`/.` default 307, sso host 301).

## Backups on `ssovm` (`/opt/guacamole/backups/`)

- `guacamole_db_20261217.dump` / `.sql` — pre-deployment Guacamole DB dump
- `postgres-data_20261217.tar.gz` — stopped Guacamole PGDATA snapshot
- `docker-compose.yml.orig` / `docker-compose.yml.before-phase3`
- `etc-nginx_20261217.tar.gz`
- `jumpserver_pg_20261217.sql`, `jumpserver-config.txt.bak-phase3`
- JumpServer compose backups: `web.https.yml.bak-phase3`,
  `web.http.yml.bak-phase3`, `web.yml.bak-phase3`

## Next steps (DSM side, user-owned)

1. On DSM enable SSO Client → OIDC with the values above and enable SSO by
   default.
2. Ensure DSM local user names match Guacamole/Keycloak usernames.
3. Log into Guacamole → click **Synology DSM**; DSM should authenticate via
   the Guacamole IdP without a DSM password prompt.
