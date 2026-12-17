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
- DSM is reverse-proxied by nginx under
  **https://sso.insighttechintl.com/dsm/** so users never see the direct IP
  (`https://192.168.10.12:5001`). Nginx terminates TLS with the trusted
  Let's Encrypt `sso.insighttechintl.com` certificate and proxies to DSM's
  internal HTTPS endpoint (`proxy_ssl_verify off` for DSM's self-signed cert).
  DSM's root-relative redirects and cookies are rewritten into `/dsm/`.
- Guacamole connection tiles and recent-connection tiles open in a **new
  browser tab**, leaving the Guacamole home tab open. Web connections still
  use `open_mode=same-tab`; the new tab created from the tile navigates that
  tab to the configured web URL.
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
- Phase 1-3 code built on the VM (`/opt/guacamole-build`, Docker Maven) and
  deployed as local image `guacamole-insight:phase3` (based on
  `guacamole/guacamole:latest`) containing:
  - patched `guacamole-1.6.0.war` (OIDC IdP + web protocol launch +
    new-tab connection list behavior)
  - patched `guacamole-auth-jdbc-postgresql.jar` (READ-only launch
    parameters, web validation, tunnel rejection)
- New Guacamole connection created in DB: `Synology DSM`
  (connection id `6`, protocol `web`,
  `url=https://sso.insighttechintl.com/dsm/`, `open_mode=same-tab`), full
  access for `guacadmin` and READ for existing `DC_Veeam` viewers
  (`Bhusal`, `saskar`, `sanskar`).

## DSM reverse proxy (`/dsm/`)

Nginx server block on `sso.insighttechintl.com` (`/etc/nginx/sites-available/guacamole`):

- `location = /dsm` → 301 to `/dsm/` (preserving query string)
- `location ^~ /dsm/` → `proxy_pass https://192.168.10.12:5001/`
  - HTTP/1.1 + WebSocket upgrade headers
  - `Host`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`,
    `X-Forwarded-Port`, `X-Forwarded-Prefix /dsm`
  - rewrites DSM root-relative redirects (`/webman/ssoclient/token_relay.html`,
    etc.) into `/dsm/...`
  - rewrites cookie paths `/...` into `/dsm/...`
  - disables buffering/request buffering and allows large uploads (`0`)
- `location ^~ /synoscgi.sock/` → `proxy_pass https://192.168.10.12:5001`
  - DSM's socket.io client connects to the origin-root path
    `/synoscgi.sock/socket.io/` (emitted as `//synoscgi.sock/socket.io/`);
    nginx routes it to DSM so desktop events/notifications work under `/dsm/`
- `location = /templates.js` → proxies to Guacamole with
  `Cache-Control: no-store`; Guacamole's Angular template cache is requested
  as `templates.js?b=20261217` to avoid stale client caches.
- Direct DSM URL remains reachable internally for admin/rollback, but user
  access goes through `https://sso.insighttechintl.com/dsm/` and DSM's SSO
  Redirect URI is set to that proxied URL.

## OIDC IdP client configuration for DSM

| DSM SSO Client field | Value |
| --- | --- |
| Protocol/profile | OIDC |
| Well-known URL | `https://sso.insighttechintl.com/oidc/.well-known/openid-configuration` |
| Application ID / Client ID | `dsm` |
| Application secret | Stored only on `ssovm` at `/opt/guacamole/oidc-dsm-client-secret.txt` and in `/opt/guacamole/docker-compose.yml` |
| Redirect URI | `https://sso.insighttechintl.com/dsm/` (with and without trailing slash are both registered on the IdP) |
| Authorization scope | `openid profile email` |
| Username claim | `preferred_username` |
| Account type | Domain/LDAP/local |
| SSO by default | Enable "Select SSO by default on the login page" |

Notes:
- ID tokens are signed RS256 using RSA key `/opt/guacamole/oidc-idp-signing.pem`
  (`kid: dsm-2026-12`; mounted into the Guacamole container at
  `/oidc-idp-signing.pem`).
- The old direct-IP redirect URIs (`https://192.168.10.12:5001` and with `/`)
  remain registered on the IdP during the transition so existing DSM settings
  do not break before they are updated; remove them after DSM uses the proxied
  redirect URI. Invalid redirect URIs are rejected with HTTP 400.
- DSM local usernames must match the Guacamole username emitted as
  `preferred_username`. DSM does not auto-provision users.
- Supported: authorization code flow, PKCE S256 optional, `client_secret_basic`
  and `client_secret_post`.

## Verification performed

Using temporary Guacamole users (removed after testing) against the root
deployment:
- `POST https://sso.insighttechintl.com/api/tokens` returned a token and set
  `GUACAMOLE_AUTH_TOKEN` with `Path=/; HttpOnly; SameSite=Lax; Secure`.
- OIDC discovery/JWKS/authorize/token/userinfo all succeeded; issuer =
  `https://sso.insighttechintl.com`; new proxied redirect URI
  `https://sso.insighttechintl.com/dsm/` is accepted and returns the code
  there with preserved state, and token exchange yields valid ID token claims
  (`iss`, `aud=dsm`, `preferred_username`, `nonce`).
- Invalid redirect URI rejected with HTTP 400 without redirect.
- `GET /dsm/` → 200 DSM login page through nginx with trusted cert;
  `/dsm` → 301 to `/dsm/`; DSM callback `/dsm/?code=...&state=...` → 302 to
  `/dsm/webman/ssoclient/token_relay.html?...` (rewritten from DSM's
  root-relative Location); assets under `/dsm/webman/...` and
  `/dsm/webapi/...` return 200.
- Playwright load of `https://sso.insighttechintl.com/dsm/` showed the DSM
  login page and desktop with all asset/API/socket requests under
  `sso.insighttechintl.com` and no requests to `192.168.10.12`; File Station
  opened successfully; socket.io polling through `//synoscgi.sock/socket.io/`
  returned 200 and the DSM desktop showed 0 console errors.
- Full DSM SSO through the proxied URL was verified in Playwright: Guacamole
  → **Synology DSM** → DSM **Sign In** → logged into DSM desktop at
  `https://sso.insighttechintl.com/dsm/` as `guacadmin` without a DSM password
  prompt or certificate warning.
- New-tab behavior verified in Playwright: the Synology DSM tile opened
  `https://sso.insighttechintl.com/dsm/` in a new browser tab while the
  original Guacamole home tab remained open; all connection tiles
  (`DC_UAT Axigen`, `DC_Veeam`, `Synology DSM`) render with
  `target="_blank" rel="noopener"`.
- Public endpoints: `/` 200 (Guacamole UI), `/oidc/.well-known/...` 200,
  old `/guacamole/` 404, HTTP → HTTPS 301.

## Backups on `ssovm` (`/opt/guacamole/backups/`)

- `guacamole_db_20261217.dump` / `.sql` — pre-deployment Guacamole DB dump
- `guacamole_db_20261217_before-dsm-proxy.sql` — pre-proxy DB dump
- `postgres-data_20261217.tar.gz` — stopped Guacamole PGDATA snapshot
- `docker-compose.yml.orig`, `docker-compose.yml.before-phase3`,
  `docker-compose.yml.before-root`, `docker-compose.yml.before-dsm-proxy`,
  `docker-compose.yml.before-phase3-image`
- `nginx-guacamole.before-dsm-proxy`,
  `nginx-guacamole.before-templates-cache`,
  `nginx-guacamole.before-synoscgi`
- `etc-nginx_20261217.tar.gz`, `etc-nginx_before-root_20261217.tar.gz`
- `jumpserver_pg_20261217.sql`, `jumpserver-config.txt.bak-phase3`
  (JumpServer was uninstalled afterwards)
- Keycloak files and its database were preserved and only the service was
  stopped/disabled.

## DSM-side configuration (applied; keep for reference)

1. In DSM: **Control Panel → Domain/LDAP → SSO Client → OpenID Connect SSO
   Settings**, **Redirect URI** is set to
   `https://sso.insighttechintl.com/dsm/` (saved and applied). This keeps the
   SSO flow and browser redirects off the direct IP.
2. The old `https://192.168.10.12:5001` / trailing-slash redirect URIs remain
   registered on the Guacamole OIDC IdP during the transition; they can be
   removed from `/opt/guacamole/docker-compose.yml` once no longer needed.
3. DSM local user names must match Guacamole usernames
   (`guacadmin`, `bhusal`, `saskar`, `sanskar`; case-insensitive).
4. Log into Guacamole at `https://sso.insighttechintl.com/` → click
   **Synology DSM** (opens in a new tab) → click **Sign In** on DSM's SSO tab;
   DSM authenticates via the Guacamole IdP without a DSM password prompt and
   the browser stays on `https://sso.insighttechintl.com/dsm/`.
