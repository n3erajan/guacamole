# Guacamole as SSO Provider + HTTP (Web) Connection Support

Implementation plan for extending Apache Guacamole 1.6.0 so it can act as an
OpenID Connect Identity Provider for Synology DSM (and other SSO-capable web
apps), and add a first-class HTTP/website connection type that redirects the
user's browser directly to the target site.

## 1. Objective

Use Guacamole as the single source of identities and passwords, and as the SSO
provider for web applications:

1. A user logs into Guacamole (existing user database / password auth).
2. The user clicks a "DSM" connection of a new **`web`** connection type.
3. Guacamole redirects the browser to the DSM URL.
4. DSM redirects to Guacamole acting as an **OIDC Identity Provider**, sees the
   existing authenticated Guacamole session, and immediately approves the
   authorization request.
5. DSM validates the signed ID token and logs the user in as the matching DSM
   account. No DSM password prompt, no kiosk browser, no browser-in-browser
   pixel streaming.

```text
User's browser
    │  1. login (username/password stored in Guacamole)
    ▼
Guacamole (guacamole-client)
    │  2. click "DSM" web connection → redirect to https://nas.example.com
    ▼
DSM (OIDC SSO client, "SSO by default")
    │  3. redirect to Guacamole OIDC IdP /authorize
    ▼
Guacamole OIDC IdP
    │  4. existing Guacamole session ⇒ issue authorization code
    ▼
DSM /token  ⇄ Guacamole /token (ID token signed RS256)
    │  5. DSM maps preferred_username → local DSM account
    ▼
User is inside DSM, authenticated via Guacamole SSO
```

For targets that are not SSO-enabled, a `web` connection simply opens the URL
normally. Any app supporting OIDC/SAML can be registered as a client of the
Guacamole IdP and gets the same SSO experience.

## 2. Scope

### In scope

- New `guacamole-idp-oidc` module in the Guacamole webapp providing:
  - OpenID Connect Discovery document
  - Authorization endpoint
  - Token endpoint
  - JWKS endpoint
  - UserInfo endpoint
  - OIDC client configuration (DSM first, generic per-client config)
- New `web` connection protocol in Guacamole (backend validation/serialization
  + web client UI and launch behavior).
- DSM OIDC SSO client configuration procedure ("SSO by default" enabled).
- Custom build + Docker image based on `guacamole/guacamole:1.6.0`.
- Tests (unit, OIDC protocol, browser end-to-end DSM flow) and documentation.

### Out of scope (initial iteration)

- Native reverse proxying / DOM-level proxying of websites through Guacamole.
  The `web` connection is a redirect, not a proxy.
- Browser-in-browser / kiosk streaming (only the earlier alternative; not the
  chosen design).
- SAML IdP (DSM OIDC is sufficient; SAML can be added later).
- Admin UI for managing OIDC clients (start with configuration properties /
  environment variables).
- Changing `guacd` / `guacamole-server` — not needed for either feature.

## 3. Architecture and Components

### 3.1 OIDC Identity Provider (`guacamole-idp-oidc`)

Guacamole 1.6 is already an OIDC/SAML *client* for authenticating users into
Guacamole. This module implements the opposite side: an OIDC *provider* whose
identity source is the authenticated Guacamole user session.

#### Endpoints

Base path: `/guacamole/oidc` (final path aligned with servlet/JAX-RS routing).

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/guacamole/oidc/.well-known/openid-configuration` | GET | OIDC discovery (issuer, endpoints, supported algorithms, scopes, claims) |
| `/guacamole/oidc/authorize` | GET | Authorize the user. Reuses the current Guacamole web session. If unauthenticated, redirects to the Guacamole login page and returns to `/authorize` afterwards. On success redirects back to client `redirect_uri` with `code` and `state`. |
| `/guacamole/oidc/token` | POST | Exchanges authorization code for ID token (+ access token). Supports `client_secret_basic` and `client_secret_post`; PKCE `S256` when provided. |
| `/guacamole/oidc/jwks` | GET | Publishes RSA public key(s) with `kid` for ID token verification. |
| `/guacamole/oidc/userinfo` | GET | Returns `sub`, `preferred_username`, `name`, `email` for a valid access token. |

#### Token and claim requirements (Synology DSM)

- ID tokens MUST be signed with **RSA** (RS256; Synology rejects ECDSA-signed
  ID tokens). RSA 2048 or 4096-bit key; key id (`kid`) in JWT header; key
  stored under `GUACAMOLE_HOME` (mounted volume) or provided via file path.
- Claims: `iss`, `sub`, `aud`, `exp`, `iat`, `nonce` (if sent),
  `preferred_username` (DSM username mapping), `username`, `name`, `email`.
- Authorization Code flow with `openid` (and optional `profile email`) scope.
- Exact redirect URI matching against registered client URIs.
- Authorization codes: single-use, short TTL (≤ 60 s), bound to client,
  redirect URI, redirect chain, and logged-in Guacamole user.
- Validate `response_type=code`, `client_id`, `scope`, `redirect_uri`,
  `state`, optional `nonce`, PKCE challenge.
- Issuer URL: public HTTPS base URL (e.g. `https://guac.example.com/guacamole`).

#### Determining the authenticated user

The `/authorize` endpoint must reuse the existing Guacamole login session
(Tomcat `HttpSession` / Guacamole session/auth token used by the webapp).
Exact integration point to be confirmed during Phase 0 source inspection:

- Option A: module inside the patched `guacamole-client` webapp accesses the
  same session/auth store the REST API uses.
- Option B: a Guacamole extension implements an auth provider + REST handling
  and delegates to the existing session/token mechanism.

If not authenticated, redirect the browser to the Guacamole login page with a
`redirect` back to the original `/authorize` URL (after login the flow resumes
and completes without showing any consent screen for admin-registered clients).

#### Client registry (initial config)

Configuration properties / env vars, e.g.:

```properties
oidc-idp-enabled: true
oidc-idp-issuer: https://guac.example.com/guacamole
oidc-idp-signing-key: /etc/guacamole/oidc-idp-signing.pem
oidc-idp-signing-key-id: dsm-2026-01

# Client: Synology DSM
oidc-idp-clients: dsm
oidc-idp-client.dsm.id: dsm
oidc-idp-client.dsm.secret: <secret>
oidc-idp-client.dsm.redirect-uris: https://nas.example.com
oidc-idp-client.dsm.scopes: openid profile email
oidc-idp-client.dsm.require-pkce: false
```

Docker deployment will get the official-image style environment variable
mapping (e.g. `OIDC_IDP_ENABLED`, `OIDC_IDP_ISSUER`, ...) or a mounted
`guacamole.properties`. Client secrets stored hashed (or config file with
restricted permissions) where practical.

### 3.2 `web` (HTTP/HTTPS) connection type

Guacamole's connection protocols are implemented by `guacd` and the JS client.
A `web` connection does not talk to `guacd` or open a Guacamole tunnel; it is a
URL launch.

#### Connection parameters

- `url` (required): `https://nas.example.com` — must be `http://` or `https://`.
- `open_mode` (optional, default `same-tab`): `same-tab` or `new-tab`.

#### Backend changes (`guacamole-client`)

- Allow protocol name `web` in connection validation/serialization/import and
  the REST API used by the admin UI.
- Store `url` and `open_mode` in the existing
  `guacamole_connection_parameter` table (no schema change needed if generic
  parameter storage is used).
- Prevent `web` connections from requesting a guacd connection token/tunnel;
  provide the connection parameters to authorized clients via the existing
  connection data API (or a dedicated read-only endpoint if parameters are
  otherwise only fetched for tunnel negotiation).
- Enforce authorization per user/group as with other connections.

#### Frontend changes (`guacamole-client` JS/AngularJS UI)

- Add `web` to the protocol list with its parameter definitions so admins can
  create/edit connections in the UI (and via REST).
- In the connection launch path: if protocol is `web`, skip tunnel/guacd
  creation and navigate:
  - `same-tab`: `window.location.assign(url)`
  - `new-tab`: `window.open(url, '_blank', 'noopener,noreferrer')`
- Make sure the Guacamole login session cookie is available to
  `/guacamole/oidc/authorize` on the cross-site redirect back from DSM
  (`SameSite=Lax` or appropriate setting; verify in implementation).

### 3.3 DSM configuration (ops)

Prerequisites:
- DSM 7.2+ (SSO Client supports OIDC/SAML/CAS/Synology SSO).
- Valid HTTPS certificate on a domain name for DSM (not IP, not QuickConnect);
  a reverse proxy on 443 is acceptable/recommended.
- Local DSM users whose usernames match the `preferred_username` claim from
  Guacamole. DSM does not auto-provision users on OIDC login.

Steps:
1. In Guacamole IdP config, register client `dsm` with secret and DSM redirect
   URI.
2. In DSM: **Control Panel → Domain/LDAP → SSO Client**:
   - Enable OpenID Connect SSO service.
   - Profile: OIDC; Account type: `Domain/LDAP/local`.
   - Well-known URL:
     `https://guac.example.com/guacamole/oidc/.well-known/openid-configuration`.
   - Application ID / Secret: client id and secret registered in Guacamole.
   - Redirect URI: DSM HTTPS URL (e.g. `https://nas.example.com`).
   - Authorization scope: `openid profile email`; Username claim:
     `preferred_username`.
   - Enable "Select SSO by default on the login page".
3. In Guacamole: create a connection named "Synology DSM", protocol `web`,
   URL `https://nas.example.com`, `open_mode` `same-tab` (or `new-tab`).
4. Test: log into Guacamole → click Synology DSM → should land in DSM already
   authenticated as the matching user.

Notes:
- DSM's local password for that account is not used for SSO logins; it can be
  kept or randomized as a fallback. Password changes happen in Guacamole.
- If the Guacamole session expires, the user re-authenticates to Guacamole
  once (normal SSO session lifetime behavior).

## 4. Repository Layout (target)

Fork of `apache/guacamole-client` at tag `1.6.0`:

```text
.
├── guacamole/                     # existing webapp (patched for web protocol, wiring)
├── guacamole-idp-oidc/            # new module: OIDC IdP endpoints + client config + key handling
├── guacamole-ext/                 # existing extension API (only if changes needed)
├── docker/                        # Dockerfile for custom image + demo compose stack
├── docs/                          # DSM setup guide, deployment guide, API/config reference
├── PLAN.md                        # this document
└── ...
```

Build: Maven multi-module build producing the patched `guacamole.war`
(`mvn -pl guacamole -am package`), then a Docker image based on
`guacamole/guacamole:1.6.0` (or built from source) that replaces the WAR and
exposes the new config properties. `guacd` remains the stock
`guacamole/guacd:1.6.0`.

## 5. Milestones

### Phase 0 — Baseline and source inspection

- Fork/clone `apache/guacamole-client` 1.6.0 into this repository.
- Verify local Maven build and run stock Guacamole + guacd + DB stack.
- Inspect: session/auth-token handling, REST connection APIs, extension
  mechanism, admin connection editor protocol definitions, frontend connection
  launch flow, Docker image build/entrypoint.
- Deliverable: documented integration points and working baseline stack.

### Phase 1 — `web` connection type

- Backend protocol allowance + parameter persistence + API exposure.
- Admin UI protocol entry and connection form.
- Client launch redirect (`same-tab` / `new-tab`), no guacd/tunnel.
- Deliverable: admin can create a `web` connection to any HTTP(S) URL and
  clicking it opens the site in the browser.

### Phase 2 — OIDC Identity Provider core

- New module: signing key management, client registry/config, discovery,
  JWKS, authorize, token, userinfo endpoints.
- Session integration: `/authorize` detects logged-in Guacamole user; login
  redirect/resume when unauthenticated.
- Authorization code + PKCE, token signing RS256, claim mapping.
- Deliverable: verified ID token from a standard OIDC flow (curl/script +
  browser client); security validation tests pass.

### Phase 3 — DSM end-to-end SSO

- Configure DSM SSO Client against Guacamole IdP; enable SSO-by-default.
- Create DSM `web` connection in Guacamole.
- Verify full redirect chain in a real browser: login Guacamole → click DSM →
  DSM logged in without password prompt.
- Handle DSM quirks (popup/redirect behavior, cookie SameSite, HTTPS/domain
  redirect URI, RSA token signing).
- Deliverable: working DSM SSO demo with documented setup.

### Phase 4 — Hardening, packaging, docs

- Security hardening: redirect URI/client validation, code replay/expiry,
  rate limiting, key handling, audit logging, config validation.
- Docker image + demo compose stack in `docker/`.
- Documentation: deployment, configuration reference, DSM setup, troubleshooting.
- Automated tests: unit + integration for OIDC, browser E2E (Playwright) for
  DSM flow, negative security cases.

### Phase 5 — Optional extensions

- Admin UI for OIDC client management.
- SAML IdP support.
- Group/user-based client access restrictions.
- Generic OIDC/SAML client registration guide for other web apps.

## 6. Testing Strategy

- **OIDC protocol tests**: discovery JSON, JWKS, code exchange, RS256 signature
  verification, claims; negative cases (bad client secret, mismatched
  redirect URI, reused/expired code, tampered/alg=none tokens, missing PKCE
  where required).
- **Session tests**: `/authorize` with active Guacamole session, without
  session (redirect to login → resume), after logout.
- **`web` connection tests**: protocol validation, admin create/edit via API
  and UI, launch redirect behavior, authorization restrictions, URL scheme
  validation (reject `javascript:`/`file:` etc.).
- **E2E**: Playwright run of login → click DSM → assert DSM UI loaded as the
  correct user; test session expiry requiring Guacamole re-login only.
- **Regression**: existing RDP/VNC/SSH connections, admin UI, user/group
  permissions unaffected.

## 7. Risks and Open Questions

- **Session access from module**: exact mechanism for the IdP endpoints to
  read the authenticated Guacamole session must be confirmed in Phase 0
  (may influence whether implemented as a webapp module vs extension).
- **DSM OIDC strictness**: HTTPS + domain redirect URI, RSA-signed ID tokens,
  popup blocking ("not privilege" errors), matching existing username.
- **`web` protocol plumbing**: confirm where protocol names are validated and
  whether connection parameters are available to client without tunnel setup;
  potentially add a small endpoint.
- **Cookie/SameSite behavior** on cross-site redirects back to Guacamole.
- **Maintenance**: custom fork vs upstream; keep changes modular to ease
  rebasing on newer Guacamole releases (1.6.x).
- **Security**: the IdP signs identities for other systems; key management,
  client secret storage, and endpoint hardening are critical.

## 8. Definition of Done

1. Guacamole exposes a standards-compliant OIDC IdP endpoint set (discovery,
   authorize, token, JWKS, userinfo) backed by its authenticated users.
2. A `web` connection type exists in Guacamole; clicking it opens the target URL
   directly without `guacd`.
3. DSM is configured as an OIDC SSO Client of Guacamole and a user logged into
   Guacamole can open the DSM `web` connection and land authenticated in DSM
   with no DSM password prompt.
4. Docker build, configuration reference, DSM setup guide, and tests are in the
   repository.
