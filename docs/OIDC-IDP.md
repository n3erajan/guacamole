# Guacamole OIDC Identity Provider (Phase 2)

Phase 2 adds an OpenID Connect Identity Provider (IdP) to the Guacamole web
application. The IdP uses the currently authenticated Guacamole user session as
its identity source, allowing OIDC-capable web applications (Synology DSM first)
to log users in without a separate password prompt.

The implementation lives in the new `guacamole-idp-oidc` Maven module and is
packaged into `guacamole.war` (`WEB-INF/lib/guacamole-idp-oidc-1.6.0.jar` and
`jose4j-0.9.6.jar`). No changes to `guacd`/`guacamole-server` are required.

## Endpoints

Endpoints are served beneath `/oidc` relative to the Guacamole context path.
Given an issuer of `https://guac.example.com/guacamole`, the endpoints are:

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/guacamole/oidc/.well-known/openid-configuration` | GET | OIDC Discovery document (`issuer`, endpoints, supported algorithms, scopes, claims) |
| `/guacamole/oidc/authorize` | GET | Authorization endpoint (code flow). Reuses the current Guacamole session; redirects to the Guacamole login page and resumes afterwards if unauthenticated. |
| `/guacamole/oidc/token` | POST | Exchanges an authorization code for an RS256-signed ID token and opaque access token. Supports `client_secret_basic` and `client_secret_post`, plus PKCE `S256`. |
| `/guacamole/oidc/jwks` | GET | JSON Web Key Set containing the RSA public signing key (`kty`, `use`, `alg`, `kid`, `n`, `e`). |
| `/guacamole/oidc/userinfo` | GET | Returns `sub`, `preferred_username`, `username`, `name`, `email` for a valid Bearer access token. |

All endpoints return HTTP 404 when `oidc-idp-enabled` is false (the default).

### Discovery document notes

`oidc-idp-issuer` is the public base URL of the Guacamole web application
(without `/oidc`), for example `https://guac.example.com/guacamole`. The
discovery `issuer` value and the ID token `iss` claim are this configured value;
the advertised endpoint URLs are `<issuer>/oidc/...`. The discovery document is
served at `<issuer>/oidc/.well-known/openid-configuration` (this is the URL to
configure on clients such as Synology DSM).

Alternatively, if `oidc-idp-issuer` already ends with `/oidc` (for example
`https://guac.example.com/guacamole/oidc`), that value is used directly as the
issuer and endpoint base, and the discovery document is at
`<issuer>/.well-known/openid-configuration`. This layout matches the standard
`issuer + "/.well-known/openid-configuration"` convention used by generic OIDC
clients that perform automatic discovery. In both layouts the discovery URL is
`<endpoint base>/.well-known/openid-configuration` and the endpoints are
`<endpoint base>/authorize`, `/token`, `/jwks`, and `/userinfo`.

## Configuration

Configuration is read through Guacamole's standard property mechanism
(`GUACAMOLE_HOME/guacamole.properties`, or environment variables when
`enable-environment-properties: true`, which is the default in the Guacamole
Docker image). Environment variable names are derived by upper-casing and
replacing non-alphanumeric characters with underscores (for example
`oidc-idp-client.dsm.secret` becomes `OIDC_IDP_CLIENT_DSM_SECRET`).

### Core properties

| Property | Default | Description |
| --- | --- | --- |
| `oidc-idp-enabled` | `false` | Enables the OIDC IdP endpoints and the auth cookie/login-resume integration. |
| `oidc-idp-issuer` | (required when enabled) | Public base URL of the Guacamole webapp, e.g. `https://guac.example.com/guacamole`, or the full OIDC issuer ending in `/oidc`, e.g. `https://guac.example.com/guacamole/oidc`. Must be an absolute `http://` or `https://` URL. A trailing slash is stripped. |
| `oidc-idp-signing-key` | (required when enabled) | Path to an unencrypted RSA private key file (PKCS#8 `BEGIN PRIVATE KEY` or PKCS#1 `BEGIN RSA PRIVATE KEY` PEM). Must be at least 2048 bits. |
| `oidc-idp-signing-key-id` | derived from the key | Value of the JWT `kid` header and JWKS `kid` field. If omitted, a stable `guac-<hash>` ID is derived from the public key. |
| `oidc-idp-clients` | (empty) | Comma-separated list of client configuration keys. Each key `<key>` reads properties named `oidc-idp-client.<key>.*`. |
| `oidc-idp-id-token-validity` | `300` | Lifetime of issued ID tokens, in seconds. |
| `oidc-idp-access-token-validity` | `300` | Lifetime of issued opaque access tokens, in seconds. |

### Per-client properties

For each client key listed in `oidc-idp-clients`:

| Property | Default | Description |
| --- | --- | --- |
| `oidc-idp-client.<key>.id` | `<key>` | OAuth 2.0 `client_id` presented by the client. |
| `oidc-idp-client.<key>.secret` | (required) | Client secret (compared in constant time). |
| `oidc-idp-client.<key>.redirect-uris` | (required) | Comma-separated list of allowed redirect URIs. Matching is exact (scheme, host, port, path, query). URIs must be absolute and must not contain a fragment. |
| `oidc-idp-client.<key>.scopes` | `openid profile email` | Space-separated allowed scopes. Must include `openid`. |
| `oidc-idp-client.<key>.require-pkce` | `false` | When `true`, authorization requests must include a PKCE `code_challenge` with `code_challenge_method=S256`. |

Example configuration:

```properties
oidc-idp-enabled: true
oidc-idp-issuer: https://guac.example.com/guacamole
oidc-idp-signing-key: /etc/guacamole/oidc-idp-signing.pem
oidc-idp-signing-key-id: dsm-2026-01

oidc-idp-clients: dsm
oidc-idp-client.dsm.id: dsm
oidc-idp-client.dsm.secret: change-me-to-a-long-random-secret
oidc-idp-client.dsm.redirect-uris: https://nas.example.com
oidc-idp-client.dsm.scopes: openid profile email
oidc-idp-client.dsm.require-pkce: false
```

### Generating a signing key

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out oidc-idp-signing.pem
chmod 600 oidc-idp-signing.pem
```

Place the file under `GUACAMOLE_HOME` (mounted `/etc/guacamole` in Docker) or
another readable path, and protect it with restricted file permissions. Only
unencrypted PKCS#8/PKCS#1 PEM keys (or a bare base64 PKCS#8 key) are supported;
encrypted keys are rejected with a clear error.

## Session integration

Guacamole's web client normally sends its opaque auth token only in the
`Guacamole-Token` header (the token is stored in `localStorage`). A browser
redirected to `/oidc/authorize` from another site cannot send that header or
read `localStorage` for Guacamole's origin. When the IdP is enabled:

1. **Auth cookie** - `POST /api/tokens` (login and token refresh) mirrors the
   opaque auth token into a cookie named `GUACAMOLE_AUTH_TOKEN` with attributes
   `HttpOnly`, `SameSite=Lax`, `Path=<context path>` (and `Secure` when the
   request is HTTPS or `X-Forwarded-Proto: https` is present). The cookie is a
   browser-session cookie; its lifetime is tied to the server-side Guacamole
   token session. Logout (`DELETE /api/session` and `DELETE /api/tokens/{token}`)
   clears it.
2. **Authorize session lookup** - `/oidc/authorize` reads the cookie (or a
   `token` query parameter as a fallback for non-browser clients) and resolves
   it against the webapp's internal token session map.
3. **Login redirect/resume** - if the request is not authenticated, the browser
   is redirected to `/?oidc_authorize=<relative authorize URL>` (encoded). After
   login succeeds (or an existing stored token validates), the frontend detects
   the marker and navigates back to the original `/oidc/authorize` URL, now
   with the auth cookie attached. The marker is validated as a same-origin path
   ending in `/oidc/authorize` before use.

Because the configured client is pre-registered by an administrator, no consent
screen is shown: an authenticated user is immediately redirected back to the
client with an authorization code.

## Security properties (Phase 2)

- ID tokens are signed with **RS256** using the configured RSA key; the `kid`
  header matches the published JWKS entry. Symmetric/`none` algorithms are never
  accepted for verification (the IdP only issues RS256).
- ID token claims: `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `preferred_username`,
  `username`, and `name`/`email` when available, plus `nonce` if provided.
  `sub` is the Guacamole username.
- Authorization codes are generated from 256 bits of `SecureRandom` entropy,
  stored only in memory, valid for at most 60 seconds, and atomically consumed
  on first use (regardless of whether the exchange subsequently succeeds), so
  replay, expiry, and brute-force attempts fail with `invalid_grant`.
- Authorization codes are bound to the client ID, exact redirect URI,
  authenticated user, granted scopes, nonce, and optional PKCE challenge.
- `client_id`, `redirect_uri`, `response_type=code`, `state` (required),
  `scope` (must include `openid` and be allowed by the client), and PKCE are
  validated at `/authorize`. Invalid `client_id` or `redirect_uri` produce a
  direct HTTP 400 error page and **never** redirect.
- PKCE supports `S256` only; `code_challenge_method` must be `S256` when a
  challenge is supplied. If `require-pkce` is true, a challenge is mandatory.
  Verifiers are compared in constant time after SHA-256/base64url
  transformation.
- Client authentication at `/token` uses either HTTP Basic
  (`client_secret_basic`, accepting both raw and RFC 6749 form-url-encoded
  credentials) or form parameters (`client_secret_post`). Secrets are compared
  in constant time. Using both methods at once is rejected.
- Opaque access tokens are random 256-bit values valid for a short lifetime and
  are required as `Authorization: Bearer <token>` at `/userinfo`.
- Error responses follow OAuth 2.0 (`error`, `error_description`) with
  `Cache-Control: no-store`; redirects and HTML error messages are non-cacheable.

## Manual verification flow

1. Obtain an authorization code as an authenticated browser:

   ```text
   https://guac.example.com/guacamole/oidc/authorize
     ?response_type=code
     &client_id=dsm
     &redirect_uri=https%3A%2F%2Fnas.example.com
     &scope=openid%20profile%20email
     &state=<random>
     &nonce=<random>
   ```

   If not logged in, Guacamole prompts for login and then resumes the request.
2. Exchange the code at `/guacamole/oidc/token` using `grant_type=authorization_code`,
   `code`, `redirect_uri`, and client authentication (`client_secret_basic` or
   `client_secret_post`). The response contains `access_token`, `token_type`
   (`Bearer`), `expires_in`, `id_token`, and `scope`.
3. Verify the ID token signature using the key from `/guacamole/oidc/jwks` and
   validate `iss`, `aud`, `exp`, `iat`, and `nonce`.
4. Optionally call `/guacamole/oidc/userinfo` with the access token.

## Phase 2 scope

Implemented in Phase 2:

- New `guacamole-idp-oidc` module: configuration, client registry, RSA signing
  key loader/`kid` handling, JWKS, discovery, authorize, token (code + PKCE),
  userinfo, RS256 ID token minting, single-use 60 s authorization codes, opaque
  access tokens.
- Webapp integration: auth cookie set/cleared at login/logout, `/oidc/*` Jersey
  servlet mounted alongside the REST API, session resolver, frontend
  login-resume flow.
- Unit tests covering configuration/client registry, RSA key loading
  (PKCS#8/PKCS#1/PEM validation, minimum key size, JWKS public-only output),
  ID token signing/claim verification/negative cases, PKCE S256 (RFC 7636
  vector), authorization code single-use/expiry, access token expiry, and
  response helpers.

Not part of Phase 2 (later phases):

- Synology DSM end-to-end configuration and browser verification (Phase 3).
- Docker image/demo compose stack, expanded hardening/audit logging, and
  automated Playwright suite (Phase 4).
- Admin UI for client management, SAML IdP, and per-client access restrictions
  (Phase 5 / out of initial scope).
