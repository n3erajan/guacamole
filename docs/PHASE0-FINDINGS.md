# Phase 0 Findings — Baseline and Integration Points

Date: 2026-12-16. Upstream base: `apache/guacamole-client` tag `1.6.0`
(commit `0537c89cd783681b986ff8f8c4e0b97ec6873371`), vendored into the repo
root per PLAN §4. `PLAN.md` and this repo's `README.md` preserved; upstream
`README` (no extension) kept alongside.

## Baseline build

- Toolchain: Docker image `maven:3-eclipse-temurin-21` (same builder image as
  the upstream root `Dockerfile:31`). No local Maven required.
- Command (PowerShell; note `-DskipTests` must be quoted):
  `docker run --rm -v "${PWD}:/src" -v guac-m2:/root/.m2 -v guac-npm:/root/.npm -w /src maven:3-eclipse-temurin-21 mvn -B -pl guacamole-ext,guacamole-common,guacamole-common-js,guacamole -am package -DskipTests`
  (named volumes `guac-m2`/`guac-npm` cache dependencies and npm between
  runs; the vendored build also skips nothing else — RAT runs by default).
- Result: **BUILD SUCCESS** — all five reactor projects succeeded
  (`guacamole-client`, `guacamole-common`, `guacamole-ext`,
  `guacamole-common-js`, `guacamole`); artifacts:
  `guacamole/target/guacamole-1.6.0.war` (15.7 MB) and
  `guacamole-common-js/target/guacamole-common-js-1.6.0.zip`.
- Windows caveat: global `core.autocrlf=true` initially checked out `.sh` files
  with CRLF, which breaks Linux execution (`generate-license-files.sh` failed
  with "No such file or directory"). Fixed by converting all `*.sh` to LF and
  adding `.gitattributes` (`* text=auto`, `*.sh text eol=lf`). Keep this for
  every new script added to the repo.
- Constraints from root `pom.xml`: Java source/target **1.8** with
  `-Xlint:all` and `failOnWarning=true` (`pom.xml:214-225`). All new Java must
  be Java-8 compatible and warning-free. Reactor modules (`pom.xml:70-91`):
  `guacamole`, `guacamole-common`, `guacamole-ext`, `guacamole-common-js`,
  `extensions`, `doc/guacamole-example`, `doc/guacamole-playback-example`.

## 1. Session / auth — decisive constraint for the OIDC IdP

Guacamole does **not** use the servlet `HttpSession`, and it sets **no auth
cookie**:

- Login: `POST /api/tokens` (`guacamole/src/main/java/org/apache/guacamole/rest/auth/TokenRESTService.java:50,159-194`).
- Token→session: in-memory `TokenSessionMap` (`HashTokenSessionMap`,
  `ConcurrentHashMap`, 60-min inactivity eviction) in the **webapp module
  only** — `AuthenticationService.java:357,384-404,461-472`;
  `SecureRandomAuthTokenGenerator.java:36-40` (32 random bytes, hex, opaque).
- Transport: `Guacamole-Token` header or `?token=` query param
  (`AuthenticationService.java:94,100,533-548`); the frontend stores the token
  in `localStorage` key `GUAC_AUTH_TOKEN`
  (`guacamole/src/main/frontend/src/app/auth/service/authenticationService.js:92,146-148`).
- Session/user API (webapp-internal): `AuthenticationService.getGuacamoleSession(token)`
  → `GuacamoleSession.getAuthenticatedUser()` / `getUserContext(id)`
  (`guacamole/src/main/java/org/apache/guacamole/GuacamoleSession.java:108,176-196`).
  Username = `AuthenticatedUser.getIdentifier()`
  (`guacamole-ext/.../net/auth/AuthenticatedUser.java:28`, `Identifiable.java:37`).
  Email/name attributes on `UserContext.self()`:
  `guac-email-address`, `guac-full-name`
  (`guacamole-ext/.../net/auth/User.java:41-64`). Email may be null depending
  on the auth provider (JDBC provides it).
- REST registration: Jersey `ServletContainer` at `/api/*`
  (`rest/RESTServiceModule.java:97-100`) with `@ApplicationPath("/*")` scanning
  only package `org.apache.guacamole.rest` (`GuacamoleApplication.java:39,69`).
  Child injector installs `ExtensionModule`, `RESTServiceModule`, `TunnelModule`
  (`GuacamoleServletContextListener.java:256-260`).
- Frontend login has **no** post-login redirect/return-url support: success
  just does `$route.reload()` (`login/directives/login.js:226-228`). Every
  route resolve already POSTs stored token + all URL query params to
  `api/tokens` (`index/config/indexRouteConfig.js:45-53`), and
  `relocateParameters.js:111-124` rewrites `?a=b` to `#/?a=b`.

### Consequence (PLAN §3.1 Option A vs B — resolved: Option A)

An OIDC `authorize` endpoint hit by a cross-site browser redirect from DSM
receives **neither** the header nor `localStorage`. Therefore Phase 2 must add:

1. **Auth cookie at login** — set server-side when a token is issued
   (`TokenRESTService.createToken`), cleared on logout. Attributes:
   `HttpOnly`, `Path=<context>/`, `SameSite=Lax` (top-level cross-site GET
   from DSM still sends it; `Strict` would break the flow), `Secure` when
   HTTPS. The cookie mirrors the opaque token; `/oidc/authorize` resolves it
   via `TokenSessionMap.get(token)` / `AuthenticationService.getGuacamoleSession`.
   Accept `?token=` as a fallback for non-browser clients (already the
   `getAuthenticationToken` convention).
2. **Login-resume** — unauthenticated `/oidc/authorize` redirects into the
   Angular app carrying the authorize parameters; a login-success hook
   (`guacLogin` broadcast) stores them and redirects back to `/oidc/authorize`
   (cookie now present). No consent screen for registered clients.
3. **New servlet mount** — extensions cannot register `/oidc/*` (see §3).
   Add an `OIDCIdPModule extends ServletModule` with `serve("/oidc/*")`
   (own Jersey `ServletContainer` + `Application` scanning only the IdP
   package, mirroring `TunnelModule`), installed next to `TunnelModule` in
   `GuacamoleServletContextListener.java:256-260`.

Session lookup itself is a few lines once the token reaches the server.

## 2. `web` connection protocol — smaller backend footprint than expected

Protocols are JSON-form-driven; there is no enum and **no backend validation
rejecting unknown protocol names**:

- Registry: `KNOWN_PROTOCOLS = {"kubernetes","rdp","ssh","telnet","vnc"}` at
  `guacamole-ext/.../environment/LocalEnvironment.java:61-67`; loaded from
  `/org/apache/guacamole/protocols/<name>.json` classpath resources
  (`LocalEnvironment.java:225-304`). Template for `web.json`:
  `guacamole-ext/src/main/resources/org/apache/guacamole/protocols/kubernetes.json`
  (`TEXT` field `:10`, `ENUM` with options `:84-85`, empty
  `sharingProfileForms`).
- Storage is fully generic: `guacamole_connection.protocol varchar(32)` +
  `guacamole_connection_parameter(name,value)` name/value rows
  (`extensions/guacamole-auth-jdbc/.../schema/001-create-schema.sql:57,226-238`);
  REST create/update copies `protocol`+`parameters` verbatim
  (`rest/connection/ConnectionObjectTranslator.java:47-61`). Schema endpoint
  `GET api/session/data/{ds}/schema/protocols` (`rest/schema/SchemaResource.java:189-197`)
  feeds the admin UI and import validation — adding `web.json` legitimizes
  `web` everywhere automatically.
- Admin UI is 100% dynamic (protocol `<select>` + `<guac-form>` from the
  schema): `manage/templates/manageConnection.html:35,50-52`;
  `manage/controllers/manageConnectionController.js:271-282`. Labels are
  manual: add a `PROTOCOL_WEB` block to `translations/en.json` (template
  `PROTOCOL_KUBERNETES` at `en.json:504-571`). Optional icon:
  `index/styles/ui.css:197-210`.
- **Launch is the only real work.** Frontend always builds a tunnel
  (`client/types/ManagedClient.js:368-384`); connect string carries only
  token/ids/dimensions (`ManagedClient.js:276-295`); protocol is known only
  after tunnel creation via `tunnel.onuuid` (`ManagedClient.js:402-409`).
  Server side sends `select <protocol>` to guacd in
  `ConfiguredGuacamoleSocket.java:214-259` — `web` must never reach there.
  - Recommended hook: guard at the top of `ManagedClient.connect()`
    (`ManagedClient.js:722-737`): fetch connection + parameters first
    (`connectionService.getConnection` already called at
    `ManagedClient.js:668-673`; parameters at
    `rest/services/connectionService.js:92-101`); if `protocol === 'web'`,
    `window.location.assign(url)` or `window.open(url,'_blank','noopener,noreferrer')`
    and return without connecting. One guard covers home tiles, recent
    connections, tabs, in-client menu, and deep links
    (`#/client/:id`, `indexRouteConfig.js:210-216`).
  - **Permission gap:** `GET .../connections/{id}/parameters` requires
    `ADMINISTER` or object `UPDATE` (`rest/connection/ConnectionResource.java:116-142`),
    so a READ-only user cannot obtain `url`. Phase 1 adds a small READ-gated
    launch endpoint next to it returning only `url`/`open_mode` for `web`
    connections (do not loosen the parameters endpoint).
  - **`new-tab` popup blocker:** `window.open` after async fetches can be
    blocked. Mitigate by opening the window synchronously on click or
    navigating via a temporary anchor; validate in browser testing.
  - **URL validation:** `ConnectionService.validateParameters` (JDBC base,
    `extensions/guacamole-auth-jdbc/.../connection/ConnectionService.java:180-205,208-252`)
    currently checks only length/non-blank. Add scheme allow-list
    (`http://`/`https://` only) for `protocol == "web"` there; re-check in the
    frontend guard. Reject `javascript:`, `data:`, `file:`.

## 3. Extension mechanism — cannot host `/oidc/*`

- Loader: `extension/ExtensionModule.java:53` (webapp module) loads
  `$GUACAMOLE_HOME/extensions/*.jar` with `guac-manifest.json`, each in its
  own child-first classloader; providers are instantiated reflectively with
  no-arg constructors and build their own Guice injectors
  (`extension/AuthenticationProviderFacade.java:86-92`).
- An extension may expose resources at exactly two mounts:
  unauthenticated `GET/POST /api/ext/{providerId}/*`
  (`AuthenticationProvider.getResource()`, dispatched by
  `rest/extension/ExtensionRESTService.java:84-95`) and authenticated
  `/api/session/ext/{id}/*` (`UserContext.getResource()`). Arbitrary subpaths
  and `@Context HttpServletRequest` work there (SAML ACS precedent,
  `guacamole-auth-sso-saml/.../AssertionConsumerServiceResource.java:97-103`).
  There is **no** way for a jar to register `/oidc/*`, servlets, or filters.
- `TokenSessionMap`/`GuacamoleSession`/`AuthenticationService` are webapp-only
  classes, absent from the `guacamole-ext` API. (The webapp classloader is the
  parent, so classloading hacks would technically resolve — rejected as
  fragile.)
- **Verdict: webapp-internal module (Option A)**, matching §1. The new Maven
  module `guacamole-idp-oidc` is depended on by the `guacamole` WAR; JAX-RS
  resources live in its own package behind the new `/oidc/*` servlet.
  Mounting under `/api/ext/...` instead was considered and rejected: ugly
  issuer URL (`.../guacamole/api/ext/...`), and `authorize` still needs the
  cookie work either way.

## 4. Existing OIDC client extension — reusable pieces

- Location: `extensions/guacamole-auth-sso/modules/guacamole-auth-sso-openid`
  (provider id `openid`), **not** a top-level `guacamole-auth-openid`.
- Only JOSE library in tree: **jose4j 0.9.6**
  (`guacamole-auth-sso-openid/pom.xml:105-110`). It is Java-8 compatible,
  satisfying the `pom.xml:214-225` constraint (newer Nimbus releases are
  Java 11 — avoid). Reuse jose4j for RS256 signing (`JsonWebSignature`,
  `RsaJsonWebKey`); no signing/PEM/JWKS-publishing code exists anywhere in
  the repo — that part is new (load PKCS#8 PEM private key, publish
  `{kty:RSA,n,e,kid,use:sig,alg:RS256}`).
- Validation expectations to satisfy (`openid/token/TokenValidationService.java:86-134`):
  `iss`, `aud`=client_id, `sub`, `exp`, bounded `iat`, `nonce` when sent,
  ≤30 s clock skew. The client is implicit-flow only and does no discovery —
  irrelevant for the IdP side except as a claim-shape reference.
- One-time-value pattern to copy for authorization codes:
  `guacamole-auth-sso-base/.../sso/NonceService.java:39,98-137`
  (concurrent map + expiry sweep + remove-on-validate).
- Config pattern to copy: typed `*GuacamoleProperty` definitions read via
  `Environment` singleton (`LocalEnvironment`, bound also as `Environment`
  in `EnvironmentModule.java:28,50`); see
  `openid/conf/ConfigurationService.java:59-123,226-227`.

## 5. Configuration plumbing (already solved by upstream)

- Property sources, in order: `guacamole.properties` in `GUACAMOLE_HOME`,
  then environment variables if `enable-environment-properties: true`, then
  `*_FILE` vars (`GuacamoleServletContextListener.java:160-212`).
- The Docker entrypoint **enables env properties by default**
  (`guacamole-docker/entrypoint.d/100-generate-guacamole-home.sh:101-114`),
  so PLAN §3.1 properties (`oidc-idp-enabled`, `oidc-idp-issuer`,
  `oidc-idp-signing-key`, `oidc-idp-client.dsm.*`) work as `OIDC_IDP_*`
  env vars with no extra mapping code.
- `GUACAMOLE_HOME` template files (mounted `/etc/guacamole`) are symlinked
  into the runtime home (`100-generate-guacamole-home.sh:74-99`), so a PEM
  signing key dropped in the volume is readable read-only.

## 6. Docker build/entrypoint

- Root `Dockerfile` (already present): builder `maven:3-eclipse-temurin-21`
  (installs Firefox for JS tests; `MAVEN_ARGUMENTS` default
  `-DskipTests=false`), then `build-guacamole.sh` sources `build.d/*.sh`:
  `000` runs `mvn $MAVEN_ARGUMENTS package`, copies `guacamole/target/*.war`,
  extracts extension tarballs from `extensions/**/target/*.tar.gz` stripping
  versions; `010` maps extensions to env-var prefixes under
  `/opt/guacamole/environment/<PREFIX>/`.
- Runtime: `tomcat:9-jdk21`, user `guacamole`, `GUACAMOLE_HOME=/etc/guacamole`,
  `entrypoint.sh` sources `entrypoint.d/*.sh` (100 generates temp
  `GUACAMOLE_HOME`; 700 links extensions whose `<PREFIX>_ENABLED`/prefix vars
  are set; 999 starts Tomcat).
- Phase 4 implication: the custom image can build directly from this repo's
  root `Dockerfile` (patched WAR includes the IdP module — no `010` mapping
  needed). Only if the IdP were a loose extension jar would a mapping line
  in `010-map-guacamole-extensions.sh` be required. `guacd` stays stock
  `guacamole/guacd:1.6.0`. DB init via `guacamole-docker/bin/initdb.sh`.

## 7. Recommended implementation sketch

### Phase 1 — `web` connection (files to touch)

| File | Change |
| --- | --- |
| `guacamole-ext/.../environment/LocalEnvironment.java:61` | add `"web"` to `KNOWN_PROTOCOLS` |
| `guacamole-ext/src/main/resources/org/apache/guacamole/protocols/web.json` | new: `url` TEXT (required), `open_mode` ENUM `same-tab`/`new-tab` default `same-tab`; `sharingProfileForms: []` |
| `guacamole/src/main/frontend/src/translations/en.json` | new `PROTOCOL_WEB` block |
| `guacamole/src/main/frontend/src/app/index/styles/ui.css` | optional `.icon.web` |
| `guacamole/.../rest/connection/ConnectionResource.java` | new READ-gated `GET {id}/launch` returning `{protocol,url,open_mode}` for `web` |
| `extensions/guacamole-auth-jdbc/.../connection/ConnectionService.java` | `web` URL scheme allow-list validation |
| `guacamole/src/main/frontend/src/app/client/types/ManagedClient.js` | guard in `connect()` before tunnel |

### Phase 2 — OIDC IdP core (new module `guacamole-idp-oidc/`)

- Root `pom.xml`: add module; `guacamole/pom.xml`: depend on it (lands in WAR
  `WEB-INF/lib`).
- `OIDCIdPModule` (`ServletModule`, `serve("/oidc/*")`) installed in
  `GuacamoleServletContextListener.java:256-260`; resources in
  `org.apache.guacamole.idp.oidc.rest`.
- Services: signing-key loader (PEM + `kid`), client registry
  (`oidc-idp-client.<id>.*`, secrets compared constant-time), authorization
  codes (NonceService pattern, 60 s TTL, single-use, bound to
  client/redirect_uri/user/PKCE challenge), RS256 token minting (jose4j),
  access tokens (opaque, short TTL, for `/userinfo`).
- Endpoints: `.well-known/openid-configuration`, `jwks`, `authorize`,
  `token` (`client_secret_basic` + `client_secret_post`, PKCE S256 when
  provided), `userinfo`.
- Webapp changes: auth cookie in `TokenRESTService` (set/clear),
  login-resume hook in frontend, `GuacamoleServletContextListener` module install.

## 8. Open risks carried forward

- Cookie `SameSite=Lax` assumption for the DSM→Guacamole redirect (top-level
  GET — expected OK; verify in Phase 3 browser test). HttpOnly cookie holding
  the session token raises the value of the cookie — keep lifetime tied to
  the existing token lifecycle and clear on logout.
- DSM strictness per PLAN §7 (HTTPS domain redirect URI, RSA-only ID tokens,
  popup behaviour, pre-existing local user matching `preferred_username`).
- No full Tomcat+guacd+DB stack run in Phase 0 — compile/package verified
  only; runtime baseline to be stood up with the Phase 4 compose stack.
