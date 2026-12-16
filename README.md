# Guacamole — SSO Provider + HTTP (Web) Connections

This repository will hold a fork/extension of Apache Guacamole 1.6.0 that adds:

1. **OIDC Identity Provider support** so Guacamole itself acts as the SSO
   provider (like a mini-Keycloak) using its existing user/password store.
2. **`web` (HTTP/HTTPS) connection type** that simply redirects the browser to
   a target site (e.g. Synology DSM) and lets it authenticate via the
   Guacamole IdP.

See [PLAN.md](PLAN.md) for the full architecture, milestones, and testing plan.
