# Web (HTTP/HTTPS) Connections

The `web` connection type turns a Guacamole connection into a direct browser
redirect. Unlike RDP, VNC, or SSH connections, a `web` connection does not
contact `guacd` and does not create a Guacamole tunnel; clicking it navigates
the user's browser to the configured URL.

This is intended for web applications that perform their own authentication
(for example Synology DSM configured as an OIDC SSO client of Guacamole, see
PLAN.md Phase 3) or for simple intranet links.

## Parameters

| Parameter   | Required | Description |
| --- | --- | --- |
| `url`       | Yes      | Destination URL. Must be a well-formed `http://` or `https://` URL with a hostname. Other schemes (`javascript:`, `data:`, `file:`, `ftp:`, etc.) are rejected when the connection is saved. |
| `open_mode` | No       | `same-tab` (default when omitted or empty) or `new-tab`. Controls whether the URL replaces the current Guacamole tab or opens in a new browser tab (`window.open(..., '_blank', 'noopener,noreferrer')`). |

Parameters are stored in the existing `guacamole_connection_parameter` table
under the protocol name `web` — no database schema change is required.

## Creating a web connection

### Admin UI (Settings → Connections)

1. Select the data source and choose **New Connection**.
2. Set **Protocol** to **Web**.
3. Enter the **URL** (e.g. `https://nas.example.com`).
4. Optionally choose **Open in** (`Same tab` or `New tab`).
5. Save and assign permissions like any other connection.

The protocol list and form are provided dynamically by the server from
`guacamole-ext/src/main/resources/org/apache/guacamole/protocols/web.json`.

### REST API

```http
POST /guacamole/api/session/data/postgresql/connections
Guacamole-Token: <auth-token>
Content-Type: application/json

{
  "name": "Synology DSM",
  "parentIdentifier": "ROOT",
  "protocol": "web",
  "parameters": {
    "url": "https://nas.example.com",
    "open_mode": "same-tab"
  },
  "attributes": {}
}
```

Invalid parameters are rejected with HTTP 400 (`GuacamoleClientException`),
both in the REST layer (`ConnectionObjectTranslator`) and in the JDBC auth
backend (`ConnectionService`).

## Launch flow

1. The user clicks a `web` connection (home tile, recent connection, etc.),
   which routes to `#/client/<identifier>` as for any connection.
2. `ManagedClient.connect()` reads the connection protocol before opening a
   tunnel. For `web` connections it requests the launch details instead:
   `GET /guacamole/api/session/data/{dataSource}/connections/{id}/launch`
   (the `ConnectionResource` launch endpoint; requires READ permission on the
   connection).
3. The endpoint returns:

   ```json
   {
     "protocol": "web",
     "url": "https://nas.example.com",
     "openMode": "same-tab"
   }
   ```

4. The frontend validates the URL scheme and performs:
   - `same-tab`: `window.location.assign(url)`
   - `new-tab`: `window.open(url, '_blank', 'noopener,noreferrer')` followed by
     returning the original Guacamole tab to the home page (`$location.path('/')`)

### Permissions

- Creating/editing a `web` connection requires the same permissions as any
  other connection (system `CREATE_CONNECTION` / connection `UPDATE`).
- Launching requires `READ` permission on the connection.
- Connection parameters normally require `ADMINISTER` or `UPDATE` to read.
  For `web` connections only, the non-sensitive launch parameters (`url`,
  `open_mode`) are also exposed to `READ`-only users through the permission-
  controlled configuration, so they can launch the connection. All other
  parameters remain hidden.

### No guacd / tunnel

- The frontend never calls `connect()` on the Guacamole client for `web`
  connections.
- Server-side, the JDBC auth backend rejects tunnel attempts for `web`
  connections (`ConnectionService.connect()`) and excludes `web` connections
  from balancing groups (`AbstractGuacamoleTunnelService`), so a crafted
  tunnel request cannot reach `guacd` with `select web`.

## Tests

- Unit tests for scheme/host/open_mode validation and effective open mode:
  `guacamole-common/src/test/java/org/apache/guacamole/protocol/WebProtocolTest.java`.
- End-to-end browser verification against a running stack is planned for
  Phase 4 (Playwright); see PLAN.md §6.
