# API Reference

SynVoid provides a RESTful Admin API for managing the WAF, configuring sites, monitoring traffic, and handling threat intelligence. All endpoints require `Authorization: Bearer <token>` header unless otherwise noted.

## Base URL

```
http://127.0.0.1:8081/api
```

The admin API runs on a separate port from the reverse proxy (default 8081) to allow direct access even when HTTP ports are under attack. It listens only when `[admin] enabled = true`; `enabled = false` registers no listener.

## Authentication

### Browser Clients (Session-Based)

Browser clients use a two-step authentication flow:

```bash
# Step 1: Exchange bearer token for session
curl -X POST http://127.0.0.1:8081/api/auth/session \
  -H "Authorization: Bearer your-admin-token"
# Response: Set-Cookie: synvoid_session=<id>; HttpOnly; SameSite=Strict; Max-Age=3600
# Response: X-CSRF-Token: <uuid>

# Step 2: Use session cookie for subsequent requests
curl http://127.0.0.1:8081/api/system/info \
  -H "Cookie: synvoid_session=<id>"

# Mutations require CSRF header
curl -X POST http://127.0.0.1:8081/api/config/reload \
  -H "Cookie: synvoid_session=<id>" \
  -H "X-CSRF-Token: <csrf-token>"
```

### API Clients (Bearer Token)

API clients use bearer token authentication. Bearer tokens bypass CSRF:

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/system/info
```

### Generating Tokens

```bash
# Generate and print a new token (does not save it). Prints 64 hex characters.
./synvoid --generatetoken

# Generate and write a new token into the config (see note below)
./synvoid --generatenewtoken
```

`--generatenewtoken` writes the token as **plaintext** into `main.toml` under
`[admin] token` (the file is created `0600` on Unix). It is not hashed at rest —
the admin token is compared directly, unlike the bcrypt-hashed password store.
Protect the config file accordingly.

### Session Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/auth/session` | Create session (requires `Authorization: Bearer`) |
| `DELETE` | `/api/auth/session` | Logout (invalidate session) |
| `GET` | `/api/auth/csrf` | Get CSRF token for current session |

### Error Responses

Non-2xx responses return bounded error detail:

```json
{
  "error": "Unauthorized",
  "message": "Invalid or expired session"
}
```

Error bodies are capped at 512 bytes. The frontend treats 401/403 as session expiry.

## Response Format

### Success Response (Data Endpoints)
```json
{
  "site_id": "example.com",
  "domains": ["example.com"],
  "upstream": "http://127.0.0.1:8080"
}
```

### Success Response (Status Operations)
```json
{
  "status": "success",
  "message": "Configuration updated. Reload required."
}
```

**Mutating endpoints do not use this shape.** Control-plane mutations
(site, mesh ban, unban, block/unblock, threat-level set, …) return a typed
`AdminMutationResult`, never a bare `{"success": true}`:

- `AdminMutationAuthority` / `AdminMutationStatus` describe the outcome
- `PropagationStatus::QuorumUnavailable` is returned when Raft quorum is lost —
  never a success status
- mesh propagation is best-effort and reported as `QueuedBestEffort`
- block/unblock mutations emit an `AdminAuditEvent`

The vocabulary is defined in `crates/synvoid-core/src/admin_mutation.rs`; there
is no `src/admin/authority.rs`. See
`architecture/admin_control_plane_authority.md`.

### Error Response
```json
{
  "error": "Error message describing what went wrong"
}
```

### List Responses
```json
[
  { "site_id": "example.com", ... },
  { "site_id": "api.example.com", ... }
]
```

## Response Codes

| Code | Description |
|------|-------------|
| 200 | Success |
| 400 | Bad Request - Invalid parameters |
| 401 | Unauthorized - Missing or invalid token/session |
| 403 | Forbidden - CSRF token missing or invalid (bearer auth bypasses CSRF) |
| 404 | Not Found - Resource doesn't exist |
| 503 | Service Unavailable - auth backend busy (fail-closed overload) |
| 500 | Internal Server Error |

---

## Health Endpoints

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/health` | GET | No | Basic health check (public, outside `/api`) |

### /health (No Auth Required)

```bash
curl http://127.0.0.1:8081/health
```

The root health response always includes `status`. When this admin instance has
an active worker-local WAF handle, it also includes `waf.policy_generation`,
`waf.applied_at` (RFC 3339), `waf.asn` (`disabled`, `no_geoip`, or `active`),
and `waf.asn_provider_database` (the `[geoip]` database path, the path with
`(not loaded)`, `list-only`, or `null` when no provider exists). `waf.asn` is
`active` only when the provider can answer (list-only, or a database that
loaded); a configured database that failed to load reports `no_geoip`:

```json
{
  "status": "ok",
  "waf": {
    "policy_generation": 3,
    "applied_at": "2026-11-26T19:40:27Z",
    "asn": "active",
    "asn_provider_database": "/var/lib/synvoid/geoip/GeoLite2-ASN.mmdb"
  }
}
```

Without a WAF handle, `waf` is omitted. The example is illustrative; the
policy generation and timestamp depend on the running process.

There is no `/api/health` route; the admin `ApiService.health_check()` fetches root `/health` directly (it cannot go through the `/api`-prefixed client).

---

## Statistics Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/stats/summary` | GET | System-wide statistics summary |
| `/api/stats/sites` | GET | Per-site request and traffic statistics |
| `/api/stats/cache` | GET | Proxy/static cache and CPU-offload statistics |

### /api/stats/summary

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/stats/summary
```

### /api/stats/sites

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/stats/sites
```

### /api/stats/cache

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/stats/cache
```

The cache response includes the `minifier_compression` field with value
`"healthy"` or `"degraded"`. This degradation indicator is on `/api/stats/cache`,
not on root `/health`.

---

## Sites Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/sites` | GET | List all configured sites |
| `/api/sites` | POST | Create a new site |
| `/api/sites/{site_id}` | GET | Get site configuration |
| `/api/sites/{site_id}` | PUT | Update site configuration |
| `/api/sites/{site_id}` | DELETE | Remove a site |

### List All Sites

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/sites
```

### Create a New Site

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "domains": ["mysite.com", "www.mysite.com"],
    "default_upstream": "http://127.0.0.1:9000"
  }' \
  http://127.0.0.1:8081/api/sites
```

### Get Site Configuration

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/sites/mysite.com
```

### Update Site Configuration

```bash
curl -X PUT \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "site": {
      "upstream": {
        "default": "http://127.0.0.1:9001"
      }
    }
  }' \
  http://127.0.0.1:8081/api/sites/mysite.com
```

### Delete a Site

```bash
curl -X DELETE \
  -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/sites/mysite.com
```

---

## Upstreams Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/upstreams` | GET | List all upstreams across sites |
| `/api/upstreams/{site_id}` | GET | Get upstreams for a specific site |
| `/api/upstreams/{site_id}/check` | POST | Trigger upstream health check |

### List All Upstreams

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/upstreams
```

### Trigger Health Check

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/upstreams/example.com/check
```

---

## Configuration Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/config/main` | GET | Get main configuration |
| `/api/config/main` | PUT | Update main configuration |
| `/api/config/schema` | GET | Get configuration schema |
| `/api/config/reload` | POST | Reload configuration from disk in the worker that receives the request (local only) |
| `/api/config/log-level` | GET | Get current log level |
| `/api/config/log-level` | PUT | Set log level dynamically |

### Get Main Configuration

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/config/main
```

### Update Configuration

```bash
curl -X PUT \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "defaults": {
      "ratelimit": {
        "ip": {
          "per_minute": 120
        }
      }
    }
  }' \
  http://127.0.0.1:8081/api/config/main
```

### Reload Configuration

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/config/reload
```

```json
{
  "status": "applied",
  "target": "config",
  "local_store_mutated": true,
  "propagation": "not_applicable",
  "message": "Configuration reloaded; WAF policy generation 3 applied to this worker."
}
```

The HTTP response is an `AdminMutationResult<String>` with fields `status`,
`target`, `local_store_mutated`, `propagation`, optional `event_id` and
`audit_id`, and `message`; the mutation status and message carry the outcome.
The internal `ReloadOutcome` type (including `waf_rebuilt`, `policy_generation`,
`restart_required`, and optional `hot_reload_unsupported`) is not serialized as
this route's JSON body. In every build profile, a successful local reload
rebuilds and swaps this worker's WAF policy and reports its generation;
listener socket changes remain restart-required but do not prevent applying that
policy. Runtime mesh returns a typed `NoOpAlreadyAbsent` refusal without
rebuilding the WAF. A missing worker-local WAF is also a `NoOpAlreadyAbsent`
result; an unreadable or invalid `main.toml` is `Failed` and keeps the previous
policy. Partial reloads are `Applied` and name failed site files.

This endpoint is worker-local: with multiple workers, the other workers keep
their current policy. Use `synvoid --rehash` or `systemctl reload` for a fleet
reload; the supervisor re-reads configuration and reports sent/failed/
unconnected delivery counts. A worker without live IPC at broadcast time is not
notified and applies the file on its next start. Fleet counts confirm IPC sends,
not worker application; check each worker's `/health` policy generation.

### Change Log Level

```bash
curl -X PUT \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{"level": "debug"}' \
  http://127.0.0.1:8081/api/config/log-level
```

Valid levels: `trace`, `debug`, `info`, `warn`, `error`

---

## Rule Feed Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/rules/status` | GET | Current and pending rule-feed status |
| `/api/rules/check` | POST | Check the feed and report whether rules changed or remain pending |
| `/api/rules/apply` | POST | Apply the pending update (no-op when none is pending) |

`GET /api/rules/status` returns `enabled`, `current_version`, `pending_version`,
`last_update`, `last_check`, `last_error`, `has_pending_update`, `auto_apply`,
and `url`. The version and error fields may be `null`.

`POST /api/rules/check` returns `updated`, `current_version`, `new_version`,
`pending`, and `changelog`. A no-change check has `updated: false`,
`new_version: null`, `pending: false`, and an empty changelog. When a new
version is fetched, `pending` is true if it was not auto-applied.

`POST /api/rules/apply` returns `AdminMutationResult<String>`. If there is no
pending update, it returns `NoOpAlreadyAbsent` with the message `No pending
update to apply`; otherwise the mutation reports the applied version.

---

## Threat Level Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/threat-level` | GET | Get current threat level status |
| `/api/threat-level/set/{level}` | POST | Set threat level manually (1-5) |
| `/api/threat-level/auto` | POST | Enable auto-scaling mode |
| `/api/threat-level/baseline` | GET | Get baseline statistics |
| `/api/threat-level/reset` | POST | Reset and relearn baseline |

### Get Current Threat Level

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/threat-level
```

### Set Threat Level Manually

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/threat-level/set/3
```

### Enable Auto Mode

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/threat-level/auto
```

---

## Probes Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/probes` | GET | List detected probes |
| `/api/probes/stats` | GET | Get probe statistics |
| `/api/probes/block` | POST | Block all detected probe IPs |
| `/api/probes/{ip}` | GET | Get details for specific IP |
| `/api/probes/{ip}` | DELETE | Remove probe record |

### Get Probe Statistics

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/probes/stats
```

### Block All Detected Probes

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/probes/block
```

---

## Mesh Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/mesh/status` | GET | Get mesh status and node information |
| `/api/mesh/nodes` | GET | List all connected mesh nodes |
| `/api/mesh/nodes/{node_id}` | GET | Get specific node details |
| `/api/mesh/bans` | GET | List active IP bans |
| `/api/mesh/ban/ip` | POST | Ban an IP address |
| `/api/mesh/ban/mesh-id` | POST | Ban a mesh node ID |
| `/api/mesh/ban` | DELETE | Unban an IP or mesh ID |
| `/api/mesh/derive-signing-key` | POST | **DEPRECATED**: Derive signing key from genesis key |
| `/api/mesh/audit/report` | POST | Submit client audit report |
| `/api/mesh/report/signature-failure` | POST | Report signature failure |

### Get Mesh Status

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/mesh/status
```

### List Mesh Nodes

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/mesh/nodes
```

### Ban an IP

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "ip": "192.168.1.100",
    "reason": "detected_attack",
    "duration_seconds": 3600,
    "site_scope": "global"
  }' \
  http://127.0.0.1:8081/api/mesh/ban/ip
```

### Derive Signing Key (DEPRECATED)

> **Warning:** This endpoint is deprecated. Use the decentralized `JoinRequest` protocol instead.

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "genesis_key_base64": "YWJjZDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Ng=="
  }' \
  http://127.0.0.1:8081/api/mesh/derive-signing-key
```

---

## YARA Rules Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/yara/status` | GET | Get YARA rules status |
| `/api/yara/submissions` | GET | List YARA rule submissions |
| `/api/yara/submissions/{submission_id}` | GET | Get submission details |
| `/api/yara/submissions/{submission_id}/approve` | POST | Approve a submission |
| `/api/yara/submissions/{submission_id}/reject` | POST | Reject a submission |
| `/api/yara/submissions/{submission_id}` | DELETE | Delete a submission |
| `/api/yara/submit` | POST | Submit rules for approval |
| `/api/yara/apply` | POST | Apply rules directly (global only) |
| `/api/yara/broadcast` | POST | Broadcast rules to mesh |
| `/api/yara/sync` | POST | Request sync from global nodes |

### Get YARA Status

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/yara/status
```

### Submit Rules

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "rules": "rule test { strings: $a = \"test\" condition: $a }",
    "description": "Test rule"
  }' \
  http://127.0.0.1:8081/api/yara/submit
```

---

## Honeypot Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/honeypot/status` | GET | Configured vs realized honeypot state |
| `/api/honeypot/control` | POST | `enable`, `disable`, `pause`, `resume` (runtime-only) |
| `/api/honeypot/config` | GET/PUT | Read or replace `[honeypot_port]`; PUT validates, applies, then persists |

### Get Honeypot Status

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/honeypot/status
```

The response distinguishes what was configured from what is running:
`enabled`/`realized_running`, `configured_enabled`, `paused`,
`pause_reason`, `active_ports`, `total_connections`, `storage_path`,
`last_error`, and the last applied control: `last_control_command`
(`enable`, `disable`, `pause`, `resume`), `last_control_source`
(`admin` for this surface, `mesh:<node>` for a signed peer command), and
`last_control_time` (unix seconds). While a mesh-applied pause is active,
`pause_reason` reports the reason carried by the peer command (or
`mesh_control` when the command supplied none). A disabled honeypot and a
failed start are no longer the same answer, and a mesh-applied pause is
distinguishable from a local one.

### Control Honeypot

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "command": "pause",
    "reason": "maintenance",
    "duration_secs": 3600
  }' \
  http://127.0.0.1:8081/api/honeypot/control
```

Commands: `enable`, `disable`, `pause`, `resume`.

- `disable` stops and drains the runner; `enable` constructs a new runner, so
  an enable/disable cycle requires no worker restart.
- `pause` closes listeners while keeping storage and the runner alive;
  `resume` re-binds. `duration_secs` (1..86400) auto-resumes.
- Commands are runtime-only and worker-local; they do not rewrite
  `main.toml`. Use `PUT /api/honeypot/config` to persist a change.
- The same four commands can arrive over the mesh from a registered `GLOBAL`
  peer when the receiver sets `[honeypot_port] mesh_control_enabled = true`.
  Those are signed, replay-checked, and recorded with `source = mesh:<node>`;
  see `docs/HONEYPOT.md` section 6a.
- The response is `Applied` only when the command changed runtime state;
  otherwise it is `Failed` with the error. Unknown commands are
  `InvalidRejected`.

### Update Honeypot Config

`PUT /api/honeypot/config` validates the section, applies it by restarting the
runner with a newly constructed instance (the previous runner is kept until
the new one is ready), persists `main.toml`, and returns the new active ports.
Invalid values return `400`; a construction failure returns `Failed` and
leaves the previous runner running.

---

## Serverless Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/serverless/health` | GET | Get serverless functions health status |
| `/api/serverless/functions` | GET | List all serverless functions |
| `/api/serverless/functions/{name}/stats` | GET | Get function statistics |

### Get Serverless Health

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/serverless/health
```

### List Functions

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/serverless/functions
```

---

## Plugins Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/plugins/status` | GET | Get plugins status |
| `/api/plugins/metrics` | GET | Get all plugins metrics |
| `/api/plugins/{plugin_name}/metrics` | GET | Get specific plugin metrics |
| `/api/plugins/{plugin_name}/reload` | POST | Reload a plugin |
| `/api/plugins/mesh/wasm-modules` | GET | Get mesh WASM modules |

### Get Plugins Status

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/plugins/status
```

### Reload Plugin

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/plugins/my-plugin/reload
```

---

## Alerting Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/alerts/config` | GET | Get alerting configuration |
| `/api/alerts/config` | PUT | Update alerting configuration |
| `/api/alerts/test-webhook` | POST | Send test webhook |

### Get Alerting Config

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/alerts/config
```

### Update Alerting Config

```bash
curl -X PUT \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "config": {
      "webhook_enabled": true,
      "webhook_urls": ["https://example.com/webhook"]
    }
  }' \
  http://127.0.0.1:8081/api/alerts/config
```

---

## WebSocket Feeds

| Endpoint | Description |
|----------|-------------|
| `/api/ws/metrics` | Real-time metrics stream |
| `/api/ws/logs` | Real-time access logs |

### Connecting to WebSocket

WebSocket URLs are derived from the page location (http → ws, https → wss). Use relative paths:

```javascript
const wsScheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
const ws = new WebSocket(`${wsScheme}//${location.host}/api/ws/metrics`);
```

WebSocket authentication uses the HttpOnly session cookie or a bearer token per connection — no JavaScript-readable token store. The legacy `synvoid_ws_token` cookie is not supported.

OpenAPI (`/api/openapi.json`, public) documents operator-facing REST endpoints only; WebSocket semantics are documented here, not modeled as ordinary HTTP paths.

---

## Capability reporting

`GET /api/system/capabilities` reports which route families the build supports (tracked by `capabilities_match_compiled_route_families` so flags cannot drift from registration):

| Flag | Route family | Feature |
|---|---|---|
| `mesh_admin` | `/api/mesh/*`, `/api/tier-keys*`, `/api/yara/*`, `/api/plugins/*`, `/api/serverless/*`, `/api/spin/*` | `mesh` |
| `dns_admin` | `/api/config/dns` | `dns` |
| `icmp_admin` | `/api/icmp/*` | `icmp-filter` |
| `honeypot` | `/api/honeypot/*` | always on |
| `process_manager` | `/api/system/workers*`, `/api/config/process-manager` | always on |

Removed paths that must stay absent (guard-pinned negative tests, not errors): `/api/system/master`, `/api/system/overseer`, `/api/config/overseer`, `/api/system/worker/{id}/restart` (singular), `/api/logs/realtime` (use `/api/ws/logs`).

---

## Common Usage Patterns

### Automated Health Monitoring

```bash
#!/bin/bash
TOKEN="your-admin-token"
ADMIN_URL="http://127.0.0.1:8081/api"

# /health is at the server root, NOT under /api — there is no /api/health route.
HEALTH=$(curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/health | jq -r '.status')
if [ "$HEALTH" != "ok" ]; then
  echo "WAF unhealthy: $HEALTH"
  exit 1
fi
```

### Dynamic Threat Response

```bash
#!/bin/bash
TOKEN="your-admin-token"
ADMIN_URL="http://127.0.0.1:8081/api"

LEVEL=$(curl -s -H "Authorization: Bearer $TOKEN" $ADMIN_URL/threat-level | jq -r '.level')
if [ "$LEVEL" -ge 4 ]; then
  curl -X POST -H "Authorization: Bearer $TOKEN" $ADMIN_URL/probes/block
  curl -X PUT -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"level": "debug"}' \
    $ADMIN_URL/config/log-level
fi
```

### Site Management Workflow

```bash
#!/bin/bash
TOKEN="your-admin-token"
ADMIN_URL="http://127.0.0.1:8081/api"

curl -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "domains": ["newapp.com", "www.newapp.com"],
    "default_upstream": "http://127.0.0.1:8080"
  }' \
  $ADMIN_URL/sites

curl -X POST -H "Authorization: Bearer $TOKEN" \
  $ADMIN_URL/upstreams/newapp.com/check
```
