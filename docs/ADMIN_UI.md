# Admin Web Interface

SynVoid includes a comprehensive web-based admin interface built with Yew (WebAssembly), providing real-time monitoring, configuration, and management capabilities.

## Access

The admin UI is served on the admin port (default 8081). It listens only
when `[admin] enabled = true`; `enabled = false` registers no listener.

```
http://localhost:8081
```

You will be prompted for the admin token configured in `main.toml`:

```toml
[admin]
enabled = true
port = 8081
bind_address = "127.0.0.1"  # Default: loopback only
token = "<64 hex characters from `synvoid --generatetoken`>"
```

`admin.token` must be **at least 32 characters** and must not contain weak
patterns (`changeme`, `password`, `admin`, `123456`, …); a short placeholder is
**rejected at config load**. `synvoid --generatenewtoken` writes the token as
plaintext into `main.toml` (`0600` on Unix) — it is not hashed at rest.

## Pages Overview

| Page | Description |
|------|-------------|
| Dashboard | Real-time system overview with metrics |
| Sites | Manage protected websites |
| Site Editor | Configure individual site settings |
| Upstreams | Monitor upstream server health |
| Request Logs | View detailed request logs |
| Logs | System logs and diagnostics |
| TCP/UDP | TCP/UDP proxy configuration |
| Probes | Network probe statistics |
| Threat Level | Configure threat detection levels |
| Settings | System configuration |

## Theme Support

The admin UI supports multiple color themes:

- **Dark** (default) - Dark background with teal accents
- **Light** - Light background with green accents
- **Ocean** - Blue-themed dark variant
- **Forest** - Green-themed dark variant
- **Sunset** - Orange-themed dark variant

To change themes, click the theme button in the sidebar footer.

## Dashboard

The main dashboard provides an overview of system health and traffic.

### Features

- **Request Statistics** - Total, blocked, stalled, challenged requests
- **Attack Distribution** - Stacked area chart of attack types
- **Threat Level** - Current threat level with controls
- **Active Connections** - Real-time connection count
- **Request Rate** - Requests per second graph
- **Response Codes** - HTTP response code distribution
- **System Resources** - CPU and memory usage gauges
- **Backend Status** - Healthy/unhealthy upstream counts

### Time Windows

Select different time ranges for charts:
- 1m, 5m, 15m, 1h

### Connection Status

The dashboard shows connection status:
- **Live** (green) - WebSocket connected
- **Connecting** (yellow) - Connecting to WebSocket
- **Polling** (blue) - Fallback to HTTP polling
- **Error** (red) - Connection error

## Sites Management

### Features

- **Site List** - View all configured sites in card layout
- **Quick Stats** - Per-site request/block counts
- **Enable/Disable** - Toggle site protection
- **Add Site** - Create new site configuration
- **Delete Site** - Remove site configuration with confirmation dialog

### Delete Confirmation

When deleting a site, a confirmation dialog appears to prevent accidental deletions. This ensures you don't accidentally remove important configurations.

### Per-Site Bandwidth

The Sites Status panel on the dashboard shows bandwidth breakdown for each site. Click on a site row to expand and view detailed ingress/egress metrics:

```
┌─────────────────────────────────────────────────────────────┐
│ Sites Status                                              │
├─────────────────────────────────────────────────────────────┤
│ ● example.com      1.2K req   342 blocked  Healthy     ▼ │
│ ├─ Ingress:     2.4 GB                                  │
│ │   Client:      1.8 GB                                  │
│ │   Proxied:    512 MB                                  │
│ │   Mesh:        128 MB                                  │
│ ├─ Egress:      4.1 GB                                  │
│ │   Response:    890 MB                                  │
│ │   Proxied:    2.9 GB                                  │
│ │   Mesh:        312 MB                                  │
└─────────────────────────────────────────────────────────────┘
```

**Bandwidth Categories:**

- **Ingress (received from clients)**
  - *Client*: Raw request data from end users
  - *Proxied*: Response data from direct origin connections
  - *Mesh*: Response data from mesh peer proxies

- **Egress (sent to clients)**
  - *Response*: Block pages, challenges, error responses
  - *Proxied*: Request data forwarded to direct origins
  - *Mesh*: Request data forwarded to mesh peers

This breakdown helps identify traffic patterns and is essential for environments with bandwidth limits or per-site billing.

## Site Editor

Configure individual site settings including:

- **Domains** - Domain list
- **Upstream** - Backend server configuration
- **Attack Detection** - Enable/disable detection types
- **Rate Limiting** - Per-site rate limits
- **Bot Protection** - Bot detection settings
- **Blocked Paths** - Path blocking rules
- **Custom Headers** - Header manipulation
- **Route Rules** - Path-based configuration

## Request Logs

### Features

- **Real-time Logs** - Live request stream via WebSocket
- **Filtering** - Filter by status, IP, site, attack type
- **Search** - Full-text search across log entries
- **Sorting** - Sort by any column
- **Pagination** - Navigate through large log sets
- **Details** - Expand for full request/response details
- **Export** - Download logs

### Data Table Features

The request logs table includes:
- Searchable columns
- Sortable headers (click to sort)
- Pagination controls
- Empty state handling

## Upstreams

### Features

- **Health Status** - Upstream server status
- **Response Time** - Latency per upstream
- **Request Count** - Total requests per upstream
- **Error Rate** - Failed request percentage

### Layout

```
┌─────────────────────────────────────────────────────────────────┐
│  Upstreams                                                      │
├─────────────────────────────────────────────────────────────────┤
│  ┌──────────────────────────────────────────────────────────┐   │
│  │ http://127.0.0.1:8000                    [Healthy ●]    │   │
│  │ Response Time: 12ms | Requests: 45,231 | Errors: 0.1%  │   │
│  ├──────────────────────────────────────────────────────────┤   │
│  │ http://10.0.0.5:8000                     [Degraded ●]   │   │
│  │ Response Time: 234ms | Requests: 12,345 | Errors: 5.2% │   │
│  └──────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

## Logs

### Features

- **System Logs** - SynVoid internal logs
- **Log Levels** - Filter by debug, info, warn, error
- **Search** - Search log entries
- **Download** - Export log files

## TCP/UDP Configuration

### Features

- **TCP Listeners** - View configured TCP proxies
- **UDP Listeners** - View configured UDP proxies
- **Protocol Filters** - Protocol mismatch settings

## Probes

### Features

- **Network Probes** - TCP protocol detection stats
- **Protocol Statistics** - What protocols were detected
- **Stalled Connections** - Protocol mismatch handling

## Threat Level

Configure global threat detection sensitivity levels (0-3):
- Level 0 - Disabled
- Level 1 - Low (critical threats only)
- Level 2 - Medium (recommended)
- Level 3 - High (aggressive blocking)

## Settings

### Features

- **Main Config** - Edit main.toml
- **Attack Detection** - Global detection settings
- **Flood Protection** - Flood settings
- **Logging** - Log configuration
- **Metrics** - Prometheus settings
- **Search** - Quick search across settings

### Form Validation

Input fields now include:
- Required field indicators (red asterisk)
- Error states with red borders
- Error messages below fields
- Disabled states for read-only inputs
- Help text support

## User Feedback

### Toast Notifications

Actions trigger toast notifications in the top-right corner:
- Success (green) - Operations completed successfully
- Error (red) - Operation failed
- Warning (yellow) - Warnings
- Info (blue) - Informational messages

### Loading States

- **Skeleton Loaders** - Animated placeholders during data load
- **Loading Spinners** - Simple spinner for quick operations
- **Empty States** - Helpful messages when no data

### Confirmation Dialogs

Destructive actions (like deleting sites) show confirmation dialogs to prevent accidents.

## Real-time Updates

The admin UI uses WebSocket for real-time updates. The WebSocket URL is derived automatically from the page location (http → ws, https → wss). Canonical paths (single source of truth: backend `src/admin/ws/mod.rs`, frontend `ApiService::{WS_METRICS_PATH, WS_LOGS_PATH}`):

### Metrics WebSocket

```
/api/ws/metrics
```

### Logs WebSocket

```
/api/ws/logs
```

Poll fallback paths omit the `/api` prefix because `ApiService` prepends it (e.g. `"/stats/summary"`, not `"/api/stats/summary"`). WebSocket hooks take the full `"/api/ws/..."` path because they build a `ws(s)://` URL directly.

## Capability gating

The sidebar fetches `GET /api/system/capabilities` once on mount (via `ApiService::get_capabilities()`) and gates nav families through a pure `sidebar_visibility()` decision function (unit-tested, no browser suite required):

| Capability | Gates | Backend feature |
|---|---|---|
| `mesh_admin` | Mesh, Tier Keys | `mesh` |
| `dns_admin` | DNS | `dns` |
| `icmp_admin` | ICMP Filter | `icmp-filter` |
| `honeypot` | Port Honeypot | always on |
| `process_manager` | Process Management | always on |

Capability flags track compile-time features; `tests/admin_router_composition.rs::capabilities_match_compiled_route_families` fails if a flag advertises an absent route family.

## Route contract (Phase 05)

Every endpoint consumed by the UI is mechanically checked against backend path + method registration:

- `tests/admin_route_contract.rs` — exhaustive UI coverage (auth, stats, sites, upstreams, config, workers/supervisor, alerts, probes/threat/rules, capabilities, WebSockets, DNS/mesh/ICMP/tier-key/serverless/plugin families when compiled). Fails on singular/plural typos, wrong methods (405 vs 404 distinguished), missing `/api` namespace, stale gates, or frontend-only routes.
- `tests/admin_router_composition.rs` — capability ↔ route-family cross-check, API discovery/OpenAPI consistency, and auth/middleware classification (public/health/OpenAPI, session bootstrap, protected REST 401, CSRF 403 + bearer bypass, per-connection WebSocket auth, exact middleware exclusions).
- `tests/admin_smoke_flow.rs` — 15-step auth/session lifecycle plus CSRF, bearer, security-header, and OpenAPI checks.

Feature-profile matrix (`cargo xtask verify-full`): minimal (`--no-default-features`), `mesh`, `dns`, `icmp-filter`, `mesh,dns`. Full powerset is intentionally not tested. Routine CI (`cargo xtask verify`) runs the contract with `--features mesh,dns,icmp-filter`.

## Logout semantics

`ApiService::logout()` transitions atomically:

- success → clear CSRF + unauthenticated;
- 401/403 (session already invalid) → clear CSRF + unauthenticated;
- 5xx / network failure (session may still be valid) → retain CSRF/auth, report the error so the UI stays authenticated and a retry can still mutate.

## Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `Ctrl+K` | Quick search |
| `Ctrl+R` | Refresh data |
| `Esc` | Close modal |

## Security

### Authentication

Browser clients authenticate via a two-step flow:

1. **Login**: `POST /api/auth/session` with `Authorization: Bearer <token>` header
2. **Session**: Server sets `synvoid_session` HttpOnly cookie (SameSite=Strict, 1hr TTL) and returns `X-CSRF-Token` header

The raw bearer token is **never** stored in browser storage. All subsequent requests use the session cookie. Mutations (POST/PUT/DELETE) require the `X-CSRF-Token` header when using session auth. Bearer token bypasses CSRF.

### API Error Responses

Non-2xx responses include bounded error detail:

```json
{
  "error": "Unauthorized",
  "message": "Invalid or expired session"
}
```

Error bodies are capped at 512 bytes. Known JSON shapes (`error`, `message`, `detail`) are extracted automatically.

### Session Expiry

When a session expires (401/403 response), the frontend clears local state and redirects to login.

### HTTPS

The admin UI and agent API share one listener on `[admin].bind_address`:`[admin].port`.

When `[tls].enabled = true`, that listener serves **HTTPS** using the same
certificate material as the data plane (`[tls].cert_path` / `[tls].key_path`
or ACME). There is no separate admin-only TLS section.

```toml
[admin]
enabled = true
bind_address = "0.0.0.0"
port = 8443

[tls]
enabled = true
cert_path = "/etc/synvoid/certs/fullchain.pem"
key_path = "/etc/synvoid/certs/privkey.pem"
```

Binding to a non-loopback address without TLS fails startup unless you set
`admin.allow_insecure_bind = true` (development/lab only). Carton and other
remote callers should target `https://` when TLS is enabled.

With `[admin].secure_cookie = true` (default), session cookies include the
`Secure` attribute; use HTTPS or terminate TLS in front of the admin port.

## Customization

### Theme

The UI supports multiple themes with accent colors. Toggle via the theme button in the sidebar footer. Each theme has:
- Custom accent color
- Matching background shades
- Consistent styling

### Refresh Rate

Configure data refresh intervals in settings.

## Troubleshooting

### UI Not Loading

1. Check admin port is correct
2. Verify admin is enabled in config
3. Check token is correct
4. Review browser console for errors

### Slow Performance

1. Reduce log buffer size
2. Decrease refresh rate
3. Limit displayed entries

### WebSocket Issues

1. Check browser supports WebSocket
2. Verify no proxy blocking websockets
3. Check network connectivity

## Building the Admin UI

The admin UI is built with Trunk:

```bash
# Build admin UI
cd admin-ui
trunk build

# Development with hot reload
trunk serve
```

The built assets are **not** embedded in the binary. They are resolved at
runtime, in this order (`src/admin/mod.rs`):

1. `SYNVOID_ADMIN_UI_DIR` environment variable
2. `admin-ui/dist` beside the executable
3. the compile-time repository root (`CARGO_MANIFEST_DIR`)
4. `./admin-ui/dist` relative to the current working directory

## Technology Stack

- **Framework**: Yew 0.23 (Rust WebAssembly)
- **Styling**: Tailwind CSS 3.4
- **Routing**: yew-router 0.20
- **HTTP/WebSocket**: gloo 0.12
- **Build Tool**: Trunk
- **Fonts**: Inter (UI), JetBrains Mono (code)

## API Integration

The admin UI communicates with the SynVoid Admin API. All operations are available via REST endpoints documented in the main README.

## See Also

- [API_REFERENCE.md](./API_REFERENCE.md) - Admin API documentation
- [CONFIGURATION.md](./CONFIGURATION.md) - Admin configuration options
- [GETTING_STARTED.md](./GETTING_STARTED.md) - Quick start guide
- [TROUBLESHOOTING.md](./TROUBLESHOOTING.md) - Admin UI issues
