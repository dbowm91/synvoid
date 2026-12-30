# Configuration Reference

Complete configuration reference for SynVoid.

## Table of Contents

- [Main Configuration](#main-configuration-configmaintoml)
- [Server Settings](#server-settings)
- [Admin API](#admin-api)
- [Logging](#logging)
- [Metrics](#metrics)
- [MIME Types](#mime-types)
- [HTTP Settings](#http-settings)
- [Fallback Mode](#fallback-mode)
- [Attack Detection](#attack-detection-configuration)
- [Bot Protection](#bot-protection-configuration)
- [Rate Limiting](#rate-limiting-configuration)
- [Upstream](#site-configuration-configsitesexamplecomtoml)
- [TLS/SSL](#tlsssl-configuration)
- [HTTP/3](#http3-configuration)
- [FastCGI](#fastcgi-configuration)
- [WAF Mesh](#waf-mesh-configuration)
- [TCP and UDP Proxying](#tcp-and-udp-proxying)
- [Worker Pool](#worker-pool)
- [Process Management](#process-management)
- [CPU Offload IPC Pool Environment Overrides](#cpu-offload-ipc-pool-environment-overrides)
- [Tarpit System](#tarpit-system)
- [Honeypot Port Deception Layer](#honeypot-port-deception-layer)

## Main Configuration (`config/main.toml`)

### Server Settings

> **Before editing:** the shipped `config/main.toml` does **not** validate on a
> clean machine. `synvoid --configtest` fails with
> `main.toml: logging.access_log_dir: Access log directory not found: /var/log/synvoid`
> (exit 1). Create the directory (or repoint `access_log_dir`) before trusting the
> rest of the file.
>
> These six top-level sections have **no serde default** and are therefore
> required: `server`, `fallback`, `admin`, `logging`, `metrics`, `defaults`.
> A config that omits `fallback` fails with `missing field 'fallback'`.

```toml
[server]
host = "0.0.0.0"
port = 8080
host_v6 = "::"           # Optional: IPv6 bind address
trusted_proxies = ["127.0.0.1", "::1"]
```

**Why these defaults:**
- `0.0.0.0` binds to all interfaces, allowing external connections (change to `127.0.0.1` for localhost-only)
- Port 8080 avoids requiring root privileges while remaining a common HTTP port
- IPv6 `::` binds to all IPv6 addresses for dual-stack support
- `trusted_proxies` defaults to localhost only. Add public load balancers to this list for correct client IP detection via X-Forwarded-For.

### Admin API

```toml
[admin]
enabled = true
port = 8081
bind_address = "127.0.0.1"  # Default: loopback only
token = "<64 hex characters from `synvoid --generatetoken`>"
```

**Why these defaults:**
- Admin API is enabled by default because it's essential for operational management
- Port 8081 is used (instead of 8080) to separate it from traffic serving and reduce attack surface
- `bind_address` defaults to `127.0.0.1`; widen it only behind a trusted network boundary
- If `token` is omitted entirely, the serde default generates a **random 32-character
  alphanumeric token at each config load**. It is not a stable secret and changes
  on restart. Always set it explicitly or use `token_env_var`.
- A configured token must be **at least 32 characters** and must not contain a weak
  pattern (`changeme`, `password`, `admin`, `123456`, …). A short placeholder such as
  `"your-secure-token"` is **rejected at config load**, not warned about.
- Generate a token with `synvoid --generatetoken` (prints 64 hex characters, does not
  save). `synvoid --generatenewtoken` writes a **plaintext** token into `main.toml`
  (`0600` on Unix). It is not hashed at rest.

### Logging

```toml
[logging]
level = "info"
access_log = true
access_log_dir = "/var/log/synvoid"
access_log_format = "json"
retention_days = 5
```

**Why these defaults:**
- `info` level provides operational visibility without overwhelming debug noise; `debug` impacts performance
- Access logging is enabled by default because it's critical for audit trails and attack analysis
- JSON format is the default for machine parsing; operators can switch to `text` for human readability
- 5-day retention balances storage costs with the ability to investigate incidents that span several days
- `access_log_dir` must exist on disk. The shipped `/var/log/synvoid` normally does
  not, and its absence is a hard `--configtest` failure.

#### Per-site access logs

A site can write its own file instead of the global sink. The table sits at the
root of the site file (beside `[blocked]` and `[tls]`), not under `[site]` —
`[site]` holds only `domains` / `listeners` / `upstream`, and unknown keys are
ignored, so a `[site.logging]` spelling parses and silently leaves the site on
the global sink:

```toml
[logging]
enabled = true
format = "json"              # or "combined"
path = "/var/log/synvoid/blog.access.log"
rotate = "daily"             # "none" (default) | "daily" | "size"
max_size_mb = 256            # only for rotate = "size"
keep = 7                     # rotated files retained
```

- A site without `path` keeps exactly the global behaviour; nothing new is
  allocated for it.
- One file descriptor per site **with** a path. That is the cost of the
  feature: raise `ulimit -n` before running hundreds of per-site logs.
- Lines are handed to a bounded channel and written by a dedicated writer; a
  full channel drops the line and increments `synvoid_log_dropped_total{site}`
  rather than blocking a response.
- `SIGHUP` and rotation reopen the file through a temp-file + fsync + rename,
  so a reader never sees a half-written log. A rotated segment is named
  `<path>.<unix-nanos>.<sequence>` and an existing name is stepped aside, so two
  rotations inside one second cannot overwrite each other.
- **Two sites may not declare the same `path`.** Per-site validation cannot see
  the collision, so the assembled table is checked at load, on reload and by
  `--configtest`: the config is rejected with a message naming both site ids and
  the path, rather than letting two writers interleave lines in one file. Use a
  distinct path per site.
- A reload opens new sinks first, then swaps, then closes removed ones — the
  removed or re-pathed site's writer task drains its queue, exits, and releases
  its file descriptor. A reload loop therefore does not accumulate tasks or
  descriptors.
- If a sink cannot be reopened after rotation it keeps writing through its
  current handle and increments `synvoid_site_log_rotation_failures_total{site}`;
  a rotation that cannot rename does the same. Lines are never discarded
  silently: a dropped line increments `synvoid_site_log_dropped_total{site}` and a
  write failure increments `synvoid_site_log_write_errors_total{site}`.

### Metrics

```toml
[metrics]
enabled = true
port = 9090
bind_address = "127.0.0.1"  # Default: loopback only
```

**Why these defaults:**
- Metrics are enabled by default to support observability and alerting in production environments
- Port 9090 follows Prometheus conventions, making it easy to integrate with standard monitoring stacks
- `bind_address` defaults to `127.0.0.1`, and a **non-loopback metrics bind is rejected
  at config-load time** (`MetricsConfig::validate`), not merely warned about. Expose
  metrics through a loopback-side collector or a tunnel.
- Disable if you don't have a metrics collector (increases attack surface slightly)

### MIME Types

MIME types can be reloaded without restarting in every build profile. Use
`synvoid --rehash` (or `systemctl reload`) for a fleet reload; the supervisor
re-reads configuration and broadcasts to registered workers. `POST
/api/config/reload` reloads only the worker that receives the request. Runtime
mesh is a typed refusal for hot reload and does not rebuild the WAF policy; use
a full worker restart for that configuration.

SynVoid includes a built-in list of common MIME types for file extension lookup (used by static file serving and upload detection). You can customize this by providing an nginx-style `mime.types` file.

```toml
[mimes]
enabled = true
file = "config/mimes/mime.types"
```

- `enabled`: Set to `false` to use only hardcoded defaults
- `file`: Path to nginx-style MIME types file. If not specified, defaults to `config/mimes/mime.types`

#### File Format

The file should be in nginx `mime.types` format:

```nginx
types {
    text/html                                        html htm shtml;
    text/css                                         css;
    text/javascript                                  js;
    image/png                                        png;
    image/jpeg                                       jpg jpeg;
    application/json                                 json;
    application/pdf                                   pdf;
    # ... etc
}
```

See `config/mimes/mime.types` for a complete example.

#### Reloading MIME Types

Reloading MIME types follows the same fleet/local split as policy reloads:

- **Fleet**: `synvoid --rehash` or `systemctl reload` makes the supervisor
  re-read configuration and broadcast to every registered worker.
- **Local**: `POST /api/config/reload` reloads only the worker that handles the
  request; other workers retain their current policy. Use the fleet route for
  all workers.

A fleet response counts successful sends, failed sends, and registered workers
without live IPC. A worker without live IPC at broadcast time is not notified
and reads the file on its next start. Runtime mesh returns a typed refusal
without rebuilding the WAF policy; use a full worker restart.

Static-file `Content-Length` and strong ETag values are derived from the selected
representation’s bytes (identity or compressed), and conditional requests are
checked against that representation’s validator. `HEAD` returns GET-equivalent
headers without a body. `206 Partial Content` ranges serve identity bytes and
omit ETag.

### Static Files and Minifier Bounds

Static-file cache settings are configured per site under `[static]` in
`config/sites/<domain>.toml`:

```toml
[static]
enable_file_cache = true
cache_max_entries = 10000          # default
cache_ttl_seconds = 3600           # default
cache_max_bytes = 268435456        # default: 256 MiB per cache
```

`cache_max_entries`, `cache_ttl_seconds` and `cache_max_bytes` are per-site
minifier cache limits. Omitting `cache_max_bytes` uses 256 MiB; a changed value
replaces the cache on reload (the cache identity includes the limits). The
CPU-lane source reader keeps a fixed 100 MiB limit. The background compression
work queue is fixed at 1024 entries, deduplicates by
`(site_id, location_identity, path, encoding)` (not source version), and drops
the newest task when full. Those two bounds are not configurable keys.

### HTTP Settings

```toml
[http]
header_read_timeout_secs = 10
keep_alive_timeout_secs = 60
max_headers = 128
max_request_line_size = 8192
max_header_size_ingress = 4096
max_header_size_egress = 16384
max_request_size = 1048576
pipeline_limit = 32
max_streaming_body_size = 10485760  # global request-body cap
```

**Why these defaults:**
- `header_read_timeout_secs = 10` prevents slow-client attacks while allowing legitimate slow connections (enforced on plaintext H1 and TLS-H1)
- `keep_alive_timeout_secs = 60` is currently not enforced: the H1 servers enable keep-alive but implement no idle-connection timeout from this key. It remains a parseable compatibility key. Do not rely on it to bound idle sockets.
- `max_headers = 128` accommodates most applications; very complex apps may need more but risk memory pressure (enforced on plaintext H1, TLS-H1, and as the TLS-H2 header-list limit)
- `max_request_line_size = 8192` is currently not enforced: no runtime consumer reads this key (the H1 wire request line is not visible to policy code after parsing). It remains a parseable compatibility key.
- `max_header_size_ingress = 4096` limits aggregate parsed request-header bytes (header-name + header-value bytes; framing overhead and the request line are not counted). Requests over the bound are rejected with `431` before routing/WAF/backend work on H1/H2 paths.
- `max_header_size_egress = 16384` is currently not enforced: responses are never truncated to this bound. It remains a parseable compatibility key.
- `max_request_size = 1048576` (1MB) is the H1 parser-buffer ceiling (`max_buf_size`), not a request-body limit: it bounds how much header/request-target bytes the H1 parser will buffer (minimum 8192, enforced by config validation). The request-body cap is `max_streaming_body_size` (default 10 MiB), overridable per site with `[proxy] max_request_body_size`. A body above the resolved cap is rejected with `413` before it reaches an upstream; the WAF does not add a second body cap.
- `pipeline_limit = 32` is currently not enforced: no H1 pipeline-depth control consumes this key. It remains a parseable compatibility key.
- `max_connections = 10000` bounds concurrent HTTP request admission (per-request semaphore held for request lifetime), not accepted TCP connections.

### Request Body Policy

SynVoid resolves one body cap per request:

1. `[proxy] max_request_body_size` in the site file, when set;
2. `[http] max_streaming_body_size` in `main.toml` (default 10 MiB);
3. the built-in 10 MiB default.

A body whose declared `Content-Length` exceeds the cap, or a chunked body that
grows past it, returns `413 Payload Too Large`. The cap applies before WAF
inspection and before the upstream connection. `body_buffering_policy =
"streaming"` opts a site into the streaming path; `streaming_threshold_bytes`
also switches a buffered site to streaming when the known body size exceeds the
threshold. Chunked bodies have no known size, so they require the explicit
`streaming` policy. Body transforms (plugin/WASM, minification, image rights,
compression) keep the buffered path.

For a normal HTTP upstream that returns Server-Sent Events (SSE), opt in
per site with `[proxy] stream_event_responses = true`. This streams responses
with media type `text/event-stream` before EOF even when the inbound request
body stays buffered and the upstream supplies neither Content-Length nor
HTTP/1 Transfer-Encoding. It does not change request body inspection or
enable this behavior for other upstream response types. On a dedicated
inference site, leave proxy caching and response transforms disabled and
qualify idle deadlines and cancellation separately.

### Fallback Mode

```toml
[fallback]
mode = "return_404"  # or "proxy" with upstream setting
```

## ASN Scraping Defaults

The ASN scraping policy is configurable under `[defaults.asn_scraping]`:

```toml
[defaults.asn_scraping]
enabled = false
requests_per_minute = 300
requests_per_5min = 1000
requests_per_hour = 5000
unique_ips_threshold = 50
unique_ips_window_secs = 300
violations_before_block = 2
ban_duration_secs = 3600
cache_size = 10000
whitelisted_asns = [15169, 13335, 8075, 32934, 14906, 20940, 16625, 13414, 14618, 16509, 3836, 7922]
```

With `enabled = true`, ASN scraping uses the GeoIP provider built from
`[geoip]`: set `[geoip] enabled = true` and point `database_path` at a database
that carries ASN data.

```toml
[geoip]
enabled = true
database_path = "/var/lib/synvoid/geoip/GeoLite2-ASN.mmdb"
```

The WAF reports `waf.asn = "active"` only when the provider can answer: a
list-only provider (`[geoip] enabled = true` with no `database_path`), or a
configured database that actually loaded. A configured database that is
missing or unparseable reports `no_geoip` — the geoip crate logs and falls back
to an empty reader, so `active` would otherwise claim thresholds that can never
fire. `waf.asn_provider_database` names the source either way: the database
path, the path with `(not loaded)`, or `list-only`. Every unresolved lookup is
counted and fails open.

ASN enforcement is hot-reloadable: a reload with an unchanged database and
policy carries the per-ASN windows, while a changed `[geoip]` path, file
identity (length or mtime) or country list rebuilds the tracker and resets the
windows (logged). A `violations_before_block` value of `0` blocks on the first
limit breach; the default of `2` waits for two violations.

## Attack Detection Configuration

Attack detection is configured **per site** (`config/sites/<domain>.toml`), under
`[attack_detection]`. There is **no `[defaults.attack_detection]` section**. `DefaultsConfig` has no
`attack_detection` field, so a `[defaults.attack_detection]` block would be
silently ignored (the config crate does not use `deny_unknown_fields`). The application builds its global detector from built-in
defaults and applies each site's overrides on top.

```toml
# config/sites/example.com.toml
[attack_detection]
enabled = true
paranoia_level = 2  # 1=low, 2=medium, 3=high
action = "block"    # "block" (default), "stall", or "log"
```

**Why these defaults:**
- Attack detection is enabled by default because it is the core WAF function. Disabling it defeats the purpose of running a WAF.
- `paranoia_level = 2` (medium) catches common attacks without excessive false positives; level 3 is aggressive and may affect legitimate traffic
- `action = "block"` preserves the long-standing 403 behavior and avoids making the stall budget a resource-exhaustion lever. `stall` and `log` remain available per site.
- `log` observes a match (warning/metric) but does not block and does not record an escalation violation. Per-path `log` rules do the same and take precedence over the site action.

**Per-site overrides are enforced.** `paranoia_level`, `action`,
`custom_patterns` (on `sqli`, `xss`, `path_traversal`, `rfi`, `ssrf`), and the
SSRF controls (`allowed_domains`, `block_private_ips`, `allowlist_only_mode`)
are merged over the global detector configuration for that site. A site that
changes detector construction inputs gets an immutable detector variant from a
bounded LRU cache (64 entries, keyed by a policy fingerprint that includes the
configuration generation); sites with no detector-affecting overrides continue
to share the single global detector. Reloading the detector clears that cache.

```toml
[attack_detection]
paranoia_level = 3          # this site only

[attack_detection.sqli]
enabled = true
custom_patterns = ["tenant_specific_sqli_token"]

[attack_detection.ssrf]
enabled = true
block_private_ips = false   # this site opts out of the private-IP heuristic
allowlist_only_mode = false
allowed_domains = ["api.example.com"]
```

**Per-detector toggles and inheritance:** each site may disable individual
detectors; an absent site key inherits the global detector state:

```toml
[attack_detection.rfi]
enabled = false   # this site skips RFI; other detectors unchanged
```

Detectors with no site subtable (`ssti`, `cmd_injection`, `xxe`, `jwt`,
`request_smuggling`, `ldap`, `xpath`, `open_redirect`) always follow the
global configuration. Top-level site `enabled = false` suppresses all attack
inspection for that site.

**Per-path log-only rules** override the site action:

```toml
[[attack_detection.per_path]]
path_prefix = "/admin/import"
action = "log"      # "log" or "block"; longest matching prefix wins
```

**Header payload scanning** is deliberately narrow. The SQLi/XSS/value
detectors scan `Cookie`, `Referer`, `Origin`, and explicitly configured custom
headers. Content negotiation (`Accept-*`), browser metadata/framing/cache
validators (`Sec-*`, `Priority`, `Upgrade-*`, `Range`, `If-*`,
`Cache-Control`, `Pragma`, `DNT`, `TE`, `Connection`), `Host`, `Authorization`
(JWT detector only), `Content-Type`, `Content-Length` and
`Transfer-Encoding` are skipped by the payload detectors. `HeaderValidator`
still validates every header structurally (size, CRLF, invalid characters,
duplicates, smuggling conflicts).

```toml
[attack_detection.headers]
scan = ["x-app-user"]           # extra user-controlled headers to inspect
skip = ["x-internal-trace"]     # never payload-scan these (wins over scan)
```

A disk reload can rebuild and swap the WAF policy in every build profile;
listener socket changes remain restart-required and do not block that policy
swap. Runtime mesh is a typed hot-reload refusal and does not rebuild the WAF
policy. `synvoid --rehash` / `systemctl reload` is the fleet route; it reports
successful IPC sends, failed sends, and registered workers without live IPC. A
worker without live IPC at broadcast time is not notified and applies the file
on its next start. `POST /api/config/reload` is local to the worker handling the
request; other workers keep their current policy. Rule-feed pattern changes are
applied through their feed callback without a full process restart. Other
settings that affect startup-owned resources (including listener definitions)
require a restart.

## Flood Protection Configuration

Flood thresholds are read from the **top-level `[tcp]`** table: they are taken
from `MainConfig.tcp` and passed to `FloodConfig` in
`src/server/resources.rs`. The six threshold keys and built-in defaults are:

```toml
[tcp]
syn_rate_per_ip = 50              # SYN packets/sec per IP
syn_rate_global = 10000           # Global SYN packets/sec
connection_rate_per_ip = 100      # New connections/sec per IP
connection_rate_global = 20000    # Global new connections/sec
half_open_max = 1000              # Max half-open connections
half_open_per_ip_max = 10         # Max half-open per IP
```

**Important:** the `[defaults.tcp]` / `[defaults.udp]` surface is validated for
schema parity but is not consumed (`MainConfig::validate`), so values set there
have no runtime effect. `[defaults.flood]` does not exist in this schema at all
— no `flood` field is present in `MainConfig` or `DefaultsConfig` — and
`config/main.toml.example` keeps these thresholds in the top-level `[tcp]` table
where they are read. Use the top-level `[tcp]`/`[udp]` tables.

UDP rate limits are read from the top-level `[udp]` table and use the keys
`rate_per_ip` (default `1000`) and `rate_global` (default `100000`); the names
are not `udp_rate_per_ip` or `udp_rate_global`:

```toml
[udp]
rate_per_ip = 1000
rate_global = 100000
```

The same top-level `[tcp]` and `[udp]` tables define the runtime listeners; when
their `protocols` map is omitted, the built-in TCP or DNS map is used. An
explicitly empty map, empty port list, port `0`, duplicate port, or invalid
upstream fails configuration validation.

**There is no `blackhole_threshold` or `blackhole_duration_secs` config key.**
No `[tcp]`, `[udp]`, or `[defaults]` field by those names exists anywhere in
`synvoid-config`; do not add them expecting blackhole behaviour.

**Why these defaults:**
- Per-IP limits (50 SYN/sec, 100 connections/sec) allow legitimate traffic bursts while blocking abuse scripts
- Global limits (10000 SYN/sec, 20000 connections/sec) protect the system from distributed floods
- `half_open_max = 1000` limits incomplete connection state to prevent memory exhaustion; SYN cookies help, but state still matters

## Rate Limiting Configuration

```toml
[defaults.ratelimit]
mode = "shared"  # "shared" or "isolated" per site

[defaults.ratelimit.ip]
per_second = 10
per_minute = 60

[defaults.ratelimit.global]
per_second = 500
per_minute = 5000
```

> Rate-limit tables are optional. If omitted, SynVoid applies its built-in
> defaults, including 10 requests per second and 60 per minute per IP. The
> explicit values above make the policy clear but are not required for safe
> defaults.

**Why these defaults:**
- `mode = "shared"` uses a global rate limit pool, protecting the system as a whole rather than per-site; use `isolated` when you want each site to have its own independent limit bucket
- `mode` accepts only `shared` or `isolated`; anything else fails `RateLimitDefaults::validate`. In particular `token_bucket` is **not** a valid value.
- Default limits (10/sec, 60/min) are conservative for most applications. Legitimate users should not notice them, while automated scanners are throttled.
- `burst = 20` allows brief traffic spikes without blocking, while sustained abuse triggers limits
- Global limits (500/sec, 5000/min) protect the WAF itself from being overwhelmed

## Bot Protection Configuration

```toml
[defaults.bot]
block_ai_crawlers = true
enable_css_honeypot = true
enable_js_challenge = false
js_difficulty = 3
# scraper_patterns = [ "curl", "scrapy", ... ]  # default list in code; substring match → tarpit
```

**Why these defaults:**
- `block_ai_crawlers = true` blocks AI training crawlers such as GPTBot and ClaudeBot by default.
- `scraper_patterns` (under `[defaults.bot]`, not the `[tarpit]` table) classifies automation UAs for the **WAF bot stage**. Matches yield **tarpit**, not 403, while `block_scrapers` remains true (default at assembly). Per-site overrides use `[site.bot] scraper_patterns` (replace, do not extend).
- `enable_css_honeypot = true` adds invisible honeypot links that catch bots but not humans; no impact on legitimate traffic
- `enable_js_challenge = false` is conservative. JS challenges may affect crawlers and legitimate users; enable them only when needed.
- `js_difficulty = 3` (medium) provides reasonable protection without excessive CPU usage on the WAF
- There are **no** configuration keys for operator-defined JA3/JA4 bot fingerprint block lists; TLS JA4 may be available on HTTPS listeners but hash sets are not loaded from config.

> The challenge *engine* (`[defaults.pow_challenge]`, `[defaults.css_challenge]`
> and `[defaults.bot] enable_css_honeypot`) is assembled at startup and owns
> process-global state; changing it is restart-required and a reload only
> carries that state forward. Four `[defaults.bot]` keys feed that engine and
> are **restart-required**: `challenge_cookie_name`,
> `challenge_max_attempts`, `challenge_rate_limit_window_secs` and
> `enable_css_honeypot`. A reload that changes one of them reports success and
> names it in the restart-required list rather than applying it silently. The
> rest of `[defaults.bot]` (for example `block_ai_crawlers`) feeds the rebuilt
> bot detector and *does* take effect on reload, so it never produces a
> restart-required entry. Per-site selection through
> `[site.bot] challenge_type` (`"pow"`, `"css"`, `"mesh_pow"`, `"none"`) is
> live. See `docs/BOT_PROTECTION.md` for the selection table and the
> verification-cookie rules.

## Site Configuration (`config/sites/example.com.toml`)

```toml
[site]
domains = ["example.com", "www.example.com"]

[site.upstream]
default = "http://127.0.0.1:8000"

[site.upstream.routes]
"/api" = "http://api.internal:8001"
"/static" = "http://cdn.internal:8002"

[ratelimit]
mode = "isolated"   # Use "isolated" or "shared"; "token_bucket" is invalid

[ratelimit.ip]
per_second = 20
per_minute = 200

[blocked]
paths = ["/.env", "/.git", "/wp-admin/*", "/phpmyadmin"]
use_regex = true
block_methods = ["GET", "POST"]
block_response_code = 403

[bot]
inherit = true
block_ai_crawlers = true

[attack_detection]
enabled = true
paranoia_level = 2
```

Site-level sections are written **without** the `site.` prefix inside
`config/sites/*.toml`; the prefix shown in `[site.upstream]` above applies to the
nested tables. `SiteRateLimitConfig::validate` accepts only `shared` and
`isolated`.

### HTTP listener model

Listeners are process-wide resources. The canonical model declares them once
in `main.toml`; sites reference listeners by name and never own sockets.

```toml
[[http.listeners]]
name = "public-http"
address = "0.0.0.0"
port = 80
default_site = "example.com"

[[http.listeners]]
name = "public-https"
address = "0.0.0.0"
port = 443
tls = true
http2 = true
http3 = true

[[http.listeners]]
name = "internal-https"
address = "127.0.0.1"
port = 8443
tls = true
http2 = true
```

- `name` is required, stable, and case-insensitively unique. Names become the
  routing/metrics/admin identity.
- `address` must be a literal IPv4/IPv6 address. `ipv6_only` is valid only on
  an IPv6 listener.
- `tls = true` requires `[tls].enabled = true` and a usable certificate source.
- `http2 = true` requires TLS; cleartext HTTP/2 (h2c) is not supported.
- `http3 = true` requires TLS. HTTPS/TCP and HTTP/3/UDP may share a port
  (`443/tcp` plus `443/udp`); collisions within the same transport are
  rejected.
- When `[[http.listeners]]` is present, `[server]` host/port, `[tls].port`, and
  `[http3].port` are compatibility defaults only and bind nothing.
- Listener definitions are startup state. Changing a name, address, port,
  TLS/ALPN setting, or H3 pairing requires a restart.

When the array is omitted, SynVoid synthesizes the legacy listeners from
`[server]`, `[tls]`, and `[http3]`, so existing single-listener configurations
keep working. `[http3].enabled` still creates the legacy H3 listener in that
synthesis path; in the explicit array only `http3 = true` does.

Sites select listeners with an optional allowlist:

```toml
[site]
domains = ["example.com", "www.example.com"]
listeners = ["public-http", "public-https"]
```

Omitting `listeners` makes the site a candidate on every listener. An empty
list is rejected. A listener's `default_site` must be a member of that listener
and applies to any unmatched Host on that listener; otherwise the global
`[fallback]` applies. A request never falls through to another listener's site
table.

`[[site.listen]]` remains retired and rejected. It never bound its declared
sockets and its flags had no runtime consumer. Use `[[http.listeners]]` plus
`[site].listeners`.

TCP/UDP listeners remain global `[tcp.protocols.*]` / `[udp.protocols.*]`
maps. Per-site TCP/UDP ownership is not part of this model.

Multi-worker deployments share the same listener plan. HTTP/3 with
`unified_server_workers > 1` is rejected: QUIC session state and Alt-Svc are
owned per worker process, and `SO_REUSEPORT` sharing is not qualified for HTTP/3
yet. The canonical path is **one** UnifiedServerWorker with `[http3]` enabled
(default); scale with `worker_threads` and `tcp.worker_pool_size` instead.

### Upstreams that require a single client address

By default, the proxy emits an `X-Forwarded-For` chain. For a service such
as Eggpool that accepts exactly one address from a trusted reverse proxy,
enable this in the site file:

```toml
[proxy.headers]
single_client_ip = true
```

This sends just SynVoid's resolved client IP, regardless of the incoming
chain or an `X-Forwarded-For` header override. It does not change how SynVoid
decides which ingress proxies to trust, or how it forwards Host or scheme.
Keep the upstream private and configure it to trust only the exact SynVoid
peer address.

## HTTP/3 Configuration

```toml
[http3]
enabled = true
port = 443
host_v6 = "::"
alt_svc_max_age = 86400
```

## TLS/SSL Configuration

### Basic TLS Settings

```toml
[tls]
enabled = true
cert_path = "/etc/synvoid/certs/server.crt"
key_path = "/etc/synvoid/certs/server.key"
port = 443
tls_1_3_only = true
prefer_post_quantum = true
```

### Post-Quantum TLS

SynVoid supports hybrid post-quantum TLS key exchange for long-term security
against quantum computers, **and it is always available on inbound HTTPS**:

```toml
[tls]
# Telemetry only: this value selects nothing. Present for compatibility and
# intent visibility. See "Post-Quantum TLS" below.
prefer_post_quantum = true
```

**`prefer_post_quantum` does not control post-quantum key exchange.** Setting it
to `false` will not disable it. Which key-exchange groups a listener offers is
decided at compile time: `synvoid-tls` unconditionally enables rustls's
`prefer-post-quantum` cargo feature, so a hybrid group such as `X25519MLKEM768`
is available in every build, and a client that offers only that group will
complete a handshake regardless of this setting.

The field is read in exactly one place: a debug log and the
`synvoid.tls.post_quantum` counter. It is kept so existing configuration keeps
parsing and the intent stays visible, not because it has an effect.

> The root `post-quantum` feature affects outbound http-client and admin TLS.
> It does not gate the inbound hybrid key exchange described above.

**Why these defaults:**
- Hybrid PQ key exchange is on by default because there is no configuration cost
  to it; clients that do not offer a hybrid group simply negotiate a classical
  one through normal TLS 1.3 negotiation.

### 0-RTT (Early Data)

QUIC 0-RTT allows clients to send data before the TLS handshake completes, reducing latency for repeat connections:

```toml
[mesh.tls]
quic_enable_0rtt = false  # Default: false (disabled for security)
```

**Security Note:** 0-RTT has replay attack risks. Only enable when the risk of replay attacks is acceptable for your use case.

### TLS Passthrough

For sites where TLS termination should happen at the origin server:

```toml
[[site.proxy]]
host = "example.com"
port = 443
tls_passthrough = true  # Forward TLS traffic without decryption

# Force WAF L7 inspection even with TLS passthrough
tls_passthrough_enforce_waf = true
```

| Setting | Description |
|---------|-------------|
| `tls_passthrough` | Forward encrypted traffic directly to origin |
| `tls_passthrough_enforce_waf` | Apply WAF attack detection rules to passthrough traffic (default unless explicitly false) |
| `tls_passthrough_warn_only` | Log WAF violations but don't block (for monitoring) |

**Warning:** Set `tls_passthrough_enforce_waf = false` only when deliberately accepting the loss of L7 inspection. Only layer 3/4 protections (IP rate limiting, connection limits) apply to that bypass.

### Strict TLS Passthrough Policy

Controls whether misconfigured TLS passthrough sites fail worker validation at startup.

```toml
[security]
strict_tls_passthrough_policy = false  # Default: false (warn-only)
```

| Value | Behavior |
|-------|----------|
| `false` (default) | Logs warnings and emits metrics for unprotected passthrough sites, but does not fail startup. Safe for existing deployments. |
| `true` | Returns an error and **fails worker validation** when any site explicitly disables WAF enforcement (`tls_passthrough_enforce_waf = false`) **and** lacks meaningful rate limiting. |

**What counts as "meaningful rate limiting":** A site passes the rate-limit check if any of the following are configured: `ratelimit.mode`, IP-level limits (`ip.per_second`, `ip.per_minute`, etc.), global limits (`global.per_second`, `global.max_connections`), or endpoint-level limits.

**Allowed configurations under strict mode:**

- Passthrough with the default setting or `tls_passthrough_enforce_waf = true` keeps L7 WAF inspection enabled.
- Passthrough bypass with rate limiting skips L7 WAF inspection but retains layer 3/4 rate limits. SynVoid logs a warning.

**Site-level remediation (option A: enable WAF enforcement):**

```toml
[[site.proxy]]
host = "example.com"
port = 443
tls_passthrough = true
tls_passthrough_enforce_waf = true
```

**Site-level remediation (option B: configure rate limiting):**

```toml
[[site.proxy]]
host = "example.com"
port = 443
tls_passthrough = true

# config/sites/example.com.toml
[ratelimit]
mode = "isolated"   # Values: "shared" or "isolated"; "token_bucket" is invalid

[ratelimit.ip]
per_second = 10
per_minute = 100
```

Enable this option in hardened production environments after auditing all passthrough site configurations.

### Worker Filesystem Sandbox

Controls the in-process Landlock filesystem sandbox applied to the
`UnifiedServerWorker` (the process that parses untrusted HTTP, runs the WAF and
terminates TLS).

```toml
[security]
worker_sandbox = "off"  # Values: "off", "auto", or "required"; default: "off"
```

| Value | Behavior |
|-------|----------|
| `off` (default) | No in-process filesystem confinement is applied. The worker relies on its service account and the systemd unit sandbox. |
| `auto` | Applies the worker filesystem sandbox only when the backend fully enforces the requested filesystem guarantees. If it cannot, the enforcement report is logged and the worker continues without the in-process sandbox. A failure after entry (partial enforcement) fails startup instead of running in an unknown state. |
| `required` | Fails worker startup unless `AmbientFilesystemDenied`, `FilesystemReadAllowlist`, `FilesystemWriteAllowlist`, `InheritedIpcUsable` and `DescendantsConfined` are all fully enforced. |

Linux (Landlock) is the only qualified backend for the required filesystem
guarantees; a backend that cannot enforce them makes `required` fail startup.
The sandbox is entered before the worker creates its Tokio runtime, so a change
to this setting takes effect when the worker restarts. It is filesystem
confinement only (no network/exec denial, no seccomp). See
[`docs/SANDBOXING.md`](SANDBOXING.md) for the guarantee matrix and the
allowlist sources.

### ACME (Let's Encrypt)

Automatic certificate management via ACME protocol:

```toml
[tls.acme]
enabled = true
email = "admin@example.com"
domains = ["example.com", "www.example.com"]
cache_dir = "/var/lib/synvoid/acme"
challenge_type = "Http01"  # or "Dns01" (requires dns feature)
terms_of_service_agreed = true  # Required for Let's Encrypt
staging = false  # Use Let's Encrypt staging for testing
```

**Note:** You must set `terms_of_service_agreed = true` after reviewing the ACME provider's terms of service.

### TLS Client Authentication (mTLS)

Process-wide default (`config/main.toml`):

```toml
[tls.client_auth]
enabled = false
ca_cert_path = "/etc/synvoid/certs/ca.crt"
require = true               # false = request a certificate, do not require one
```

Per-site override (`config/sites/internal.example.com.toml`). The table sits at
the root of the site file, beside `[logging]` and `[blocked]`: `[site]` holds
only `domains` / `listeners` / `upstream`, and unknown keys are ignored there,
so a `[site.tls.client_auth]` spelling parses cleanly and silently leaves the
site on the global policy.

```toml
# config/sites/internal.example.com.toml
[tls.client_auth]
enabled = true
ca_cert_path = "/etc/synvoid/tenant-ca.pem"
require = true
```

Resolution order is **the site override for the SNI, then the global
default**. There is no listener tier: `[[http.listeners]] tls` is a boolean,
so listener-level TLS client-auth policy is **not expressible yet**. A
`tls.client_auth = { ... }` entry on a listener is a type error (a table where
`tls` is a `bool`) and the config is rejected at load. Adding the tier would
be a public schema change and is a separate decision.

Each distinct policy gets its own deduplicated `ServerConfig` at startup, so
sites sharing a policy share the handshake state; `/health` reports the
resulting `tenancy.server_configs` count. A site that declares neither keeps
the global pointer and allocates nothing.

A missing or unreadable `ca_cert_path` **fails startup** naming the site and
the path; it never downgrades to "no client auth". Client-auth changes are
restart-required and are reported with the site name by the reload diff.

#### What a `require = true` site enforces

A site with `enabled = true` and `require = true` is bound to the TLS
handshake that actually reached it, on **every request** — an HTTP/2
connection can coalesce several `:authority` values, so a connection-level
check would be insufficient. Both of these must hold:

- the connection presented a client certificate that verified against the
  site's `ca_cert_path`;
- the negotiated SNI canonicalizes to the same host as the request's `Host`
  / `:authority` (lowercase, no port, no trailing dot; the same
  canonicalizer routing uses).

When either half fails — no TLS at all, no client certificate, no SNI, or a
foreign SNI sent alongside a matching `Host` — the request is rejected with
**`421 Misdirected Request`**, `synvoid_tls_site_auth_mismatch_total{site}` is
incremented, and the mismatch is logged once per connection with the
negotiated SNI. A client that omits SNI, sends an SNI no site declares, or
fragments the ClientHello therefore never reaches a protected site, even
though its handshake completed against the process-wide `ServerConfig`.

Consequence: a site that requires client auth and is also served on a
plaintext listener returns 421 on that listener. That is the intended
fail-closed outcome; do not list such a site on a plaintext listener.

`require = false` (request a certificate, accept an anonymous client) keeps
its previous behaviour: a certificate is requested and verified when
presented, but a request without one is served.

## Traffic Shaping

Global traffic shaping is a **top-level `[traffic_shaping]`** section. The
`[defaults.traffic_shaping]` section that also exists only carries `enabled` and
a `site` sub-table. It has no `global` block, so the `max_rate_mbps` /
`burst_mbps` keys shown below were never real.

```toml
[traffic_shaping]
enabled = true

[traffic_shaping.global]
ingress_max_mb_s = 128
egress_max_mb_s = 128
burst_allowance_mb = 10
burst_refill_ms = 1000
attack_mode_multiplier = 2.0
```

**Why these defaults:**
- Traffic shaping is enabled by default to prevent any single site or client from consuming all bandwidth
- `ingress_max_mb_s` / `egress_max_mb_s` (128 MB/s each by default) suit most deployments; adjust based on your network capacity
- `burst_allowance_mb = 10` allows brief bursts above the limit to handle transient traffic spikes

Per-site overrides use the same key names:
```toml
# config/sites/example.com.toml
[traffic_shaping]
inherit = true
ingress_max_mb_s = 100
egress_max_mb_s = 100
burst_allowance_mb = 15
```

## Proxy Cache

Proxy cache is configured **per upstream**, under `[proxy.cache]` in a site file
(`ProxyCacheConfig` lives in `crates/synvoid-config/src/site/proxy.rs`). There is
no top-level `[defaults.proxy_cache]` section.

```toml
# config/sites/example.com.toml
[proxy.cache]
enable = true
inactive = 3600
memory_max = "256M"
disk_max = "1G"
vary_by = ["Accept-Encoding", "Accept-Language"]
valid_status = [200, 301, 302, 304]
methods = ["GET", "HEAD"]
```

See `docs/PROXY_CACHE.md` for deployment scope: `[proxy.cache]` is **serde-accurate**
but is **not honored** on the canonical standalone upstream path until composition
wires `synvoid-proxy-cache` into `synvoid-http` dispatch.

## Upload Validation

```toml
[defaults.upload]
enabled = true
max_size = "10MB"        # String size, not `max_size_mb`
scan_with_yara = true     # Flat bool, not a `[scan_with_yara]` table
yara_execution = "in_process"  # in_process (default), jail, cpu_offload
quarantine_dir = "/var/lib/synvoid/quarantine"
yara_rules_dir = "rules"  # resolves against the config directory

# Large file scanning
yara_large_file_scan_mode = "windowed"  # "full", "strict_full", "windowed", or "header_only"
yara_window_size_bytes = 1048576        # 1MB per window
yara_max_window_count = 8               # Maximum windows to scan
yara_magic_scan_limit_bytes = 16777216  # 16MB magic scan region

[defaults.upload.allowed_types]
mode = "allowlist"
mime_types = ["image/jpeg", "image/png", "image/gif", "application/pdf"]
```

**Why these defaults:**
- Upload validation is enabled by default because file uploads are a common attack vector (malware, webshells)
- `max_size` is a **string** (e.g. `"10MB"`), not a `max_size_mb` number, and `allowed_types` uses `mime_types`, not `types`. `mode` defaults to `"allowlist"`.
- YARA scanning is enabled by default to detect malware in uploaded files
- `windowed` scan mode provides good coverage without excessive memory usage for large files
- Set `yara_large_file_scan_mode = "strict_full"` to require one complete scan of the raw upload. It requires `scan_with_yara = true` and overrides `fail_open` for that effective upload path. Above the executor input limit it rejects rather than switching to windows. For the Linux jail, set the file payload limit at or below 4 MiB. Archive entry coverage is a separate policy.

## FastCGI Configuration

FastCGI is configured **per site** under `[proxy.fastcgi]` (`FastCgiConfig`,
`Option<...>` on the site proxy config), not under a top-level `[site.fastcgi]`:

```toml
# config/sites/example.com.toml
[proxy.fastcgi]
enabled = true
socket = "/var/run/php/php-fpm.sock"
# or TCP: socket = "127.0.0.1:9000"

[proxy.fastcgi.params]
SCRIPT_FILENAME = "$document_root$fastcgi_script_name"
SCRIPT_NAME = "$fastcgi_script_name"
```

## WAF Clustering

> **Note:** WAF clustering is now handled via QUIC mesh networking. See [WAF_MESH.md](WAF_MESH.md) for details. The `[tunnel.waf_peers]` configuration has been removed.

## QUIC Tunnels

```toml
[tunnel.quic]
enabled = true
bind_address = "0.0.0.0"
port = 51821
max_idle_timeout_secs = 300
keepalive_interval_secs = 25
dedicated_worker = true

[tunnel.quic.server]
enabled = true
auth_token = "server-secret"

[tunnel.quic.client]
enabled = false

cert_path = "/etc/synvoid/certs/tunnel.crt"
key_path = "/etc/synvoid/certs/tunnel.key"
auto_generate_certs = true
cert_domain = "tunnel.synvoid.local"
```

## IP Feeds

```toml
[ip_feeds]
enabled = true
url = "https://threatfeed.example.com/blocklist"
update_interval_hours = 6
max_permanent_blocks = 100000
```

## TCP and UDP Proxying

The global **top-level** `[tcp.protocols.*]` and `[udp.protocols.*]` maps are the
runtime listener definitions. Each entry expands into one listener per declared
port and address family (`[server] host`, plus `host_v6` when set):

```toml
# Top-level [tcp] (also documented above under Flood Protection)
[tcp]
enabled = true
worker_pool_size = 4          # accept loops per bound listener
idle_timeout_secs = 300       # per-connection idle timeout

[tcp.protocols.smtp]
ports = [25, 587]
upstream_format = "127.0.0.1:{port}"
upstream_format_v6 = "[::1]:{port}"

[tcp.protocols.mysql]
ports = [3306]
upstream_format = "127.0.0.1:{port}"

# Custom protocol the detector does not know: disable the detector or it
# will classify the first bytes as "unknown" and stall/close the connection.
[tcp.protocols.custom]
ports = [9000]
upstream_format = "127.0.0.1:{port}"
filter_enabled = false

[udp]
enabled = false               # opt-in; the shipped config leaves this off
worker_pool_size = 4          # receive loops per bound listener
max_packet_size = 4096
max_flows = 4096
flow_idle_timeout_secs = 60

[udp.protocols.dns]
ports = [5353]
upstream_format = "127.0.0.1:53"
upstream_format_v6 = "[::1]:53"
```

`{port}` substitutes the **listener port** in `upstream_format` /
`upstream_format_v6`. Startup and `configtest` reject an enabled section with
no protocols, an empty port list, port `0`, a duplicate port across protocols,
a missing upstream format, or a format that cannot produce a socket address.
A privileged port is allowed but needs root or `CAP_NET_BIND_SERVICE`.
`filter_enabled` (default `true`) controls the protocol detector; set it to
`false` for a custom protocol the detector does not recognize. `strict_mode`
(default `true`) controls whether a mismatch is rejected or only logged.

One **UnifiedServerWorker** hosts every declared `[tcp.protocols.*]` and
`[udp.protocols.*]` listener in the same process; each protocol entry may bind
multiple ports. TCP runs `worker_pool_size` accept loops per bound listener,
applies the declared protocol filter, and closes an idle proxied connection
after `idle_timeout_secs`. UDP maintains a bounded per-client request/response
flow with a connected upstream socket, enforces
`max_packet_size`, `max_flows`, `flow_idle_timeout_secs`, the per-IP rate limit
and the global flood limits, and returns upstream replies to the original
client.

The retired site-level `[tcp]` / `[udp]` tables inside
`config/sites/*.toml` are rejected at validation; raw TCP/UDP has no `Host`
header and cannot be routed per site. The admin TCP/UDP page is a read-only
inventory of the listeners this process actually bound; changing a definition
requires editing `main.toml` and restarting.

**Migration note:** delete `[tcp]` and `[udp]` from every
`config/sites/*.toml`, then declare the same ports once under the global
top-level `[tcp.protocols.<name>]` / `[udp.protocols.<name>]` maps in
`main.toml`. A site file that still carries the old tables fails `configtest`
with `site-level TCP listeners are retired` / `site-level UDP listeners are
retired` rather than silently ignoring them.

## Worker Pool

```toml
[defaults.worker_pool]
mode = "shared"              # "shared" or "isolated"
workers = 1                  # UnifiedServerWorker processes
allow_multi_worker = false   # required acknowledgement for workers > 1
worker_port_base = 9000
auto_scale = true
```

The canonical data plane is **one** `UnifiedServerWorker` with one Tokio
runtime. Omit the section and one worker starts. Scale throughput with
`[process_manager].worker_threads` and `[tcp].worker_pool_size`, not with
`workers`.

`workers > 1` is an advanced fault-isolation mode. It fails validation unless
`allow_multi_worker = true`, and that opt-in is mandatory when `[admin]` is
enabled. Sessions, CSRF tokens, the admin rate-limit budget, the admin metrics
feed and request logs are worker-local: a browser can authenticate on worker A
and land on worker B with no session, and the panel observes one worker at a
time. SynVoid does not provide a distributed session store.

## Process Management

```toml
[process_manager]
min_workers = 2
max_workers = 16
unified_server_workers = 1
```

Bounds are validated fail-closed. See `architecture/config_feature_contract.md`:

- Legacy pool: `min_workers`/`max_workers` `1..=1024`, `min <= max`.
- Data-plane pool: `unified_server_workers` `1..=256`, independent of
  `max_workers` (separate `workers` vs `unified_server_workers` pools).
- `pre_spawn_workers` / `warm_workers_target` must not exceed `max_workers`.
- Timeouts: second-granularity `1..=86400`; `restart_backoff_max_secs >=
  restart_cooldown_secs`; `control_api_addr` must parse as `host:port`.
- `worker_port_base + max_workers` must stay in u16 port range.
- Admin `PUT /config/process-manager` and `PUT /config/supervisor` validate
  and return 400 on invalid settings (never silently persist).

## Capability-gated sections (fail-closed)

Reduced-feature binaries reject sections they were not built with, even when
`enabled = false` (previously silently ignored):

- `[dns]` requires `--features dns`
- `[mesh]` and `[tunnel.mesh]` require `--features mesh`
- `[icmp_filter]` requires `--features icmp-filter`

Rebuild with the named feature or remove the unsupported section. Mesh
`[mesh.supervision]` / `[tunnel.mesh.supervision]` additionally rejects
`restart_enabled = true` and any non-default restart tuning (restart is not
implemented).

## DNS production default

The authoritative DNS subsystem is **off by default**: `[dns] enabled = false`
(serde default). Production deployments that only need HTTP/WAF should leave
DNS disabled unless you intentionally run the in-process DNS server. Enabling
DNS binds listeners and activates zone material from configuration; changing
`[dns]` through the admin API persists to `main.toml` but does **not**
hot-reload the running DNS server — restart the worker or run
`synvoid --rehash` after DNS edits (see `AdminMutationResult.propagation =
deferred` on `PUT /api/config/dns`).

## DNS features that fail closed

Inside the `dns` section, deferred features reject *activation* with a typed
`Unsupported { path }` error instead of being silently ignored. Defaults and
disabled values stay parseable; the admin `PUT /config/dns` endpoint enforces
the same validation (400):

- `dns.rpz.enabled`, `dns.prefetch.enabled`, `dns.anycast.enabled` must stay
  `false` (no runtime consumer / mesh wiring). `dns.trust_anchors.enabled`
  must stay `false`: RFC 5011 is not implemented, and static anchors are read
  only from `dns.recursive.trust_anchor_path`.
- `dns.settings.allow_transfer` must stay empty; `dynamic_update.enabled`,
  `notify.enabled`, `padding.enabled`, `qname_privacy.enabled` must stay
  `false`; transfer-knob deviations (`allow_wildcard_transfer = true`,
  `require_tsig = false`, `ixfr_enabled = false`, non-default
  `ixfr_history_size` / `ixfr_fallback_to_axfr`) are rejected. The transfer,
  update, and NOTIFY handlers are implemented and tested, but the config
  surface does not construct them: while these gates are closed the server
  answers NOTIMP. Lifting the gates is a separate product decision.
- `dns.settings.require_cookie` (default `false`) enables RFC 7873 server
  cookies on UDP. When enabled, a query without a valid server cookie receives
  `BADCOOKIE` with a fresh cookie; a query with no EDNS (which cannot carry
  the cookie) is refused. DoH/DoT/DoQ are exempt because a spoofed source
  cannot complete the handshake.
- `dns.recursive.allow_unvalidated_forwarding` (default `false`) is required
  when `dnssec_validation = true` is combined with a forwarder
  (`upstream_provider` other than `recursive`). Without it, startup fails;
  with it, `/health` reports validation as `delegated`, never `enabled`.
- `dns.mesh.authorized_domains` (default empty) is the DNS-side allowlist for
  mesh domain registrations. A registration is served only when it is
  authentic, its publisher is the claimed origin node, and the domain is in
  this list, one of the node's own declared zones, or covered by an org-key
  claim. The default is deny; production registrations stay unserved until the
  mesh record-author binding (mesh campaign phase 04b) lands.
- `dns.dnssec.tsig_keys[].secret_base64` and `dns.dnssec.hsm.pin` are
  write-only credentials: `GET /config/dns` and `GET /config/main` return only
  `secret_set` / `pin_set`, and `PUT` treats an omitted value as "keep" and an
  empty string as "clear".
- While `dns.firewall` (or `dns.recursive.firewall`) is enabled,
  `default_action` must stay `allow`, `max_rules` at default, and
  `rebinding_protection.enabled` must be explicitly `false` (unenforced).
- `dns.recursive.ecs.include_scope_in_response` must stay `false`.
- Enabled DoT/DoH/DoQ transports require an explicit parseable
  `bind_address` and non-zero port (validated before listener startup).

For the full mapping, see `architecture/dns_config_runtime_matrix.md`. The
`examples/dns/transfer_primary.toml` file is a design reference; it parses but
fails validation.

## CPU Offload IPC Pool Environment Overrides

These environment variables control bounded async IPC offload concurrency for CPU-task clients (`AsyncMinifierClient` and `ImageRightsClient`):

- `SYNVOID_CPU_TASK_POOL_MAX_CONNECTIONS`:
  - Default: `4`
  - Minimum accepted value: `1`
  - Meaning: maximum async IPC connections kept in the per-process CPU task pool.
- `SYNVOID_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION`:
  - Default: `1`
  - Minimum accepted value: `1`
  - Meaning: maximum concurrent in-flight requests assigned to a single pooled connection.
    The async CPU-task clients now demultiplex responses by `request_id`, so values above `1`
    are supported when metrics justify them.

Invalid values fall back to defaults. Zero or negative-equivalent values are clamped to `1`.

Example:

```bash
export SYNVOID_CPU_TASK_POOL_MAX_CONNECTIONS=8
export SYNVOID_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION=2
```

Operational guidance:
- Increase these values gradually while watching latency and memory.
- Raise per-connection in-flight only if the CPU-offload pool shows measurable contention.
- If the static/CPU worker saturates, tune worker capacity and task limits before raising IPC concurrency aggressively.

## Tarpit System

Anti-scraping tarpit that traps automated crawlers by serving infinitely expanding pages with randomized delays, fingerprint-resistant response variation, and configurable resource budgets.

The tarpit is a **flat top-level `[tarpit]`** section (`TarpitDefaults`). There
are no `[tarpit.admission]`, `[tarpit.budget]`, `[tarpit.fingerprint]`, or
`[tarpit.redirect_policy]` sub-tables. Tarpit is **enabled by default**
(`default_tarpit_enabled() == true`).

**Two scraper list keys (different tables):** the WAF bot stage reads
`[defaults.bot] scraper_patterns` (classify → tarpit decision). The `[tarpit]`
section uses `scraper_user_agents` for the tarpit handler’s own pattern list and
streaming budgets. Defaults are aligned in shipped configs but the TOML keys differ;
changing scraper behavior for typical HTTP traffic usually means editing
`scraper_patterns` under `[defaults.bot]` or `[site.bot]`.

```toml
[tarpit]
enabled = true
max_depth = 10                       # Maximum crawl depth before loop
links_per_page = 50                  # Fake links generated per page
response_delay_ms = 100              # Delay between chunks (ms)
scraper_user_agents = [              # User-agent patterns that trigger tarpitting
  "scrapy", "curl", "wget", "python-requests",
  "python-urllib", "aiohttp", "httpx"
]
content_templates = []               # Optional response body templates

# Budget / admission limits (flat keys, not a [tarpit.budget] table)
max_concurrent_sessions = 256        # Global concurrent tarpit sessions
max_sessions_per_ip = 4              # Per-IP concurrent session limit
max_duration_secs = 600              # Max connection duration (10 min)
max_chunks = 500                     # Max HTML segments sent per response
max_bytes = 52428800                 # Max total bytes sent (50 MB)
max_idle_secs = 30                   # Idle timeout (no client activity)
write_timeout_ms = 5000              # Per-chunk write timeout (ms)

# Fingerprint resistance (flat keys, not a [tarpit.fingerprint] table)
min_chunk_delay_ms = 5               # Min delay between chunks (randomized)
max_chunk_delay_ms = 30              # Max delay between chunks (randomized)
```

## Honeypot Port Deception Layer

The port honeypot creates fake listening services (SSH, MySQL, Redis, FTP, etc.) on configurable ports to detect unauthorized internal port scanning, lateral movement, and reconnaissance.

The config surface is the **top-level `[honeypot_port]`** section
(`synvoid_config_model::honeypot_port::HoneypotPortConfig`, which is what
`MainConfig::honeypot_port` uses):

| Field | Type | Default |
|---|---|---|
| `enabled` | bool | `false` (opt-in) |
| `ports` | `Vec<u16>` | `[8080, 8443, 9090]` |
| `protocols` | `Vec<String>` | `["tcp"]` (only TCP is served; `udp` is rejected) |
| `site_scope` | String | `"global"` |
| `storage_path` | `Option<String>` | `None` → `<data_dir>/honeypot.db` |
| `bind_address` | `Option<String>` | `None` → `0.0.0.0` when enabled |
| `rotation_interval_secs` | `Option<u64>` | `None` → runtime default; 60..86400 |
| `mesh_control_enabled` | bool | `false` (opt-in) |

> **The port honeypot is disabled by default.** Enabling it opens sockets, so
> it requires an explicit opt-in. `ports` is exact: every listed port is
> bound simultaneously and exact ports do not rotate. Random mode (with
> `num_honeypot_ports`) is used only when `ports` is empty. If a requested
> port is already in use, that listener fails and is reported; the others
> still start.

```toml
[honeypot_port]
enabled = true
ports = [10022, 13306, 16379]  # exact simultaneous listeners
protocols = ["tcp"]
site_scope = "global"
storage_path = "honeypot.db"    # optional; relative to the config dir
bind_address = "127.0.0.1"      # optional; default 0.0.0.0
rotation_interval_secs = 1800   # optional; random mode only
mesh_control_enabled = false    # optional; peer control stays off unless set
```

`mesh_control_enabled` is the receiver-side gate for mesh honeypot control: only
a **signed** command from a registered peer whose role includes `GLOBAL` is
accepted, only within the replay window, and only when this flag is true. The
message's own `source_role`/`signer_public_key` fields are advisory and never
authorize anything; identity comes from the authenticated peer registry. The
command applies in the worker that handles it (per-worker, not node-wide) and is
recorded with `source = mesh:<node>` in the honeypot status.

`storage_path` resolves against the configuration directory; the default is
`<data_dir>/honeypot.db`, where `data_dir` is `[defaults.persistence].data_dir`
when set, then `$XDG_DATA_HOME/synvoid`, a non-root
`~/.local/share/synvoid`, then `/var/lib/synvoid`. `XDG_DATA_DIRS` is not used.

There is **no** `[honeypot]` section. Runtime-only settings such as
`[honeypot.storage]`, `[honeypot.response_mode]`, `[honeypot.ai]`, and
`[honeypot.threat_intel.scoring]` are constructed in code, not read from TOML.
`min_port`, `max_port`, and `num_honeypot_ports` remain runtime-only; through
`main.toml` you set `ports` instead.

The related URL-based honeypot defaults live under `[defaults.honeypot]` and
`[defaults.honeypot.block]` (values shown are the code defaults):

```toml
[defaults.honeypot]
endpoints_file = "config/honeypot_endpoints.txt"
paths_per_ip = 5
ttl_secs = 86400

[defaults.honeypot.block]
enabled = true
ban_duration = "24h"
```


## WAF Mesh Configuration

Mesh and DHT security-sensitive options:

```toml
[tunnel.mesh]
enabled = true
role = 2                             # GLOBAL; EDGE=1, ORIGIN=4, GLOBAL|EDGE=3
network_id = "prod-mesh"

[tunnel.mesh.tls]
enforce_mutual_tls = true
mode = "strict"                     # strict | tofu | permissive
strict_certificate_validation = true

[tunnel.mesh.dht]
enabled = true
require_signed_sync_requests = true  # default-deny for unsigned DhtSyncRequest
```

### Signed DHT Sync Rollout

- `mesh.dht.require_signed_sync_requests = true` (default):
  - unsigned `DhtSyncRequest` is rejected.
  - signed request validation enforces timestamp window, nonce replay protection, signature verification, and signer-to-node binding.
  - `DhtSyncResponse` envelope signature verified, record-set digest checked, signer-to-node binding enforced. Unsigned compat path (when `unsigned_sync_compat_until_unix` is active) stores via `store_record_from_ingress()` with `envelope_signature_valid=false`; per-record ingress validation is always enforced.
- `mesh.dht.require_signed_sync_requests = false`:
  - temporary compatibility mode for legacy peers that do not sign sync requests.
  - not recommended for production except during controlled migration windows.
  - requires a bounded `unsigned_sync_compat_until_unix` deadline; rejected at startup if unset or expired.

### Recommended Production Baseline

- Keep `mesh.tls.mode = "strict"` for production mesh deployments.
- Keep `mesh.dht.require_signed_sync_requests = true`.
- Treat `require_signed_sync_requests = false` as temporary and remove after peer rollout.

### Mesh TLS Modes

- `mesh.tls.mode = "strict"`:
  - peer certificates must validate against configured mesh CA trust.
  - if no CA certs are configured, peer cert verification fails closed.
- `mesh.tls.mode = "tofu"`:
  - seed certificate fingerprint pinning/TOFU checks are enabled.
  - useful only for controlled bootstrap environments, not as long-term production trust.
- `mesh.tls.mode = "permissive"`:
  - allows peer cert acceptance when CA trust is unavailable.
  - migration-only mode; avoid as steady-state in production.

Legacy compatibility:
- If `mesh.tls.mode` is omitted, SynVoid falls back to `mesh.tls.strict_certificate_validation` for backward compatibility.
- Prefer setting `mesh.tls.mode` explicitly in all new configs.

### Mesh HTTP Forwarding

A site forwards through the mesh by declaring a mesh backend with an explicit
service ID. The ID is the origin's `local_upstreams` key, not a URL:

```toml
# config/sites/blog.example.com.toml
[proxy.backend]
type = "mesh"
upstream = "blog-public"
```

On the origin node, publish the service under the same key:

```toml
[tunnel.mesh.local_upstreams.blog-public]
upstream_url = "http://10.0.1.10:8080"

[[tunnel.mesh.local_upstreams.blog-public.peered_wafs]]
node_id = "edge-us-east-1"
allowed = true
```

The client `Host` is preserved to the backend but does not select the service
when an explicit ID is present. An unknown service ID returns `502`; it never
falls back to `Host` or to a peer-supplied URL. `http://host[:port]` remains
accepted as a compatibility service ID for legacy peers that do not send the
typed service-target preface.

Only operator-configured `local_upstreams` are connectable, so private,
loopback, RFC1918, and ULA origins are valid for configured services. A peer
can never supply a URL. `peered_wafs` is an allowlist of node IDs enforced on
route disclosure (a denied query returns no route) and again on the forwarded
request (`403` on denial, with no upstream URL in the response); an empty list
keeps the legacy "not restricted" semantics. Service policy precedence is
`service_policy.deny`, then `service_policy.allow` (empty = all), then
`routing.allow_all_services` / `routing.allowed_services`.

### Listener-Scoped Mesh Services

`[site].listeners` is the allowlist of local listener names that may serve the
site. `[proxy.listener_backends]` optionally maps those local listener names to
mesh service IDs:

```toml
[proxy.backend]
type = "mesh"
upstream = "blog-public"

[proxy.listener_backends]
public-http = "blog-public"
public-alt = "blog-alt"
```

Selection precedence is location backend, then listener override, then site
backend. The site-level `proxy.backend.upstream` remains the default when a
listener has no entry. `listener_backends` is valid only when the site backend
is `type = "mesh"`; a location-level backend always wins and is not remapped per
listener. Listener names are local and are never sent over the mesh. Listener
bind, mesh service, and listener/service mapping changes are restart-required,
and the supported mesh data plane is one `UnifiedServerWorker` per node
(multi-worker mesh state is not supported).

### Mesh Body Policy

Per-service body limits and streaming behavior live under `body_policy`:

```toml
[tunnel.mesh.local_upstreams.blog-public.body_policy]
max_request_body_bytes = 8388608      # 8 MiB; omit to inherit 64 KiB
max_response_body_bytes = 33554432    # 32 MiB; omit to inherit 64 KiB
streaming = true                      # default: true
allow_chunked = true                  # default: true
allow_transforms = true               # default: true
```

- Caps not set inherit `connection.max_peer_http_body_bytes` /
  `connection.max_peer_http_response_body_bytes` (default 64 KiB each).
- Streaming relays request and response bodies incrementally with the original
  framing and bounded per-stream memory (16 KiB copy buffers). Fixed-length
  bodies over the cap return `413` (request) or `502` (response); chunked bodies
  are enforced while copying and abort when the cap is crossed.
- `allow_chunked = false` rejects chunked requests with `501`. Chunked
  responses continue to be relayed.
- With `streaming = true`, response transforms need a buffered, fixed-length
  body no larger than `min(service response cap, 1 MiB)`. Larger or chunked
  responses stream and bypass transforms; the bypass is recorded by
  `synvoid.mesh.proxy.transforms_bypassed_streaming`. With `streaming = false`,
  the whole response is buffered and transforms apply to fixed-length bodies
  up to the service cap (chunked responses skip transforms).
- Multi-provider retry requires a replayable buffered request body capped at
  8 MiB and does not apply to streamed bodies.
- End-to-end ceilings today are 8 MiB for request bodies and 50 MiB for
  response bodies, because the edge buffers both. Origin-side streaming bounds
  origin memory but does not remove the edge buffer; service caps above those
  values are not reachable through an edge.
- WebSocket and `CONNECT` are not supported over mesh; both are rejected with
  `503`.

## Threat Level System

```toml
[threat_level]
initial = 1
auto_scale = true
scale_up_attacks_per_min = 50
scale_up_window_secs = 60
scale_down_attacks_per_min = 10
scale_down_window_secs = 300
cooldown_secs = 60
persist_interval_normal_secs = 60
persist_interval_attack_secs = 15
auto_deescalate_timeout_mins = 15
```

**Why these defaults:**
- `initial = 1` starts at minimum threat level, avoiding false positives on startup
- Auto-scaling is enabled so the system responds to attack intensity automatically
- `scale_up_attacks_per_min = 50` triggers escalation above 50 attacks per minute, reducing triggers from normal traffic spikes.
- `scale_down_attacks_per_min = 10` only deescalates when attacks drop to near-zero, preventing oscillation
- `auto_deescalate_timeout_mins = 15` returns to normal after 15 minutes of low attack activity

## Common Configurations

Here are practical configurations for common use cases.

### Small Personal Website

A low-traffic personal blog or portfolio:

```toml
[server]
host = "0.0.0.0"
port = 80

[admin]
enabled = true
port = 8081
token = "<64 hex characters from `synvoid --generatetoken`>"

[defaults.ratelimit]
mode = "shared"

[defaults.ratelimit.ip]
per_second = 5
per_minute = 30
per_hour = 100
```

### Business Website

Standard business website with contact forms and basic functionality:

```toml
[server]
host = "0.0.0.0"
port = 80

[admin]
enabled = true
port = 8081
token = "<64 hex characters from `synvoid --generatetoken`>"

# Set attack detection per site in config/sites/<domain>.toml:
#   [attack_detection]
#   enabled = true
#   paranoia_level = 2
#   action = "block"

[tcp]
# Raw TCP proxying is opt-in and requires [tcp.protocols.<name>] entries.
enabled = false
syn_rate_per_ip = 20
connection_rate_per_ip = 50

[defaults.ratelimit]
mode = "shared"

[defaults.ratelimit.ip]
per_second = 10
per_minute = 100
per_hour = 500

[defaults.bot]
block_ai_crawlers = true
enable_css_honeypot = true
```

### High-Traffic API

A public API with rate limiting per client:

```toml
[server]
host = "0.0.0.0"
port = 80

[admin]
enabled = true
port = 8081
token = "<64 hex characters from `synvoid --generatetoken`>"

# Set attack detection per site in config/sites/<domain>.toml:
#   [attack_detection]
#   enabled = true
#   paranoia_level = 2
#   action = "block"   # or "stall" / "log"

[defaults.ratelimit]
mode = "isolated"

[defaults.ratelimit.ip]
per_second = 50
per_minute = 500
per_hour = 5000

[defaults.ratelimit.global]
per_second = 10000

# API-specific: stricter limits go in config/sites/newapp.com.toml
# [ratelimit]
# mode = "isolated"
# [ratelimit.ip]
# per_second = 10
# per_minute = 100
```

### DDoS-Protected Service

A service requiring aggressive DDoS protection:

```toml
[server]
host = "0.0.0.0"
port = 80

# Set attack detection per site in config/sites/<domain>.toml:
#   [attack_detection]
#   enabled = true
#   paranoia_level = 3
#   action = "block"   # or "stall" / "log"

[tcp]
# Raw TCP proxying is opt-in and requires [tcp.protocols.<name>] entries.
enabled = false
syn_rate_per_ip = 10
syn_rate_global = 5000
connection_rate_per_ip = 10
connection_rate_global = 5000
half_open_max = 100
half_open_per_ip_max = 2

[defaults.ratelimit]
mode = "shared"

[defaults.ratelimit.ip]
per_second = 5
per_minute = 20
per_hour = 50

[threat_level]
initial = 1
auto_scale = true
```

### Multi-Site Hosting

Hosting multiple websites with per-site isolation:

```toml
[server]
host = "0.0.0.0"
port = 80

[defaults.ratelimit]
mode = "isolated"

[defaults.ratelimit.ip]
per_second = 10
per_minute = 100

# Each site can override
# See config/sites/ for per-site configs
```

## File Structure

`--config-path` expects the **directory** containing `main.toml` and `sites/`, not
the TOML file itself. Without the flag it defaults to the CWD-relative `./config/`.
`synvoid --configtest <dir>` validates `<dir>/main.toml` plus `<dir>/sites/*.toml`.

```
<config-dir>/                 # the directory passed to --config-path
├── main.toml                 # Main configuration
├── sites/
│   ├── example.com.toml     # Site-specific config
│   └── api.example.com.toml
├── honeypot_endpoints.txt   # Honeypot URL list
├── error_pages/
│   ├── 403.html
│   ├── 404.html
│   ├── 429.html
│   └── 503.html
├── rules/                   # YARA rules
├── static/                  # Static files
├── cache/                   # Proxy cache
├── db/                     # SQLite database
└── certs/                  # TLS certificates
```

The repository's shipped `config/` directory matches this layout.

## Common Configuration Mistakes

| Mistake | Problem | Solution |
|---------|---------|----------|
| Passing the TOML file to `--config-path` | `--config-path` takes the **directory** holding `main.toml` + `sites/`, not the file | Pass the directory, e.g. `--config-path /etc/synvoid` |
| Omitting `[defaults.ratelimit.ip]` | Struct-level `#[serde(default)]` falls back to the derived all-zero `IpRateLimitConfig::default()`, so `len() >= per_second(0)` is always true and **every request gets 429** | Write `[defaults.ratelimit.ip]` explicitly with `per_second` |
| Using a placeholder admin token | Tokens must be ≥ 32 chars and free of weak patterns; short placeholders are **rejected at config load** | `synvoid --generatetoken` (64 hex chars) |
| Short/placeholder `access_log_dir` | A missing access-log directory is a hard `--configtest` failure (the shipped `/var/log/synvoid` usually does not exist) | Create the directory or repoint the key |
| Binding metrics off-loopback | Non-loopback `metrics.bind_address` is **rejected at config-load time**, not warned | Keep `127.0.0.1`; scrape through a local collector |
| `mode = "token_bucket"` in `[ratelimit]` | Only `shared` and `isolated` validate | Use one of those two |
| Setting `[defaults.attack_detection]` | No such field exists; the block is silently ignored | Configure `[attack_detection]` in the site file |
| TLS Passthrough bypassing WAF | When `tls_passthrough = true`, all L7 WAF inspection (SQLi, XSS, etc.) is bypassed unless enforcement is enabled | Keep `tls_passthrough_enforce_waf` unset or set it to `true`; set it to `false` only when bypass is intentional |
| Port conflicts | Default ports 8080, 8081, 9090 may be in use | Check ports are available before starting SynVoid |
| Trusted proxies misconfiguration | X-Forwarded-For header not working | Ensure client IP is in `trusted_proxies` list |
| Weak admin token | Using default or short tokens exposes admin API | Use a strong, random token in production |
| Mesh network isolation | Different mesh networks can see each other | Use `network_id` to isolate different mesh deployments |
| DNSSEC with non-recursive provider | DNSSEC validation requires recursive resolver | Use `"Recursive"` provider with `dnssec_validation = true` |
| ACME terms_of_service_agreed | Let's Encrypt ACME fails without agreement | Set `terms_of_service_agreed = true` in ACME config |
