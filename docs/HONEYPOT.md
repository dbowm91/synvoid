# SynVoid Port Honeypot — Operator Guide

The port honeypot is a deception layer that deploys fake service endpoints to detect and study attacker behavior in real time. It catches scanners, credential stuffers, exploit attempts, and lateral movement by presenting realistic-looking services that log every interaction.

The honeypot operates alongside the WAF and proxy, feeding intelligence to the mesh for cross-node correlation.

## Table of Contents

1. [Overview](#1-overview)
2. [Enabling the Honeypot](#2-enabling-the-honeypot)
3. [Port Configuration](#3-port-configuration)
4. [Connection Handling](#4-connection-handling)
5. [Protocol Detection](#5-protocol-detection)
6. [Response Modes](#6-response-modes)
7. [AI Responder (Experimental)](#7-ai-responder-experimental)
8. [Storage and Retention](#8-storage-and-retention)
9. [Storage Writer and Backpressure](#9-storage-writer-and-backpressure)
10. [Payload Retention Modes](#10-payload-retention-modes)
11. [Threat Intelligence and Scoring](#11-threat-intelligence-and-scoring)
12. [Mesh Propagation](#12-mesh-propagation)
13. [Metrics Reference](#13-metrics-reference)
14. [Configuration Reference](#14-configuration-reference)
15. [Security Considerations](#15-security-considerations)

---

## 1. Overview

SynVoid's port honeypot is a deception layer that deploys fake service endpoints to detect and study attacker behavior. It works by:

- **Catching scanners** — Port scanners and service enumeration tools hit the honeypot and reveal their methodology.
- **Catching credential stuffers** — Brute-force attempts against fake SSH, MySQL, Redis, and other services are logged and scored.
- **Catching exploit attempts** — SQL injection, command injection, path traversal, and other attack payloads are detected and classified.
- **Catching lateral movement** — Internal hosts probing other services trigger alerts.

The honeypot operates alongside the WAF and proxy, feeding intelligence to the mesh network for cross-node correlation and coordinated defense.

### What it is NOT

- The honeypot is **not** a production service. It does not serve real traffic or store real data.
- The honeypot is **not** a replacement for the WAF. It complements the WAF by catching traffic that slips past or never reaches the WAF.
- The honeypot is **not** an enforcement point by default. It observes and scores; enforcement (blocking) requires explicit opt-in via threat-intel thresholds.

---

## 2. Enabling the Honeypot

The honeypot is **disabled by default**. No ports are opened, no resources consumed, until you explicitly enable it.

```toml
[honeypot_port]
enabled = false                              # default: false (opt-in)
ports = [10022, 10080, 13306, 16379]       # exact simultaneous listeners (persisted default)
protocols = ["tcp"]                          # only TCP is served
site_scope = "global"
# storage_path = "honeypot.db"               # default: <data_dir>/honeypot.db
# bind_address = "127.0.0.1"                 # see “Edge deception defaults” when enabled
# rotation_interval_secs = 1800              # random mode only (60..86400)
# mesh_control_enabled = false               # opt-in peer control (signed GLOBAL peers only)
```

When `enabled = false` (the default), startup builds a disabled runtime handle
and binds no sockets. `/health` still reports `honeypot.capabilities`, so a
disabled honeypot and a configured-but-failed one are distinguishable.

### Edge deception defaults

When `enabled = true`, the worker maps persisted `[honeypot_port]` onto the
runtime struct and then applies an **edge deception profile**
(`apply_edge_deception_profile` in `src/honeypot_port/mod.rs`). These effects
are **runtime defaults**, not extra TOML keys:

| Effect | When the profile applies |
|--------|---------------------------|
| **Bind** | `127.0.0.1` if `bind_address` is unset (loopback-only edge personas) |
| **Response mode** | `responder` (mock protocol bytes, not detector-banner-only) |
| **Payload retention** | `HashOnly` (SHA-256 + metadata; raw payload not stored) |
| **AI responder** | Off (`ai_config` cleared) |
| **Mock responders** | Stable ports map to built-in mocks (see table below) |

Explicit `bind_address` in TOML is kept. The mock mapping applies to each
default high port when the stable-port service is `auto` and the responder is
`default` (the usual mapping from the persisted `ports` list).

| Port | Service label | Responder | Role |
|------|---------------|-----------|------|
| `10022` | `ssh` | `mock_ssh` | Bounded synthetic SSH / login decoy |
| `10080` | `http` | `mock_http` | Minimal HTTP decoy (login-ish paths, static errors) |
| `13306` | `mysql` | `mock_mysql` | Handshake-shaped banner and auth failure |
| `16379` | `redis` | `mock_redis` | Subset of Redis RESP (synthetic only) |

All mock output is deterministic and synthetic — no real backends, host shell,
or AI generation on this path.

### Isolated observation pilot

Start on a disposable instance with no production credentials or traffic:

```toml
[honeypot_port]
enabled = true
bind_address = "127.0.0.1"
ports = [10080]
protocols = ["tcp"]
mesh_control_enabled = false
storage_path = "honeypot-pilot.db"
```

Leave mesh disabled and keep the default banner behavior. Do not configure AI
or automatic blocking. The database path is relative to the config directory.
Use a writable, access-restricted disposable volume with a disk limit; setting
the database path does not enforce a quota. Send only benign traffic, no secrets.

Check `/health` for the realized listener, confirm the bind is loopback-only, and
make one ordinary local connection. Verify capture and check that an unrelated
HTTP site still responds. Disable the honeypot, verify the listener closed, then
remove the disposable database.

### What `[honeypot_port]` exposes

`MainConfig::honeypot_port` is `HoneypotPortConfig`
(`crates/synvoid-config-model/src/honeypot_port.rs`), which has eight fields:

| Setting | Type | Default | Description |
|---------|------|---------|-------------|
| `enabled` | bool | `false` | Opt-in deception service |
| `ports` | `Vec<u16>` | `[10022, 10080, 13306, 16379]` | Exact simultaneous listeners; mapped to `PortManager` stable mode |
| `protocols` | `Vec<String>` | `["tcp"]` | Only `tcp` is served; validation rejects `udp` with an explicit message |
| `site_scope` | String | `"global"` | Site scope for mesh propagation |
| `storage_path` | `Option<String>` | `None` | SQLite path; relative paths resolve against the configuration directory; default `<data_dir>/honeypot.db` |
| `bind_address` | `Option<String>` | `None` | Parsed IP; when `enabled` and unset, edge profile binds `127.0.0.1` (set explicitly for all interfaces) |
| `rotation_interval_secs` | `Option<u64>` | `None` | 60..86400; used only when `ports` is empty (random mode) |
| `mesh_control_enabled` | bool | `false` | Opt-in receiver gate for signed mesh honeypot control; see [Mesh control](#mesh-control-opt-in) |

Every other setting — `min_port`, `max_port`, `num_honeypot_ports`, timeouts,
payload size, connection limits, `stable_ports`, `services`, `response_mode`,
`storage.writer`, `ai_config`, and `threat_intel` — lives on the runtime
struct `PortHoneypotConfig` and remains runtime-only.

`runtime_config_from_persisted` maps the eight fields onto the runtime struct:
`ports` becomes `PortManager` stable ports, `storage_path` resolves against
the config directory (or `<data_dir>/honeypot.db`), `bind_address` is parsed,
and `rotation_interval_secs` sets the min/max/current interval. When
`enabled = true`, the edge deception profile then sets loopback bind (if unset),
`responder` mode, hash-only retention, mock responders on the default high
ports, and disables AI (see [Edge deception defaults](#edge-deception-defaults)).

The default data directory is, in order: `[defaults.persistence].data_dir`,
`$XDG_DATA_HOME/synvoid`, a non-root `~/.local/share/synvoid`, then
`/var/lib/synvoid`. `XDG_DATA_DIRS` is deliberately not used (it is a
colon-separated search path, not a single directory).

### Bind address

`bind_address` is configurable. With `enabled = true` and **no** `bind_address`
in TOML, the edge deception profile binds **`127.0.0.1`** (loopback-only mock
services on the default high ports). Set `bind_address = "0.0.0.0"` explicitly
when you intend to attract scanners on all interfaces.

> **Note:** Honeypot ports are separate from production service ports. If a
> requested port is already in use, that listener fails to bind and is
> reported (metric + `last_error`); the other ports still start. The runtime
> never substitutes a different port.

---

## 3. Port Configuration

`ports` is exact: every entry is bound simultaneously and exact ports do not
rotate. Random mode is used only when `ports` is empty; then
`num_honeypot_ports` distinct ports are selected from `[min_port, max_port]`
and rotated.

### Port range and count

| Setting | Runtime default | Description |
|---------|------------------|-------------|
| `min_port` | `10000` | Start of the random-mode range |
| `max_port` | `60000` | End of the random-mode range |
| `num_honeypot_ports` | `3` | Simultaneous ports in random mode |

With exact `ports`, the list length is the simultaneous count; the range and
`num_honeypot_ports` are ignored. `PortManager` is the single port source, so
the admin controller and the mesh facade see the same active set and pause
state.

### Port rotation

| Setting | Default | Description |
|---------|---------|-------------|
| `rotation_interval_secs` | `1800` | Rotation interval in random mode |
| `min_rotation_interval_secs` | `600` | Runtime-only lower bound |
| `max_rotation_interval_secs` | `3600` | Runtime-only upper bound |

Rotation applies to random mode only. Exact `ports` are stable for the
lifetime of the runner.

### Stable ports

Persisted `ports` map to `PortManager` stable mode with the service label
`"auto"` before the edge profile runs; with `enabled = true`, the default high
ports are re-mapped to `mock_ssh`, `mock_http`, `mock_mysql`, and `mock_redis`
(see [Edge deception defaults](#edge-deception-defaults)). The protocol detector
still classifies traffic; in `responder` mode the per-port mock supplies bytes.
The runtime `stable_ports` field is the programmatic equivalent for embedders.

### Admission, rate limiting, and health

- Each listener shares the global semaphore and per-IP connection map, so N
  ports do not multiply `max_concurrent_connections` or
  `max_connections_per_ip`.
- `RateLimitedPortHoneypot` installs a `HoneypotRateLimiter` on the live
  listener; an over-limit source is dropped before a handler task is spawned.
- `/health` reports `honeypot.capabilities` with `config_requested`
  (`enabled`, `ports`, `protocols`, `bind_address`, `storage_path`,
  `rotation_interval_secs`, `site_scope`) and `realized` (`running`, `paused`,
  `pause_reason`, `active_ports`, `listener_count`), plus `last_error`.
- `POST /api/honeypot/control` is runtime-only. `disable` stops and drains the
  runner; `enable` constructs a new runner (a runner instance is one
  terminal lifecycle); `pause` closes listeners without stopping storage and
  `resume` re-binds; `duration_secs` auto-resumes. `PUT
  /api/honeypot/config` persists and applies the new config by restarting the
  runner.

### Default services (11)

The honeypot ships with 11 pre-configured service banners (`default_services()`, `crates/synvoid-honeypot/src/config.rs:498`). Ports in this table are the ports each service responds on, not the honeypot bind ports:

| Service | Protocol | Ports | Banner |
|---------|----------|-------|--------|
| HTTP | `http` | 80, 8080, 8888 | `Apache/2.4.41` response |
| HTTPS | `tls` | 443, 8443 | TLS ServerHello |
| SSH | `ssh` | 22, 2222 | `OpenSSH_8.9p1` banner |
| MySQL | `mysql` | 3306 | Protocol v10 greeting |
| Redis | `redis` | 6379 | `+OK` RESP |
| FTP | `ftp` | 21 | `vsFTPd 3.0.3` banner |
| PostgreSQL | `postgresql` | 5432, 5433 | SSLRequest packet |
| SMB | `smb` | 139, 445 | SMB marker |
| RDP | `rdp` | 3389 | TPKT header |
| VNC | `vnc` | 5900, 5901, 5902 | `RFB 003.008` |
| SMTP | `smtp` | 25, 465, 587 | `ESMTP Postfix` banner |

Custom services can be added via the `services` config array.

---

## 4. Connection Handling

The honeypot enforces strict resource limits to prevent abuse and protect the host system.

### Concurrency limits

| Setting | Default | Description |
|---------|---------|-------------|
| `max_concurrent_connections` | `256` | Global concurrent connection limit (semaphore) |
| `max_connections_per_ip` | `10` | Per-IP concurrent connection limit |

The global limit uses a Tokio semaphore. When the semaphore is exhausted, new connections are immediately rejected and counted via `honeypot_connections_rejected_global_limit`.

Per-IP tracking uses an RAII guard (`IpConnGuard`). The guard increments the per-IP count on connection and decrements it (removing the entry when zero) on drop. This ensures accurate tracking even if connections terminate unexpectedly.

### Timeouts

| Setting | Default | Description |
|---------|---------|-------------|
| `connection_timeout_ms` | `5000` (5 sec) | Timeout for the initial read after connection |
| `read_timeout_ms` | `10000` (10 sec) | Timeout for subsequent reads |

The initial read timeout determines how long to wait for the attacker to send their first data. If no data arrives within `connection_timeout_ms`, the connection is closed and counted via `honeypot_connections_timed_out_initial`.

Subsequent reads use `read_timeout_ms`. If no additional data arrives within this window, the connection is logged and closed.

### Payload capture

| Setting | Default | Description |
|---------|---------|-------------|
| `max_payload_size` | `8192` bytes | Maximum bytes captured per connection |

Payloads exceeding `max_payload_size` are truncated. The `payload_truncated` flag is set on the record, and a penalty is applied during threat-intel scoring.

---

## 5. Protocol Detection

The honeypot automatically detects the protocol of incoming connections by inspecting the initial payload. Detection is binary-safe (no UTF-8 dependency for binary protocols) and runs in two phases:

1. **Binary fixed-prefix checks** — Magic bytes, record headers, protocol markers
2. **Text protocol checks** — Method verbs, command prefixes, banner patterns

### Supported protocols (15+)

| Protocol | Confidence | Detection Method |
|----------|-----------|-----------------|
| TLS/SSL | **High** | Record header `0x16 0x03` with valid version |
| SSH | **High** | `SSH-` banner prefix |
| VNC | **High** | `RFB ` banner prefix |
| SMB | **High** | `\xffSMB` or `\xfeSMB` marker |
| PostgreSQL | **High** | SSLRequest packet (`0x00 0x00 0x00 0x08 0x04 0xd2`) |
| HTTP | **High** | Method verb (`GET`, `POST`, etc.) with request-line syntax |
| SMTP | **High** | `EHLO`/`HELO` command, `MAIL FROM:`, or `220` banner with ESMTP |
| FTP | **High** | `USER`/`PASS` command or `220` banner with FTP |
| POP3 | **High** | `+OK` response prefix |
| MySQL | **Medium** | Protocol v10 handshake (`0x0a` first byte) |
| Redis | **High/Medium** | RESP array prefix (`*N\r\n`) or inline commands (`PING`, `SET`, `GET`) |
| MongoDB | **Medium/Low** | `opmsg` header or JSON `ismaster` wire protocol |
| RDP | **Low** | TPKT header (`0x03 0x00`) |
| DNS | **Low** | Standard query header shape (12-byte, QR=0, QDCOUNT=1) |

### Confidence levels

| Level | Meaning | Impact on scoring |
|-------|---------|------------------|
| **High** | Strong magic/prefix (SSH banner, TLS header, HTTP method) | Full severity, no cap |
| **Medium** | Recognizable text command with common protocol token | Critical capped to High |
| **Low** | Weak shape-only binary checks | All Critical/High capped to Medium |

Confidence levels directly affect threat-intel scoring. A Low-confidence detection of an SSH brute-force will score lower than a High-confidence detection of the same activity.

### Banner lookup

After detection, the protocol identifier is mapped to a service banner via a static lookup table. The banner is sent to the attacker to continue the deception. The banner map includes protocol-appropriate response patterns for multi-step protocols (e.g., FTP `USER` → `331 Please specify the password`, FTP `PASS` → `530 Login authentication failed`).

---

## 6. Response Modes

The honeypot supports multiple response strategies, selected via the `response_mode` config.
Responder bytes are **opt-in**: the detector banner is the default body for every
connection, and only the explicit `responder` mode asks a responder for bytes.

### Mode: `responder`

Asks the per-port responder selected for the connection (by configured service,
or the protocol-aware `default` for `service = "auto"`) for the response body.

- A non-empty response body is written to the peer.
- `close_connection` closes after the response; otherwise reading continues, so
  responders that expect follow-up input keep working.
- An empty response, a responder error, or a timeout falls back to the detector
  banner and increments `honeypot_responder_empty_fallback_total` /
  `honeypot_responder_error_total`.
- An open AI circuit writes the configured `fallback_response` instead of calling
  the model.

### Modes: `banner` and `cycling` (library default)

Both send only the protocol detector banner. `cycling` keeps the banner rather
than rotating responder bytes because responder bodies do not yet have
byte-equivalence fixtures against the banner; flipping that default is a
separate, test-backed change. Any unknown `mode` value also keeps the banner.

When `[honeypot_port] enabled = true` in the SynVoid worker, the edge deception
profile sets **`mode = "responder"`** regardless of the bare runtime default
(see [Edge deception defaults](#edge-deception-defaults)).

### Mesh control (opt-in)

A mesh node can pause, resume, enable or disable another node's honeypot, but
only under all of these conditions:

- the receiver sets `[honeypot_port] mesh_control_enabled = true` (default
  `false`);
- the sender is a **registered** peer whose authenticated role includes
  `MeshNodeRole::GLOBAL`;
- the message carries a valid signature by that peer's **registered** key over
  the domain-separated, length-prefixed control payload;
- the timestamp is inside the replay window and the `request_id` has not been
  seen before.

The message's `source_role` and `signer_public_key` fields are advisory and
never authorize anything. The command applies in the worker that handles it
(per-worker semantics, not a node-wide coordinator) and is recorded with
`source = mesh:<node>` in the controller's last-command record, so
`GET /honeypot/status` shows who acted. Rejections are audited with a distinct
reason (`unknown_peer`, `unauthorized_role`, `source_mismatch`, `unsigned`,
`invalid_signature`, `timestamp_out_of_window`, `duplicate_request_id`,
`invalid_command`, `mesh_control_disabled`, `unavailable`).

A disabled or failed honeypot returns `Unavailable` rather than a false
success.

### Responder types

#### VulnerableApp (default `responder_type`)

Stateful multi-step interaction simulating realistic login flows, command execution, and data exfiltration. This is the most realistic deception mode and is designed to engage attackers in extended sessions.

- Simulates multi-step authentication flows
- Provides realistic command output
- Tracks session state across reads
- Feeds detailed interaction data to threat-intel scoring

#### TemplateResponder

Deterministic, zero-external-calls responses. Pre-built per service with no dynamic behavior. Useful for:

- Low-overhead deception
- Environments where AI/AI providers are not available
- Services that only need a banner exchange

Template responders are created for: `ssh`, `http`, `mysql`, `redis`, `postgresql`, `ftp`, `smtp`.

#### StaticResponder

Pattern-matching with banner + response patterns. Responds to specific attacker input patterns with pre-configured responses. Defined per-service in the `response_patterns` config.

#### AI Responder

Uses an external or local AI provider to generate dynamic, context-aware responses. See [Section 7: AI Responder](#7-ai-responder-experimental) for details.

### Response type classification

| Type | Description |
|------|-------------|
| `Static` | Pre-configured banner or pattern response |
| `Dynamic` | Stateful multi-step interaction |
| `AiGenerated` | AI provider-generated response |
| `VulnerableApp` | Realistic vulnerable application simulation |

---

## 7. AI Responder (Experimental)

The AI responder uses external or local AI providers to generate dynamic, context-aware responses that adapt to attacker input in real time.

> **Default mode: `Disabled`** — AI is off unless explicitly enabled. No external calls are made, no provider credentials are required.

### AI modes

| Mode | Description | External calls |
|------|-------------|---------------|
| `Disabled` | No AI responses; template/vulnerable-app only | None |
| `TemplateOnly` | Deterministic protocol banners, no external calls | None |
| `LocalModelOnly` | Local model (e.g., Ollama) with strict budgets | Local only |
| `ExternalProvider` | External API (OpenAI/Anthropic) — **experimental** | Yes |

### Configuration

```toml
[[honeypot_port.ai_config]]
mode = "disabled"           # Disabled, TemplateOnly, LocalModelOnly, ExternalProvider
provider = "ollama"         # "ollama", "openai", or "anthropic"
endpoint = "http://localhost:11434"
api_key = ""                # Required for ExternalProvider
model = "llama3"
timeout_secs = 30
```

### Budget limits

Hard budgets prevent unbounded cost, prompt injection amplification, and provider abuse:

| Budget | Default | Description |
|--------|---------|-------------|
| `max_prompt_bytes` | 4096 | Maximum bytes sent to provider |
| `max_response_bytes` | 2048 | Maximum bytes retained from provider |
| `max_generation_duration_secs` | 10 | Timeout per generation |
| `max_turns_per_connection` | 5 | Maximum AI turns per connection |
| `max_concurrent_requests` | 4 | Maximum concurrent AI requests globally |
| `max_provider_failures` | 3 | Consecutive failures before circuit breaker opens |

### Circuit breaker

The circuit breaker protects against provider outages:

- Opens after `max_provider_failures` (default 3) consecutive failures
- 60-second cooldown before retry
- When open, connections receive fallback responses instead of calling the provider
- Success resets the failure counter

### Concurrency limiter

A semaphore-based limiter enforces `max_concurrent_requests`. When at capacity, new AI requests are rejected and fall back to template responses.

### Turn counter

Each connection gets a per-connection turn counter. After `max_turns_per_connection` AI interactions, the connection falls back to static responses for the remainder.

### Error fallback

On any provider error (timeout, API failure, budget exceeded), the AI responder returns a **protocol-specific static fallback**. Error details are **never** leaked to the attacker or to logs in a way that could be useful to them.

### Security

- System prompts include `[SYSTEM — HONEYPOT SIMULATION]` header
- Explicit `[CONTAINMENT]` blocks instruct the model it is a simulation
- Prompt injection resistance: attempts to override the simulation are ignored
- "NO real" disclaimers prevent the model from providing actual credentials or access
- Provider errors never leak to attacker connections

### AI output is NOT an authoritative block signal

AI-generated responses feed the threat-intel scoring pipeline. They are **not** used as direct enforcement signals for blocking. The scoring system applies confidence weighting and thresholds before any action is taken.

---

## 8. Storage and Retention

Honeypot connection records are stored in a local SQLite database.

### Database configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `database_path` | `/var/lib/synvoid/honeypot.db` | SQLite database path |
| `max_records` | `1,000,000` | Maximum records (oldest deleted when exceeded) |
| `retention_days` | `90` | Days before records are pruned |
| `flush_interval_secs` | `60` | Pruning check interval |

### SQLite PRAGMAs

The database is configured for write-heavy workloads:

```sql
PRAGMA journal_mode = WAL;       -- Write-Ahead Logging for concurrent reads
PRAGMA synchronous = NORMAL;     -- Balanced durability/performance
PRAGMA cache_size = -64000;      -- 64 MB page cache
PRAGMA temp_store = MEMORY;      -- Temp tables in memory
PRAGMA mmap_size = 268435456;    -- 256 MB memory-mapped I/O
```

### Record lifecycle

1. **Pruning**: Runs hourly. Records older than `retention_days` are deleted.
2. **Max records enforcement**: Runs hourly. If total records exceed `max_records`, the oldest records are deleted until within limit.

### Schema

The `honeypot_connections` table stores:

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER | Auto-incrementing primary key |
| `timestamp` | INTEGER | Unix timestamp of connection |
| `remote_ip` | TEXT | Attacker IP address |
| `remote_port` | INTEGER | Attacker source port |
| `local_port` | INTEGER | Honeypot port hit |
| `protocol` | TEXT | Detected protocol identifier |
| `service` | TEXT | Detected service name |
| `confidence` | TEXT | Detection confidence level |
| `payload` | BLOB | Captured payload bytes |
| `payload_hex` | TEXT | Hex-encoded payload |
| `detected_pattern` | TEXT | Detection evidence field |
| `bytes_received` | INTEGER | Total bytes received |
| `bytes_sent` | INTEGER | Total bytes sent |
| `duration_ms` | INTEGER | Connection duration |
| `connection_info` | TEXT | `ip:port` string |
| `payload_truncated` | INTEGER | Whether payload was truncated |
| `payload_hash` | TEXT | SHA-256 hash of original payload |
| `payload_length` | INTEGER | Original payload length (before truncation) |

Indexes exist on `timestamp`, `remote_ip`, and `service`.

---

## 9. Storage Writer and Backpressure

The honeypot uses an async bounded channel between listener tasks and a background SQLite batch writer. This decouples connection handling from storage I/O.

### Writer configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `queue_capacity` | `4096` | Bounded channel capacity (records) |
| `batch_size` | `64` | Records per flush batch |
| `flush_interval_ms` | `1000` | Time-based flush interval |
| `write_timeout_ms` | `500` | Per-write timeout |

### Pipeline

```
Listener task → try_write_record() → [bounded channel] → writer_task → batch INSERT
```

1. **Listener tasks** call `try_write_record()` which is **non-blocking** (`try_send`).
2. A full queue drops the record; a closed writer also rejects it. Both are counted via `honeypot_storage_drops_total` with reason labels and the legacy `honeypot_storage_drops` counter.
3. The background `writer_task` drains the channel into a batch buffer.
4. When the batch reaches `batch_size` or `flush_interval_ms` elapses, the batch is flushed to SQLite in a single transaction.

### Backpressure behavior

- **Drop counting**: A full queue and a closed writer are both visible in
  `honeypot_storage_drops_total`, labeled respectively
  `{reason="queue_full"}` and `{reason="writer_closed"}`. The legacy
  unlabelled `honeypot_storage_drops` counter is still incremented for both.
  Monitor the labeled metric to distinguish backpressure from writes after
  writer closure.
- **Error counting**: SQLite write failures are counted via `honeypot_storage_write_errors`.

### Shutdown

On shutdown, active handlers receive a grace period of
`min(connection_timeout_ms + 1 second, 5 seconds)`. The counters
`honeypot_shutdown_handlers_drained` and
`honeypot_shutdown_handlers_abandoned` report handlers that completed during
the grace period and handlers left when it expired. The storage writer drains
records still queued when it shuts down and then closes SQLite; this is a
bounded drain, not a guarantee that every connection record is retained
indefinitely. A stop that exceeds 10 seconds aborts and joins the runner rather
than detaching it, then resumes the paused port manager. If the stop operation
itself is cancelled while in flight (an admin client disconnecting), cleanup
runs anyway: resuming the ports and clearing pause state are performed by a drop
guard, not only on the successful path.

Shutdown completion is stateful across clones (no lost wakeup; late callers
return immediately), and periodic prune/max-record maintenance is owned by the
runner lifecycle (single task, joined on shutdown). See
`architecture/performance_optimization_corrective_closeout.md` §3.

---

## 10. Payload Retention Modes

The honeypot supports four payload retention modes, controlling how much of the attacker's payload is stored.

### Modes

| Mode | Description | Storage cost |
|------|-------------|-------------|
| `None` | No payload stored; only metadata | Minimal |
| `HashOnly` | SHA-256 hash stored; payload discarded | Low |
| `Truncated` (default) | Payload truncated to 256 bytes; hex to 512 bytes; SHA-256 always computed | Medium |
| `Full` | Entire payload stored with hash | High |

### Configuration

```toml
[honeypot_port.storage.writer]
payload_retention_mode = "truncated"
max_stored_payload_bytes = 256      # Truncation limit for binary payload
max_stored_payload_hex_bytes = 512  # Truncation limit for hex payload
```

### Behavior details

- **`None`**: `payload` and `payload_hex` are cleared. `payload_hash` is set (SHA-256 of original). `payload_length` records original size.
- **`HashOnly`**: Same as `None` but the hash is the primary identifier. Useful for deduplication.
- **`Truncated`**: Payload is truncated to `max_stored_payload_bytes`. Hex is truncated to `max_stored_payload_hex_bytes`. Hash and original length are always computed.
- **`Full`**: No truncation. Hash and length are still computed.

### Important notes

- **Raw payload storage is NOT enabled by default.** The honeypot library default is `Truncated` (256 bytes max). With `[honeypot_port] enabled = true`, the edge deception profile sets **`HashOnly`** retention instead (hash + metadata only).
- `payload_length` always records the original size, regardless of retention mode. This is used for scoring (larger payloads may indicate more sophisticated attacks).
- SHA-256 hashes are always computed and stored, regardless of mode.

---

## 11. Threat Intelligence and Scoring

The honeypot extracts threat indicators from connection records and scores them using a bounded model.

### Signal classes

| Signal class | Base score | Description |
|-------------|-----------|-------------|
| `ProtocolProbe` | 0.1 | Simple connection with no attack payload |
| `ScannerFingerprint` | 0.3 | Connection matching known scanner patterns |
| `KnownAttackPattern` | 0.5 | Recognized attack pattern in payload |
| `CredentialAttempt` | 0.6 | Login attempt against a service |
| `ExploitPayload` | 0.7 | Exploit code or command injection detected |
| `MalwareCorrelation` | 0.7 | Payload matching known malware signatures |

### Attack pattern detection

The extractor uses regex-based detection for:

- SQL Injection (`SELECT ... FROM`)
- XSS (`<script>`, `javascript:`)
- Path Traversal (`../`, `..\`)
- Local File Inclusion (`/etc/passwd`, `/etc/shadow`)
- Remote Code Execution (`wget`, `curl`, `nc` with HTTP URLs)
- Shell Command Injection (`bash -i`, `sh -c`)
- PHP Exploitation (`<?php`, `phpinfo`)
- WordPress Attacks (`/wp-admin`, `/wp-login.php`)
- Admin Panel Probes (`/admin/login`, `/administrator`)
- Version Control Leaks (`/.git/`, `/.svn/HEAD`)
- AWS Credential Theft (`aws_access_key`, `secret_access_key`)
- Redis Attacks (`redis config set`)
- MongoDB Attacks (`mongo.*db`)

### Confidence levels

| Level | Multiplier | Description |
|-------|-----------|-------------|
| `High` | 1.0× | Strong protocol signature detected |
| `Medium` | 0.8× | Recognizable but not definitive |
| `Low` | 0.5× | Weak signal, shape-only |

### Severity capping by confidence

| Confidence | Severity cap |
|-----------|-------------|
| Low | Critical/High → Medium |
| Medium | Critical → High |
| High | No cap |

### Score computation

```
score = base_score × confidence_multiplier
      + repeat_bonus (capped at 0.3)
      + port_diversity_bonus (capped at 0.2)
      + attack_pattern_bonus (capped at 0.3)
      - truncation_penalty (0.2, if payload truncated)

score = clamp(score, 0.0, 1.0)
```

### Bonus breakdown

| Bonus | Factor | Max | Description |
|-------|--------|-----|-------------|
| Repeat | 0.1 per event | 0.3 | Diminishing returns per additional event |
| Port diversity | 0.05 per distinct port | 0.2 | More ports = higher score |
| Attack pattern | 0.1 per pattern | 0.3 | More distinct patterns = higher score |
| Truncation penalty | -0.2 | — | Applied when payload was truncated |

### Action classes

| Action class | Score threshold | Description |
|-------------|----------------|-------------|
| `Observe` | < 0.3 | Telemetry only, no action |
| `LocalRateLimitCandidate` | ≥ 0.3 | Consider rate limiting |
| `LocalBlockCandidate` | ≥ 0.6 | Consider local block |
| `MeshShareCandidate` | ≥ 0.75 | Consider sharing with mesh |
| `MeshBlockCandidate` | ≥ 0.9 | Consider mesh-wide block |

### Time decay

Scores decay exponentially with a 1-hour half-life:

```
decayed_score = score × 0.5^(elapsed_secs / 3600)
```

After 1 hour, a score is halved. After 2 hours, quartered. This prevents stale events from driving action indefinitely.

### Dedupe keys

Dedupe keys use the format `"{IndicatorType}:{value}"` (e.g., `SourceIp:10.0.0.1`, `AttackPattern:SQLi`). Published indicators are tracked to prevent duplicate mesh announcements.

### Important: Low-confidence events

**Low-confidence single events are telemetry by default, not block events.** The scoring model ensures that a single Low-confidence probe scores 0.05 — well below any action threshold. Multiple events, higher confidence, or diverse attack patterns are required to escalate to action classes.

---

## 12. Mesh Propagation

Mesh propagation shares threat indicators with other SynVoid nodes in the mesh network for coordinated defense.

### Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `mesh_enabled` | `false` | Enable mesh propagation |
| `min_confidence_for_mesh` | `Medium` | Minimum confidence to propagate |
| `min_events_for_mesh` | `3` | Minimum events before propagation |
| `mesh_ttl_secs` | `86400` (24 hours) | Time-to-live for mesh indicators |

### Requirements for mesh propagation

An indicator must satisfy ALL of the following to be published to the mesh:

1. **Action class**: Must be `MeshShareCandidate` or `MeshBlockCandidate` (score ≥ 0.75)
2. **Minimum confidence**: `Medium` or higher
3. **Minimum events**: At least 3 events from the same source
4. **Dedupe key**: Must have a valid dedupe key (`{IndicatorType}:{value}`)
5. **Not previously announced**: The dedupe key must not exist in the `honeypot_announced_indicators` table

### Publishing mechanism

The mesh publisher uses cursor-based polling from storage:

1. A background task reads records since the last published timestamp (`mesh_publish_cursor` metadata key).
2. For each record, indicators are extracted and scored.
3. Indicators meeting propagation requirements are published via `ThreatIntelligenceManager::announce_honeypot_indicator()`.
4. The cursor is advanced to the latest processed timestamp.
5. Published indicator keys are persisted to prevent duplicate announcements.

### Metadata minimization

Only the **payload hash** (SHA-256) is propagated to the mesh, never raw payload bytes. This prevents sensitive data leakage across nodes while still enabling correlation.

### Mesh TTL

Mesh indicators expire after `mesh_ttl_secs` (default 24 hours). This prevents indefinite propagation of stale indicators.

### Mesh control facade

`HoneypotMeshController` is constructed when a honeypot runner exists and
shares the **same** `PortManager` as the admin controller. A pause or resume
issued through the facade is visible in the admin status and closes/re-binds
the live listeners; the shared port model also survives an admin-driven
enable/disable restart. The admin endpoints remain available for local control.
When a worker has an active mesh transport and an available honeypot runtime,
it also wires a mesh command receiver. The receiver is off by default and
requires the explicit opt-in and authentication described under
[Mesh control](#mesh-control-opt-in). This is separate from threat-indicator
publication, which has its own gate.

---

## 13. Metrics Reference

All metrics use the `honeypot_` prefix and are emitted via the `metrics` crate.

### Connection metrics

| Metric | Type | Description |
|--------|------|-------------|
| `honeypot_connections_accepted` | counter | Connections accepted by the honeypot |
| `honeypot_connections_rejected_global_limit` | counter | Rejected by global semaphore (max concurrent) |
| `honeypot_connections_rejected_per_ip_limit` | counter | Rejected by per-IP limit |
| `honeypot_connections_timed_out_initial` | counter | Initial read timed out (no data received) |
| `honeypot_connections_timed_out_read` | counter | Subsequent read timed out |
| `honeypot_handler_errors` | counter | Handler read errors (I/O failures) |
| `honeypot_payload_truncated` | counter | Payload exceeded max_payload_size |
| `honeypot_shutdown_handlers_drained` | counter | Handlers completed during shutdown grace period |
| `honeypot_shutdown_handlers_abandoned` | counter | Handlers still active when shutdown grace expired |

### Storage metrics

| Metric | Type | Description |
|--------|------|-------------|
| `honeypot_storage_drops_total{reason="queue_full"}` | counter | Records dropped because the non-blocking storage queue was full |
| `honeypot_storage_drops_total{reason="writer_closed"}` | counter | Records rejected because the writer was closed |
| `honeypot_storage_drops` | counter | Legacy unlabelled drop counter, incremented for both reasons |
| `honeypot_storage_write_errors` | counter | SQLite write failures |

### AI metrics

| Metric | Type | Description |
|--------|------|-------------|
| `honeypot_ai_turns_exceeded` | counter | AI turn budget exhausted for connection |
| `honeypot_ai_responses_success` | counter | AI provider returned a successful response |
| `honeypot_ai_responses_fallback` | counter | AI provider error, fallback response sent |

### Responder metrics

| Metric | Type | Description |
|--------|------|-------------|
| `honeypot_responder_selected_total{kind}` | counter | Responder bytes selected for a connection (`kind` = `static`, `vulnerable_app`, `ai_generated`, `dynamic`, `ai_circuit_fallback`) |
| `honeypot_responder_empty_fallback_total` | counter | Empty/absent responder body; the detector banner was sent instead |
| `honeypot_responder_error_total{kind}` | counter | Responder failed or timed out (`kind` = `timeout`); the banner was sent instead |

These counters only move in `response_mode.mode = "responder"`; the banner
modes never consult a responder.

### Monitoring recommendations

- **`honeypot_storage_drops_total`**: Alert if non-zero; inspect the `reason` label to distinguish `queue_full` backpressure from `writer_closed` rejections.
- **`honeypot_connections_rejected_global_limit`**: Monitor for capacity planning. Sustained rejections indicate the need to increase `max_concurrent_connections`.
- **`honeypot_ai_responses_fallback`**: Alert if ratio exceeds 50% of total AI responses. Indicates provider instability.

---

## 14. Configuration Reference

Only the eight fields in section 2 are read from `main.toml`. The settings
below are runtime-only: they are constructed in code, are **not** TOML keys,
and placing them under `[honeypot_port]` has no effect.

| Runtime setting | Default | Notes |
|---|---|---|
| `min_port` / `max_port` | `10000` / `60000` | Random mode only |
| `num_honeypot_ports` | `3` | Random mode only |
| `min_rotation_interval_secs` / `max_rotation_interval_secs` | `600` / `3600` | Random mode only |
| `max_concurrent_connections` | `256` | Shared across all listeners |
| `max_connections_per_ip` | `10` | Shared across all listeners |
| `connection_timeout_ms` / `read_timeout_ms` | `5000` / `10000` | Per connection |
| `max_payload_size` | `8192` | Per connection |
| `stable_ports` | empty | Programmatic exact ports; the persisted `ports` list is mapped onto this |
| `storage.writer.*` | bounded defaults | Queue/batch/retention limits; see `PERSISTENCE.md` |
| `response_mode` | `mode = "cycling"`, `responder_type = "vulnerable"` | With `[honeypot_port] enabled = true`, edge profile forces `mode = "responder"` and mock responders on ports `10022`/`10080`/`13306`/`16379` |
| `ai_config` | disabled | Edge profile clears AI when honeypot is enabled; otherwise requires an embedding application transport |
| `storage.writer.payload_retention_mode` | `truncated` | Edge profile sets `hash_only` when honeypot is enabled |
| `threat_intel` | enabled, mesh off | Scoring and advisory publication |

`storage.database_path` is the one runtime path operators control, via the
persisted `storage_path` field (see section 2).

## 15. Security Considerations

### Port isolation

- Honeypot ports are **completely separate** from production services.
- A requested port that is already in use fails to bind and is reported; the
  runtime never substitutes a different port.
- `/health` reports realized capability (running, paused, active ports,
  listener count, storage path, last error) so a configured-but-failed
  honeypot is visible.

### AI containment

- AI responses never contain real credentials, access tokens, or production data.
- System prompts enforce `[SYSTEM — HONEYPOT SIMULATION]` with explicit containment blocks.
- Prompt injection attacks are resisted: override attempts are ignored.
- "NO real" disclaimers prevent the model from providing actual system access.
- Provider errors never leak details to attacker connections.

### Payload protection

- Payload retention defaults to `Truncated` (256 bytes max). Raw payloads are **not** stored by default.
- SHA-256 hashes are used for deduplication, not raw bytes.
- Mesh propagation only sends payload hashes, never raw bytes.

### Mesh propagation safeguards

- Mesh propagation is **disabled by default** (`mesh_enabled = false`).
- Minimum confidence (`Medium`) and minimum events (3) are required before propagation.
- Dedupe keys prevent duplicate announcements.
- TTL (24 hours) prevents indefinite propagation of stale indicators.

### Resource limits

- Global semaphore prevents connection exhaustion.
- Per-IP limits prevent single-source abuse.
- Storage queue backpressure drops records under load rather than blocking connection handling.
- AI budgets prevent unbounded cost from provider interactions.
- Circuit breaker prevents cascading failures during provider outages.

### Defense in depth

The honeypot is one layer in a defense-in-depth strategy:

1. **WAF** blocks known attack patterns at the HTTP layer
2. **Honeypot** catches traffic that bypasses or never reaches the WAF
3. **Threat-intel scoring** correlates activity across layers
4. **Mesh propagation** coordinates defense across nodes

The honeypot does not replace the WAF or any other security layer. It provides additional visibility into attacker behavior that would otherwise go undetected.
