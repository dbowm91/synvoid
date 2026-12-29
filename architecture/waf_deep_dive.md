# WAF Security Pipeline

SynVoid features a multi-layered Web Application Firewall (WAF) pipeline that inspects every request and connection to protect against a wide range of threats. The pipeline is coordinated by the `WafCore` engine.

## Protection Layers

The WAF pipeline operates in several distinct phases, from the connection level to the application layer.

### 1. Connection Layer (Flood Protection)

The `FloodProtector` (`crates/synvoid-waf/src/flood/mod.rs:127`) provides comprehensive flood protection with multiple backends:

#### SYN Flood Protection
- **Half-open connection tracking:** Tracks incomplete TCP connections via `SynFloodProtector`
- **Per-IP rate limiting:** Default 50 SYNs/sec per IP, 10,000 SYNs/sec global
- **eBPF backend (Linux only):** Default profile tries kernel-level XDP SYN filtering when `flood-ebpf` is enabled (default); falls back to userspace on attach/load failure
- **Userspace backend:** Default fallback using atomic counters

#### Per-IP Connection Limiting
The `ConnectionLimiter` (`crates/synvoid-waf/src/traffic_shaper/limiter.rs`, canonical since Phase 19) enforces connection limits:
- **Global connection limit:** Default 1,000 concurrent connections
- **Per-IP limits:** Default 10 connections per IP
- **Burst tokens:** IP burst allowance (default 5) enables short-term bursts
- **Site-level tracking:** Per-site connection counting via direct `try_acquire_with_limits()` calls on a global `ConnectionLimiter` with `site_id` parameter (applies limits by site_id internally)
- **Queue system:** When limits are hit, connections can queue (default 100 queue size, 60000ms timeout)

**Actual Default Values (verified in code):**
| Setting | Code Default | Config Field |
|---------|--------------|-------------|
| Global connections | 1,000 | `traffic.connection_limits.max_connections` |
| Per-IP connections | 10 | `traffic.connection_limits.max_connections_per_ip` |
| IP burst tokens | 5 | `traffic.connection_limits.connection_burst` |
| Queue size | 100 | `traffic.connection_limits.connection_queue_size` |
| Queue timeout | 60000ms | `traffic.connection_limits.connection_queue_timeout_ms` |

**Queue Timeout Metrics:** When a connection times out in the queue (waits longer than `connection_queue_timeout_ms`), the metric `synvoid.waf.queue_timeout_total` is incremented. This helps identify when the queue is too small or timeout is too short for the traffic pattern.

#### TokenBucket Rate Limiting
The `TokenBucket` (`crates/synvoid-waf/src/traffic_shaper/bucket.rs`) provides precise rate-based limiting:
- **Capacity-based refilling:** Tokens refill at configurable rate (bytes/sec)
- **GlobalTrafficShaper:** Enforces ingress/egress bandwidth limits with burst allowance
- **SiteTrafficShaper:** Per-site bandwidth limits that can override global settings
- **AsyncTokenBucket:** Async-compatible version for request processing

#### Volumetric Mitigation
- **UDP Flood Protection:** `UdpFloodProtector` with per-IP (1000/sec) and global (100,000/sec) limits
- **Blackhole mode:** When attack detected, enters blackhole for configurable duration (default 60s)
- **ASN & GeoIP Blocking:** ASN lookup via GeoIP (used in `src/waf/asn_tracker.rs`); GeoIP is used for country-based blocking and ASN lookups

### 2. Protocol Layer (Request Sanitization)
- **HTTP Validation:** Ensures requests adhere to protocol standards (method validation, header size limits, URI length).
- **Header Sanitization:** Removes or modifies sensitive headers (e.g., `Server`, `X-Powered-By`) to prevent information leakage.
- **Request Smuggling Detection:** Inspects for inconsistent `Content-Length` and `Transfer-Encoding` headers.

### 3. Request Layer (Attack Detection)
The `AttackDetector` is responsible for deep packet inspection. It normalizes inputs (decoding URL-encoding, HTML entities, etc.) before running a battery of detectors:

- **SQL Injection (SQLi):** Uses pattern matching and `libinjection` for high-accuracy detection.
- **Cross-Site Scripting (XSS):** Identifies malicious scripts in paths, queries, headers, and bodies.
- **Path Traversal:** Blocks attempts to access files outside the intended directory.
- **SSRF & RFI:** Prevents Server-Side Request Forgery and Remote File Inclusion by validating URLs.
- **Pattern Detection:** Uses Aho-Corasick multi-pattern matching via `PatternDetector` trait (`crates/synvoid-waf/src/attack_detection/detector_common.rs:204`) for efficient bulk pattern matching. `BasePatternDetector` provides the default implementation; individual detectors (e.g. `SqliDetector`, `XssDetector`, `SstiDetector`, `LdapInjectionDetector`, `XPathInjectionDetector`, `OpenRedirectDetector`, `XxeDetector`, `CmdInjectionDetector`, `PathTraversalDetector`, `RfiDetector`, `SsrfDetector`) wrap it. `LibInjectionDetector` is a separate module re-exported from `crates/synvoid-waf/src/attack_detection/libinjection.rs`.

### 4. Bot Detection Layer

Bot detection uses multiple techniques to distinguish real browsers from automated tools:

#### CSS Challenge (Honeypot)
The `CssManager` (`crates/synvoid-challenge/src/css.rs`) generates CSS-based challenges:
- **Valid CSS rules:** Use `@media (min-aspect-ratio: X/Y) and (max-aspect-ratio: X/Y)` with realistic aspect ratio ranges. Real browsers will match at least one rule and request the associated asset.
- **Invalid CSS rules:** Use impossible aspect ratios (negative or zero denominators). Only bots that don't parse CSS correctly will request these assets.
- **Flow:** Challenge page → Browser matches valid rule → Requests `/rnd-<name>.png` → Session verified → Cookie set
- **Bots that follow invalid links** are blocked immediately

**CSS Rule Syntax:**
```css
/* Valid rule - realistic aspect ratio (browsers will match) */
@media (min-aspect-ratio: 16/9) and (max-aspect-ratio: 16/10) { .waf-honeypot { background: url('/rnd-abc123.png'); } }

/* Invalid rule - impossible ratio with negative denominator (bots may follow) */
@media (min-aspect-ratio: 1/0) and (max-aspect-ratio: 0/0) { .waf-honeypot { background: url('/rnd-xyz789.png'); } }
```

**Honeypot HTML Attributes:**
The `HoneypotTracker` (`crates/synvoid-challenge/src/honeypot.rs`) generates trap URLs with these HTML attributes:
- `display: none` - Hidden from normal view
- `visibility: hidden` - Not rendered
- `opacity: 0` - Fully transparent
- `position: absolute; left: -9999px; width: 0; height: 0` - Off-screen placement
- `tabindex="-1"` - Not focusable via keyboard
- `aria-hidden="true"` - Excluded from accessibility tree

These attributes make links invisible to humans but still crawlable by bots that parse HTML without rendering.

#### HTTP Honeypot Traps
The `HoneypotTracker` (`crates/synvoid-challenge/src/honeypot.rs`) generates trap URLs:
- **Trap paths:** Random URLs under `/_waf_hp_<random>` that are hidden from real users
- **Hidden links:** HTML links with `display:none;visibility:hidden;opacity:0;position:absolute;left:-9999px;width:0;height:0` — invisible to humans but crawlable by bots
- **Per-IP tracking:** Each IP gets unique trap paths that expire after TTL
- **Hit detection:** Bots visiting trap URLs are immediately flagged

#### JS Challenge (WASM-based Proof of Work)
Browser verification via WASM-compiled JavaScript (`crates/synvoid-challenge/src/pow.rs`). Client must execute JavaScript to solve a SHA-256 proof-of-work puzzle, proving browser identity.

#### Proof of Work (PoW)
Computational puzzle requiring client to solve a computational challenge (`crates/synvoid-wasm-pow/`), effective against high-volume automated tools.

#### Behavioral features (attack detection, not bot-stage)
`BehavioralEngine` (`crates/synvoid-waf/src/attack_detection/behavioral.rs`) contributes URL-entropy and per-IP timing-variance signals to **attack-detection anomaly scoring** inside `AttackDetector::check_request_sync`. This is not a separate bot-pipeline stage and is **not** gated on the mesh feature. Optional mesh threat-intel (`BehavioralIntelligenceManager`) is a distinct, collaborative layer documented under threat-intel enforcement — not a prerequisite for standalone behavioral scoring.

### 5. Streaming WAF (Chunked Processing)

The `StreamingWafCore` (`crates/synvoid-waf/src/attack_detection/streaming.rs`) provides true streaming attack detection for large or chunked request bodies, enabling O(1) memory usage regardless of body size.

**Chunked Processing:**
- Processes data in configurable chunks (default 4096 bytes)
- Maintains a **trailing window** (512 bytes) to detect attacks spanning chunk boundaries
- Uses fragmented scanning via `check_body_fragments()` to avoid memory allocation and copying
- Bounded memory: configurable `max_buffered_bytes` (default 2MB) prevents memory exhaustion attacks

**Multipart Handling:**
- Parses `multipart/form-data` bodies via state machine: `LookingForBoundary` → `ReadingHeaders` → `ReadingField/SkippingFile`
- Distinguishes file uploads from form fields by inspecting `Content-Disposition` headers for `filename=`
- File content scanning is skipped (`SkippingFile` state) to avoid false positives on binary uploads
- Form fields are scanned for attack patterns using the same detection engine

**Trailing Window Mechanism:**
- Preserves last 512 bytes of each chunk to catch boundary-crossing attack patterns
- Enables detection of payloads like `1' OR '1'='1'` split across multiple chunks
- For multipart data, each field maintains its own `field_trailing_window` for intra-field boundary detection

**State Machine Transitions:**
```
None → LookingForBoundary → ReadingHeaders → ReadingField → (scan) → LookingForBoundary
                              ↓
                        SkippingFile → (scan) → LookingForBoundary
```

---

---

## Decisions & Actions

The WAF can take several actions based on its findings:

- **Pass:** The request is allowed through to the upstream.
- **Block:** Returns a configurable error page (e.g., 403 Forbidden).
- **Challenge:** Intercepts the request and serves a challenge. `ChallengeType` is
  `None` / `PowChallenge` / `MeshPowChallenge` / `CssChallenge`; there is no CAPTCHA
  challenge type in `synvoid-challenge`.
- **ChallengeWithCookie:** Like Challenge but includes a session cookie for bot verification via CSS challenge.
- **Stall:** Artificially delays the response to slow down the attacker.
- **Tarpit:** Traps the client in a tarpit session that serves a slowly generated
  Markov-chain page stream.
- **Drop:** Immediately closes the connection.

---

## Performance & Scalability

### Zero-Copy Inspection

The WAF uses `BufferPool` and `PooledBuf` from `crates/synvoid-utils/src/buffer/pool.rs` to minimize data copying during inspection.

**BufferPool Architecture:**
- **Tiered Design:** Four buffer tiers (Small: 4KB, Medium: 64KB, Large: 256KB, Jumbo: 512KB) with per-tier capacity limits
- **Sharded Pools:** 8 shards with per-shard arenas to reduce contention under concurrent load
- **Thread-Local Cache:** Each thread caches up to 16 buffers per tier for fast allocation without locking
- **Global Pool:** Fallback shared pool for cross-thread buffer allocation

**PooledBuf Lifecycle:**
- `BufferPool::acquire(size)` allocates from thread-local cache first, then shard arena
- On `Drop`, buffers return to thread-local cache (up to TLS_CACHE_SIZE) or shard arena (up to tier cap)
- Metrics track acquire/reuse rates per tier for monitoring

**Zero-Copy Benefits:**
- WAF inspection operates directly on pooled buffers without copying
- Streaming WAF uses `check_body_fragments()` to scan data in-place
- Multipart parsing maintains state without buffer duplication

### Staged Inline Pipeline (no intra-request parallelism)

`WafCore::check_request_full()` (`src/waf/mod.rs:415`) is the single request-path
entry point. It is `async`, but the stages are **not** fanned out concurrently:
the Phase 50 perf campaign replaced per-request `JoinSet` fanout with inline
evaluation on borrowed inputs, so no stage spawns tasks or runs in parallel.

**Pipeline Stages** (`src/waf/mod.rs`, folded by
`synvoid_core::enforcement::reduce`, not by call order):
1. **Rate limit** — root manager produces a `RateLimit`/`RateLimited` candidate
2. **Endpoint policy** — endpoint blocker + sensitive-endpoint managers
3. **Honeypot** — `Honeypot`/`HoneypotHit` candidate
4. **Bot policy** — bot detector candidate
5. **Flood protection** — `FloodProtector` check returning a `FloodDecision`-backed candidate
6. **Attack detection** — `AttackDetector::check_request_sync()`, run inline on
   borrowed inputs, and **skipped** when an interim terminal candidate
   (`Drop`/`Block`) was already folded; this is a resource-protection
   short-circuit, not an early return
7. **Deterministic reduction** + directive rendering at dispatch

**Execution Model:**
- Stages always run in this order; there is no parallelism between them
- No stage short-circuits by returning early: every cheap stage folds into a
  candidate and the reducer decides the final class
- Detectors read borrowed inputs; no `Arc` snapshot or per-request task is created
- Violation tracking and threat-level recording integrate with mesh for distributed intelligence

**Integration:**
- `check_request_full()` coordinates all stages
- Threat level and violation tracker update based on attack detection results
- Mesh mode enables shared blocked IPs and threat signatures across nodes

### eBPF Integration (Linux Only)

eBPF-based flood protection is wired at listener startup via `src/waf/flood/compose.rs` on Linux when `flood-ebpf` is enabled (default); see `src/waf/flood/mod.rs` for the module gate.

**Availability:**
- Conditionally compiled with `#[cfg(all(target_os = "linux", feature = "flood-ebpf"))]`
- `flood-ebpf` is on by default; disable at build time to compile userspace-only flood protection
- Provides kernel-level traffic filtering via `src/waf/flood/ebpf_flood.rs`

**Benefits:**
- Kernel-space packet filtering reduces context switches
- Earlier drop decision before packet reaches userspace
- Higher throughput for volumetric attack mitigation

### Additional Performance Features

- **Regex & libinjection:** High-performance pattern matching engines for rule evaluation
- **Streaming WAF:** True streaming attack detection via `StreamingWafCore` for chunked processing and multipart parsing (`crates/synvoid-waf/src/attack_detection/streaming.rs`)
- **Distributed Intelligence:** In a Mesh deployment, WAF nodes share blocked IP addresses and threat signatures in real-time, providing collective defense.
