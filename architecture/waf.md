# WAF Module Architecture

> Ownership (Phase 19): `synvoid-waf` (`crates/synvoid-waf/`) owns reusable
> request-policy evaluation and detector state. `src/waf/` is root
> application composition over that engine (`WafCore`, also aliased `AppWaf`).
> Full per-file ownership matrix:
> `architecture/waf_ownership_convergence.md`.

## 1. Purpose and Responsibility

The Web Application Firewall (WAF) module (`src/waf/`) provides comprehensive request filtering, attack detection, and threat mitigation for the SynVoid proxy. It serves as the primary security layer that inspects incoming HTTP requests and determines whether to allow, block, or challenge traffic based on multiple detection mechanisms.

**Core Responsibilities:**
- Request filtering and threat detection across all HTTP inputs
- Bot detection and AI crawler blocking
- Rate limiting and traffic shaping
- Threat intelligence correlation and enforcement
- Honeypot-based attack capture
- Endpoint protection and sensitive path blocking
- Violation tracking and threat level management

## 2. Key Submodules and Their Responsibilities

### 2.1 `mod.rs` - WafCore / AppWaf (root application composition)

The composition root that wires runtime services around the canonical
`synvoid-waf` engine and runs the staged enforcement pipeline
(`check_request_full` + canonical reducer, see
`architecture/enforcement_decision_contract.md`).

**WafCore** - Composition entry point for request processing:
- Runs the staged policy pipeline (rate limit, endpoint, honeypot, bot,
  flood, conditional attack inspection) with deterministic reduction
- Wires canonical-crate detectors (`synvoid_waf::{bot,endpoints,
  attack_detection,flood,traffic_shaper,probe_tracker,violation_tracker}`)
  with runtime services (challenge/auth managers, threat-level, feeds,
  GeoIP, tarpit, traffic shaper, ASN tracker)
- Handles decision escalation based on threat levels
- Manages honeypot interactions and tarpit responses
- Block-store admission is checked at the worker composition root before
  this pipeline runs; the WAF pipeline mutates no block state

**Key Components:**
```rust
pub struct WafCore {
    pub rate_limiter: RateLimiterManager,
    pub bot_detector: BotDetector,                       // synvoid_waf::bot
    pub endpoint_blocker: EndpointBlockerManager,        // synvoid_waf::endpoints
    pub sensitive_endpoint_manager: SensitiveEndpointManager, // synvoid_waf::endpoints
    pub error_page_manager: ErrorPageManager,            // root composition (theme)
    pub challenge_manager: ChallengeManager,             // synvoid-challenge
    pub auth_manager: Arc<AuthManager>,                  // synvoid-auth
    pub attack_detector: ArcSwapOption<AttackDetector>,  // synvoid_waf::attack_detection
    pub attack_detection_config: ArcSwapOption<AttackDetectionConfig>,
    pub config: WafConfig,                               // synvoid_waf::primitives
    pub whitelist: Arc<HashSet<IpAddr>>,
    _tarpit_generator: Arc<crate::tarpit::MarkovChain>,
    tarpit_defaults: crate::config::TarpitDefaults,
    pub threat_level: Option<Arc<ThreatLevelManager>>,   // root composition (sqlite)
    pub violation_tracker: Option<Arc<ViolationTracker>>, // synvoid_waf
    pub ip_feed: Option<Arc<IpFeedManager>>,             // root feed integration
    pub probe_tracker: Option<Arc<ProbeTracker>>,        // synvoid_waf
    pub suspicious_word_tracker: Option<Arc<SuspiciousWordTracker>>,
    pub upstream_error_tracker: Option<Arc<UpstreamErrorTracker>>,
    pub traffic_shaper: Option<Arc<GlobalTrafficShaper>>, // root composition
    pub connection_limiter: Option<Arc<ConnectionLimiter>>, // synvoid_waf
    pub asn_tracker: Option<Arc<AsnTracker>>,            // root composition (GeoIP)
    pub test_mode: TestModeConfig,                       // synvoid_waf::primitives
    pub honeypot_ban_duration_secs: u64,
    pub request_services: ArcSwapOption<RequestServices>,
    pub flood_protector: Option<Arc<FloodProtector>>,    // synvoid_waf::flood
    pub trust_token_key: [u8; 32],
}

/// Root composition alias. Request-path code must consume narrow traits
/// (`WafProcessor`, `WafAccess`), never this concrete type.
pub type AppWaf = WafCore;
```

**Main Entry Point - `check_request_full()`:**
The primary method for processing requests through the WAF pipeline
(worker admission runs before this; no block-store stage inside WAF):
1. Check rate limits
2. Check endpoint blocking rules
3. Check honeypot paths
4. Check bot protection
5. Check flood protection
6. Run attack detection (inline, borrowed inputs)

> **Path attribution for §2.** Sections marked *(crate)* live in
> `crates/synvoid-waf/src/` and own the detector logic. Sections marked *(root)*
> live in `src/waf/` and own composition, wiring, and process-level state only.
> `src/waf/attack_detection/mod.rs` and `src/waf/ratelimit/` are compatibility
> facades that re-export the crate; they hold no detector implementation.

### 2.2 `attack_detection/` - Attack Detection Engine *(crate:* `crates/synvoid-waf/src/attack_detection/`*)*

Comprehensive attack detection with 13 policy detectors (+ `HeaderValidator` and behavioral engine).

**Key Files:**
- `mod.rs` (~1400 lines) - `AttackDetector` orchestrates all sub-detectors
- `config.rs` - `AttackDetectionConfig` with 13 detector configurations
- `normalizer.rs` - Input normalization with multi-pass decoding
- `streaming.rs` - `StreamingWafCore` for chunk-based body inspection
- Sub-detectors for each attack type

**Supported Attack Types:**
| Detector | File | Description |
|----------|------|-------------|
| SQL Injection | `sqli.rs` | SQLi detection via libinjection + patterns |
| XSS | `xss.rs` | Cross-site scripting detection |
| Path Traversal | `path_traversal.rs` | Directory traversal attacks |
| RFI | `rfi.rs` | Remote file inclusion |
| SSRF | `ssrf.rs` | Server-side request forgery (blocks private IPs) |
| SSTI | `ssti.rs` | Server-side template injection |
| Command Injection | `cmd_injection.rs` | OS command injection |
| XXE | `xxe.rs` | XML external entity attacks |
| JWT | `jwt.rs` | JWT validation and tampering |
| Request Smuggling | `request_smuggling.rs` | HTTP desync attacks |
| LDAP Injection | `ldap_injection.rs` | LDAP injection |
| XPath Injection | `xpath_injection.rs` | XPath injection |
| Open Redirect | `open_redirect.rs` | Open redirect exploitation |

**Architecture:**
- **Fast-path pre-screening**: a 59-pattern `regex::RegexSet` for quick rejection
- **Per-detector literal prefilter**: 11 of the 13 policy detectors implement the
  `PatternDetector` trait (`crates/synvoid-waf/src/attack_detection/detector_common.rs`),
  each holding its literals as a compiled `AhoCorasick` exposed via
  `patterns()`. This is a *separate* mechanism from the fast-path `RegexSet`:
  the `RegexSet` is one shared coarse gate over normalized inputs, while the
  Aho-Corasick automata are per-detector. The 13th and 12th detectors — JWT and
  request smuggling — do not use the `PatternDetector` trait. SQLi and XSS pair
  their prefilter with libinjection's lexical analysis (`libinjection.rs`).
- **Input normalization**: Multi-pass URL decoding, HTML entity decoding, Unicode normalization
- **Inline detection** (Phase 50): synchronous detectors evaluate inline on
  borrowed inputs via `check_request_sync` — no per-request `JoinSet` fanout,
  no `Arc` snapshots. The unified worker already runs requests concurrently,
  so intra-request task fanout was pure scheduler overhead.
- **Anomaly scoring**: Optional cumulative scoring across detectors
- **Streaming support**: `StreamingWafCore` for chunk-based body inspection

**Behavioral Analysis:**
- Standalone `BehavioralEngine` extracts request features
- When `mesh` feature enabled: `BehavioralIntelligenceManager` for collaborative threat intel
- Features: URL entropy, timing variance, header analysis, body/header ratio

### 2.3 `bot.rs` - Bot Detection *(crate:* `crates/synvoid-waf/src/bot.rs`*, 510 lines)*

Detects and manages bot traffic with multiple fingerprinting methods.

**BotDetector Structure:**
```rust
pub struct BotDetector {
    known_bots_allow: Arc<HashSet<String>>,      // Whitelisted bots
    ai_crawlers_block: Arc<HashSet<String>>,    // AI crawlers to block
    scraper_patterns: Arc<HashSet<String>>,     // Scraper patterns
    known_bot_ja3_hashes: Arc<HashSet<String>>, // TLS fingerprinting
    known_bot_ja4_hashes: Arc<HashSet<String>>, // TLS fingerprinting
    block_ai_crawlers: bool,
    block_scrapers: bool,
}
```

**Detection order (when hashes are present):** JA3/JA4 fingerprint block sets are
checked first inside `check_with_context`, then UA list classification. At
runtime, composition passes **empty** JA3/JA4 hash sets (no config loader), so
production bot decisions are driven by UA lists and `isbot` unless a custom build
injects hashes.

**Typical UA path:**
1. Known bot allowlist (+ optional crawler rDNS verification → challenge/block/allow)
2. AI crawler substrings → `Blocked` when enabled
3. Scraper `scraper_patterns` → `Tarpit` when `block_scrapers` is true (default at assembly)
4. `isbot` dataset → `Blocked` when `enable_isbot_detection` is true

**Detection Results:**
```rust
pub enum BotDetectionResult {
    Allowed { reason: String },
    Blocked { reason: String, bot_type: String },
    Tarpit { reason: String, bot_type: String },
}
```

### 2.4 `ratelimit.rs` - Rate Limiting *(root:* `src/waf/ratelimit.rs`*, window primitives from `crates/synvoid-rate-limit/`)*

Hierarchical rate limiting with site isolation.

**Components:**
- `RateLimiterManager` - Main entry point with site-sharded state
- `GlobalRateLimiter` - Global request rate limiting
- `SlottedIpRateLimiter` - Per-IP rate limiting with shared memory support
- `RingBuffer` - Efficient time-window tracking

**Key Features:**
- Site isolation: Same IP can have different limits per site
- Sharded state: Reduces lock contention with `DashMap`
- Blackhole mechanism: Gradual IP unblocking after sustained good behavior
- Shared memory: Optional mmap-based shared state for multi-process deployment

**RateLimitResult:**
```rust
pub enum RateLimitResult {
    Allowed,
    Limited { limit_type: String, retry_after_millis: u64 },
    Blackholed,
}
```

### 2.5 `traffic_shaper/` - Traffic Shaping and Connection Limiting

**GlobalTrafficShaper** (`crates/synvoid-waf/src/traffic_shaper/`, canonical since Phase 19; `ConnectionLimiter` in `limiter.rs`):
- Token bucket-based bandwidth limiting
- Ingress/egress rate limiting with burst allowance
- Monthly cap enforcement
- Threat level multiplier adjustment

```rust
pub struct GlobalTrafficShaper {
    config: GlobalTrafficShapingConfig,
    bandwidth_config: BandwidthConfig,
    ingress_bucket: Arc<AsyncTokenBucket>,
    egress_bucket: Arc<AsyncTokenBucket>,
}
```

**ConnectionLimiter** (`limiter.rs`):
- Global connection limits
- Per-IP connection limits
- Per-site connection limits
- Burst token system
- Connection queue with timeout

**Per-Site Limiting:** Per-site connection counting via direct `try_acquire_with_limits()` calls on a global `ConnectionLimiter` with `site_id` parameter (applies limits by site_id internally).

**Error Types:**
```rust
pub enum ConnectionLimitError {
    GlobalLimitExceeded,
    PerIpLimitExceeded,
    BurstExceeded,
    SiteLimitExceeded,
    QueueFull,
    QueueTimeout,
    QueueClosed,
}
```

### 2.6 `threat_level/` - Threat Level Management *(root:* `src/waf/threat_level/`*)*

Manages threat escalation based on violation tracking:
- Tracks attack frequency and severity
- Implements escalation policies
- Provides throttling multipliers for traffic shaping
- Persists violation history for pattern analysis

### 2.7 `violation_tracker.rs` - Violation Tracking *(root:* `src/waf/violation_tracker.rs`*; canonical type re-exported from the crate)*

Records and tracks security violations:
- Stores per-IP violation history
- Implements persistence with configurable intervals
- Triggers automatic blocking after threshold violations
- Supports normal and attack-mode persistence intervals

### 2.8 `ip_feed.rs` - IP Feed Management *(root:* `src/waf/ip_feed.rs`*)*

Manages external IP block feeds:
- Background feed fetching
- Automatic feed refresh
- Integration with block store for immediate enforcement

### 2.9 `asn_tracker.rs` - ASN-based Tracking *(root:* `src/waf/asn_tracker.rs`*)*

Tracks and blocks traffic by Autonomous System Number:
- ASN-based rate limiting
- Scraping detection per ASN
- Integration with GeoIP for ASN resolution

### 2.10 `probe_tracker.rs` - Honeypot Probe Tracking *(root:* `src/waf/probe_tracker.rs`*, tracking logic in `crates/synvoid-waf/src/probe_tracker.rs`)*

Tracks access to honeypot endpoints:
- Records endpoint access patterns
- Automatic IP blocking for honeypot hits
- Configurable thresholds and ban durations

### 2.11 `endpoints.rs` - Endpoint Protection *(root:* `src/waf/endpoints.rs`*; re-exports the managers from `crates/synvoid-waf/src/endpoints/` and adds the root-owned `ErrorPageManager`)*

Manages endpoint blocking and sensitive path protection:
- `EndpointBlockerManager` - Blocks paths by regex or exact match
- `SensitiveEndpointManager` - Honeypot endpoint detection
- `ErrorPageManager` - Custom error page serving

### 2.12 `flood/` - Flood Protection *(crate:* `crates/synvoid-waf/src/flood/`*; root `src/waf/flood/ebpf_flood.rs` is the Linux eBPF backend)*

TCP flood protection (default builds include `flood-ebpf` on Linux; userspace fallback when XDP unavailable):
- eBPF-based SYN flood detection
- Mitigation providers for different attack scenarios
- Connection tracking and rate limiting

### 2.13 `threat_intel/` - Threat Intelligence (Mesh-only) *(root:* `src/waf/threat_intel/`*)*

`#![cfg(feature = "mesh")]`. Wires an HTTP-polled threat feed into the
composition-owned `ThreatIntelligenceManager` (via
`src/waf/threat_intel/feed_client.rs`):
- `ThreatFeedClient` — polls a configured feed URL with
  `crate::http_client::EggfetchUpstreamClient` on an interval, then pushes
  indicators into the manager; it is a fetcher, **not** a DHT subscriber
- `ThreatFeedIndicator` — one fetched indicator (`threat_type`,
  `indicator_value`, `severity`, `reason`, `ttl_seconds`, `source_node_id`,
  `site_scope`, rate-limit and suspicious-pattern fields)
- `ThreatFeedConfig` / `ThreatFeedPayload` — feed configuration and wire payload
- Collaborative threat sharing across mesh nodes happens through the manager and
  the mesh plumbing, not through this module's transport

### 2.14 `rule_feed.rs` - Rule Feed Management *(root:* `src/waf/rule_feed.rs`*)*

Fetches **regex** rule feeds and republishes them to the WAF detectors as custom
patterns. There is **no YARA compilation or matching in this file** — YARA
scanning lives in `crates/synvoid-yara/` and in `src/waf/yara_snapshot.rs`.
- `RuleFeedManager` — fetches a signed feed over `operator_lane_client` /
  `EggfetchUpstreamClient`, verifies it against an Ed25519 `VerifyingKey`
  (canonical `URL_SAFE_NO_PAD` base64, `STANDARD` accepted with a warning for
  older producers), and holds `ParsedRules` / `RuleSet` / `RuleCategory`
- `GlobalRulePatterns` + `get_global_patterns()` / `get_site_patterns()` /
  `get_merged_patterns()` — a process-global `DashMap` store of per-category
  patterns, read by detectors via `PatternDetector::patterns()`
- `update_patterns_for_category()` / `update_site_patterns_for_category()` —
  publish into that store; `clear_global_patterns()` clears it
- `RuleFeedManagerForWaf` — the WAF-facing adapter, with an `on_apply` callback
  that publishes rule pattern data to workers over IPC

## 3. Major Data Structures and Types

### WafDecision - Request Disposition

```rust
pub enum WafDecision {
    Pass,                                    // Allow request
    Block(u16, String),                      // Block with status code and reason
    Drop,                                    // Silently drop connection
    Tarpit(String),                          // Tarpit with path-specific response
    Stall,                                   // Delay response
    Challenge(ChallengeType, String),        // Challenge without cookie
    ChallengeWithCookie {                    // Challenge with session cookie
        challenge_type: ChallengeType,
        html: String,
        session_cookie_name: String,
        session_cookie_value: String,
        session_cookie_max_age: u64,
    },
}
```

`WafDecision` is the rich response directive: it carries rendered payloads
(status, HTML, cookies) for the dispatch layer. Policy composition across
detectors goes through the canonical enforcement decision contract
(`enforcement_decision_contract.md`): `WafDecision::class()` projects each
directive onto `synvoid_core::enforcement::EnforcementClass`, and
`WafCore::check_request_full` (`src/waf/mod.rs`) produces staged
`StagedOutcome` candidates that fold through the deterministic reducer
(`Drop > Block > Tarpit > Stall > Challenge > Observe > Allow`) instead of
relying on early-return call order. Detector result types (`FloodDecision`,
`BotDetectionResult`, `EndpointCheckResult`, `RateLimitResult`, …) are
evidence carriers and map to candidates at the composition boundary; see the
contract's inventory table before adding a new disposition enum (the
`enforcement_decision_contract_guard` test enforces registration).

### AttackDetectionResult

```rust
pub struct AttackDetectionResult {
    pub attack_type: AttackType,
    pub fingerprint: Option<String>,
    pub matched_pattern: Option<String>,
    pub input_location: InputLocation,
}

pub enum AttackType {
    Sqli, Xss, PathTraversal, Rfi, Ssrf, Ssti,
    CmdInjection, Xxe, Jwt, RequestSmuggling,
    LdapInjection, XPathInjection, OpenRedirect, Other,
}

pub enum InputLocation {
    QueryString, PostBody, Header(Arc<str>), Path, Cookie(Arc<str>),
}
```

### WafConfig and WafCoreConfig

```rust
pub struct WafConfig {
    pub enable_css_honeypot: bool,
    pub enable_pow_challenge: bool,
    pub enable_auth_challenge: bool,
    pub auth_login_path: String,
    pub block_ai_crawlers: bool,
    pub drop_blocked_requests: bool,
    pub test_mode: TestModeConfig,
    pub honeypot_ban_duration_secs: u64,
    pub css_exempt_paths: Vec<String>,
}

pub struct WafCoreConfig {
    pub rate_config: RateLimitConfigStore,
    pub memory_config: RateLimitMemoryConfig,
    pub bot_config: BotDefaults,
    pub endpoint_config: BlockedDefaults,
    pub waf_config: WafConfig,
    pub whitelist: Vec<String>,
    pub attack_detection_config: Option<AttackDetectionConfig>,
    pub auth_manager: Option<Arc<AuthManager>>,
    pub threat_level_config: Option<ThreatLevelConfig>,
    pub ip_feed_config: Option<IpFeedConfig>,
    pub probe_config: Option<HoneypotProbingDefaults>,
    pub suspicious_words_config: Option<SuspiciousWordsConfig>,
    pub upstream_errors_config: Option<UpstreamErrorsConfig>,
    pub traffic_shaping_config: Option<TrafficShapingConfig>,
    pub bandwidth_config: BandwidthConfig,
    pub asn_scraping_config: Option<AsnScrapingConfig>,
    pub geoip: Option<Arc<GeoIpManager>>,
    pub data_dir: Option<PathBuf>,
    pub test_mode: TestModeConfig,
    pub tarpit_defaults: Option<TarpitDefaults>,
}
```

### StreamingWafCore - Chunk-based Body Inspection

```rust
pub struct StreamingWafCore {
    inner: Arc<AttackDetector>,
    chunk_size: usize,
    max_buffered_bytes: usize,
    state: StreamingState,
}

enum StreamingWafDecision {
    Continue,
    Block(u16, String),
}

enum MultipartState {
    None, LookingForBoundary, ReadingHeaders,
    ReadingField, SkippingFile,
}
```

## 4. Key APIs and Entry Points

### WafCore Request Processing

```rust
impl WafCore {
    // Primary entry point with full request data
    pub async fn check_request_full(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
        ua: Option<&str>,
        ja4_hash: Option<&str>,
        site_bot_config: Option<&SiteBotConfig>,
        _ctx: Option<&RequestServices>,
    ) -> WafDecision

    // Simplified entry point
    pub async fn check_request(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
        method: &str,
        path: &str,
        ua: Option<&str>,
    ) -> WafDecision

    // Get streaming WAF for body inspection
    pub fn streaming(&self) -> Option<StreamingWafCore>
}
```

> Removed in Phase 19: the always-`Pass` `check_early`, the always-`None`
> `check_block_store` stage, and the no-op `block_ip_for_honeypot` /
> `block_ip_with_threat_intel` writers. Trust-token bypass survives via
> `verify_trust_token` + `should_skip_waf_from_trust_cookie()`; timed blocks
> are worker admission / control-plane authority.

### StreamingWafCore Body Inspection

```rust
impl StreamingWafCore {
    // Set multipart boundary for form parsing
    pub fn set_multipart_boundary(&mut self, boundary: &str)
    
    // Scan a chunk of body data
    pub fn scan_chunk(&mut self, chunk: &[u8]) -> StreamingWafDecision
    
    // Get final detection result
    pub fn finalize(&self) -> Option<AttackDetectionResult>
    
    // Reset state for reuse
    pub fn reset(&mut self)
}
```

### AttackDetector Detection

```rust
impl AttackDetector {
    // Full request check
    pub async fn check_request(
        &self,
        client_ip: IpAddr,
        method: &http::Method,
        path: &str,
        query_string: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
    ) -> (Option<AttackDetectionResult>, u32)

    // Body-only checking
    pub fn check_body_only(&self, body: &[u8]) -> Option<AttackDetectionResult>
    
    // Multiple body fragments checking
    pub fn check_body_fragments(&self, fragments: &[&[u8]]) -> Option<AttackDetectionResult>
    
    // Fast-path check
    pub fn is_fast_path_safe(&self, inputs: &NormalizedInputs) -> bool
    
    // Create streaming WAF
    pub fn streaming(self: Arc<Self>) -> StreamingWafCore
}
```

### Rate Limiter API

```rust
impl RateLimiterManager {
    // Check rate limit for site/IP
    pub async fn check_rate_limit(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
    ) -> RateLimitResult

    // Check global rate limit
    pub fn check_global(&self) -> RateLimitResult

    // Acquire global connection permit
    pub async fn acquire_global_connection(&self) -> Result<GlobalConnectionPermit, ()>
}
```

### Connection Limiter API

```rust
impl ConnectionLimiter {
    // Try to acquire a connection token
    pub async fn try_acquire(
        &self,
        site_id: &str,
        client_ip: IpAddr,
    ) -> Result<ConnectionToken, ConnectionLimitError>

    // Acquire with queue fallback
    pub async fn acquire_with_queue(
        &self,
        site_id: &str,
        client_ip: IpAddr,
    ) -> Result<ConnectionToken, ConnectionLimitError>

    // Release a connection token
    pub fn release(&self, token: ConnectionToken)
}
```

## 5. Integration with Other Modules

### BlockStore Integration

Block-store enforcement lives in the worker admission boundary, not in the
WAF pipeline:
- Worker admission checks pre-blocked IPs before `check_request_full` runs
- `ViolationTracker::record_violation` records violation history without
  mutating the block store from the request path
- Timed blocks go through `block_ip_with_provenance` with a
  `BlockProvenanceKind` on dedicated local/control-plane paths
- Block store supports site-scoped blocking ("global" or site-specific)

### Challenge System Integration

`ChallengeManager` provides:
- JS/PoW challenge generation
- CSS honeypot challenges
- Session cookie management
- Challenge rate limiting

### Threat Intelligence (Mesh)

When `mesh` feature enabled:
- `ThreatIntelligenceManager` provides collaborative threat data
- `BehavioralIntelligenceManager` provides distributed behavioral analysis
- DHT-based threat feed sharing via `ThreatFeedClient`

### Metrics Integration

WAF reports metrics via `metrics` crate:
- `synvoid.ratelimit.global_limited`
- `synvoid.ratelimit.blackholed`
- `record_attack_type("Bots")` for bot detections

### Upload Validation

```rust
pub fn get_upload_validator() -> Option<Arc<synvoid_upload::UploadValidator>>
```

### RequestServices Context

Hot path optimization via `RequestServices`:
- Threaded through `WafContext` to avoid atomic contention
- Provides access to global Threat Intel and YARA rules

## 6. Feature Gates

### WAF Module Feature Gates

| Feature | Description |
|---------|-------------|
| `mesh` | Enables behavioral intelligence, DHT threat intel, mesh-based rule sharing |
| `flood-ebpf` | Linux-only eBPF-based SYN flood protection (requires Linux) |

### Configuration Feature Gates

```rust
// In Cargo.toml
[features]
default = ["socket-handoff", "mesh", "dns", "erased_pool", "swagger-ui", "flood-ebpf"]
mesh = ["synvoid-config/mesh", "dep:openraft"]
flood-ebpf = ["dep:aya"]
icmp-filter = []
```

### Test Mode Configuration

```rust
pub struct TestModeConfig {
    pub enabled: bool,
    pub ratelimit_off: bool,
    pub attack_off: bool,
    pub bot_off: bool,
    pub challenge_off: bool,
    pub flood_off: bool,
    pub asn_off: bool,
}
```

Allows disabling individual WAF components for testing.

## 7. Request Processing Flow

```
Worker admission (block-store check, before WAF)
       │
       ▼
┌──────────────────┐
│  check_rate_limits │ ──► Block(429) if rate limited
└──────────────────┘
       │
       ▼
┌──────────────────┐
│  check_endpoint_block│ ──► Block if path blocked
└──────────────────┘
       │
       ▼
┌──────────────────┐
│  check_honeypot    │ ──► Stall/Block on honeypot hit
└──────────────────┘
       │
       ▼
┌──────────────────┐
│  check_bot_protection│ ──► Block/Tarpit/Challenge bots
└──────────────────┘
       │
       ▼
┌──────────────────┐
│  check_flood_protection│ ──► Drop/RateLimit if flood
└──────────────────┘
       │
       ▼
┌──────────────────────────┐
│  Inline Attack Detection │
│  ┌─────────────────────┐ │
│  │ Fast-path RegexSet  │ │
│  └─────────────────────┘ │
│  ┌─────────────────────┐ │
│  │ SQLi/XSS/PathTr...  │ │ (sequential, borrowed inputs — Phase 50)
│  └─────────────────────┘ │
│  ┌─────────────────────┐ │
│  │ Header Validation   │ │
│  └─────────────────────┘ │
└──────────────────────────┘
       │
       ▼
   WafDecision
```

## 8. Performance Considerations

### Hot Path Optimizations

1. **Atomic-free hot path**: `RequestServices` threaded through context
2. **Fast-path pre-screening**: a 59-pattern `RegexSet` rejects non-threatening requests quickly
3. **Inline detection** (Phase 50): borrowed synchronous evaluation replaced
   per-request `JoinSet` fanout; small-request latency improved ~4-5× with
   better concurrent tail behavior (see
    `architecture/performance_optimization_closeout.md`). Known cost retained
    and requalified in Phases 56–57 (immutable concurrency 1/8/32/128 in
    Phase 57): isolated single 10 KiB-body latency regressed
    (~102 µs → ~165-200 µs) while all concurrent batches improved; whole-stage
    offload stays deferred pending event-loop evidence (see
    `architecture/performance_optimization_corrective_closeout.md` §6/§7)
4. **Thread-local buffers**: Normalizer uses thread-local buffers to avoid allocation
5. **Streaming body inspection**: Process body in chunks without full buffering

### Memory Management

1. **RingBuffer**: Efficient time-window tracking without GC pressure
2. **BufferPool**: Reusable buffers for normalized data
3. **DashMap**: Sharded maps reduce lock contention
4. **ArcSwapOption**: Lock-free optional sharing of AttackDetector

### Scaling for 1M+ RPS

1. **Site isolation**: Rate limits sharded per-site
2. **Shared memory**: Optional mmap-based rate limit state
3. **Connection queuing**: Backpressure instead of rejection
4. **Burst tokens**: Handle traffic spikes without hard limits

## 9. Configuration Reference

```rust
/// Root-owned composition constructor: data-only WAF policy plus an explicit
/// dependency bundle of service configs/handles. Reusable `synvoid-waf` logic
/// never touches this type. Aliased as `AppWafConfig`.
pub struct WafCoreConfig {
    rate_config: RateLimitConfigStore,
    memory_config: RateLimitMemoryConfig,
    bot_config: BotDefaults,
    endpoint_config: BlockedDefaults,
    waf_config: WafConfig,
    whitelist: Vec<String>,
    attack_detection_config: Option<AttackDetectionConfig>,
    auth_manager: Option<Arc<AuthManager>>,
    threat_level_config: Option<ThreatLevelConfig>,
    ip_feed_config: Option<IpFeedConfig>,
    probe_config: Option<HoneypotProbingDefaults>,
    suspicious_words_config: Option<SuspiciousWordsConfig>,
    upstream_errors_config: Option<UpstreamErrorsConfig>,
    traffic_shaping_config: Option<TrafficShapingConfig>,
    bandwidth_config: BandwidthConfig,
    asn_scraping_config: Option<AsnScrapingConfig>,
    geoip: Option<Arc<GeoIpManager>>,
    data_dir: Option<PathBuf>,
    test_mode: TestModeConfig,
    tarpit_defaults: Option<TarpitDefaults>,
}
```

Key AttackDetectionConfig settings:
- `paranoia_level`: Higher = more detection, more false positives
- `strict_normalization`: Enable null-byte/zero-width detection
- `max_request_body_size`: Limit body inspection size
- `anomaly_scoring.enabled`: Cumulative scoring across detectors

