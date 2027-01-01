# Changelog

All notable changes to SynVoid will be documented in this file.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Removed

- **In-tree WireGuard.** Removed the optional `wireguard` and `tun-rs` Cargo
  features, the `synvoid-tunnel` WireGuard/TUN modules, WireGuard VPN client
  mode, `[tunnel.vpn]` configuration, and operator docs advertising WireGuard as
  a supported transport. Node-to-origin connectivity remains **QUIC tunnels**
  and **mesh** (QUIC). UDP/TCP traffic classification for WireGuard-shaped
  packets is unchanged.

### Security

WAF, bot-protection and multi-service audit follow-up (`plans/waf_security_multiservice_audit_followup_roadmap.md`).

- **Buffered POST bodies are inspected by the full WAF check again.** The
  request postlude passed `None` as the body to `check_request_full_owned`,
  so a buffered body of 256 KiB or less carrying `Content-Length` reached
  HTTP/1.1 and HTTP/2 backends uninspected, bypassing body attack detection
  (for example SQL injection in a form body). The buffered body is now
  passed to the full inspection, bounded by the existing 1 MiB
  `MAX_WAF_BODY_SIZE`; larger bodies were already stream-scanned during
  collection. Regression coverage: `tests/buffered_post_waf_guard.rs` drives
  a malicious POST to a local upstream over HTTP/1.1 and HTTP/2 and asserts
  403 with no upstream hit.
- **Challenges can now be passed (W1).** `ChallengeManager` is built from
  `[defaults.bot]`, `[defaults.pow_challenge]` and `[defaults.css_challenge]`
  instead of a hardcoded `pow_enabled: false` / `css_enabled: false`; the PoW
  routes the generated page posts to (`/_waf_pow_verify`, `/_waf_pow.js`,
  `/_waf_pow_nojs.js`, `/_waf_pow_fallback.js`, `/_waf_pow.wasm`) exist and
  404 when PoW is disabled; and the verification cookie is consulted before a
  client is challenged again. A verified cookie suppresses only the challenge
  class — AI crawlers and scrapers are still blocked or tarpitted. Per-site
  `challenge_type` selects an assembled mechanism (`pow`, `css`, `mesh_pow`,
  `none`) without building a second engine; the engine itself stays
  startup-assembled and restart-required.
- **`Host` ports no longer break vhost routing (M1).** A request host is
  canonicalized once (lowercase, no port, no IPv6 brackets, no trailing dot)
  before the exact-match lookup, so `Host: example.com:8443` reaches a site
  that declares only `example.com`. `www.`/apex equivalence is preserved by
  registering both keys, duplicate canonical keys (including an apex/`www`
  collision across sites) now fail `configtest` instead of silently losing a
  site, the reversed `matchit` wildcard path and its per-request allocations
  are gone, and a per-connection route memo is invalidated by the router
  epoch.
- **Detection is truthful about itself (W2/W3/W5a).** `anomaly_scoring` is a
  mode (`off`/`telemetry`/`enforce`) instead of a boolean whose threshold was
  never read; `enabled` remains as an alias. The top-level
  `[attack_detection.anomaly_scoring]` table in `main.toml` now controls the
  process-wide detector. Existing config files that carried this documented but
  previously ignored table will apply its mode and threshold after upgrading,
  without a config edit; `/health` reports the resolved mode. The HTTP/2 smuggling call no
  longer claims an empty pseudo-header slice, so the unreachable
  pseudo-header branch is documented as unavailable at this layer instead of
  pretending to run. Libinjection honours `[attack_detection.header_scan]`
  like every other detector.
- **Bot identity is more than a `User-Agent` string (B1–B4).** An allowlisted
  crawler UA is confirmed with forward DNS: PTR must end with the family's
  domain and a forward lookup must return the address. Lookups run on a
  bounded background pool with positive/negative caching, so the request path
  never waits and a resolver failure keeps today's allow behaviour.
  `crawler_verification = "challenge" | "block" | "allow"` chooses the
  action for an unconfirmed name (`allow` disables the check). The shipped AI
  list gained Perplexity-User, YouBot, Diffbot, ImagesiftBot, Timpibot,
  Omgili, webzio and cohere-ai; `[site.bot]` gained `block_scrapers`,
  per-site AI/scraper lists, `exempt_paths` and `exempt_methods`, and
  `enable_isbot_detection` is a real switch. Exemptions discharge only the
  challenge and tarpit classes — a confirmed AI crawler still gets 403.
- **Control-plane and response hardening (S1–S6).** The YARA rate limiter now
  sits inside client-IP extraction (a `synvoid_admin_yara_missing_client_ip`
  counter alarms on regression) so its per-IP budget is real; CORS validates
  the request `Origin`, echoes only a match and always sends `Vary: Origin`;
  `skip_verify` requires a non-empty reason; `[tls] ocsp_required` fails
  startup instead of silently serving unstapled, and `/health` reports
  `off`/`active`/`configured_but_inactive`; per-site `security_headers.enabled`
  is authoritative for redirects and errors too; opt-in
  `rewrite_upstream_cookies` adds `Secure`/`HttpOnly`/`SameSite` and drops a
  foreign `Domain`; and `[tls] tls12_ciphers` is a validated allowlist applied
  only with the TLS 1.2 fallback.
- **Encoded request bodies are refused instead of scanned as noise (W4).** A
  request whose `Content-Encoding` is anything but absent/`identity` (including
  a comma list) is rejected **415** before body streaming, so a compressed
  upload can no longer reach an inflating upstream uninspected. Request
  decompression remains a non-goal. The body pass also stops lying about
  binary input: invalid UTF-8 sets `INVALID_UTF8` and the byte-safe detectors
  (SQLi, XSS, command injection, path traversal, RFI, SSRF, XXE) scan the raw
  bytes, `Content-Type` never disables a scan, and the pipeline is the single
  owner of the 413 body cap.
- **WAF hot path (O2–O4, O7, O10 part).** Header classes no detector scans are
  no longer normalized or name-interned, the fast-path value walk allocates no
  vectors, behavioral extraction computes entropy without building a URL and
  matches header names on their already-lowercase canonical form, per-IP
  behavioral statistics are sharded across 64 locks instead of one write lock
  per request, and the automation user-agent check is ASCII-case-insensitive
  without allocating. Borrowing the request body (O1) and reusing the site
  detector cache across a reload (O9) are deferred and recorded in the plan.
- **Multi-tenant operations (M3).** `[logging] path` gives a site its own
  access-log file with `rotate = "none"|"daily"|"size"`, `max_size_mb` and
  `keep`; lines travel through a bounded channel and are written by a
  dedicated writer, so a full channel drops and counts instead of blocking a
  response, and rotation is tmp+fsync+rename. `[tls] client_auth` is now
  `require`-aware and can be overridden per site, with one deduplicated
  `ServerConfig` per distinct policy selected by listener, then SNI, then the
  process default; an unreadable CA fails startup naming the site and path.
  `/health` reports `tenancy { sites_with_own_log, sites_with_client_auth,
  server_configs }` so the handshake and file-descriptor cost is visible.

WAF security audit follow-up corrective
(`plans/waf_security_audit_followup_corrective_roadmap.md`) — the defects the
read-only review of the campaign above found in it.

- **`enforce` is reachable (C1).** `[attack_detection.anomaly_scoring]` is now a
  real `MainConfig` table with a validated `mode` (`off`/`telemetry`/`enforce`)
  and `threshold`, projected onto the process-wide detector at startup and on
  reload. An unknown `mode` fails the config with the field name, `enabled` plus
  `mode` is rejected, and `threshold = 0` with `enforce` is rejected. As noted
  above, a config that already carried the documented-but-ignored table starts
  applying it after upgrading, without a config edit — the startup log and
  `/health`'s `anomaly_mode` both report the resolved mode.
- **Per-site client authentication is no longer opt-in by the client (C2).**
  `TlsInfo` now reports the negotiated SNI, whether a client certificate was
  verified, and the chain, in both the H1 and H2 lanes; previously all three
  were hardcoded unauthenticated. A site with `[tls] client_auth = { enabled =
  true, require = true }` rejects, **per request**, any connection whose
  verified certificate or negotiated SNI does not match the routed host, with
  `421 Misdirected Request`, `synvoid_tls_site_auth_mismatch_total{site}`, and a
  once-per-connection log naming the SNI. A client that omits SNI, sends a
  foreign SNI, or fragments the hello can no longer reach a protected site by
  sending its `Host`.
- **Listener-level TLS client auth was never expressible (C3).** The docs
  showed `[[http.listeners]] tls.client_auth = { ... }`, but `tls` is a
  boolean; the example is removed and the resolution order corrected to "site
  override for the SNI, then the global default". The site-table spelling was
  also corrected to root-level `[tls.client_auth]` (`[site.tls.client_auth]`
  parsed and was silently ignored).
- **The PoW solve can no longer leave the origin (C4).** The 303 target accepts
  the `Referer` path only when it is root-relative and cannot normalize into
  another origin — `//host`, `/\host`, control characters, a non-canonical
  authority and a mismatched origin all fall back to `/`.
- **Challenge cookies work on plaintext listeners (C8).** `Secure` is emitted
  only when the connection is TLS, by the response header **and** by the page
  script (`location.protocol`), so a browser on an `http` listener solves once
  and passes instead of looping. `docs/BOT_PROTECTION.md` states that a PoW
  cookie is proof of work, not a secret, and is observable and replayable over
  plaintext.
- **A removed or re-pathed site log no longer leaks its task and descriptor
  (C5), and a rotation cannot overwrite a segment (C10).** The sink's sender is
  now `Mutex<Option<Sender>>` behind a `close()` that drains, flushes and lets
  the writer task exit; `reconcile` closes both replaced and removed sinks, so a
  reload loop accumulates neither tasks nor descriptors. Rotated segments are
  named `<path>.<unix-nanos>.<sequence>` with a collision probe, rename and
  reopen failures keep the current handle, and every rotation and failure is
  counted. Two sites declaring one `[logging] path` are rejected at load, on
  reload and by `--configtest`, naming both sites and the path.
- **The crawler concurrency bound bounds work, not waiters (C6), and
  IPv4-mapped peers verify (C9).** The resolver permit is held until the
  blocking resolve actually returns; the 2-second threshold only increments
  `synvoid_waf_crawler_lookup_slow_total`. `to_ipv4_mapped()` is normalized at
  the boundary, so a dual-stack listener confirms a real crawler exactly as a v4
  listener does and a mapped private address no longer passes the public gate;
  the public/private decision delegates to `synvoid_core::net::is_restricted_ip`.
  The queue's fail-open is unchanged and now documented with the
  `result="queue_full"` alerting threshold.
- **Four `[defaults.bot]` challenge keys are restart-truthful (C7).**
  `challenge_cookie_name`, `challenge_max_attempts`,
  `challenge_rate_limit_window_secs` and `enable_css_honeypot` feed the
  startup-assembled challenge engine, so a reload now names them in the
  restart-required list instead of silently dropping the change. The rest of
  `[defaults.bot]` feeds the rebuilt bot detector and still applies on reload.

## [1.1.0] - 2026-07-12 (Release Candidate)

### Summary

The 1.1.0 release adds a production-grade DNS authoritative server with DNSSEC signing and validation, a WASM plugin runtime with capability-based sandboxing, a deception layer comprising honeypot listeners and anti-scraping tarpits, and a workspace-wide release validation pass covering 2,760+ tests across 43 workspace members. This release transforms SynVoid from a WAF and reverse proxy into a multi-protocol security platform with extensibility, deception, and verifiable release hygiene.

### Added

**DNS Authoritative Server (synvoid-dns)**
- Typed wire-format response encoder supporting A, AAAA, CNAME, NS, SOA, MX, TXT, PTR, CAA, TLSA, SVCB, HTTPS, NAPTR, SSHFP, DNSKEY, DS, RRSIG, NSEC, and NSEC3 RR types
- Canonical single-parse query parser replacing ad hoc per-path parsers across cache, firewall, RRL, coalescing, transfer, update, and notify modules
- Authoritative negative responses (NODATA, NXDOMAIN) with SOA authority section and DNSSEC-authenticated denial (NSEC/NSEC3)
- SOA validation and serial management with RFC 1982 arithmetic, IXFR history tracking, and AXFR TCP-only enforcement
- Dynamic UPDATE with post-mutation re-validation, prerequisite checking, cache invalidation, and atomic rollback on SOA invariant violation
- NOTIFY rate limiting, source allowlist, and stale-serial suppression
- Query coalescing with broadcast response to concurrent identical queries
- Cache redesign with qclass, DO bit, transport class, and namespace key dimensions; SOA-derived negative TTL; serve-stale with configurable max_stale_count
- DNSSEC live signing with KSK/ZSK rotation, RRSIG generation, and NSEC/NSEC3 denial proofs
- TSIG authentication for transfer and update paths with HMAC-SHA256 sign-verify roundtrips
- Encrypted transports: DNS-over-TLS (DoT), DNS-over-HTTPS (DoH), DNS-over-QUIC (DoQ) as thin adapters over canonical parser
- Recursive resolver isolation with ACL, circuit breaker, CD/AD flag handling, bailiwick checks, ECS support, and depth limits
- 8 production profiles (4 production-supported, 2 beta, 1 experimental) with hardened example configs
- 5 criterion benchmark suites (cache, wire, zone, coalescer, limits) and 28 stress/resource-limit tests
- Health checker providing liveness/readiness status (Healthy/Degraded/NotReady) with zone, cache, DNSSEC, encrypted transport, and transfer health state
- Structured metrics for transport queries/errors, operation counts, zone reload, recursive circuit breaker, DNSSEC signing failures, and control-plane authorization
- Interoperability and conformance test suites (7 internal suites)
- Operator diagnostics guide with smoke tests, alerting matrix, and troubleshooting flowchart

**Plugin Runtime (synvoid-plugin-runtime)**
- WASM sandbox with capability-based trust model: SignedSandboxed, LocalSandboxed, and UnsafeNative tiers
- Manifest authority wiring with per-plugin capabilities, limits, and signing state enforced independently at runtime
- Signed byte loading with TOCTOU closure: file-based plugin loading reads WASM bytes once and instantiates from verified bytes
- Mandatory invocation guard with failure/quarantine semantics for traps, fuel exhaustion, and timeouts
- ABI memory boundary hardening with guest_alloc/guest_free requirement, single-frame allocation, and checked arithmetic
- ABI frame serialization via canonical `serialize_headers_canonical` and `build_request_frame` (no ad-hoc header encoding)
- Request/response serialization with explicit size, status, and mutation bounds
- Execution containment with fuel mandatory for sandboxed tiers, wall-clock and host-call timeouts, and instance pooling with per-plugin isolation
- Host API sub-capabilities for mesh (DHT prefixes, event topics, threat-check permissions), persistence, filesystem, network, and metrics with default-deny allowlist
- Unsafe native extension production gate with risk acknowledgement, path allowlist, and optional SHA-256 hash verification
- Hot-reload with prepare-then-commit pipeline, generation-aware atomic swaps, stable file detection, and debounce
- Plugin lifecycle state machine with explicit transitions, generation tracking, and structured audit events
- 44+ unit and integration tests across manifest validation, ABI boundary, execution containment, lifecycle, and guard state

**Honeypot Deception Layer (synvoid-honeypot)**
- Async bounded storage writer pipeline with tokio::mpsc channel and background SQLite batch writer
- Payload retention modes (None, HashOnly, Truncated, Full) with SHA-256 hashing and configurable truncation limits
- Backpressure policy with queue-full drops counted via metrics, batch insertion with transaction-level flush
- Signal class classification (ProtocolProbe, KnownAttackPattern, RepeatedHit, ExploitPayload, CredentialAttempt, ScannerFingerprint, MalwareCorrelation)
- Bounded scoring model (0.0-1.0) with confidence weighting, diminishing-returns repeat bonus, and time decay
- 5 action classes (Observe, LocalRateLimitCandidate, LocalBlockCandidate, MeshShareCandidate, MeshBlockCandidate) with configurable thresholds
- Mesh propagation guardrails: minimum confidence, minimum event count, dedupe keys, TTL
- AI honeypot responder with Disabled/TemplateOnly/LocalModelOnly/ExternalProvider modes (default Disabled)
- AI budget controls: circuit breaker (opens after N consecutive failures, 60s cooldown), concurrency limiter, turn counter, prompt/response truncation
- Template responder with 7 service-specific deterministic factories (SSH, HTTP, MySQL, Redis, PostgreSQL, FTP, SMTP)
- 9 hardened system prompts with prompt injection resistance and containment disclaimers
- Listener concurrency via tokio::Semaphore with per-IP RAII guard and automatic cleanup
- Protocol detection rewritten for binary safety across TLS, MySQL, SMB, PostgreSQL, Redis, HTTP, SSH, and unknown fixtures
- 182 total tests covering admission, accounting, storage, scoring, AI containment, and protocol detection

**Tarpit Anti-Scraping (synvoid-tarpit)**
- HTML escaping (`html_escape`, `html_attr_escape`), JavaScript string escaping (`js_string_escape`), and URL path encoding (`url_path_encode`)
- Redirect safety with RedirectPolicy (RelativeOnly, AllowList, AllowAll), CRLF injection blocking, control character rejection, and absolute URL host allowlist
- Admission control via global semaphore (default 256) and per-IP semaphore (default 4) with OwnedSemaphorePermit RAII guard
- Session budget tracking with atomic counters for chunks sent, bytes sent, duration, and idle time; checks max_duration_secs (600s), max_chunks (500), max_bytes (50MB), max_idle_secs (30s)
- Fingerprint resistance via seeded per-session RNG, configurable chunk delay range, and varied status codes
- 54 total tests covering escaping, admission, budgets, and edge cases

**WAF and Streaming WAF (synvoid-waf, synvoid-core)**
- Streaming WAF engine for incremental body scanning and real-time attack detection
- WAF hardening with improved rule evaluation and attack detection accuracy

**Post-Quantum Cryptography**
- Hybrid Ed25519 + ML-DSA-44 post-quantum mesh signature implementation
- Post-quantum TLS key exchange support (Beta feature gate)

**Mesh and Trust Domains (synvoid-mesh)**
- 7 trust domains with CanonicalTrustReader and trust domain invariants
- Mesh trust domain boundary enforcement and policy cleanup iterations
- Threat-intel consumer actionability classification (46 consumers by enforcement capability)
- BlockStore architecture with persistence, snapshot export, peer cursors, and source-scoped ordering
- Blocklist reconciliation for offline-peer catchup, event log, and snapshot fallback

**Architecture Hardening**
- 22 guard tests enforcing architectural boundaries (composition root, data plane, root facade, module ledger, dependency ownership, mesh-ID, threat-intel, HTTP pipeline, plugin capability, ABI memory, lifecycle, unsafe native sandbox)
- Final public surface audit and release hardening (Phase 10-16)
- Root module burn-down with reclassification of platform, utils, and tarpit modules
- Typed CLI/supervisor command dispatch with plan/execute/runtime-launch boundary
- Admin legacy mutation audit with AdminMutationResult and AdminAuditEvent
- 16 fuzz targets (parser boundary, plugin manifest, HTTP path normalization, attack detection, IPC, blocklist, admin mutation, mesh protocol)
- 5 compilation profiles verified in CI (Default, Core, Mesh, DNS, Full)

### Changed

**DNS Server**
- Replaced ad hoc byte-appending response construction with typed wire-format encoder
- Replaced per-path query parsing with single canonical parsed-query structure
- Cache key redesigned with qclass, DO bit, transport class, and namespace dimensions
- AXFR now TCP-only and disabled by default
- NOTIFY source validation with allowlist and rate limiting
- Zone activation gated by `validate_zone_for_activation()` with SOA field, label, and origin checks

**Plugin Runtime**
- WASM sandbox uses canonical ABI frame serialization instead of ad-hoc header encoding
- File-based plugin loading verifies exact bytes before instantiation (TOCTOU closure)
- Native `.so`/`.dylib`/`.dll` plugins reclassified as `unsafe_native_plugins`, disabled by default
- Hot reload is prepare-then-commit with generation-aware atomic swaps

**Worker Architecture**
- UnifiedServerWorker decomposed into typed modules (startup_plan, resources, runtime_handles, plugin_runtime)
- CPU offload moved from `src/worker/mod.rs` to `src/worker/cpu_task/`
- Supervisor consolidated from `src/overseer/` and `src/master/` into `src/supervisor/`

**Workspace**
- 43 workspace members (34 dedicated synvoid-* library crates plus root, pqc, admin-ui, examples, and fuzz)
- Root crate facade reduction with 34 crates extracted from monolithic root
- 32 unwired DNS metrics methods removed (metrics.rs reduced from 1128 to 504 lines)
- 36 ignored tests cleaned up (34 dead stubs deleted, 2 deadlock tests rewritten and unignored)
- CI expanded to 26 jobs including dedicated tarpit-tests, mesh-tests, and profile-matrix jobs

### Fixed

**DNS Server**
- Response flag semantics: RA=false for authoritative responses, RD echoed from query
- Byte-size truncation preserving query ID and setting TC correctly
- Parser propagation: single-parse canonical query replaces redundant per-path parsers
- Authoritative NODATA/NXDOMAIN with SOA in authority section
- Encoder strictness: MX/CAA/TLSA validation with EncodeReport for skip tracking
- Query coalescing broadcast for concurrent identical queries
- Runtime correctness: bind address honor, DNS64 pass-through, TCP connection limit guards
- Cache invalidation on dynamic update and AXFR
- UPDATE `parse_rr_with_rdata()` including TTL+RDLENGTH bytes in rdata
- UPDATE `skip_rr_with_rdata()` not skipping full RR
- UPDATE `check_prerequisite()` inverted logic for Exists/ExistsRRset
- Zone `validate_zone_for_activation()` rejecting control chars, NUL, whitespace, backslash, and slash in origin
- Server `replace_zone_with_validation()` atomic swap-or-preserve with cache invalidation

**Plugin Runtime**
- ABI memory boundary: removed fixed-offset 1024 fallback; all guest pointer/length operations use checked_guest_range
- Manifest-to-runtime authority differentiation (PreparedPluginLoad vs raw default_limits)
- Plugin failure isolation: one plugin's failure no longer poisons others
- Epoch interrupt handling and body chunk timeout enforcement

**Workspace**
- 9 test failures fixed in workspace-wide validation (WAF fast-path SQLi/XXE, status text, duration parsing, sandbox stub, panic counter, pidfile, security observability, mesh attachment)
- 2 clippy issues fixed (lint name correction, pidfile allow attribute)
- `ipc_signed::deserialize_signed` missing 4-byte length prefix handling
- Tarpit `generate_sentence_normal` non-deterministic failure (Markov chain dead-end continues instead of breaking)
- Mesh test key generation: Ed25519 keys via `rcgen::PKCS_ED25519` instead of default ECDSA P-256
- `extract_public_key_from_cert` returning `subject_public_key` for consistency with `verify_certificate_chain`
- CI summary job dynamic expression fix preventing all jobs from running

### Security

- Constant-time comparison enforced via `subtle::ConstantTimeEq` for secrets, keys, MACs, and auth tokens
- File permissions set to `0o600` on private key files
- Plugin ABI memory boundary: guest_alloc/guest_free required; fixed-offset fallback removed
- Plugin signed byte loading: TOCTOU closure with verified bytes owned by `PreparedPluginLoad`
- Unsafe native extensions: disabled by default, production loading requires risk acknowledgement, path allowlist, and optional SHA-256 hash verification
- Honeypot AI responders: no real secrets, mesh state, admin credentials, or environment data leaked; prompt injection resistance
- Tarpit CRLF injection blocking and control character rejection in redirect targets
- Honeypot mesh propagation guardrails: minimum confidence, minimum event count, dedupe keys, TTL
- Threat-intel enforcement paths use policy-strict lookups, never raw diagnostic lookups
- Mesh-ID blocks restricted to admin/control-plane only (not WAF/request/proxy/HTTP-3 code)
- cargo-deny passes; 13 advisory ignores documented with re-audit dates (2026-10-01)

### Known Limitations

- `synvoid-icmp-filter` eBPF (`icmp-ebpf` feature): compiles cleanly, returns explicit error at runtime when eBPF unavailable, falls back to nftables. Not in default profile.
- `--all-features` full workspace check fails on `synvoid-icmp-filter` eBPF dependency resolution. Individual crate checks pass.
- wasmtime 40.0.4 (via yara-x) has known CVEs but is used only for YARA compilation, not the WASM sandbox. 13 advisory ignores in deny.toml with re-audit date 2026-10-01.
- Email alerting is a stub (`src/admin/alerting/mod.rs:349`).
- `spin` idle instance eviction never cleans up old UUID entries.
- DNS: DoQ is experimental. Persistent TCP pipelining, EDNS keepalive, NSEC3 closest-encloser proofs, external DNSSEC tooling, and bailiwick enforcement are deferred.
- DNS: `--all-features` profile fails on `synvoid-icmp-filter` eBPF dependency.

### Validation Summary

- **Test count**: 2,760+ tests across 43 workspace members (release mode)
- **cargo-deny**: Passes (13 advisory ignores documented with re-audit dates 2026-10-01)
- **Ignored tests**: Zero `#[ignore]` annotations remain (34 dead stubs deleted, 2 deadlock tests rewritten)
- **Compilation profiles**: 5 profiles verified (Default, Core, Mesh, DNS, Full mesh+DNS)
- **CI jobs**: 25 jobs including build matrix (8 targets), clippy, fmt, tests, security audit, dependency audit, profile matrix, guard suite (33 guards), fuzz smoke (16 targets)
- **Platform tested**: Linux x86_64 (glibc/musl), macOS (x86_64/aarch64), Windows x86_64, FreeBSD x86_64
- **Security**: cargo-audit passes, constant-time comparison enforced, IPC signing supported, plugin ABI memory boundary hardened

### Migration Notes (from 1.0.0)

- **Honeypot storage**: New columns `payload_hash` and `payload_length` added idempotently via schema migration
- **Honeypot AI responder**: Disabled by default; requires explicit opt-in via `AiResponderMode`
- **Honeypot mesh propagation**: Disabled by default; requires Medium+ confidence and 3+ events
- **Payload retention**: Defaults to `HashOnly` mode (raw payloads not stored by default)
- **Tarpit admission**: Global semaphore defaults to 256 concurrent sessions, per-IP defaults to 4
- **Tarpit budgets**: Session limits enforced (600s duration, 500 chunks, 50MB bytes, 30s idle)
- **Archive inspection**: ZIP-only, non-recursive (does not inspect nested archives)
- **WireGuard**: Feature-gated (`--features wireguard`), requires runtime configuration
- **eBPF ICMP filter**: Beta feature, requires Linux with kernel BTF and root; falls back to nftables
- **Plugin WASM sandbox**: Capability-based access control with default-deny policy
- **DNS AXFR**: TCP-only and disabled by default
- **DNS cache**: Key dimensions expanded (qclass, DO bit, transport class, namespace)

## [1.1.0-rc.1] - 2026-07-12

Pre-release candidate. See [1.1.0] entry above for full details.

## [Unreleased]

### Security

- Phase 40 YARA-X upgrade: `synvoid-yara` → `yara-x` 1.20.0 via the
  temporary manifest-only compat fork `third-party/yara-x-compat` (exact
  upstream 1.20.0 sources + the unreleased upstream PR #769 two-line delta:
  wasmtime 45.0.3 → 47.0.4). Version-remediates GHSA-2jx3-ff3v-j7jj and
  retires the wasmtime 40.0.4 line with its 14 advisory ignores; 2 ignores
  remain (`rsa` RUSTSEC-2023-0071, `rkyv` RUSTSEC-2026-0235, re-audit
  2026-10-01). `YARA_ENGINE_VERSION` is `yara-x/1.20`; pre-upgrade 1.15
  artifacts reject deterministically. Source-only execution trust model
  unchanged (no remote compiled-rule deserialization restored).

### Breaking Changes

- Removed the `synvoid::serder` root module (deprecated migration-documentation
  stub with a feature-gated `rkyv` re-export; zero internal/external
  consumers). Use the canonical `synvoid_utils::serialization` path (also
  re-exported as `synvoid::serialization`). The `rkyv` Cargo feature and the
  `rkyv` dependency are unchanged.

### Architecture convergence (Track 3, Phases 17–24)

Internal ownership hardening with no operator-facing configuration changes:

- One canonical enforcement classification/source/reason/precedence contract across WAF, rate limiting, bots, flood protection, and HTTP framing, with deterministic conflict reduction
- Authentication/session/CSRF/lockout and challenge orchestration extracted to canonical `synvoid-auth` / `synvoid-challenge` crates (root paths are re-export facades)
- `synvoid-waf` is the canonical WAF engine owner; `synvoid-http` owns parsing/normalization/framing with fail-closed ambiguity rejection shared by routing and WAF
- Sandbox jail modes (`--wasm-jail` / `--yara-jail`) execute real bounded workloads through supervised versioned IPC and fail closed when required isolation is unavailable
- Binding distributed-state authority/partition contract (`architecture/distributed_state_contract.md`): canonical Raft state vs advisory DHT, typed `QuorumUnavailable`, freshness-classified reads
- Focused adversarial, concurrency, and hot-path benchmark coverage; 21 bounded fuzz targets; routine CI unchanged in structure (7 fast suites added to the existing guard invocation)

## [1.0.0] - 2026-02-23

### Initial Release

- Complete WAF and reverse proxy implementation
- Multi-layer attack detection (SQLi, XSS, XXE, path traversal, command injection)
- Comprehensive flood protection (SYN, UDP, ICMP, connection rate limiting)
- High-performance reverse proxying with connection pooling and upstream health checks
- HTTP/3 (QUIC) support
- Admin API with WebSocket support and Prometheus metrics
- Traffic shaping with token bucket algorithm
- Proxy cache for upstream performance
- FastCGI protocol proxying
- TCP/UDP protocol filtering
- Multi-site management from single instance
- Structured JSON logging
- Custom error pages support
- Production-ready deployment guide

## [0.9.0] - 2026-01-15

### Beta Release

- Core WAF functionality
- Basic reverse proxy capabilities
- Initial attack detection rules
- Basic configuration system
- Early documentation

## [0.1.0] - 2025-12-01

### Initial Development

- Project initialization
- Basic structure setup
- Initial feature planning
- Early proof of concept

[Unreleased]: https://github.com/dbowm91/synvoid/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/dbowm91/synvoid/releases/tag/v1.1.0
[1.0.0]: https://github.com/dbowm91/synvoid/releases/tag/v1.0.0
[0.9.0]: https://github.com/dbowm91/synvoid/releases/tag/v0.9.0
[0.1.0]: https://github.com/dbowm91/synvoid/releases/tag/v0.1.0
