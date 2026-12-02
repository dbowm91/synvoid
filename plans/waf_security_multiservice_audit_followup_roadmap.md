# WAF Security and Multi-Service Audit Follow-Up Roadmap

Status: **IMPLEMENTED (2026-12-01)** — Phases 01–06 and 08 are implemented and
carry their own evidence; 02, 05 and 08 also carry a corrective/wiring note
from review or integration, and 03's raw-pass coverage is narrower than its
design text (SSTI, LDAP, XPath and open redirect still scan only the lossy
view). Phase 07 is **partial**: O2/O3/O4/O7 and the O10 user-agent allocation
landed, O1 and O9 are deferred with reasons in that plan. Phase 09 stays
**proposed** because its D-A9 measurement gate has not been run; it was
neither shipped nor closed WONTFIX, since both require numbers.
Audit: read-only review at HEAD `a25c2c28` of the WAF detection path, the
general security surface, bot/AI-scraping defenses and single-instance
multi-service hosting, plus read-only probes against the live instance on
127.0.0.1:8082 (workspace report `synvoid-audit-2026-12-01.md`, not committed).
Every finding below was re-verified against the current sources by the lead.
The one finding the review first recorded wrongly (admin XFF trust) is
replaced in place by the real defect it hid: the YARA limiter's IP key (S1).
Registered in: `plans/roadmap.md`.
**Successor:** the follow-up corrective
`plans/waf_security_audit_followup_corrective_roadmap.md` (implemented
2026-12-02) closes the ten defects its audit found in this campaign, including
the two that reopened a claim registered here as closed (anomaly `enforce`
reachability and per-site client authentication).
Predecessor: `plans/waf_reload_truthfulness_corrective_roadmap.md` (implemented
2026-11-30, follow-up 2026-12-01). This campaign consumes its reload contract —
challenges stay startup-assembled and a reload carries state only — rather
than reopening it.
Depends on: nothing. Phases 01–06 and 08 are independent; Phase 07 follows 03
(same `normalize_all` body); Phase 09 follows 07.

## Why this campaign exists

The reload campaign made reload *truthful*. This audit asked a different
question — is each protection truthful about itself? — and found four answers:

1. **The challenge subsystem is a one-way funnel.** `ChallengeManager` is built
   once with PoW and CSS disabled (`src/waf/assembly.rs:264-296`), the PoW
   config field is written and never read (`crates/synvoid-waf/src/primitives.rs:75`),
   the PoW HTTP surface (`/_waf_pow_verify`, `/_waf_pow*.js`, `/_waf_pow.wasm`) is
   not routed anywhere, and `ChallengeManager::check_cookie` has no caller — so
   even a client that somehow solved a challenge is challenged again forever.
   `[defaults.pow_challenge].enabled` defaults to **true**, so the shipped
   default promises a challenge that cannot be passed.
2. **Two protections are inert by construction.** `anomaly_scoring.enabled`
   defaults to **true** and its threshold is never compared
   (`crates/synvoid-waf/src/attack_detection/config.rs:38`);
   `check_http2_smuggling(headers, &[], body)` passes an empty
   pseudo-header slice (`.../attack_detection/mod.rs:407`).
3. **A P0 routing defect hides in plain sight.** `Host: port` is never
   stripped before the exact vhost lookup, so every site on a non-default port
   must enumerate `domain:port` variants. Verified live:
   `Host: bench.test` -> 200, `Host: bench.test:8082` -> 404.
4. **The hot path pays for work it throws away.** Every request with a body is
   copied twice, every header is normalized even when the scan policy skips it,
   the behavioral stage formats a URL and lowercases every header name, and
   routing allocates three times before the first byte is proxied.

None of this contradicts the architecture. Each fix lands in the phase the
current design already has: detectors in `synvoid-waf`, composition in
`src/waf`, routing in `synvoid-proxy`, and handshake policy in `synvoid-tls`.

## Finding index

| ID | Sev | System | Finding | Phase |
|---|---|---|---|---|
| W1 | High | Challenge | ChallengeManager is built with `pow_enabled: false` and `css_enabled: false` (`src/waf/assembly.rs:264-296`); `enable_pow_challenge` is written at `src/waf/mod.rs:431` and read nowhere; the PoW page posts to `/_waf_pow_verify` and loads `/_waf_pow*.js` / `/_waf_pow.wasm` (`crates/synvoid-challenge/src/manager_pow.rs:245-327`) but `challenge_paths.rs` routes only `/_waf_css_challenge` and `/_waf_assets`; `check_cookie` (`manager.rs:411`) has no caller; per-site `enable_js_challenge`/`challenge_type`/`enable_css_honeypot` (`site/defensive.rs:1-15`) are unused; `[defaults.pow_challenge]` is named restart-required (`crates/synvoid-config/src/lib.rs:395`). | 01 |
| W2 | Medium | Detection | `AnomalyScoringConfig` defaults `enabled: true` (`attack_detection/config.rs:44-55`), `total_score` accumulates at `:343,373,387,458,472,566,591` and `threshold` is never read. Anomaly mode is first-hit-wins plus wasted scanning. | 04 |
| W3 | Medium | Detection | `check_http2_smuggling(headers, &[], body)` (`attack_detection/mod.rs:407`) can never reach `check_pseudo_header_manipulation` (`request_smuggling.rs:206-229`); hyper strips pseudo-headers before the WAF sees the `HeaderMap`. | 04 |
| W4 | High | Detection | No `Content-Encoding` decode or reject exists on the request path; `normalize_all` scans the raw body (`normalizer.rs:922`). A compressed body reaches an inflating upstream uninspected. No content-type gate either, so uploads are normalized as text. | 03 |
| W5 | Low | Detection | (a) `detect_in_headers` builds `HeaderScanPolicy::default()` (`detector_common.rs:285`), so `[attack_detection.header_scan]` is ignored for libinjection; (b) invalid-UTF-8 bodies lose `INVALID_UTF8` on the buffered path; (c) the `body_size:` 413 branch (`src/waf/mod.rs:1210-1240`) is unreachable in production because `startup_attack_detection_config` sets `max_request_body_size = None`. | 03, 04 |
| B1 | High | Bot | Identity is UA-substring matching only (`crates/synvoid-waf/src/bot.rs:217-282`); no forward-confirmed rDNS; `None` UA -> `Allowed` (`bot.rs:191-204`); `isbot` runs unconditionally with no kill switch (`bot.rs:230`). | 05 |
| B2 | Medium | Bot | The AI crawler list is a static config default (`crates/synvoid-config/src/defaults.rs:378`) missing Perplexity-User, YouBot, Diffbot, ImagesiftBot, Timpibot, Omgilibot, webzio and cohere-ai; no feed path. | 05 |
| B3 | Medium | Bot | `SiteBotConfig` overrides only `block_ai_crawlers` (`site/defensive.rs:1-15`); no `block_scrapers`, no per-site lists, no path/method exemption. | 05 |
| B4 | Low | Bot | Enforcement shape: AI -> 403, scraper -> tarpit, `curl`/`postman`/`python-requests`/`go-http-client` -> challenge (`src/waf/mod.rs:1382-1445`), with a per-request UA lowercase (`:1419`) and a full `HeaderMap` clone for allowlisted crawlers (`:954`). | 05 |
| S1 | Medium | Admin | `yara_rate_limit_layer` is the outermost layer (`src/admin/mod.rs:470`) and reads `ClientIp` (`src/admin/middleware/yara_rate_limit.rs:38-41`) before `extract_client_ip_middleware` (`:466-468`) has inserted it, so every caller is keyed `"unknown"` and shares one bucket. The admin auth limiter itself is correct: it reads the trusted-proxy-derived extension, and the raw-XFF fallback in `crates/synvoid-admin/src/rate_limit.rs` is unreachable behind the middleware. | 06 |
| S2 | Medium | Response | CORS emits the configured origin unconditionally, without validating the request `Origin` and without `Vary: Origin` (`crates/synvoid-http/src/headers.rs:66-108`); `allow_credentials` is independent. | 06 |
| S3 | Medium | Upstream | `skip_verify_reason` is used only for logging (`crates/synvoid-http-client/src/tls.rs:130,192`); no validation requires it. | 06 |
| S4 | Low | TLS | OCSP defaults to enabled but is inert without `ocsp_response_path` (`crates/synvoid-tls/src/cert_resolver.rs:79-99`); fail-open with a warning. | 06 |
| S5 | Medium | Response | Per-site `security_headers.enabled = false` cannot disable headers while `[security] global_security_headers` is true (it defaults true, `crates/synvoid-config/src/security.rs:11`); redirect/error builders gate on the global flag only (`response_helpers.rs:60`, `response_builder.rs:133,165`). | 06 |
| S6 | Low | Mixed | (a) upstream `Set-Cookie` flags are never hardened; (b) no cipher policy when `enable_tls_12_fallback` is on (`cert_resolver.rs:284-292`); (c) `www.` is stripped from both config and request hosts (`router.rs:409,298`) and the apex/`www` collision is not validated. | 06, 02 |
| M1 | High | Multi-service | `clean_domain` only lowercases and strips `www.` (`crates/synvoid-proxy/src/router.rs:409-411`); `extract_request_metadata` keeps the port (`crates/synvoid-http/src/request_parse.rs:40-45`). Live: `bench.test` -> 200, `bench.test:8082` -> 404. | 02 |
| M3 | Medium | Multi-service | Tenancy gaps: no per-site access-log path/retention (`site/misc.rs:5-10` is `enabled`/`format` only), mTLS is global (`crates/synvoid-config/src/tls.rs:212-217`), the TLS store has one process-wide `default_cert`, and raw TCP/UDP carry no vhost (`site/network.rs:validate_retired`). | 08 |
| O1 | Perf | Hot path | `normalize_all` copies the whole body twice (`normalizer.rs:922,929-934`); the `'static` bound is a leftover from the removed JoinSet fanout. | 07 |
| O2 | Perf | Hot path | Every header is normalized and name-interned (`normalizer.rs:912-920`) before the scan policy skips it (`attack_detection/mod.rs:685+`). | 07 |
| O3 | Perf | Hot path | `is_fast_path_safe` builds two `Vec`s per request via `all_values`/`all_raw_values` (`mod.rs:235-247`, `normalizer.rs:851-883`). | 07 |
| O4 | Perf | Hot path | Behavioral extraction `format!`s the URL and lowercases every header name (`behavioral.rs:105-121`). | 07 |
| O5 | Perf | Routing | `clean_domain` allocates, the exact lookup allocates an `Arc<str>` it does not need (`router.rs:1114`), and the wildcard path reverses into another `String`. | 02 |
| O6 | Perf | Routing | No per-connection route memo; keep-alive repeats the same Host and re-walks the tables. | 02 |
| O7 | Perf | Hot path | Per-IP `RwLock` write on every request through a moka cache (`behavioral.rs:64-97`); a hot IP serializes. | 07 |
| O8 | Perf | Detection | Up to 11 detectors each run their own automaton over path/query/headers/body (`attack_detection/mod.rs:540-600`). | 09 |
| O9 | Perf | Hot path | Site detector variants rebuild on the first request after every reload because the cache is cleared (`src/waf/mod.rs:727`) and the fingerprint includes the config generation (`site_attack_config.rs:178`). | 07 |
| O10 | Perf | Hot path | `headers.clone()` for allowlisted crawlers (`src/waf/mod.rs:954`) and `ua.to_lowercase()` (`:1419`). | 07 |

O5 and O6 are Phase 02 because the host-keying fix and the allocation fix are the
same edit to `route_with_table`; splitting them would mean touching the lookup
twice.

## Decisions

| ID | Decision | Resolution | Phase |
|---|---|---|---|
| D-A1 | Challenge disposition | **Resolved 2026-12-01: option A (wire the machinery) — the operator asked for the plans to be implemented as written.** Original text: **Requires sign-off before Phase 01 starts.** Option A (plan default): wire the machinery — construct from `[defaults.bot]`/`[defaults.pow_challenge]`/`[defaults.css_challenge]`, add the missing `/_waf_*` routes, and consult the verification cookie. Option B: delete the knobs, the page templates and the restart-required line, and make the bot stage block or tarpit instead of claiming a challenge it cannot issue. | 01 |
| D-A2 | Host canonicalization | Keep `www.` equivalence (no matching change for existing configs), strip ports from request and config domains, dedupe within a site, and reject an apex/`www` collision across sites at validation instead of letting the last map insert win. | 02 |
| D-A3 | Encoded request bodies | Fail closed: any request `Content-Encoding` other than `identity` is rejected 415 at framing. Decoding is a separate feature with its own expansion bounds. | 03 |
| D-A4 | Anomaly scoring | Truthful modes instead of a dead boolean: `off` / `telemetry` (default, today's behaviour but with the score exported) / `enforce` (weighted threshold, opt-in). `enabled` maps to `telemetry` so existing configs keep working. | 04 |
| D-A5 | H2 pseudo-headers | Delete the dead `&[]` call. Hyper does not expose pseudo-headers to the WAF, so real inspection needs a lower-level H2/H3 path — recorded as a non-goal, not pretended. | 04 |
| D-A6 | Bot identity | Forward-confirmed rDNS with `std::net::lookup_addr` + `lookup_host` on a bounded `spawn_blocking` pool, cached (positive 1 h, negative 10 min, 10k entries). Mismatch -> challenge; resolver failure/timeout -> today's behaviour (no new block). | 05 |
| D-A7 | YARA limiter key | Move `extract_client_ip_middleware` outside `yara_rate_limit_layer` so the documented per-IP budget actually keys per IP. No change to admin auth/bootstrap ordering. | 06 |
| D-A8 | Multi-tenant TLS | Per-SNI `ServerConfig` selection for per-site client auth; TCP SNI routing stays an explicit non-goal (raw TCP/UDP remain global port maps). | 08 |
| D-A9 | Detector merge | Go/no-go gate: `waf-body` p99 must improve by at least 15% at equal verdicts, or Phase 09 closes WONTFIX and the finding is registered as a decision rather than an open task. | 09 |

## Phase table

| Phase | Plan | Closes | Depends on | Status |
|---|---|---|---|---|
| 01 | `waf_security_audit_phase_01_challenge_verification.md` | W1 | — | Implemented (2026-12-01) |
| 02 | `waf_security_audit_phase_02_host_canonicalization.md` | M1, S6c, O5, O6 | — | Implemented (2026-12-01) |
| 03 | `waf_security_audit_phase_03_request_body_coverage.md` | W4, W5b, W5c | — | Implemented (2026-12-01) |
| 04 | `waf_security_audit_phase_04_detection_truthfulness.md` | W2, W3, W5a | — | Implemented (2026-12-01) |
| 05 | `waf_security_audit_phase_05_bot_identity.md` | B1, B2, B3, B4 | — | Implemented (2026-12-01) |
| 06 | `waf_security_audit_phase_06_control_plane_hardening.md` | S1–S6 | — | Implemented (2026-12-01) |
| 07 | `waf_security_audit_phase_07_waf_hot_path.md` | O2–O4, O7, O10 (part) | 03 | Implemented, partial: O1/O9 deferred (see its Evidence) |
| 08 | `waf_security_audit_phase_08_multitenant_operations.md` | M3 | — | Implemented + wired (2026-12-01); listener-level TOML out of scope |
| 09 | `waf_security_audit_phase_09_merged_detector_automaton.md` | O8 | 07 | Proposed — gate not measured (see status note) |

## Sequencing and non-goals

Phases 01, 02, 03, 04, 05, 06 and 08 are independent and may run in any order;
01 and 02 are the two user-visible defects and should go first. Phase 07 must
follow 03 because both rewrite `normalize_all`. Phase 09 follows 07 so the
per-request allocation baseline is stable before the automaton experiment is
measured.

Explicit non-goals, so they are not silently absorbed by a phase:

- **True HTTP/2 pseudo-header inspection.** Hyper normalizes the frame before
  any WAF code runs. Doing this properly means an inbound H2 stack owned by
  `synvoid-http`; it is a project, not a fix.
- **TCP SNI routing / UDP vhosts.** Raw transport stays a global port map.
- **Per-tenant certificate isolation.** Phase 08 covers per-site client auth
  and per-listener defaults; separate trust stores are not in scope.
- **Upstream response-body decompression policy.** Not touched; Phase 06 only
  hardens cookie flags on the existing transform.
- **Anomaly enforcement by default.** Phase 04 ships the mode; enabling it is
  an operator decision and a separate tuning exercise.

