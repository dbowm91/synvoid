# WAF Security Audit Follow-Up Corrective Roadmap

Status: **IMPLEMENTED (2026-12-02)** — all six phases are closed, each with its
own Evidence block and its named `--profile ci` tests passing.
Decisions **D-C1–D-C6 were signed off 2026-12-02 as option A**; the selected
variant is named in the table below and repeated in each phase plan's header.
**Guard coverage, stated precisely:** phases 03 and 06 carry a complete
revert-guard matrix (every named test fails when its fix is reverted, 7/7 and
6/6). Phases 01, 02, 04 and 05 carry one executed reversal each — enough to
show the guard is not vacuous — plus inspection of the remaining behaviour;
each of those four plans names the reversal that actually ran and says which
did not. No new dependency: `crates/synvoid-config` still has no `synvoid-waf`
or `synvoid-http` edge, and the unknown-top-level-key tolerance test in
`main_config.rs` still passes.
Audit: read-only review of the implemented follow-up campaign at HEAD
`cbbaa10b` (commits `a25c2c28..cbbaa10b`), 2026-12-01. The review read the
shipped code rather than the phase tests, re-verified every call site cited
below, and ran no build or runtime probe. Ten defects were found; two reopen a
claim the campaign registered as closed.
Registered in: `plans/roadmap.md`.
Campaign: corrective of `plans/waf_security_multiservice_audit_followup_roadmap.md`
(implemented 2026-12-01, with its own corrective notes on predecessor phases
02, 05 and 08).
Predecessor: that campaign. This corrective consumes its decisions — **D-A1**
(wire the challenge machinery rather than delete it) and **D-A3** (fail closed
on encoded request bodies) — and does not reopen them.
Depends on: nothing. Phases 01–06 are independent, with two exceptions: Phase
02 and Phase 05 both edit `src/waf/` and must not run concurrently, and Phase
03 hardens the challenge surface that predecessor Phase 01 created.

## Why this corrective exists

The follow-up campaign closed eight of nine phases and left Phase 07 partial
and Phase 09 proposed. Most of it holds: host canonicalization, the encoding
fail-closed, CORS, the YARA layer order, the cipher allowlist, the behavioral
sharding and the raw-body pass all survived an adversarial read.

Two load-bearing claims did not:

1. **Phase 04's `enforce` mode cannot be selected by an operator.** The section
   the campaign added to `docs/ATTACK_DETECTION.md` tells operators to set
   `[attack_detection.anomaly_scoring] mode = "enforce"`, but `MainConfig`
   has no such table and unknown top-level keys are ignored by design. The
   only producer of the detector config ignores the file entirely, so
   `resolved_mode()` is always Telemetry, `threshold` still has no decision,
   and `synvoid_waf_anomaly_enforced_total` can never increment. This is the
   same class of defect — a control that reports itself — the campaign was
   created to remove.
2. **Phase 08's per-site client authentication is opt-in by the attacker.**
   The handshake `ServerConfig` is selected from the ClientHello SNI, and a
   client that omits SNI, sends an unmatched SNI, or fragments the hello
   receives the global config. Routing then follows `Host`, and no layer
   checks a peer certificate, so `require = true` can be reached
   unauthenticated. The route is also documented with a listener-level table
   that cannot parse.

The remaining eight are smaller: one open redirect in the new PoW route, a
task/file-descriptor leak in the new site-log registry, a resolver bound that
does not survive timeouts, a silent reload gap for four `[defaults.bot]` keys,
a challenge cookie that is unusable on plaintext listeners, IPv4-mapped peers
that can never verify as crawlers, and a rotation stamp that can overwrite a
segment.

## Finding index

| ID | Sev | System | Finding | Phase |
|---|---|---|---|---|
| C1 | High | Detection | `[attack_detection.anomaly_scoring]` is documented (`docs/ATTACK_DETECTION.md:356-378`, added by `1efdf295`) but is not a field of `MainConfig` (`crates/synvoid-config/src/main_config.rs:74-150`); unknown top-level keys are ignored by design (`:581-585`). `startup_attack_detection_config()` (`src/waf/mod.rs:426-431`) builds defaults only, and every call site passes it or `None` (`src/server/mod.rs:983`, `src/server/resources.rs:329`). `enforce` is unreachable, so the threshold still decides nothing. | 01 |
| C2 | High | TLS | Per-site client auth is chosen by SNI: `TenantServerConfigs::select` falls back to `global` (`crates/synvoid-tls/src/tenant.rs:263`), `peek_sni_name` returns `None` on absent, unknown, partial or >4096-byte hellos (`src/tls/server.rs:1012-1022`), and `TlsInfo` is hardcoded unauthenticated (`src/tls/server.rs:701-707`, `src/http/eggserve_h1.rs:1452-1458`). Only `src/tls/tenancy.rs:64` reads `client_auth.require`. A client can handshake with no or foreign SNI and then send `Host: <protected site>`. | 02 |
| C3 | Medium | TLS/docs | `docs/CONFIGURATION.md:822-825` documents `[[http.listeners]] tls.client_auth = { ... }`, but the listener schema is `pub tls: bool` (`crates/synvoid-config/src/listener.rs:47`), so the example is a type error; `tenant_config_plan` always emits `listeners: Vec::new()` (`src/tls/tenancy.rs:41`), so the documented listener tier does not exist. | 02 |
| C4 | Medium | Challenge | `verify_redirect_target` returns the referer path verbatim when the authority matches `Host` (`crates/synvoid-http/src/challenge_paths.rs:460-489`, return at `:486`). A same-origin referer with a path of `//evil.com` yields `Location: //evil.com` (scheme-relative), and `/evil.com` is normalized to the same by Chromium and Firefox. | 03 |
| C5 | Medium | Logging | `spawn_writer` holds `Arc<SiteLogSink>` while the sink owns `tx` (`src/log_controller.rs:164-176`), so `rx.recv()` never completes; `reconcile` only flushes and drops the map entry (`:390-441`). Each removed or re-pathed site leaks one task and one file descriptor, and the old file stays open. | 04 |
| C6 | Medium | Bot/DNS | The semaphore permit is owned by the outer timeout task (`crates/synvoid-waf/src/crawler_verify.rs:449-472`); when `lookup_timeout` expires the permit is released while the `spawn_blocking` resolve keeps running. An attacker whose PTR answers slowly can pile up blocking threads toward the pool ceiling. | 05 |
| C7 | Low/Med | Reload | `challenge_config_from` reads `challenge_cookie_name`, `enable_css_honeypot`, `challenge_max_attempts` and `challenge_rate_limit_window_secs` (`src/waf/assembly.rs:241-291`); `WafCore::rebuild` keeps the previous manager (`src/waf/mod.rs:709`, `:742`); `restart_required_diff` names only `[defaults.pow_challenge]`/`[defaults.css_challenge]` (`crates/synvoid-config/src/lib.rs:438-448`). A reload that tightens the attempt limit reports success and changes nothing. | 06 |
| C8 | Low | Challenge | `format_secure_http_only_cookie` always appends `Secure` (`crates/synvoid-http/src/response_helpers.rs:118-123`) and the generated page writes `; Secure` itself (`crates/synvoid-challenge/src/manager_pow.rs:305-310`). Browsers discard that cookie over `http`, so a challenged client on a plaintext listener can never pass. `docs/BOT_PROTECTION.md` does not mention TLS. | 03 |
| C9 | Low | Bot/DNS | `is_public_address` (`src/waf/assembly.rs:337-356`) and `ReverseRecord::confirms` (`crates/synvoid-waf/src/crawler_verify.rs:211-224`) compare exact `IpAddr`s, so an IPv4 client on a `::` listener (`::ffff:a.b.c.d`) is never in a v4 forward set and mapped private addresses pass the public gate. Real crawlers become `Unverified` on dual-stack listeners. | 05 |
| C10 | Low | Logging | `rotated_path` stamps seconds only and `rotate_locked` ignores `rename`'s result (`src/log_controller.rs:136-141`, `:257-264`), so two rotations in one second overwrite a segment; a failed reopen (`writer = None`) silently discards lines without `record_write_error` (`:219-232`). | 04 |

C10 is a pre-existing rotation weakness surfaced by the new per-site surface;
it is scheduled with C5 because both are the registry's lifecycle.

## Decisions (signed off 2026-12-02)

All six were signed off as option A. Where the decision memo split A into
variants, the selected one is named in the table (D-C1 A1 rather than A2 or C;
D-C5 A rather than A′ or B). The variants that were considered and not selected
stay named so the reasoning is not lost. Each phase plan repeats the resolution
in its header and drops the unselected branches from its Design and Tests.

| ID | Decision | Resolution | Phase |
|---|---|---|---|
| D-C1 | How to close C1 | **Signed off 2026-12-02 — A1.** Add `[attack_detection.anomaly_scoring]` to `MainConfig`, project it into the detector config, and validate it at load. Not selected: A2 (move the whole detector table), B (delete the doc section), C (per-site mode). | 01 |
| D-C2 | SNI-less and mismatched connections | **Signed off 2026-12-02 — A.** Enforce per request: a site with `client_auth.require` rejects a connection whose authenticated identity and negotiated SNI do not match the routed host. Not selected: B (abort SNI-less handshakes — insufficient alone and listener-wide), C (reject Host ≠ SNI for every site). | 02 |
| D-C3 | Challenges on plaintext listeners | **Signed off 2026-12-02 — A.** Support them with scheme-aware `Secure` (server cookie and page script) and document that a plaintext PoW cookie is not confidential. Not selected: B (refuse to assemble without TLS — wrong behind a TLS-terminating proxy). | 03 |
| D-C4 | Two sites declaring one `logging.path` | **Signed off 2026-12-02 — A.** Reject at load naming both site ids. Not selected: B (warn and share — needs a path-keyed sink to be correct). | 04 |
| D-C5 | Resolver timeout semantics | **Signed off 2026-12-02 — A.** Hold the permit until the blocking resolve returns; keep a slow-lookup metric and rely on the OS resolver budget. Not selected: A′ (counter guard that keeps the timeout), B (dedicated DNS pool). | 05 |
| D-C6 | Scope of the restart-required comparison | **Signed off 2026-12-02 — A.** Compare exactly the four `[defaults.bot]` fields that feed `ChallengeConfig`, so reloadable bot fields do not produce false reports. Not selected: B (rebuild the engine), C (make the two numeric rate-limit fields live). | 06 |

## Phase table

| Phase | Plan | Closes | Depends on | Status |
|---|---|---|---|---|
| 01 | `waf_security_audit_corrective_phase_01_anomaly_mode_reachability.md` | C1 | — | **Implemented 2026-12-02** |
| 02 | `waf_security_audit_corrective_phase_02_handshake_site_binding.md` | C2, C3 | — | **Implemented 2026-12-02** |
| 03 | `waf_security_audit_corrective_phase_03_challenge_route_hardening.md` | C4, C8 | — | **Implemented 2026-12-02** |
| 04 | `waf_security_audit_corrective_phase_04_site_log_lifecycle.md` | C5, C10 | — | **Implemented 2026-12-02** |
| 05 | `waf_security_audit_corrective_phase_05_crawler_bounds.md` | C6, C9 | — | **Implemented 2026-12-02** |
| 06 | `waf_security_audit_corrective_phase_06_bot_table_reload_truth.md` | C7 | — | **Implemented 2026-12-02** |

## Evidence rules

- A phase updates only its own plan: its `Status` line and an **Evidence**
  block with the files, symbols and tests that landed.
- A phase is closed only when its named tests pass under `--profile ci` and
  each guard fails when the fix is reverted. A test that only asserts the new
  happy path is not evidence.
- The corrective roadmap's status changes only when all six phases are closed,
  and the predecessor roadmap gains a one-line pointer at that moment.
- No new dependency. `crates/synvoid-config` must not gain a dependency on
  `synvoid-waf` or `synvoid-http`.
- Every claim about a shipped surface is checked against the code, not the
  phase text that introduced it.

## Non-goals

- Reopening D-A1 or D-A3.
- A global `deny_unknown_fields` for `main.toml` (C1 fixes one table; the
  tolerance test at `main_config.rs:581-585` stays).
- Implementing the listener-level TLS table (C3 is closed by correcting the
  documentation, not by adding a schema).
- Per-site anomaly configuration (predecessor Phase 04 non-goal).
- Request decompression, H2 pseudo-header inspection, static-path TOCTOU, and
  the crawler queue's fail-open policy (Phase 05 documents and measures it).

## Order and file ownership

Phase 01: `crates/synvoid-config/src/main_config.rs`, `crates/synvoid-config/src/lib.rs`,
`src/waf/mod.rs`, `src/server/mod.rs`, `src/server/resources.rs`,
`docs/ATTACK_DETECTION.md`.
Phase 02: `crates/synvoid-tls/src/tenant.rs`, `src/tls/server.rs`, `src/tls/tenancy.rs`,
`src/http/eggserve_h1.rs`, `src/http/request_preparation.rs`, `docs/CONFIGURATION.md`.
Phase 03: `crates/synvoid-http/src/challenge_paths.rs`, `crates/synvoid-http/src/response_helpers.rs`,
`crates/synvoid-challenge/src/manager_pow.rs`, `src/http/request_preparation.rs`,
`docs/BOT_PROTECTION.md`.
Phase 04: `src/log_controller.rs`, `crates/synvoid-config/src/site/misc.rs`,
`src/admin/mod.rs`, `docs/CONFIGURATION.md`.
Phase 05: `crates/synvoid-waf/src/crawler_verify.rs`, `src/waf/assembly.rs`,
`docs/BOT_PROTECTION.md`.
Phase 06: `crates/synvoid-config/src/lib.rs`, `src/waf/assembly.rs` (comment only),
`docs/CONFIGURATION.md`.
