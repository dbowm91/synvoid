# WAF, Static Serving, and Worker Lifecycle Corrective Roadmap

Status: **REOPENED (2026-11-30)**. Seven of the eight phases remain
implemented and verified; Phase 01 (F1, High) does not hold for the default
build, for the documented `synvoid --rehash` workflow, or for a multi-worker
deployment, and its shared reload rebuilds from an in-memory `main` snapshot
that `reload_all()` never re-reads. A read-only audit on 2026-11-30 established
this against the current tree and recorded it as findings R1–R11 in
`plans/waf_reload_truthfulness_corrective_roadmap.md`, the registered
successor. The original closeout remains the historical record for Phases
02–08 and is corrected by pointer in Phase 07 of the successor, not rewritten:
`architecture/waf_static_lifecycle_corrective_closeout.md`. The review that
opened this campaign ran against baseline `260eacc6`; all original line
references are against that commit.
Audit: read-only review of the WAF, the minification worker, and the
concurrency/task-ownership model on 2026-11-24. The review ran no builds, no
tests, and no live traffic; every finding below was re-verified line by line
against the source by the reviewing session, and the two claims that could not
be confirmed are labelled **unverified** rather than promoted to findings.
Registered in: `plans/roadmap.md`.
Predecessor: `plans/yara_honeypot_residual_corrective_roadmap.md` (closed
2026-11-21). This campaign is not a residual of that one: none of F1–F4 or
F7–F14 come from the just-committed campaign. F5 and F6 sit in honeypot
lifecycle code that campaign touched, and they narrow one of its claims
(see F5).
Depends on: nothing. Phases 01, 02, 05 and 06 are independent of each other.

## Why this corrective exists

The review asked whether three live subsystems were trustworthy. They are
mostly well-built — request framing is fail-closed, WAF normalization is real,
YARA delivery is bounded and digest-checked, and task shutdown enforces
deadlines. The defects are the failure mode this repository has corrected
before: a capability is assembled, reported as working, and does not reach the
path that would enforce it, or a response describes bytes other than the ones
it returns.

Three of them are operator-visible in a way that matters:

- WAF policy edited and reloaded keeps enforcing the startup rules, while the
  reload reports success (F1);
- static responses declare a `Content-Length` (and `ETag`) computed from the
  source file while returning minified or precompressed bytes (F2). Compression
  is enabled by default;
- the ASN scraping feature is constructed and stored but never consulted, so a
  configured threshold enforces nothing (F4).

The rest are cache-identity, state-reporting, and shutdown-ownership defects
that produce stale content, wrong admin responses, and lost telemetry rows at
shutdown.

## Finding index

| ID | Sev | System | Finding | Phase |
|---|---|---|---|---|
| F1 | High | WAF | Config reload swaps `ConfigManager`; the serving `Arc<WafCore>` retains startup policy. Reload logs success. (`src/server/mod.rs:98`, `:808-822`; `src/worker/unified_server/lifecycle.rs:382-389`) | 01 (reopened 2026-11-30; R2, R6; route gating is R1 in successor Phase 02) |
| F2 | High | Static | `Content-Length`/`ETag` derive from the source file, then minified or `.br`/`.gz` bytes are returned with those headers; dispatch copies them verbatim. (`crates/synvoid-static-files/src/lib.rs:541-542`, `:565-576`, `:659-663`; `crates/synvoid-http/src/static_backend_dispatch.rs:51-56`; compression default `lib.rs:153`) | 02 |
| F3 | Medium | Minify | gzip/br cache entries are reused without a source-version check, though identity entries are mtime-checked. Stale until TTL (3600 s default). (`src/worker/response_builder.rs:57` vs `:86-88`, `:116-117`; `crates/synvoid-static-files/src/minifier.rs:207-211`) | 03 |
| F4 | Medium | WAF | `AsnTracker` is assembled and stored but never called by the request pipeline. (`src/waf/mod.rs:248`, `:422`, `:451-520`; `src/waf/asn_tracker.rs:84` has no caller) | 06 |
| F5 | Medium | Honeypot | Accepted connection handlers are detached; the accept loop joins only itself, then writer intake closes and in-flight records are dropped. (`crates/synvoid-honeypot/src/listener.rs:266`, `:348`, `:634`; `src/runner.rs:525`) | 07 |
| F6 | Medium | Honeypot | `stop()` takes the runner and task handle before the 10 s bound; on expiry the task detaches and cleanup is skipped. (`crates/synvoid-honeypot/src/controller.rs:253-265`, `:268-270`) | 07 |
| F7 | Medium | Minify | Worker writes the disk cache under `…/minified/<site>/<site>/…`; the handler reads `…/minified/<site>/…`, so those files are never served and accumulate. (`minifier.rs:151`, `:460`, `:484` vs `lib.rs:242`, `:593-598`) | 03 |
| F8 | Medium | WAF | Manual apply never updates `current_version`/`last_update`; the admin response names the previous version as applied. (`src/waf/rule_feed.rs:585-600`; `src/admin/handlers/rule_feed.rs:152-163`) | 05 |
| F9 | Medium | WAF | `check_for_updates` returns the current version regardless of what was fetched; the handler maps any value to `updated: true`. (`src/waf/rule_feed.rs:729-732`; `src/admin/handlers/rule_feed.rs:92-105`) | 05 |
| F10 | Medium | WAF | Overlapping refreshes share one `downloaded_rules` slot and then record their own version, so applied rules and the reported version can diverge. (`src/waf/rule_feed.rs:490-497`, `:585-597`) | 05 |
| F11 | Medium | Minify | Caches are created only when absent, so reload cannot change minify limits or drop removed sites; eviction is by entry count with no byte budget. (`src/worker/response_builder.rs:228`; `minifier.rs:224`) | 03 |
| F12 | Medium | Worker | The CPU lane joins the requested path to the source root and reads/writes it with no containment check. The HTTP handler canonicalises; the IPC boundary does not. (`src/worker/response_builder.rs:41`, `:316`) | 04 |
| F13 | Low | Worker | The compression queue is an uncapped `Vec`; a poisoned lock silently disables it. (`src/worker/cpu_task/state.rs:34`; `response_builder.rs:159`, `:601-605`) | 07 |
| F14 | Low | Minify | Cold cache misses are not counted (`entries.get(key)?` returns before the counter), so the reported hit rate is inflated. (`minifier.rs:204-213`) | 03 |
| F15 | Resolved | Minify | The worker always uses `locations.first()` as its source root while the handler sends a location-relative path. Whether a multi-location site can actually mismatch is not established. (`src/worker/response_builder.rs:36`) — resolved by D4 (landed 2026-11-30); evidence in the closeout and the reload/cache tests | 03 |

## Resolved decisions

Signed off 2026-11-24. These are binding for the phase plans and replace the
open gates in the roadmap's first draft.

| Gate | Decision | Phase |
|---|---|---|
| D1 | Reload atomically: rebuild the serving WAF from the reloaded configuration and swap it, carrying stateful components (rate-limit counters, IP feed, threat level) across the swap so a reload cannot clear enforcement state. Listener changes stay restart-required. | 01 |
| D2 | Strong ETag per representation, computed over the served bytes, with `Vary: Accept-Encoding` whenever more than one variant exists. No weak-validator fallback. | 02 |
| D3 | Delete the worker's on-disk minified-cache writes. The in-memory, generation-aware cache is the only cache the worker consults; the handler's sidecar read path is unchanged. | 03 |
| D4 | Pass an explicit location identity to the CPU task and resolve the source root by that identity; reject an unknown identity. First-location-only is not an acceptable limit. | 03 |
| D5 | Wire ASN scraping into the request pipeline. Fail open only with an explicit `no_geoip` health state and a counter, never a silent allow. | 06 |
| D6 | Bound the wait for in-flight honeypot handlers inside the existing shutdown budget, then record a distinct drop reason and counter. | 07 |

## Phase table

| Phase | Plan | Closes | Depends on | Status |
|---|---|---|---|---|
| 01 | `waf_static_lifecycle_phase_01_waf_policy_reload.md` | F1 | — | Reopened (R1, R2, R6) |
| 02 | `waf_static_lifecycle_phase_02_static_representations.md` | F2 | — | Implemented |
| 03 | `waf_static_lifecycle_phase_03_minifier_cache_identity.md` | F3, F7, F11, F14, F15 | 02 (same response path) | Implemented |
| 04 | `waf_static_lifecycle_phase_04_worker_path_containment.md` | F12 | 03 (same worker files) | Implemented |
| 05 | `waf_static_lifecycle_phase_05_rule_feed_truth.md` | F8, F9, F10 | — | Implemented |
| 06 | `waf_static_lifecycle_phase_06_asn_enforcement.md` | F4 | — | Implemented |
| 07 | `waf_static_lifecycle_phase_07_worker_lifecycle.md` | F5, F6, F13 | — | Implemented |
| 08 | `waf_static_lifecycle_phase_08_guards_docs_closeout.md` | All; closeout | 01–07 | Implemented |

Phase 01 and Phase 02 are the High findings and should run first. They touch
disjoint files (`src/server`, `src/worker/unified_server/lifecycle.rs` versus
`crates/synvoid-static-files`), so they can run in parallel. Phase 03 follows
02 because both change `lib.rs`'s representation selection; Phase 04 follows 03
because both change `src/worker/response_builder.rs`. Phase 05, 06 and 07 are
independent of the static path and of each other, and can run in parallel with
01–04 by file ownership.

## Exit criteria

- A policy edit followed by a reload changes the decision the WAF makes; a
  reload that cannot be applied says so and names what needs a restart.
- Every static response's `Content-Length` equals the length of the bytes it
  returns, for identity, minified, sidecar-precompressed and on-the-fly
  compressed bodies; `ETag` identifies the representation it was served with;
  a 304 is only returned when the presented validator matches that
  representation.
- A source edit invalidates every cached encoding of that source, not only the
  identity entry.
- The worker writes no on-disk minified cache; the in-memory cache is the only
  one it consults, stale double-nested files are removed and counted, and the
  handler's sidecar read path still works.
- The CPU task lane rejects a path that resolves outside the configured source
  root, for both reads and writes.
- The admin rule-feed endpoints report the version actually applied and whether
  a fetch found something new.
- A configured ASN threshold either enforces, or `/health` says why it cannot.
- Honeypot shutdown drains in-flight handlers within the budget; a stop that
  times out leaves the controller owning a known, aborted task and still runs
  its cleanup.
- `cargo xtask verify` covers the new behaviour with named steps, and the repo
  guards fail if a later change reintroduces any of these shapes.

## Out of scope

- Rewriting the vendored `minify-html-compat` fork.
- Replacing the HTTP/1 writer or changing its framing rules.
- Live attack fuzzing of the WAF; the review's normalization and framing
  checks were static and are not a substitute for a fuzz campaign.
- Mesh-side configuration propagation for WAF policy (mesh builds refuse hot
  reload today; Phase 01 makes that refusal explicit rather than changing it).
- Raising any jail, CPU, or upload size bound.
