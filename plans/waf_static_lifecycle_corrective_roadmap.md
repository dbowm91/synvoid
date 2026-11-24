# WAF, Static Serving, and Worker Lifecycle Corrective Roadmap

Status: **PLANNED** (2026-11-24). No code has been written. This campaign is
registered so that the read-only review findings are tracked, ordered work.
Baseline: `260eacc6` (all line references in this campaign are against that
commit).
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
| F1 | High | WAF | Config reload swaps `ConfigManager`; the serving `Arc<WafCore>` retains startup policy. Reload logs success. (`src/server/mod.rs:98`, `:808-822`; `src/worker/unified_server/lifecycle.rs:382-389`) | 01 |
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
| F15 | Unverified | Minify | The worker always uses `locations.first()` as its source root while the handler sends a location-relative path. Whether a multi-location site can actually mismatch is not established. (`src/worker/response_builder.rs:36`) | 03 |

## Decision gates

These are operator-visible policy choices. Each phase that needs a gate is
blocked on it; phases 02, 03, 04, 05 and 07 have recommended defaults recorded
in their own documents and can proceed on those defaults if no answer is
given. No gate has been answered as of 2026-11-24.

| Gate | Question | Recommendation | Phase |
|---|---|---|---|
| D1 | On reload, rebuild the serving WAF, or refuse WAF-affecting changes and report restart-required? | Rebuild atomically, carry stateful components across the swap (rate-limit counters, IP feed, threat level) so a reload cannot clear enforcement state; keep listener changes restart-required. | 01 |
| D2 | Representation validators: one strong ETag per variant, or a weak validator plus `Vary`? | Strong ETag computed over the served bytes, per representation, with `Vary: Accept-Encoding` whenever more than one variant exists. Weak validators keep 304 correct but make range and cache behaviour coarser. | 02 |
| D3 | Keep the worker's disk-cache writes, or delete them? | Delete the worker-side disk writes unless a reader is added in the same phase. The in-memory cache is the one actually consulted; dead files are a disk-growth bug with no benefit. | 03 |
| D4 | Multi-location sites: pass an explicit location identity to the CPU task, or document first-location-only? | Pass the identity. Documenting a wrong-file behaviour in a static server is not a defensible limit. | 03 |
| D5 | ASN scraping: wire it into the pipeline, or remove the config surface? | Wire it, consistent with the 2026-11-20 "wire dead components" decision. Fail-open with an explicit `no_geoip` health state when no provider exists, never a silent allow. | 06 |
| D6 | Honeypot shutdown: bounded wait for in-flight handlers, or accept the loss with a truthful drop reason? | Bounded wait inside the existing shutdown budget, then a distinct drop reason and counter. Losing a security-telemetry row silently is the one outcome to avoid. | 07 |

## Phase table

| Phase | Plan | Closes | Depends on | Status |
|---|---|---|---|---|
| 01 | `waf_static_lifecycle_phase_01_waf_policy_reload.md` | F1, D1 | — | Planned |
| 02 | `waf_static_lifecycle_phase_02_static_representations.md` | F2, D2 | — | Planned |
| 03 | `waf_static_lifecycle_phase_03_minifier_cache_identity.md` | F3, F7, F11, F14, F15, D3, D4 | 02 (same response path) | Planned |
| 04 | `waf_static_lifecycle_phase_04_worker_path_containment.md` | F12 | 03 (same worker files) | Planned |
| 05 | `waf_static_lifecycle_phase_05_rule_feed_truth.md` | F8, F9, F10 | — | Planned |
| 06 | `waf_static_lifecycle_phase_06_asn_enforcement.md` | F4, D5 | — | Planned |
| 07 | `waf_static_lifecycle_phase_07_worker_lifecycle.md` | F5, F6, F13, D6 | — | Planned |
| 08 | `waf_static_lifecycle_phase_08_guards_docs_closeout.md` | All; closeout | 01–07 | Planned |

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
- The worker's on-disk cache, if retained, is written and read through one
  directory convention, and writes are atomic.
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
