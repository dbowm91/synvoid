# WAF, Static Serving, and Worker Lifecycle Corrective — Closeout

> Phase 01 was reopened 2026-11-30 by the reload-truthfulness audit; see
> `plans/waf_reload_truthfulness_corrective_roadmap.md`. Phases 02–08 remain
> as recorded. The F1 row below describes the state at closeout, not the
> current tree.

Status: **COMPLETE (2026-11-26)**.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Phases: `plans/waf_static_lifecycle_phase_0{1..8}_*.md`.
Baseline when the review was written: `260eacc6`. This closeout was written
against a worktree at `1d008288` plus the campaign's uncommitted changes.

This document records what the campaign changed, how each finding is proven,
and — in the same voice as the review that started it — what remains untrue or
unproven. Nothing here is committed; the worktree is the evidence.

## 1. Finding → phase → proof

| Finding | Severity | Phase | What now happens | Executable proof |
|---|---|---|---|---|
| **F1** reload swaps `ConfigManager` only | High | 01 | `WafCore` is rebuilt and swapped through `WafHandle` (`ArcSwap`) with a generation counter; the accept loop and TLS lane load one snapshot per request. `reload_waf_policy` is shared by `UnifiedServer::reload_config`, the supervisor IPC branch, and the admin `POST /config/reload`. | `waf::reload_tests` (5): endpoint block applied, new rate limit value, spent counters preserved, one generation per rebuild, new core published |
| **F2** `Content-Length`/`ETag` describe the source, not the served bytes | High | 02 | `serve_file` funnels every branch through one `finish` that derives length and a strong `"sha256-…"` validator from the served representation; `Vary: Accept-Encoding`; `If-None-Match` beats `If-Modified-Since`; ranges identity-only and `206` carries no `ETag`; `HEAD` returns GET headers without a body; stale sidecars are not served. | `synvoid-static-files` lib (29), incl. `identity_response_declares_the_length_it_serves`, `gzip_sidecar_declares_the_compressed_length`, `conditional_uses_the_served_representation_validator`, `range_with_accept_encoding_serves_identity_bytes`, `stale_sidecar_is_not_served`, `head_reports_the_length_it_would_send` |
| **F3** gzip/br entries reused without a source-version check | Medium | 03 | `CacheKey` carries `source_version` (ns mtime, length, identity, hash of the read bytes); every encoding is keyed and invalidated by it. | `stale_source_brotli_variant_returns_bytes_from_new_content`, stale-gzip, same-second-rewrite |
| **F4** ASN tracker assembled, never consulted | Medium | 06 | `check_asn` folded after endpoint policy and before honeypot; denial is a `Drop` with `EnforcementSource::AsnPolicy` / `EnforcementReason::AsnScrapingBlocked`; lookup failure is counted and reported. | `waf::enforcement_pipeline_tests` (ASN block, whitelist, disabled, no-provider, fold, reload carry) + `tools/synvoid-repo-guards/tests/asn_enforcement_guard.rs` (4, mutation-tested) |
| **F5** detached handlers lose their final record | Medium | 07 | Handlers are counted before spawn by an RAII guard; admission closes before the wait; `shutdown` drains for `min(connection_timeout_ms + 1s, 5s)` and counts drained/abandoned; storage drops distinguish `queue_full` from `writer_closed`. | `tracked_handler_is_counted_before_spawn_and_drained_before_writer_shutdown`, plus `honeypot_shutdown_handlers_drained`/`_abandoned` |
| **F6** timed-out stop detaches the runner | Medium | 07 | Stop serializes, keeps ownership until the outcome is known, aborts and joins on timeout, returns a typed error, and always resumes the port manager and clears pause state. | `stop_timeout_aborts_joins_and_always_clears_pause_state`, `stop_is_idempotent_after_task_has_been_joined` |
| **F7** worker writes `…/<site>/<site>/…`, handler reads `…/<site>/…` | Medium | 03 | All worker disk-cache writes were deleted (D3); a bounded startup sweep removes the legacy double-nested tree for every configured site, including disabled ones. | `worker_minify_request_does_not_write_cache_files_and_sweep_removes_legacy_file`, `startup_sweep_removes_legacy_cache_for_disabled_site` |
| **F8** manual apply never records the applied generation | Medium | 05 | `apply_pending` is the single pending→applied transition and writes `current_version`/`last_update` from the generation it applied; the admin response names that generation. | `manual_apply_records_and_returns_applied_generation`, `rule_feed_apply_guard.rs` |
| **F9** `check_for_updates` reports the current version regardless | Medium | 05 | `refresh()` returns `CheckOutcome::{NoChange, Fetched{version, applied}}`; `last_check` advances even on failure and stays distinct from `last_update`. | `check_no_change_reports_installed_version_without_update`, `check_reports_pending_version_when_auto_apply_is_disabled`, `failed_fetch_records_error_without_mutating_active_generation` |
| **F10** overlapping refreshes diverge | Medium | 05 | A `refresh_guard` mutex spans fetch+record+apply for both the periodic task and the admin endpoint; `ApplyError::Superseded` refuses a pending generation that changed mid-apply. | `concurrent_refreshes_apply_each_serialized_generation`, `apply_rejects_superseded_pending_generation`, `applied_version_and_patterns_survive_manager_reconstruction` |
| **F11** reload cannot change minify limits or drop removed sites | Medium | 03 | `init_minifier_caches` reconciles on reload (keep equal, replace changed, drop removed/disabled with a logged reason); caches carry a 256 MiB byte budget and evict on both bounds. | reload-reconciliation and cold-miss tests in `waf::`/`minifier` filters |
| **F12** CPU lane reads any path it is given | Medium | 04 | One shared resolver + bounded reader for all four handlers: rejects absolute/`..`/backslash/NUL/drive/encoded-separator spellings, canonicalises root and target with prefix containment, enforces a 100 MiB bound, validates `site_id`. | `response_builder` (21), incl. symlink-escape, oversize and location-identity cases |
| **F13** compression queue uncapped, poison silent | Low | 07 | `VecDeque` + dedupe set + 1024 bound, drop-newest, `minifier_compression_queue_dropped_total{reason="full"}`; poison logs at error, increments `minifier_compression_degraded`, and reports `minifier_compression` on `/stats/cache`. | `compression_queue_deduplicates_and_drops_newest_at_bound`, `poisoned_compression_queue_sets_degraded_stats_and_metric` |
| **F14** cold misses not counted | Low | 03 | Cache misses are counted before the early return; `minifier_cache_evictions_total` and `cache_bytes()` added. | cold-miss case in the `minifier` filter |
| **F15** worker always uses `locations.first()` | Unverified | 03 (D4, landed last) | The matched location index travels with the CPU task (`CpuTaskPayload::{Minify,GetCompressed}.location_identity`, serde-defaulted to 0 for older senders); the worker resolves `locations.get(identity)` and fails **closed** with a typed `UnknownLocation` error plus `cpu_task_unknown_location_total` when the index is stale. The identity also participates in `source_version`, so two locations cannot share a cache entry, and it is part of the compression-queue dedupe key. | `unknown_location_fails_before_reading_any_location_root_and_counts_error` (an existing file sits in the only root, so a `.first()` fallback would serve it), second-location-only serving, identity-only source-version separation, same-relative-path cache isolation, queue dedupe across locations, legacy JSON default; `minifier_cache_key_guard` rejects `.first()` (mutation-tested) |

Decisions D1–D6 are reflected as above: D1 (reload applies policy without
clearing counters), D2 (one representation, then described), D3 (no worker disk
cache writes), D4 (location identity deferred — F15), D5 (wire ASN, no
retirement branch), D6 (bounded wait, then a distinct abandonment reason).

## 2. Verification

`cargo xtask verify` — the routine contract, 56 steps including the six added
by this campaign:

```
Total: 56 steps | 56 passed | 0 failed | 0 skipped
Duration: 81.2s
```

(Final run, 2026-11-30, warm build. The first full run of the same 56 steps
after the campaign closed took 1282.4s from a cold `target/`; only the duration
differs. The step count is unchanged: `xtask verify` stops at the first failure,
so a failing run reports a smaller total — 51 in the run that `repo-guards`
stopped, not a smaller contract.)

Measured suite counts (run by the lead, not reported second-hand):

| Suite | Count |
|---|---|
| `synvoid-core --lib enforcement` | 10 |
| `synvoid --lib waf::` | 143 |
| `synvoid-static-files --lib` | 29 |
| `synvoid-honeypot` (default and `--features mesh`) | 236 lib + 2 + 9 + 5 integration |
| `synvoid --lib honeypot` / `minifier` / `response_builder` / `cpu_task::state` | 27 / 24 / 21 / 4 |
| `synvoid-ipc` | 136 unit + 147 + 8 + 33 integration |
| `synvoid-repo-guards` | 195 |
| campaign guards | asn 4, policy-reload 3, static-representation 2, cache-key 3, handler-ownership 2, rule-feed-apply 2 |

Guard steps were registered in `tools/xtask/src/verify.rs` with `--list` floors
(5 / 29 / 24 / 15 / 29 / 235) and documented in
`docs/testing/verification-contract.md`.

**Proven by execution.** Every count above; the six new contract steps; the
five new repo guards and the ASN wiring guard, each mutated (construct removed,
guard failed with a specific message, construct restored); the F5 drain test
mutated the same way; `cargo deny check`; workspace clippy with `-D warnings`;
`cargo fmt --all -- --check`.

**Proven by reading only.** The freezing of
`EnforcementSource`/`EnforcementReason` codes (contract text, not a runtime
assertion); that `[defaults.tcp]`/`[defaults.udp]` are schema-parity-only
(`MainConfig::validate`'s comment, corroborated by `resources.rs` reading
`main_config.tcp`, but with no runtime probe that sets values there and observes
them ignored); and the worker/HTTP upgrade-order caveat for F15 (a mixed-version
deployment was reasoned about, not built).

## 3. Defects found while implementing, fixed outside the phase list

These were not in F1–F15. Each is recorded rather than absorbed.

1. **The D4 change first shipped a false compatibility claim.** The new
   `location_identity` field was inserted between existing fields of
   `CpuTaskPayload::{Minify,GetCompressed}` and described as compatible because
   it carried `#[serde(default)]`. IPC is Postcard, which is positional and
   non-self-describing, so the attribute buys nothing on the wire and a
   mid-struct insert can decode another build's payload into shifted values
   rather than failing. An independent review caught it. The field is now
   appended, with a round-trip test and a test proving a pre-D4 payload fails
   closed on Postcard.
2. **The worker resolved an empty location root as the empty path.** The
   handler supports a location with `root = ""` by joining it under the site's
   `default_root`; the worker read `location.root` directly, so a request served
   from such a location was offloaded against the worker's working directory.
   Both sides now call one `effective_location_root` helper, and a worker-side
   test pins the `default_root/prefix` resolution plus the typed
   `MissingLocationRoot` failure when neither is configured.

3. **`is_newer_version` could never see a `v`-prefixed version**
   (`crates/synvoid-utils/src/ip_utils.rs`). Only `.`-separated segments parsed
   as `u32`, so `"v2"`/`"v1"` produced empty vectors, the comparison loop ran
   zero times, and the answer was always "not newer" — a feed would never update
   while `last_check` advanced and `/health` read healthy. Found because three
   Phase 05 tests failed; fixed by stripping a leading `v`/`V`.
4. **`parking_lot` guard held across `.await`** in `fetch_rules`, making the
   future non-`Send`. This broke the spawned refresh task and the axum `Handler`
   bound for `POST /rules/check`, and was visible **only** in the `--lib` test
   build. The clone is now bound before the await.
5. **`violations_before_block` was dead configuration** (Phase 06). The tracker
   blocked on the first breach despite a default of 2; breaches now count and
   log until the configured threshold, and `0` blocks on the first.
6. **ASN window state was wiped on every reload** (Phase 06). `WafCore::rebuild`
   rebuilt the tracker, losing per-ASN windows and mesh whitelist updates — the
   state loss D1 forbids. The previous `Arc` is now carried when the policy is
   unchanged.
7. **`thiserror` used from an unentitled root path** (Phase 04 regression,
   found by the gate). `#[derive(thiserror::Error)]` in
   `src/worker/response_builder.rs` violated
   `architecture/root_dependency_ownership.md`; fixed by writing
   `Display`/`Error`/`From<io::Error>` by hand, preserving every message, rather
   than widening the ledger.
8. **RUSTSEC-2026-0592: stack overflow in `Url::origin()`** (`url` 2.5.8,
   reachable via hickory DNS and the root crate). The gate failed on it. Fixed
   by `cargo update -p url --precise 2.5.9` (the advisory's own remediation);
   no ignore was added. Note that a plain `cargo update -p url` reported
   "Locking 0 packages" and would have left the vulnerable version in place.
9. **RUSTSEC-2026-0620 appeared in the advisory database after the gate had
   already passed**, and turned it red on a re-run with no source change:
   AVX-512 scalar-multiplication bug in `curve25519-dalek` 1.1.0–5.0.0, reached
   through `ed25519-dalek 2.2.0`. The fix is `>=5.1.0`, a major bump gated on an
   `ed25519-dalek` 3.x migration, so it was adjudicated rather than applied: the
   advisory's own table says the vulnerable backend for 4.0.0–4.1.3 requires a
   **nightly** compiler plus an AVX-512 host, while this workspace pins stable
   1.98.1 and sets no `curve25519_dalek_backend` cfg, `target-cpu=native` or
   `RUSTC_BOOTSTRAP`. A documented `deny.toml` ignore now records that
   reachability argument, the removal condition, and a re-audit date. This is a
   general property worth stating: **the dependency gate is time-dependent.**
   The advisory database can grow under a fixed tree, so "verify passed" is a
   claim about a date, not a permanent property.
10. **A Phase 07 test did not prove its finding.** The F5 drain test passed with
   the drain removed, because it released the handler before the writer closed
   and only asserted the new counter. It now asserts that `shutdown` has not
   returned while a tracked handler is held at the barrier, and fails with
   `shutdown must not return while a tracked handler is still running` when the
   drain is deleted.
11. **A guard helper was duplicated.** A `WeakGuardSet` was added to
   `synvoid-repo-guards` during Phase 06 when that type was believed to exist;
   the crate already had `Violations`. The duplicate was removed and the guard
   was rewritten on the existing type, and strengthened to assert stage ordering
   rather than mere presence.
12. **An existing rationale comment was deleted** while inserting the Phase 08
   steps in `tools/xtask/src/verify.rs` (the note explaining why
   `scripts/verify-feature-matrix.sh` is deliberately not a step). Restored.

## 4. What remains untrue, unproven, or deferred

- **Multi-location identity (F15/D4) landed after the first closeout.** The
  CPU lane now resolves the location the handler actually matched instead of
  `locations.first()`, and an out-of-range identity fails closed rather than
  reading a different root. `PENDING_LOCATION_IDENTITY` is gone. Migration
  note: the field is **appended** to `CpuTaskPayload::{Minify,GetCompressed}`,
  because IPC is Postcard — positional and non-self-describing — so a field
  inserted mid-struct would decode a payload from another build into shifted,
  still-well-typed values instead of failing. Appended, an older sender's
  payload ends where the new field begins and decoding fails closed (pinned by
  `payload_from_a_pre_location_identity_build_fails_closed_on_postcard`); the
  reverse direction depends on the decoder's trailing-byte policy and was not
  exercised, so the HTTP side and the CPU workers must be upgraded together.
  `serde(default)` covers self-describing encoders only and does not make
  Postcard tolerant.
  Propagation is proven at both ends but not in one end-to-end test: the client
  test asserts the exact identity it puts on the wire, and a worker test proves
  the resolver uses it, while the single handler call site
  (`location.identity` at the `request_minify` call) is covered only by the
  repo guard. A handler-level test that drives a multi-location site through a
  stub minifier client is the missing link.
- **A cancelled stop now cleans up.** Cleanup lives in a `Drop` guard, so a
  dropped `stop()` future (an admin client disconnecting) still resumes the port
  manager and clears pause state; `cancelled_stop_still_restores_pause_state`
  fails if the guard's body is removed.
- **The example's inert `[defaults.flood]` table was removed.** No `flood` field
  exists in `DefaultsConfig` or `MainConfig`; the thresholds now sit in the
  existing top-level `[tcp]` table, which is the one `MainConfig.tcp` actually
  feeds into `FloodConfig`, and `[udp]` keeps `rate_per_ip`/`rate_global`. The
  preceding `[defaults.tcp]`/`[defaults.udp]` surface is still
  schema-parity-only and is documented as such.
- **Listener and socket changes remain restart-required.** Reload applies WAF
  policy only; `restart_required` names what did not change.
- **With mesh enabled, hot reload is refused** (`noop` naming
  `hot_reload_unsupported`) rather than partially applied.
- **Compression dedupe key now includes the location identity but still not the
  source version**: a newer version queued while an older entry for the same
  asset is pending is collapsed, and the older entry may miss its cache lookup
  and be skipped. The asset re-queues on its next request, so it self-heals
  within a drain interval.
- **ASN enforcement metrics deviate from the plan's wording**:
  `synvoid_waf_asn_lookup_failed_total` carries the in-tree `synvoid_` prefix,
  and `minifier_compression_degraded` has no `_total` suffix because the plan
  names it that way.
- **IPC authentication remains its own trust boundary.** This campaign did not
  change it, and the CPU-lane containment added in Phase 04 is defence in depth
  behind that boundary, not a replacement for it.

## 5. Files

Plans: `plans/waf_static_lifecycle_corrective_roadmap.md` (status),
`plans/waf_static_lifecycle_phase_0{1..8}_*.md`, `plans/roadmap.md`.

Product code: `src/waf/{mod,asn_tracker,assembly,ratelimit,ratelimit/core,rule_feed,adapter}.rs`,
`src/server/mod.rs`, `src/worker/**`, `src/admin/**`, `crates/synvoid-static-files/src/{lib,minifier}.rs`,
`crates/synvoid-honeypot/src/{listener,listener_tests,controller,runner}.rs`,
`crates/synvoid-core/src/enforcement.rs`, `crates/synvoid-config/src/defaults.rs`,
`crates/synvoid-utils/src/ip_utils.rs`, `crates/synvoid-ipc/src/ipc.rs`,
`crates/synvoid-admin/src/handlers/stats.rs`, `admin-ui/src/types/mod.rs`.

Guards and contract: `tools/xtask/src/verify.rs`,
`tools/synvoid-repo-guards/tests/{asn_enforcement,waf_policy_reload,static_representation,minifier_cache_key,honeypot_handler_ownership,rule_feed_apply}_guard.rs`,
`docs/testing/verification-contract.md`.

Documents: `docs/{API_REFERENCE,CONFIGURATION,ARCHITECTURE,PROCESS_MANAGEMENT,HONEYPOT,RELEASE}.md`,
`config/main.toml.example`, `deny.toml` (unchanged in the end), `Cargo.lock`
(`url` 2.5.9, `form_urlencoded` 1.2.3).
