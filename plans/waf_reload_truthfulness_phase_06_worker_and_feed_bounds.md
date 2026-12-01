# Reload Phase 06: Worker, Feed, and Cache Truthfulness Bounds

Status: **IMPLEMENTED (2026-11-30)**.
Audit: finding **R9** (Low, five separate defects) of
`plans/waf_reload_truthfulness_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_reload_truthfulness_corrective_roadmap.md`.
Predecessor: `plans/waf_static_lifecycle_phase_03_minifier_cache_identity.md`
and `plans/waf_static_lifecycle_phase_05_rule_feed_truth.md` (both closed; this
phase closes the truthfulness gaps they left at their edges).
Depends on: Phase 01 for the `restart_required` diff hook; the remaining
sections are independent. Decision **D-R6** (legacy IPC fails closed) is
implemented as written.

**Evidence (implemented 2026-11-30).** Section A landed with Phase 01 and now lives in the config
crate (`synvoid_config::restart_required_diff`, moved there so the composition
root does not take a `serde` dependency for it): it names `[tcp]`, `[udp]`,
connection limits and `[defaults.theme]` through whole-table comparisons, and
`restart_required_names_flood_and_connection_changes` proves that a live rate
limit is not reported as restart-required.
B: `LEGACY_LOCATION_IDENTITY = usize::MAX` is declared once in
`crates/synvoid-ipc/src/ipc.rs`, set by both legacy `Message::Minify`/
`GetCompressed` conversions, and resolved only for a single-location site;
multi-location sites return `TaskError::LegacyLocationAmbiguous` and increment
`cpu_task_legacy_ambiguous_location_total`. C: the feed generation identity is
SHA-256 over `(version, canonical IPC pattern projection)`
(`generation_digest`), persisted as optional `digest_sha256` so an older
snapshot loads with `None` and forces one re-fetch; `refresh()` reports
`NoChange` only when version **and** digest match, and `apply_pending` compares
both and leaves the slot intact on `Superseded`. D: `numeric_parts` parses the
leading integer of each segment and the comparator falls back to a lexical
comparison when the numeric vectors tie, with `new == current` still `false`.
E: `discard_pending` is async and takes `refresh_guard` before the slot lock;
the admin handler awaits it. F: the legacy sweep is capped at
`SWEEP_MAX_ENTRIES = 4096` (lowerable only in tests), removes non-directories
including symlinks via `symlink_metadata` + `remove_file`, never follows links,
and `cache_max_bytes: Option<usize>` now flows from site config through
`MinifierConfig` (whose `PartialEq` drives reconciliation) with a 256 MiB
default. Evidence: `cargo test -p synvoid --lib --profile ci waf::rule_feed` —
32 passed (`same_version_republish_is_fetched_not_ignored`,
`same_version_republish_supersedes_an_in_flight_apply`,
`applied_digest_survives_manager_reconstruction`,
`discard_during_refresh_is_serialized`, older-snapshot compatibility);
`cargo test -p synvoid --lib --profile ci response_builder` — 24 passed
(`legacy_minify_on_a_single_location_site_still_serves`,
`legacy_minify_on_a_multi_location_site_fails_closed`,
`reload_replaces_a_changed_byte_budget`, plus the drain-side poison assertion
added by Phase 07); `cargo test -p synvoid-utils --lib` — 41 passed
(`version_compare_handles_prerelease_and_date_forms`); `cargo test -p
synvoid-config --lib` — 154 passed
(`restart_required_names_flood_and_connection_changes`, including the
`[defaults.pow_challenge]` restart-required case added by the 2026-12-01
follow-up); `cargo test -p synvoid-static-files --lib`
— 37 passed (`sweep_stops_at_the_entry_bound`,
`sweep_removes_symlink_residue`, `default_byte_budget_is_256_mib`);
`cargo test -p synvoid-ipc --lib` — 137 passed including the Postcard sentinel
round-trip; `cargo test -p synvoid-repo-guards --test legacy_location_guard` —
1 passed.

## The findings

**R9.1 — flood and connection-cap edits are sticky and unnamed.** The
`WafCore`'s `flood_protector` is carried wholesale across a rebuild
(`src/waf/mod.rs:630`), and the pool-level protectors are built once in
`src/server/resources.rs:335-416`. `restart_required` names only listener
changes (Phase 01 makes the listener diff real; Phase 06 extends it). An
operator who edits `[tcp]` flood thresholds or the connection cap and reloads
gets a new generation, no change, and no explanation.

**R9.2 — legacy IPC payloads silently use location 0.** The conversion from
`Message::MinifyRequest`/`GetCompressedRequest` to `CpuTaskPayload` pins
`location_identity: 0` (`crates/synvoid-ipc/src/ipc.rs:2396-2423`). An older
HTTP sender talking to a new worker therefore reads the first location on a
multi-location site — the exact fallback D4 says it removed. The in-tree client
no longer sends these variants, so this is a mixed-version window, not a live
path; it still contradicts "fails closed".

**R9.3 — `Superseded` compares only the version string.** `apply_pending`
captures `version`, then compares
`pending_slot.as_ref().map(|r| r.version) != Some(version)`
(`src/waf/rule_feed.rs:703-710`). A republish with the same version and
different patterns passes the check, applies the *old* patterns, and sets the
slot to `None`, discarding the new generation. The next `refresh()` sees
`v2 == v2`, reports `NoChange`, and the loss is permanent.

**R9.4 — `is_newer_version` still stalls on non-numeric segments.**
`numeric_parts` (`crates/synvoid-utils/src/ip_utils.rs:139-152`) drops any
segment that is not a bare integer, so `1.1-beta` parses as `[1]`, compared
with `[1,0]` it is "not newer", and a feed that publishes prerelease or
date-stamped versions never updates while `last_check` advances — the same
failure mode as the `v`-prefix bug the campaign already fixed.

**R9.5 — `discard_pending` bypasses the refresh lock.** `refresh()` holds
`refresh_guard` across fetch/record/apply (`src/waf/rule_feed.rs:546-590`),
but `discard_pending` takes only the slot lock (`:765-770`). A discard between
the record and the apply makes the apply return `Superseded`, so the admin
`/rules/check` returns 500 after a successful fetch.

**R9.6 — the legacy minifier sweep is unbounded and the byte budget is a
constant.** `remove_legacy_double_nested_tree`
(`crates/synvoid-static-files/src/minifier.rs:193-221`) collects the whole
subtree into a `Vec` before deleting; a pathological tree spikes worker memory
at startup, and symlink entries match neither `is_file()` nor `is_dir()`, so
the parent `remove_dir` fails and residue remains. `cache_max_bytes` is
hardcoded to 256 MiB (`:245`) while `cache_max_entries`/`cache_ttl_secs` are
configurable (`crates/synvoid-config/src/site/static_files.rs:168-172`), so
reconcile can never "replace changed limits" for the byte bound.

## Design

### A. Name the restart-required keys

Add a `fn restart_required_diff(before: &ConfigManager, after: &ConfigManager) -> Vec<&'static str>`
used by `reload_waf_policy` (Phase 01 already computes listeners). It compares
the fields that feed startup-only structures:

- `main.tcp` (flood thresholds) and `main.udp` (rate limits) — the values
  `FloodConfig` reads in `src/server/resources.rs:367-410`;
- the global connection cap and any per-listener semaphore size;
- `main.defaults.theme` — Phase 04 makes the live theme handle survive, so a
  config theme edit needs a restart to take effect; name it rather than let it
  appear applied.

Return the key names in `ReloadOutcome.restart_required`; the admin message
already appends them. Use whole-struct equality per table so adding a future
field is caught by the comparison rather than forgotten, and add a comment
listing the startup-only structures.

### B. Make legacy IPC fail closed

Define `pub const LEGACY_LOCATION_IDENTITY: usize = usize::MAX;` next to
`CpuTaskPayload` (`crates/synvoid-ipc/src/ipc.rs`). The two legacy conversions
set it instead of `0`. In
`resolve_location_root` (`src/worker/response_builder.rs`):

```rust
if identity == LEGACY_LOCATION_IDENTITY {
    return match locations {
        [_single] => Ok(effective_location_root(&locations[0], default_root)),
        _ => Err(TaskError::LegacyLocationAmbiguous { locations: locations.len() }),
    };
}
locations.get(identity).ok_or(TaskError::UnknownLocation { identity, .. })
```

Add `TaskError::LegacyLocationAmbiguous` with a `Display` message naming the
site and count, and
`cpu_task_legacy_ambiguous_location_total` incremented at the error site. The
sentinel is wire-compatible (`usize` already in the payload) and a same-arch
mixed-version pair decodes it; a 32-bit decoder that cannot represent
`usize::MAX` fails the decode, which is also closed.

Guard: the sentinel constant is referenced only in the two conversions and the
resolver; no other producer sets it.

### C. Generation identity for the feed

Compute a digest for a fetched generation: `sha256(version || canonical
patterns)` at `ParsedRules` construction (the rules already carry a
`digest_sha256` for the mesh/YARA path; if `RuleSet` has a stable
serialization, reuse it; otherwise hash the pattern list the IPC conversion
produces, which is the bytes actually applied). Store it on the pending
generation and on the applied generation (`applied_digest: RwLock<Option<[u8;
32]>>`, persisted in `save_to_disk`).

Changes:

- `refresh()`: compare `(version, digest)` against
  `(current_version, applied_digest)`. `NoChange` only when both match.
  A same-version/different-digest fetch is `Fetched` and logged as a
  republished generation.
- `apply_pending`: capture `(version, digest)` from the pending value and
  compare both against the slot. `Superseded` carries the expected and actual
  identities. Do not `take()` the slot on `Superseded`.
- `apply_pending` records `applied_digest` beside `current_version`; the admin
  response and `/health` keep reporting the version (the digest is internal,
  or exposed as a short prefix in `/health` if useful).

### D. Make version comparison total

In `numeric_parts`, parse the **leading integer** of each segment
(`"1-beta" -> 1`, `"2026-11-25" -> 2026`) instead of dropping the segment.
After the numeric loop, if the vectors are equal and the raw strings differ,
fall back to `new > current` lexicographically and `debug!` that the feed used
a non-canonical version. Keep `new == current -> false` first. Document the
ordering in the function comment: numeric prefix descending, lexical fallback,
prerelease suffixes compare above the bare release (a republished prerelease
will be applied; the feed must not publish one).

Tests cover `1.10 > 1.9`, `1.1-beta > 1.0`, `2026-11-25 > 2026-11-24`,
`1.0 == 1.0 -> false`, and `v2 > v1` (the existing regression).

### E. Serialize discard with refresh

Make `discard_pending` `async` and take `refresh_guard` before taking the slot;
update the admin handler to `.await`. If a caller only needs to read the
pending version, `get_pending_version` stays lock-free. Add a test that runs
`discard_pending` during a refresh that is blocked at the `before_apply`
seam and asserts the refresh either does not return 500 or the discard is
ordered before it.

### F. Bound the sweep and make the budget configurable

Sweep:

- collect at most `SWEEP_MAX_ENTRIES` (4096) entries; on overflow, delete what
  was collected, log a warning with the path and the bound, and continue (or
  stop) without growing the `Vec` further;
- use `symlink_metadata` and `remove_file` for entries that are not
  directories (including symlinks), then `remove_dir` the emptied parents;
- stay `follow_links(false)`; never traverse outside the site's legacy root.

Budget:

- add `cache_max_bytes: Option<usize>` beside `cache_max_entries` in
  `crates/synvoid-config/src/site/static_files.rs:168`, `#[serde(default)]`,
  defaulting to 256 MiB in the static-files crate when `None`;
- carry it through `MinifierCacheConfig` (`PartialEq` already drives reload
  reconciliation) so a changed value replaces the cache;
- update the site config example and `docs/CONFIGURATION.md` if they document
  the minifier cache keys.

If the owner prefers no schema change, keep the constant and delete the
"reconcile replaces changed limits" claim for the byte bound from the phase 03
plan and closeout instead; do not leave the claim in place.

## Tests

- `restart_required_names_flood_and_connection_changes`: edit `[tcp]` and the
  connection cap, reload, assert both names appear; edit only a rate limit,
  assert none appear.
- `legacy_minify_on_a_single_location_site_still_serves` and
  `legacy_minify_on_a_multi_location_site_fails_closed` (typed error,
  counter); a wire test that the sentinel survives Postcard.
- `same_version_republish_is_fetched_not_ignored`,
  `same_version_republish_supersedes_an_in_flight_apply`,
  `applied_digest_survives_manager_reconstruction`.
- `version_compare_handles_prerelease_and_date_forms` for the four cases above.
- `discard_during_refresh_is_serialized` using the existing `before_apply`
  test seam.
- `sweep_stops_at_the_entry_bound` (create more entries than the bound with a
  lowered test constant; assert the bound is honoured and a warning is
  recorded), `sweep_removes_symlink_residue`.
- `reload_replaces_a_changed_byte_budget` (or, for the no-schema option, a doc
  test asserting the constant is documented as fixed).

## Exit criteria

- Editing a startup-only flood/connection/theme key produces a named
  `restart_required` entry instead of a silent no-op.
- A legacy IPC payload on a multi-location site cannot read location 0.
- A same-version republish is either applied or reported, never silently
  dropped after binding the stale generation.
- Prerelease/date versions advance; `discard_pending` cannot interleave inside
  a refresh's critical section.
- The sweep is memory-bounded and removes symlink residue; the byte budget is
  either configurable or documented as fixed with the claim corrected.

## Out of scope

- The compression dedupe key's missing `source_version` (recorded residual;
  self-heals by design).
- Changing the feed protocol or adding a new versioning scheme.
- The IPC trust boundary and its authentication.
- Running the legacy protocol end-to-end across two builds; the sentinel test
  and the conversion test are the closure.

## Risks

- Hashing the applied patterns adds CPU per fetch (not per request); fetches
  are scheduled, so this is bounded.
- Persisting the digest changes the rule-feed snapshot format; an older
  snapshot without `applied_digest` must load with `None` and force one
  re-fetch rather than a downgrade. Cover it with a fixture.
- `usize::MAX` as a sentinel is invisible to a reader who does not know the
  constant; name it and reference this phase in the conversion comment.
