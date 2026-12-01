# Lifecycle Phase 03: Minifier Cache Identity, Disk Layout, and Metrics

Status: **IMPLEMENTED (2026-11-25, stage A; D4/F15 landed 2026-11-30)**.
Audit: findings **F3**, **F7**, **F11**, **F14** (Medium/Low) and the
**unverified** F15 of `plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: Phase 02 (same representation selection in
`crates/synvoid-static-files/src/lib.rs`).
Depends on: Phase 02 (same response path). Decisions **D3** (delete the
worker's disk cache) and **D4** (pass the location identity) were signed off
2026-11-24.

**Evidence (implemented 2026-11-26; D4/F15 landed 2026-11-30).** Stage A
shipped the source-version cache key (mtime, length, identity, content hash),
deleted the worker's disk cache (D3), replaced create-once caches with reload
reconciliation, added a byte budget and cold-miss accounting, and added the
bounded startup sweep for the legacy double-nested tree. D4 followed on
2026-11-30: the matched location index travels in
`CpuTaskPayload::{Minify,GetCompressed}`, the worker resolves
`locations.get(identity)` and fails closed with `UnknownLocation` plus
`cpu_task_unknown_location_total`, the identity participates in
`source_version`, and `PENDING_LOCATION_IDENTITY` is gone. The full evidence
list (tests, counts, mutation-tested `minifier_cache_key_guard`) is in
["Implementation evidence and closeout"](#implementation-evidence-and-closeout)
below; this paragraph exists so the phase is recognisable as implemented from
its metadata block alone.

## The findings

**F3 — stale encoded entries.** The worker checks the source mtime for the
identity entry but not for gzip/Brotli:

- `src/worker/response_builder.rs:56-57` — `Some(entry) if entry.mtime >= mtime`
  reuses the identity entry only when current;
- `:86-88` and `:116-117` — `Some(entry) => entry.content.to_vec()` returns a
  compressed entry unconditionally;
- `crates/synvoid-static-files/src/minifier.rs:198-215` — `get` validates TTL
  only, so a compressed entry survives any content change until TTL
  (`cache_ttl_secs`, default 3600) or an explicit `invalidate`.

**F7 — unreadable disk cache.** `MinifierConfig::from_site_config` already ends
the directory in the site id (`minifier.rs:151`), and both writers append it
again (`:460`, `:484`). The static handler reads
`<cache>/minified/<site>/<relative>` (`lib.rs:242`, `:593-598`). Worker-written
files therefore land one level deeper than anything reads, and accumulate.

**F11 — reload and bounds.** Caches are created only when absent
(`src/worker/response_builder.rs:228`), so a reloaded minify/compression config
is ignored until restart and removed sites keep their cache. Eviction is by
entry count only (`minifier.rs:224`), with no byte budget, while the worker
reads whole source files into memory.

**F14 — hit-rate metric.** `entries.get(key)?` returns before the miss counter
(`minifier.rs:205`), so ordinary cold misses are not counted and the reported
rate is inflated.

**F15 — source root (unverified).** The worker resolves the source root as
`locations.first()` (`response_builder.rs:36`) while the handler sends a path
relative to the location it matched (`lib.rs:636-644`). Whether a real
multi-location site can mismatch is not established; this phase settles it with
evidence before changing behaviour.

## Design

### A. Source version belongs in the cache key

Add a source-version component to `CacheKey` (`minifier.rs:113-118`) so no
lookup can return bytes derived from a different source revision:

```rust
pub struct CacheKey {
    pub site_id: Arc<str>,
    pub path: Arc<str>,
    pub encoding: Encoding,
    pub source_version: u64,   // mtime nanos, or a cheap content hash
}
```

Compute it once per request from the file metadata already read
(`response_builder.rs:46-48`, `:323-325`) and use it for every encoding. This
makes F3 structurally impossible rather than branch-by-branch, and it removes
the special case at `:57`. Keep TTL as a second, independent bound.

If mtime granularity proves too coarse on a filesystem (same-second rewrites),
use the file size in the version too, or hash the source for files under a
threshold; state which in the code comment.

### B. Delete the worker's disk cache (D3)

Decision D3: the worker writes no on-disk minified cache. Every write call sits
in `src/worker/response_builder.rs` — `:62`, `:97`, `:127`, `:357`, `:409`,
`:462`, `:650`, `:661` — so the change is bounded:

- remove those eight call sites; the in-memory, generation-aware cache is the
  only cache the worker consults;
- delete `MinifierCache::write_to_disk` and `write_compressed_to_disk`
  (`crates/synvoid-static-files/src/minifier.rs:447-475`, `:477-573`); the
  compiler proves there is no other caller;
- keep the handler's sidecar read path (`lib.rs:593-598`) unchanged. It serves
  operator-provided `<cache>/minified/<site>/<rel>.{br,gz}` files, which the
  worker never produced at that path anyway;
- on startup, remove any existing `…/minified/<site>/<site>/…` tree left by the
  old writer, logging the number of files removed. This is one bounded sweep of
  a known directory, not a recursive scan of the cache root;
- `check_and_invalidate` and `delete_minified_files` exist only to delete
  legacy files. Either retain them as legacy cleanup with a comment, or delete
  them and let the sweep own the path; pick one and record it in the closeout.
  Do not keep them as a writer path in disguise.

### C. Reconcile caches on reload

`init_minifier_caches` (`response_builder.rs:222-237`, called from
`src/worker/cpu_task/mod.rs:562-612`) becomes a reconcile:

- `MinifierConfig: PartialEq`;
- for each configured site with minification enabled: if a cache exists and
  its config is equal, keep it; otherwise build a new cache (state is derivable
  from disk, so dropping is safe) and replace;
- drop caches whose site disappeared or disabled minification;
- log one line per replaced/dropped site with the reason.

### D. Byte budget

Add `cache_max_bytes` to `MinifierConfig` (default 256 MiB) and track
`current_bytes` inside `MinifierCache`:

- `insert` adds the body length; evict LRU until both `cache_max_entries` and
  `cache_max_bytes` hold;
- a single entry larger than the budget is not cached (return the bytes, count
  `minifier_cache_entry_too_large_total`);
- expose `cache_bytes()` for health and metrics.

### E. Metrics

- count a miss before the early return in `get`;
- add `minifier_cache_evictions_total{reason="entries"|"bytes"}` and a
  `minifier_cache_bytes` gauge;
- keep `cache_hit_rate` semantics but document it as hits / (hits + misses)
  including cold misses.

### F. Pass the location identity (D4)

Decision D4: the task must not guess. Extend `CpuTaskPayload::Minify` (and any
other static task variant that carries a path) with a location identity chosen
by the handler — the location index within the site's `locations`, which is
stable for a given configuration and cheap to validate — and resolve the source
root by that identity instead of `locations.first()`
(`src/worker/response_builder.rs:36`).

- The worker validates the index against the current site configuration; an
  unknown index is a typed task error, never a fallback to the first location.
- The handler sends the index of the location it actually matched
  (`lib.rs:636-644` already derives `relative_path` against `location.fs_root`).
- Still write the two-location fixture first and assert what the handler sends
  versus what the worker reads. Before the change it records the mismatch;
  afterwards the same fixture asserts the correct file. That closes F15 by
  construction and leaves a regression test rather than a documented limit.

## Test plan

1. **Stale source, gzip**: minify+gzip a file, change its content and mtime,
   request the gzip variant, assert the returned bytes are generated from the
   new content (this test fails today).
2. **Stale source, br**: same for Brotli.
3. **Same-second rewrite**: write, rewrite within the same second with a
   different size, assert the key changes.
4. **No worker disk writes**: after a minify request, the cache tree contains no
   file for that path (this fails today); a pre-existing
   `…/minified/<site>/<site>/…` file is removed by the startup sweep and the
   removed count is logged.
5. **Reload**: change `gzip_level`/`enable_brotli` for a site, reload, assert the
   new cache is used; remove a site, assert its cache is dropped.
6. **Byte budget**: insert entries totalling above the budget; assert eviction
   down to the bound and the metric; assert an oversized entry is not cached.
7. **Cold miss**: a first lookup increments the miss counter.
8. **Multi-location**: the F15 test above, whichever way it resolves.

## Acceptance criteria

- No lookup can return an encoding derived from a different source revision
  than the one in the request.
- The worker performs no disk-cache writes, legacy double-nested files are
  removed and counted, and the handler's sidecar read path still works.
- Reload applies minify/compression config changes and drops removed sites.
- The cache is bounded in bytes as well as entries, and eviction is observable.
- The hit-rate metric counts cold misses.
- The multi-location behaviour is either fixed or documented with a test that
  shows why it cannot diverge.

## Risks

- Including a source version in the key grows the key set; eviction and the TTL
  bound it. Watch the entry churn metric.
- Dropping caches on reload temporarily increases CPU; a reload is
  operator-driven and bounded.
- `PartialEq` on config must include every field that changes output; a
  behavioural test (step 5) covers what the equality check could miss.

## Out of scope

- Changing the minifier fork or its parity tests.
- Moving minification out of the CPU lane.
- Compression level tuning.

## Implementation evidence and closeout

Phase 03 cache work is implemented (stage A): source content/version participates in
identity and compressed cache keys; worker minification/compression uses the
in-memory cache without disk writes; the bounded legacy-tree cleanup runs for all
currently configured sites (including minification-disabled sites); cache configs
are reconciled on reload; byte budgets and cold-miss/eviction metrics are covered.
The obsolete watcher invalidation path was removed. Static-handler sidecar reads
were left unchanged. Legacy cleanup is owned by
`MinifierCache::remove_legacy_double_nested_tree` and removes the known per-site
legacy subtree only.

Validated:

- `cargo test -p synvoid --profile ci --lib worker::response_builder::tests`
  — 8 passed: `stale_source_gzip_variant_returns_bytes_from_new_content`,
  `stale_source_brotli_variant_returns_bytes_from_new_content`,
  `same_second_rewrite_with_different_size_changes_source_version`,
  `worker_minify_request_does_not_write_cache_files_and_sweep_removes_legacy_file`,
  `startup_sweep_removes_legacy_cache_for_disabled_site`,
  `reload_replaces_changed_config_and_drops_removed_site_cache`,
  `cache_byte_budget_evicts_to_bound_and_rejects_oversized_entry`, and
  `cold_cache_miss_increments_miss_counter`.
- `cargo test -p synvoid-static-files --profile ci --lib` — 29 passed.
- `cargo fmt --all` and `cargo fmt --all -- --check` — passed.
- `cargo check -p synvoid --profile ci --lib --tests` — passed.
- `cargo clippy -p synvoid --profile ci --lib --tests -- -D warnings` — passed;
  Cargo emitted the existing `mismatched_lifetime_syntaxes` warnings from
  `third-party/minify-html-compat`.

D4/F15 was deferred at stage A and **is now implemented (2026-11-30)**: the
matched location index travels in `CpuTaskPayload::{Minify,GetCompressed}`
(serde-defaulted to 0 for older senders, legacy `Message` variants untouched),
`WafCore`-external call sites pass `NormalizedLocation.identity`, the worker
resolves `locations.get(identity)` and fails closed with a typed
`UnknownLocation` error plus `cpu_task_unknown_location_total` when the index is
stale, the identity participates in `source_version`, and the compression-queue
dedupe key carries it. `PENDING_LOCATION_IDENTITY` is gone. Proof: a
second-location-only asset is served by identity 1 and missed by identity 0; an
out-of-range index is rejected even though an existing file sits in the first
root (so a `.first()` fallback would have served it); source versions separate
identical bytes by index alone; the same relative path in two roots yields
distinct cache entries; queue dedupe treats two locations as distinct; and a
legacy JSON payload without the field defaults to 0. `minifier_cache_key_guard`
rejects `.first()` and was mutation-tested (`worker source root must not fall
back to locations.first()`). The Phase 04 insertion point noted below was
implemented in Phase 04 as `resolve_under_root` applied to each resolved root.
