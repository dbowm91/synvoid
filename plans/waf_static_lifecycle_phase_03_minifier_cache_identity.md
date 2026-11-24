# Lifecycle Phase 03: Minifier Cache Identity, Disk Layout, and Metrics

Status: **PLANNED** (2026-11-24). No code changes.
Audit: findings **F3**, **F7**, **F11**, **F14** (Medium/Low) and the
**unverified** F15 of `plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: Phase 02 (same representation selection in
`crates/synvoid-static-files/src/lib.rs`).
Depends on: decision gates **D3** and **D4** (recommendations recorded below).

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

### B. One directory convention, atomic writes

Per **D3**, the recommended outcome is to keep the in-memory cache as the only
cache actually consulted and to delete the worker's disk writes, because no
reader consumes them. If the disk cache is retained instead:

- define `minified_dir` as the site directory and never join `site_id` again
  (`write_to_disk`, `write_compressed_to_disk`, `get_minified_path`,
  `get_compressed_path` all change together);
- add a test asserting `get_minified_path(site, path)` equals the path
  `write_to_disk` returns, and that the handler's reader builds the same path;
- write via `temp file in the same directory + rename`, never `fs::write`
  directly (`:470`, `:507`), so a reader cannot observe a partial file;
- migrate or delete existing `…/<site>/<site>/…` files on startup, with a log
  line naming the count.

Either way, the writer must not create directories for a site that does not
exist in the current config.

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

### F. Settle the multi-location question (F15)

First, add a test that builds a site with two locations containing the same
relative path and records what the handler sends and what the worker reads. If
the shapes cannot diverge, record that in the plan and document
first-location-only in `docs/`; do not change the protocol for a hypothetical.

If they can diverge, per **D4** extend `CpuTaskPayload::Minify` with a location
identity (index or `fs_root`) chosen by the handler, and have the worker resolve
the root by that identity instead of `locations.first()`. Reject an unknown
identity as a task error rather than falling back to the first location.

## Test plan

1. **Stale source, gzip**: minify+gzip a file, change its content and mtime,
   request the gzip variant, assert the returned bytes are generated from the
   new content (this test fails today).
2. **Stale source, br**: same for Brotli.
3. **Same-second rewrite**: write, rewrite within the same second with a
   different size, assert the key changes.
4. **Disk round-trip** (if retained): writer path == reader path; a partial
   write is never visible (write to temp then rename asserted by inspection of
   the returned path).
5. **Reload**: change `gzip_level`/`enable_brotli` for a site, reload, assert the
   new cache is used; remove a site, assert its cache is dropped.
6. **Byte budget**: insert entries totalling above the budget; assert eviction
   down to the bound and the metric; assert an oversized entry is not cached.
7. **Cold miss**: a first lookup increments the miss counter.
8. **Multi-location**: the F15 test above, whichever way it resolves.

## Acceptance criteria

- No lookup can return an encoding derived from a different source revision
  than the one in the request.
- Writer and reader agree on one minified-cache directory (or the writer no
  longer exists, per D3).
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
