# Lifecycle Phase 04: CPU-Task Path Containment

Status: **IMPLEMENTED (2026-11-25)**.
Audit: finding **F12** (Medium) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: Phase 03 (same file, `src/worker/response_builder.rs`).
Depends on: nothing beyond Phase 03's file ownership; no decision needed.

**Evidence (implemented 2026-11-25).** Phase 03 decision D3 deleted every
worker-side minified-cache write (`write_to_disk` and
`write_compressed_to_disk` no longer exist); the worker writes no cache files.
Therefore the write half of F12 is already closed by construction: there is no
worker write target to guard. Design A's write-parent rule and test plan item 6
(cache write target remains unchanged) are moot because of D3, not omitted.

Read containment is implemented in `src/worker/response_builder.rs` for all
four CPU request entry points: synchronous and asynchronous Minify and
GetCompressed. `resolve_under_root` rejects absolute paths, all `..`
components, backslashes, NUL, Windows drive prefixes on every host, UNC/backslash
prefixes, empty paths, and final `.`/`..` components; it also rejects literal
`%2f`/`%5c` separator spellings without URL-decoding them (so the plan's literal
`..%2f..%2fetc%2fpasswd` test case cannot pass through the CPU lane). Both root
and joined target are canonicalized, the canonical target must start with the
canonical root, and reads use that canonical target. A CPU-specific 100 MiB
`CPU_TASK_MAX_SOURCE_BYTES` limit checks the opened file's metadata before
allocation; the read allocates exactly that checked size and rechecks the opened
file's metadata after reading so concurrent growth beyond the limit is rejected
without enlarging the buffer. `site_id` is validated against
`[A-Za-z0-9_-]{1,64}` before cache/config lookup; invalid configured map keys
are skipped before cache creation/sweep, and queued cache-key construction
validates the identifier too. Internally the helpers return typed
`TaskError::{PathEscape, TooLarge, InvalidSite, Io}`; the four handler signatures
retain `Result<CpuTaskResult, String>` and map typed errors to strings at that
boundary. Rejections increment distinct `cpu_task_path_escape_total`,
`cpu_task_source_too_large_total`, and `cpu_task_invalid_site_total` counters
and emit structured warning fields `site_id`, `request_id`, and
`rejected_component`, without logging the full untrusted path.

Tests added: `resolve_under_root_rejects_untrusted_path_shapes`,
`resolve_under_root_rejects_symlink_escape_after_canonicalization`,
`bounded_cpu_source_read_resolves_and_reads_legitimate_nested_path`,
`cpu_source_read_accepts_limit_and_rejects_one_byte_over`, and
`invalid_site_ids_fail_validation_before_filesystem_resolution`. The existing
worker no-cache-write test remains in place. Both
`cargo test -p synvoid --profile ci --lib worker::response_builder::tests` and
`cargo test -p synvoid --profile ci --lib response_builder` reported 13 passed
(8 pre-existing plus 5 added). `cargo test -p synvoid-static-files --profile ci
--lib` reported 29 passed, including
`tests::identity_response_declares_the_length_it_serves`, extended to exercise
a symlink escape rejection through the public `serve` handler. Its canonicalize-
and-prefix check remains at `crates/synvoid-static-files/src/lib.rs:377-409`.

D4 / F15 was deferred when this phase landed: the IPC payload did not carry
explicit location identity, so Phase 04 applied containment to the configured
`locations.first()` root the worker resolved. That is no longer the case —
D4/F15 landed on 2026-11-30 and containment now applies to the root selected by
the task's `location_identity`, which the worker fails closed on when unknown
(see `waf_static_lifecycle_phase_03_minifier_cache_identity.md`). The review did
not establish who can reach the worker IPC socket; no investigation was
performed. Validation
also passed `cargo check -p synvoid --profile ci --lib --tests`,
`cargo clippy -p synvoid --profile ci --all-targets -- -D warnings`,
`cargo fmt --all`, and `cargo fmt --all -- --check`. The initial, pre-correction
compile attempt failed on a `StaticLocation`/`PathBuf` projection mismatch; the
corrected focused tests and all final commands passed. The build emitted only
existing lifetime-style warnings from `third-party/minify-html-compat`.

## The finding

The CPU lane trusts the path it is given:

- `src/worker/response_builder.rs:28-41` — resolves `source_root` as the first
  configured location and builds `source_root.join(path.trim_start_matches('/'))`;
- `:316` — the same join in the request handler, followed by `std::fs::read`
  at `:322`;
- the worker's cache writers derive their target from the same unvalidated
  `path` (`crates/synvoid-static-files/src/minifier.rs:463-464`, `:487-488`).

The HTTP static handler canonicalises and root-checks before it calls the
worker (`crates/synvoid-static-files/src/lib.rs:377-388`), so the HTTP path is
safe. The IPC boundary is not: anything able to submit a `Minify` task can read
arbitrary files as the worker user, and cause writes outside the cache root.

Exploitability depends on who can reach the worker's IPC socket; the review did
not establish that boundary. The defect is real regardless: a security boundary
that exists in one caller is not a control.

## Design

### A. Validate at the boundary, not in the caller

Add one function used by every CPU task that touches the filesystem:

```rust
fn resolve_under_root(root: &Path, requested: &str) -> Result<PathBuf, TaskError>
```

It must:

- reject absolute paths, any `..` component, backslashes, NUL bytes, and
  Windows drive/UNC prefixes regardless of host OS (a path rejected on Linux is
  still a bug on a Windows worker);
- reject an empty path and a path whose final component is `.` or `..`;
- `canonicalize` the joined result and require
  `canonical_root.starts_with(root)` after canonicalising the root too, so
  symlinks cannot escape;
- return the canonical path, and use **that** for both read and cache writes.

For writes, additionally require the destination's parent to canonicalise
under the cache root, and create directories only after the check.

### B. Bound the read

Before reading, `metadata().len()` against a configurable
`cpu_task_max_source_bytes` (reuse the static handler's `max_file_size` default
of 100 MiB; make it an explicit CPU-lane limit rather than inheriting it
implicitly). Reject with a typed error and a metric
`cpu_task_source_too_large_total` instead of attempting the allocation. This
also closes the memory-growth half of F11.

### C. Validate identifiers

`site_id` is used to select the cache and to build directories. Require it to
match `[A-Za-z0-9_-]{1,64}`; reject otherwise. The same rule applies to the
`sites` map key when caches are built.

### D. Typed errors, not strings

The handler currently formats errors into `String`. Introduce
`TaskError::PathEscape`, `TaskError::TooLarge`, `TaskError::InvalidSite`, and
map them to distinct metrics and log fields (`site_id`, `request_id`,
`rejected_component`) without logging the full untrusted path at info level.

## Test plan

1. `../etc/passwd`, `..%2f..%2fetc%2fpasswd` (literal, not URL-decoded by the
   worker), `a/../../b`, `/etc/passwd`, `C:\Windows\win.ini`, `\\server\share`,
   `a\0b` — every one is rejected by `resolve_under_root`, with the metric.
2. A symlink inside the root pointing outside it is rejected after
   canonicalisation.
3. A legitimate nested path (`assets/css/site.css`) resolves and reads.
4. A file exactly at `cpu_task_max_source_bytes` reads; one byte over is
   rejected without allocating the buffer (assert the error variant).
5. Invalid `site_id` variants are rejected before any filesystem call.
6. Cache write target for a rejected path is never created (assert the cache
   directory is unchanged).
7. Regression: the HTTP handler's own canonicalisation test still passes, so the
   two layers agree.

## Acceptance criteria

- No CPU task can read or write outside its configured root, for any of the
  path shapes in the test plan.
- Oversized sources fail with a typed error before allocation.
- Rejections are counted and attributable, without logging sensitive paths.
- The HTTP path's behaviour is unchanged.

## Risks

- `canonicalize` fails on non-existent paths; for reads that is the desired
  error, for writes it means canonicalising the parent and appending the final
  component, with the same prefix check.
- Case-insensitive filesystems: the prefix check must compare canonical forms,
  not string case.
- Symlinked **content directories** inside a valid root (a common deployment)
  would now be rejected if they resolve outside the root. Verify against the
  documented static layout, and if a legitimate layout depends on it, resolve
  the configured root through the symlink instead of loosening the check.

## Out of scope

- Authenticating the IPC socket itself (a separate trust-boundary question;
  record the outcome of the review's reachability check in the phase notes).
- Sandboxing the CPU worker process further.
