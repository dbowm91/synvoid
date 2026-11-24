# Lifecycle Phase 04: CPU-Task Path Containment

Status: **PLANNED** (2026-11-24). No code changes.
Audit: finding **F12** (Medium) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: Phase 03 (same file, `src/worker/response_builder.rs`).
Depends on: nothing beyond Phase 03's file ownership; no decision needed.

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
