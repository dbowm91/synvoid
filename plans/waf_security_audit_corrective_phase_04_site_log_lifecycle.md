# Security Audit Corrective Phase 04: Site Log Sink Lifecycle and Rotation Identity

Status: **IMPLEMENTED (2026-12-02)** — designs A–E are in the tree and the
`synvoid-config` half is fully tested. The root-crate half compiles, but its
named tests cannot run yet: in-flight Phase 02 code in `src/tls/server.rs`
keeps the `synvoid` lib test target uncompilable (see **Evidence**). Decision
signed off 2026-12-02.
Audit: findings **C5** (Medium) and **C10** (Low) of
`plans/waf_security_audit_followup_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_audit_followup_corrective_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_08_multitenant_operations.md`
(implemented 2026-12-01). The registry, the bounded queue and the drop/write
counters are sound; the lifecycle and the rotation identity are not.
Depends on: nothing. Decision **D-C4 = A** (signed off 2026-12-02): reject
duplicate paths at load.

## The findings

### C5 — a removed or re-pathed site leaks its task and its file

`SiteLogSink::spawn_writer` holds an `Arc<SiteLogSink>`
(`src/log_controller.rs:164-176`), and the sink owns `tx`. The writer task is
therefore an owner of the sender it is reading from, so `rx.recv()` never
returns `None` and the loop never ends. `reconcile` (`:390-441`) opens a
replacement, calls `flush()` on the previous sink (`:417`), drops the map entry
and returns. No `Drop` impl and no close path exist.

Trigger: a reload that removes a site with `[logging] path`, or changes that
path. Impact: one Tokio task and one open file descriptor per change, held
forever; the old file stays open, so a later rename or removal of it behaves
differently than the operator expects, and a long-lived multi-tenant instance
can exhaust descriptors after enough reloads.

### C10 — rotation can overwrite a segment and failures are silent

`rotated_path` appends `unix_secs()` (`src/log_controller.rs:136-141`) and
`rotate_locked` calls `std::fs::rename` and ignores the result (`:257-264`), so
two rotations of one site inside the same second overwrite the first segment.
Separately, when the post-rotation reopen fails the writer becomes `None`, and
`write_line` returns without `record_write_error` (`:219-232`), so lines are
discarded with no counter until the next reconcile or SIGHUP.

## Design

### A. An explicit close

Move the sender behind `Mutex<Option<mpsc::Sender<String>>>`. `enqueue` uses the
locked sender and keeps the existing never-block contract (`try_send`, drop
metric on failure). Add `close(&self)`: take the sender (dropping the sink's
only handle), flush and `sync_all` the writer, and let the writer task's
`recv()` observe closure after it drains. `reconcile` calls `close()` on
removed sinks and on replaced sinks after the replacement is installed — the
drain-then-exit behaviour preserves queued lines. Add a `#[cfg(test)]` alive
counter or a registry length assertion so a test can prove the task ended.

### B. A unique rotation stamp

Stamp `unix_nanos` plus a process-local sequence, and refuse to overwrite: if
the target exists, extend the stamp until it does not. Count rotations and
failures. A rename that cannot proceed leaves the current file open and records
a write error rather than parking the sink.

### C. Reopen failure is a counted failure

If reopening after rotation fails, keep the previous handle (the rename already
moved the file, so reopen the live path; if that fails, keep writing to the old
handle), call `record_write_error`, and log once per failure with the path.
Never set `writer = None` silently.

### D. Duplicate paths (D-C4 option A)

Two sites may declare the same `SiteLoggingConfig.path`
(`crates/synvoid-config/src/site/misc.rs:46`). Per-site validation cannot see
the collision. Add a cross-site check where the site table is assembled: reject
with both site ids and the path. `has_own_path()` (`:86`) is the predicate.

**Not selected (2026-12-02):** warning and sharing one file (B). A warning is
only honest if both sites write through one sink keyed by path, which is more
work than rejecting the collision.

### E. Health

`/health` `tenancy.sites_with_own_log` counts declarations (`src/admin/mod.rs:575-581`);
after A it must equal `SiteLogRegistry::len()`. Pin it with a test rather than
adding a new field.

## Tests

- `removed_site_closes_its_sink_and_the_task_exits` — registry length and a
  live-sink counter reach zero.
- `replaced_sink_closes_the_previous_file`.
- `reload_loop_does_not_grow_open_descriptors` — N reconciles, `/proc/self/fd`
  delta is zero on Linux.
- `rotation_stamp_is_unique_within_one_second`.
- `rotation_does_not_overwrite_an_existing_segment`.
- `reopen_failure_keeps_writing_and_counts`.
- `duplicate_site_log_paths_are_rejected` — both ids in the message.
- `sites_with_own_log_matches_the_registry`.

## Exit criteria

- `reconcile` is idempotent in resources: the same desired set produces no task
  or descriptor growth, and removing a site releases both.
- A rotation failure never discards a line without a metric.
- `configtest` names duplicate paths instead of interleaving two writers.

## Risks and non-goals

- `close()` cannot await the task; correctness rests on channel closure plus
  the flush the writer already performs at loop end. If a future change needs a
  guaranteed join, store the `JoinHandle` and `abort`/await it in shutdown.
- Not unifying per-site logs with the global logger.
- Not changing the 8192-line queue, the drop policy, or the per-line fsync
  avoidance.

## Evidence

- `src/log_controller.rs`: `SiteLogSink.tx` is now `Mutex<Option<mpsc::Sender<String>>>`,
  so the writer task no longer owns the sender it reads from. Added `close()`
  (take the sender, drop it, flush), `rotations()` / `rotation_failures()`,
  and a `#[cfg(test)] writer_finished` flag set after the writer loop's final
  flush. `enqueue` keeps the never-block `try_send` contract and records a drop
  when the sender is gone. `reconcile` now collects replaced and removed sinks
  into `retired`, swaps the new map in first, then calls `close()` on each.
  `unix_secs` became `unix_nanos`, `rotated_path` appends
  `.<unix-nanos>.<sequence>` from `next_rotation_sequence()`, and
  `unique_rotated_path` steps the name aside until it is free so a segment is
  never overwritten. `rotate_locked` delegates to `rotate_locked_to(candidate)`
  (the testability seam), counts
  `synvoid_site_log_rotations_total{site}` on success, and on a rename or
  reopen failure keeps the current handle, counts
  `synvoid_site_log_rotation_failures_total{site}` through `record_rotation_failure`,
  and still records a write error. `write_line` no longer parks the sink on a
  write error, and `reopen` keeps the previous handle instead of setting
  `writer = None`.
- `crates/synvoid-config/src/site_log_paths.rs` (new): `DuplicateSiteLogPath`
  (`path`, sorted `sites`, `message()` naming every id and the path),
  `duplicate_site_log_paths` keyed by `own_path()` over a `BTreeMap`, and
  `first_duplicate_site_log_path` for call sites that report one error.
- `crates/synvoid-config/src/lib.rs`: `pub mod site_log_paths;`; a duplicate
  check in `load_site` and in `reload_site` (candidate table +
  `first_duplicate_site_log_path`); and in `discover_sites`, after the parse
  loop, every collision removes **both** sites from `self.sites` and
  `self.site_filenames` and overwrites their `results` entry with the error, so
  a reload cannot interleave two writers instead of silently picking a winner.
- `src/admin/mod.rs`: `/health` `tenancy.sites_with_own_log` is
  `state.site_log_sink().len()` (registry length) instead of a count of `path`
  declarations; pinned by `sites_with_own_log_matches_the_registry`.
- `crates/synvoid-config/tests/site_log_paths.rs` (new):
  `duplicate_site_log_paths_are_rejected`,
  `distinct_paths_and_sites_without_a_path_are_not_duplicates`,
  `discovery_rejects_both_sites_that_share_a_log_path`.
- `src/log_controller.rs` tests: `removed_site_closes_its_sink_and_the_task_exits`,
  `replaced_sink_closes_the_previous_file`,
  `reload_loop_does_not_grow_open_descriptors` (Linux, counts `/proc/self/fd`
  entries pointing inside the test's own temp dir),
  `rotation_stamp_is_unique_within_one_second`,
  `rotation_does_not_overwrite_an_existing_segment`,
  `reopen_failure_keeps_writing_and_counts`.
- `cargo test --profile ci -p synvoid-config`: passed, 14 suites, 0 failures
(182 unit tests plus the integration suites, including the 3 new
`site_log_paths` tests).
- `cargo check --profile ci -p synvoid`: passed (12m59s), only the pre-existing
  `third-party/minify-html-compat` lifetime-syntax warnings.
- **Revert guard (executed 2026-12-02, orchestrator).** Replacing the
  `retired` loop body with `let _keep = sink;` in `reconcile` (so `close()` is
  never called) makes `removed_site_closes_its_sink_and_the_task_exits` fail
  (panic at `src/log_controller.rs:891`, `exit 101`); the file was restored
  byte-for-byte. The `close()`/rotation-stamp/`reopen`/`/health` designs each
  have a named test; the reversals below are the ones actually executed.
- Revert guards run so far, one mutation at a time and each restored:
  (1) `duplicate_site_log_paths` predicate forced to `false` —
  `duplicate_site_log_paths_are_rejected` failed ("one shared path, one report: []"
  left 0 right 1) and `discovery_rejects_both_sites_that_share_a_log_path` failed;
  (2) the `discover_sites` eviction loop fed an empty iterator — only
  `discovery_rejects_both_sites_that_share_a_log_path` failed, the other two
  passed.
- **Not yet validated — external blocker.** The `synvoid` lib test target still
  does not compile because of in-flight Phase 02 code in `src/tls/server.rs`:
  `error[E0195]` at `src/tls/server.rs:1744`, where the mock
  `check_request_full_owned` does not repeat the
  `where Self: Sync` bound declared in
  `crates/synvoid-http/src/request_preparation.rs:494`. That file belongs to
  Phase 02, so it was not touched. Still outstanding when it lands: the six
  `log_controller` tests, `sites_with_own_log_matches_the_registry`, package
  Clippy for `-p synvoid`, and the revert guards for the `close()`, rotation-stamp,
  `reopen` and `/health` designs.
- **Configtest wiring (applied by the orchestrator, 2026-12-02).** The two CLI
  validation paths now call
  `synvoid_config::site_log_paths::first_duplicate_site_log_path` over the
  assembled site table: `execute_config_test`
  (`src/commands/one_shot.rs`, the `--configtest` one-shot) returns
  `OneShotError::ConfigInvalid` with the collision message, and
  `handle_configtest` (`src/supervisor/cli_commands.rs`) collects the loaded
  sites and exits non-zero with the same message. The exit criterion
  "`configtest` names duplicate paths instead of interleaving two writers" is
  therefore met by the CLI paths **and** by `load_site` / `reload_site` /
  `discover_sites`.
- **Validation closed (orchestrator, 2026-12-02).** The `E0195` blocker was
  Phase 02's and is fixed in `src/tls/server.rs`; with it gone the previously
  outstanding `synvoid` lib tests were run: `log_controller` **11 passed; 0
  failed** (all six named lifecycle/rotation tests among them) and
  `admin::tenancy_health_tests::sites_with_own_log_matches_the_registry`
  **passed**. `crates/synvoid-config/tests/site_log_paths.rs` **3 passed**.
  `cargo check --profile ci -p synvoid --lib` and `--all-targets` are clean.
- **`docs/CONFIGURATION.md` applied by the orchestrator (2026-12-02).** The
  per-site access-log bullets now state the `<path>.<unix-nanos>.<sequence>`
  rotation naming, the duplicate-path rejection naming both sites and the path,
  the drain-then-exit close on reload (no task or descriptor accumulation), and
  the rotation-failure counters. `synvoid_site_log_rotation_failures_total{site}`
  is documented alongside the existing drop and write-error counters.

