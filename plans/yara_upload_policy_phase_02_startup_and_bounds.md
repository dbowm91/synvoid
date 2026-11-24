# Phase 02: YARA Startup Truth and Execution Bounds

Status: **PROPOSED** — not started.
Audit: findings **Y2** (High, latent) and **Y3** (Medium).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Predecessor: Phase 01 (the policy disposition must be correct before startup
and bounds are reported as realized).
Depends on: Phase 01.

## Findings

### Y2 — a failed validator silently disables upload validation

`init_upload_validator` builds an `UploadValidator` from
`config.main.defaults.upload` and registers it globally
(`src/worker/unified_server/init_waf.rs:19-88`). On construction failure it
only logs:

```rust
Err(e) => {
    tracing::warn!("Failed to initialize UploadValidator: {}", e);
}
```

No validator is registered. `maybe_handle_upload_validation` starts with
`let upload_validator = waf.get_upload_validator()?;`
(`crates/synvoid-http/src/upload_validation_dispatch.rs:43`), so the `?` on
`Option` returns `None` and every upload bypasses size, MIME, archive, and
YARA checks. There is no `/health` field, metric, or admin status that says
validation is not running.

The realistic trigger is a configured `yara_rules_dir` whose files fail to
compile. `MainConfig::validate` only checks that the directory exists
(`crates/synvoid-config/src/upload.rs:142-150`); syntax errors surface at
scanner construction, i.e. exactly here.

### Y3 — a timed-out scan releases the permit it still consumes

`YaraScanner::scan_bytes` acquires a scan permit, moves the work into
`spawn_blocking`, and waits with `tokio::time::timeout`
(`crates/synvoid-yara/src/engine.rs:774-859`). On timeout the async function
returns `Err(Timeout)` and `_permit` drops, while the blocking scan continues
("scan task continues in background", `:852-855`). The semaphore therefore
bounds *callers waiting*, not *scans running*; sustained timeouts can exceed
`max_concurrent_scans` by an unbounded amount. The existing test allows either
outcome (`:2035-2056`), so it cannot detect this.

## Required design

### A. Startup truth

1. Change `init_upload_validator` to return the outcome instead of `()`:

   ```rust
   pub struct UploadInitOutcome {
       pub validator: Option<Arc<UploadValidator>>,
       pub error: Option<String>,
       pub config_requested: UploadScanRequest,
       pub realized: UploadScannerStatus,
   }
   ```

   `config_requested` carries `scan_with_yara`, policy, and the configured
   rules dir. `realized` carries validator present, scanner present, rules
   source (`Bundled`/`Directory`/`Inline` from
   `YaraScanner::get_rule_provenance()`), rules version
   (`get_yara_version()`), and scan concurrency/queue settings.

2. **Decided: fail worker startup when scanning is requested and the
   validator cannot be built.** `startup_plan` already propagates `?`; return
   a typed error that names the rules path and suggests
   `scan_with_yara = false` (or fixing the rules). A security control must not
   silently disappear.

   The rejected alternative was to keep serving, register no validator, and
   have the dispatch deny uploads when `scan_with_yara` is configured and no
   validator exists. That requires the dispatch to read config without the
   validator; it is more code and leaves the worker in a degraded state.
   Fail-fast is simpler and honest.

3. Add `UploadValidator` accessors needed by the status DTO:
   `yara_version()`, `yara_provenance()`, `scan_concurrency()`,
   `scan_queue_limit()`. These read the existing scanner; no new state.

4. Store the outcome in `DataPlaneServices` (a new
   `upload_health: Arc<UploadHealth>` field, built from the outcome) and
   attach it to `AdminState` after `build_admin_state`, mirroring
   `set_dns_health` (`src/admin/state.rs:410-424`,
   `src/server/listener_tasks.rs:214-218`). Then `/health` can report:

   ```json
   "upload": {
     "capabilities": {
       "config_requested": { "scan_with_yara": true, "policy": "quarantine_on_error", "rules_dir": null },
       "realized": { "validator": true, "scanner": true, "rules_source": "bundled", "rules_version": "init-…", "max_concurrent_scans": 4 },
       "last_error": null
     }
   }
   ```

   `UploadHealth` lives in `synvoid-upload` (atomics or `RwLock<Option<String>>`
   for `last_error`), so the HTTP crate does not depend on the root.

5. Keep the global `set_upload_validator` behavior (warn on duplicate) but
   call it from the same function that returns the outcome, so the registered
   validator and the reported status cannot disagree.

### B. Execution bound

1. Move the `OwnedSemaphorePermit` into the `spawn_blocking` closure:

   ```rust
   let permit = self.acquire_scan_permit().await?;
   ...
   runtime.spawn_blocking(move || {
       let _permit = permit; // released when the scan actually ends
       ...
   });
   ```

   The async side may time out and return; the permit stays held until the
   blocking task finishes. New scans then wait or fail with
   `QueueFull`/`QueueTimeout`, which is the intended backpressure. Apply the
   same change to `scan_file_windows` (`:875-993`).

2. Add a gauge/metric for scans still running after the caller timed out, so
   the condition is observable:
   `synvoid.yara.scan_timeout_background_total` and an active-scan gauge
   (`scan_permits_in_use`). Names follow `crates/synvoid-yara/src/metrics.rs`.

3. Add a deterministic test seam, `#[cfg(test)]` only:
   - `test_scan_delay_ms: AtomicU64` on `YaraScanner`;
   - the blocking closure sleeps that long before scanning;
   - `#[cfg(test)] fn available_permits(&self) -> usize`.

   Test:
   1. scanner with `max_concurrent_scans = 1`, `timeout_ms = 1`;
   2. set delay 200 ms;
   3. first `scan_bytes` returns `Err(YaraError::Timeout)`;
   4. immediately `available_permits() == 0`;
   5. after 250 ms, permits return to 1;
   6. a second scan (delay 0) succeeds.

   Replace `test_scan_timeout_returns_error`'s "timeout or clean" assertion
   with the deterministic version.

## Test plan

- `synvoid-yara` unit: deterministic timeout/permit test above; update
  `test_concurrency_limit` if the permit ownership changes its assumptions.
- `synvoid-upload` unit: `UploadInitOutcome` construction from a bundled
  scanner; `yara_provenance`/`yara_version` accessors.
- `synvoid-config`/`synvoid-upload`: a rules directory with a syntax error
  makes `UploadValidator::new` fail; the startup helper returns the typed
  error (test at the init helper level, not by spawning a worker).
- Root or `synvoid-http`: `/health` JSON includes `upload.capabilities` with
  `realized.scanner = true` for a healthy validator; a stub `UploadHealth`
  with `last_error` renders it.
- Guard: a test that `init_upload_validator` is not silently ignoring a
  construction error (e.g., a `Result`-returning signature with `#[must_use]`,
  or a repo guard that the call site uses `?`).

## Acceptance criteria

- A worker configured with `scan_with_yara = true` cannot start silently
  without a validator.
- `/health` separates `config_requested` from `realized` for upload scanning
  and exposes `last_error`.
- A scan that times out holds its permit until it exits; the test is
  deterministic.
- No behavior change for the default `quarantine_on_error` policy.

## Risks

- Failing startup is a behavior change. The error must be actionable and the
  `scan_with_yara = false` escape must be documented. Config validation still
  catches a missing directory; a syntax error now stops the worker instead of
  disabling protection.
- Holding the permit on timeout can make a pathological rule set look like a
  queue stall. The new gauge/metric and the existing `QueueTimeout` error make
  it diagnosable; a circuit breaker is out of scope.
- `DataPlaneServices` field addition ripples to tests; keep the builder method
  optional (`with_upload_health`) so tests that do not care compile unchanged.

## Out of scope

- Wiring the jail or CPU execution lanes (Phase 03).
- Changing the default `quarantine_on_error` policy or the 30 s timeout.
- A per-tenant scan budget or circuit breaker.
