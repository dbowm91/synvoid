# Residual Phase 05: Large-Upload Executor Bounds

Status: **IMPLEMENTED** (2026-11-20). Evidence: `YaraExecutor::max_scan_input_bytes()`
declares each lane's per-scan bound (in-process `usize::MAX`; jail
`JAIL_MAX_SCAN_INPUT_BYTES` = 4 MiB; CPU `CPU_YARA_MAX_SCAN_INPUT_BYTES` =
64 MiB − 64 KiB envelope reserve, defined once in `synvoid-ipc::cpu_task_pool`).
Above the bound a `full` scan auto-windows through the same bounded layout as
`windowed`, clamps configured windows to the lane cap, and reports
`scan_mode = Windowed` with the real `coverage_ratio`/`window_count`/
`scanned_bytes` (never `Full`), incrementing
`yara_full_mode_lane_windowed_total{lane}` / `yara_window_clamped_total`; it
fails closed with a typed `LaneInputBoundError` plus
`yara_lane_input_rejected_total{lane}` when `yara_max_window_count` would be
exceeded. `UploadValidator::new_with_executor` warns (never fails startup) when
`full` + `max_size` exceeds the selected lane's bound. Verified by
`cargo test -p synvoid-upload --profile ci` (140 passed; 10 new lane-bound
tests; 147 with `--features mesh`), `-p synvoid-yara` (59 + 8), `-p synvoid-ipc`
(122 + 147 + 8 + 33), `-p synvoid-jail-runtime` (4 + 3), the root-crate adapter
tests (3), `cargo clippy -p synvoid-yara -p synvoid-upload --all-targets -- -D
warnings`, and `rustfmt --check` on every touched file. (The repo-wide
`cargo fmt --check` / `-p synvoid --all-targets` gates also passed during this
phase; they are subject to the campaign's concurrent honeypot and mesh edits.)
In-process behavior is byte-for-byte unchanged (no cap, full coverage); the CPU
adapter stages bodies above 256 KiB through `file_payload_path`, so the declared
64 MiB bound is reachable without exceeding the 1 MiB IPC frame cap.
Audit: residual **R5** (Medium).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_residual_corrective_roadmap.md`.
Predecessor: first campaign Phase 03 (executor seam) and Phase 02/10
(large-file modes).
Depends on: nothing; the executor-aware windowed path already exists.

## The finding

The in-process engine can scan a 100 MB upload in full, but the isolated lanes
cannot:

- the SVJL protocol caps a scan input at `JAIL_MAX_SCAN_INPUT_BYTES = 4 MiB`
  (`crates/synvoid-jail-protocol/src/lib.rs:44`);
- the CPU task payload cap is 64 MiB (`src/worker/cpu_task` limits,
  `CpuTaskPayload` validation);
- `MalwareScanner::scan_bytes` calls `executor.scan` with the whole file;
  `MalwareScanner::scan_bytes_windowed` is executor-aware
  (`malware_scanner.rs:510-578`) and the `windowed` mode uses it
  (`crates/synvoid-upload/src/lib.rs:1544`).

So `yara_execution = "jail"` (or `cpu_offload`) with the default `full` mode
turns a >4 MiB upload into `ScanIndeterminate` and denies it under the default
policy. The failure is correct but opaque; operators see a generic scan error,
not "this lane cannot scan more than 4 MiB".

## Design

### A. Let the executor declare its input bound

Add to `YaraExecutor` (`crates/synvoid-yara/src/executor.rs`):

```rust
/// Maximum bytes this executor accepts in one scan call. `usize::MAX` means
/// no lane-specific bound (in-process).
fn max_scan_input_bytes(&self) -> usize { usize::MAX }
```

Implementations:

- `InProcessYaraExecutor`: `usize::MAX` (the engine's own memory/limits apply).
- `JailYaraExecutor`: `JAIL_MAX_SCAN_INPUT_BYTES`.
- `CpuYaraExecutor`: the CPU task payload cap minus a small request-header
  reserve (define one constant in `synvoid-ipc` so the adapter and the
  validator agree).

Do not add a mutable limit to `YaraScanLimits`; the lane bound is a property of
the backend/protocol, not an operator knob.

### B. Make the bound actionable

At startup (or in `UploadValidator::new_with_executor`):

- if `yara_execution` is `jail`/`cpu_offload` and
  `yara_large_file_scan_mode == "full"` and the configured `max_size` exceeds
  `executor.max_scan_input_bytes()`, emit a **warning** naming the lane, the
  cap, `max_size`, and the `windowed` option. Do not fail startup: a
  deployment may never receive a file above the cap.
- Config validation can warn at load time only if it knows the lane cap; the
  executor is built at startup, so the warning belongs in
  `init_upload_validator`/`UploadValidator::new_with_executor`.

At scan time, when `data.len() > executor.max_scan_input_bytes()`:

1. If the effective mode is `Windowed`: the existing path already splits into
   `yara_window_size_bytes` windows; additionally clamp each window to the
   executor cap (if an operator configured a 8 MiB window on a 4 MiB jail,
   split it into two) and scan each window. Report `scan_mode = Windowed` and
   the real `coverage_ratio`.
2. If the effective mode is `Full`: **auto-window** (signed-off decision 4).
   Scan the same bounded windows that `Windowed` uses instead of the whole
   file, but never claim full coverage: the result must report
   `scan_mode = Windowed`, the real `coverage_ratio`, `window_count` and
   `scanned_bytes`, and increment a metric naming the lane bound. The
   assurance change is disclosed, not hidden: `/health`, the validation
   result, and the logs say the lane forced windows and that a signature
   spanning a window boundary is not matched. `HeaderOnly` is unchanged.
   - If the window count would exceed `yara_max_window_count`, fail closed
     with the lane-bound error (windowing cannot honor the configured bound).
3. If the effective mode is `HeaderOnly`: unchanged (header only, explicit
   low-assurance mode).

A configuration `yara_large_file_scan_mode = "windowed"` remains the explicit
way to choose windowing for every size. `full` is auto-windowed only above the
lane bound, and the result never reports `scan_mode = Full` in that case.

### C. Window correctness

- Ensure every window is non-empty and within the executor cap.
- `scan_bytes_windowed` already deduplicates matches by `rule_name` and scans
  native + YARA per window.
- Preserve `coverage_ratio`/`window_count`/`scanned_bytes` from the existing
  `ValidationResult::for_windowed`; add the lane cap to the scan error/log.
- A signature that spans a window boundary is not matched in `windowed` mode;
  document this (the existing mode already has this limitation).

### D. Metrics / logs

- `yara_full_mode_lane_windowed_total{lane}` when `full` is auto-windowed by
  the lane bound;
- `yara_lane_input_rejected_total{lane}` when windowing would exceed
  `yara_max_window_count` and the scan fails closed;
- `yara_window_clamped_total` when a configured window is split to fit;
- a warning at startup when `full` + `max_size` exceeds the lane cap.

## Test plan

1. **Full mode over the bound**: a `jail` executor (or a fake executor with a
   small `max_scan_input_bytes`) receives data > cap in `Full`; the scan
   succeeds through bounded windows, the result reports
   `scan_mode = Windowed` with a truthful `coverage_ratio`, and the
   auto-window metric increments. It must not report `Full`.
2. **Windowed over the bound**: the same data in `Windowed` mode scans each
   window through the executor; a match in a later window is returned; the
   result reports `scan_mode = Windowed`, `coverage_ratio < 1`,
   `window_count > 1`.
3. **Clamp**: a configured window larger than the lane cap is split; the scan
   succeeds and `window_count` reflects the split; the metric increments.
4. **In-process**: a 20 MB fixture in `Full` still scans (no cap), preserving
   behavior.
5. **CPU**: the payload reserve keeps the request under the CPU cap; a data
   size exactly at the cap succeeds, one byte over auto-windows (or fails
   closed only when the window-count bound is exceeded).
6. **Boundary**: a window at offset 0 and at the final partial window are
   scanned; empty/zero-length windows are skipped.

## Acceptance criteria

- A full-mode upload above the lane cap scans bounded windows and reports
  `scan_mode = Windowed` with truthful coverage; it never claims full
  coverage.
- No generic "scan error" for a size that the lane simply cannot accept.
- Startup warns when `full` + `max_size` exceeds the selected lane's cap.
- The windowed result reports truthful coverage and window counts.
- In-process behavior is unchanged.

## Risks

- Windowed coverage is lower assurance (cross-window signatures are missed).
  The mitigation is disclosure, not silence: the result, `/health`, logs and
  docs must name the forced windows and the boundary limitation.
- Clamping windows increases the number of scans; keep the existing
  `yara_max_window_count` bound and fail closed when exceeded.
- The CPU payload cap includes framing/headers; the reserve must be validated
  against `CpuTaskPayload` sizing tests so an exact-cap scan does not fail on
  the wire.
- The jail child's memory is bounded by its input cap; raising the cap is a
  separate SVJL decision and is not part of this phase.

## Out of scope

- Raising `JAIL_MAX_SCAN_INPUT_BYTES`.
- Streaming scans inside the jail/CPU protocol.
- Archive-entry scans larger than the lane cap (they use the same policy).
