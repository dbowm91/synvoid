# Residual Phase 08: Runtime Upload Health and Closeout

Status: **IMPLEMENTED (2026-11-21)**. Evidence: `synvoid-upload` owns a live
bounded `UploadHealth` (stage in `scan`/`reload`/`mesh_delivery`, unix `at`,
message truncated to 256 bytes, operator-safe classification with no payload,
client address, or rule text); `UploadCapabilities` serializes
`last_error`/`last_error_at`/`last_error_stage` from that handle, so `/health`
reads runtime state instead of the startup snapshot. The honeypot status DTO
exposes `last_control_command`/`last_control_source`/`last_control_time`, with
tests pinning `admin` for the HTTP surface and `mesh:<node>` for a sink-applied
command, and the mesh-provided pause reason. The two `--no-default-features`
warnings are fixed by feature-gating, not suppression. Campaign closeout:
`architecture/yara_honeypot_residual_corrective_closeout.md`.
Audit: residual **R8** (Low) plus the corrective closeout.
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_residual_corrective_roadmap.md`.
Predecessor: all corrective phases.
Depends on: Phases 01–07.

## The finding

`UploadCapabilities` is a startup snapshot. `last_error` is always `None`
(`src/worker/unified_server/init_waf.rs`, `UploadValidator::capabilities`), so
a runtime scan failure or a failed rule reload is visible only in logs/metrics,
not in `/health`.

The capability block already separates `config_requested` and `realized`; the
missing piece is a bounded live error field.

## Design

### A. A shared, bounded upload-health handle

Add to `synvoid-upload`:

```rust
pub struct UploadHealth {
    last_error: parking_lot::RwLock<Option<UploadHealthError>>,
}

pub struct UploadHealthError {
    pub at: u64,          // unix seconds
    pub stage: String,    // "scan" | "reload" | "mesh_delivery"
    pub message: String,  // bounded (e.g. 256 bytes)
}
```

- `UploadValidator` holds `Arc<UploadHealth>` (constructed with the validator,
  or attached by composition).
- `capabilities()` reads it into `last_error` (or a new
  `last_error: Option<String>` plus `last_error_at`/`last_error_stage`; keep
  the existing field shape and add optional fields only if needed).
- Update points:
  - `execute_scan` on a scanner error, before the policy decision;
  - `reload_yara_rules_if_needed` on load/compile/digest failure;
  - the mesh delivery handler (Phase 03) on apply failure.
- Clear on a successful scan/reload (or retain with timestamp; choose one and
  test it). Recommended: retain the last error and its timestamp, clear on the
  next success, so an intermittent failure is visible until recovery.
- No per-upload data, no payload, no client IP; only the bounded message and
  stage. This keeps `/health` safe and low-cardinality.
- The health handle is per worker; `/health` is worker-local.

### B. `/health` shape

Keep `upload.capabilities` and populate:

```json
"last_error": "scan: YARA scan timed out after 30000 ms",
"last_error_at": 1795200000,
"last_error_stage": "scan"
```

If the existing `last_error` is already a `Option<String>`, use it for the
message and add the timestamp/stage as optional fields; update the OpenAPI
schema/tests accordingly.

### C. Closeout

Write `architecture/yara_honeypot_residual_corrective_closeout.md` with:

- R1–R8 and the closing phase;
- evidence: exact test counts and commands for both feature profiles, the
  two-node control/rule-delivery runs, `cargo deny` and `cargo xtask verify`;
- the dependency update (wasmtime version) and why no ignore was added;
- residual risks: windowed coverage, peer control authorization scope,
  worker-local control, startup runner ownership;
- the plan-status updates in `plans/roadmap.md` and both campaign roadmaps.

## Test plan

- Scanner error → `/health` `upload.capabilities.last_error` contains the
  bounded stage/message; a subsequent clean scan clears it (or leaves the
  timestamped last error, per the chosen policy).
- Reload failure (bad rules) → last_error `reload`; the previous generation is
  still used for scans.
- Mesh delivery failure → last_error `mesh_delivery` (Phase 03).
- The error message is bounded/truncated; no payload/IP is present.
- `/health` serialization test (existing capability DTO test extended).

## Acceptance criteria

- Runtime scan/reload/mesh-delivery failures are visible in `/health` with a
  stage and bounded message.
- A success clears or supersedes the error per the chosen policy.
- No per-upload data or secrets enter `/health`.
- The closeout records all residual evidence and remaining risks.

## Risks

- `/health` is unauthenticated; the error text must not include rule text,
  payload bytes, paths with secrets, or client IPs. Use stage + a generic
  message (the detailed reason stays in logs/metrics).
- A high error rate must not cause lock contention; update the health handle
  only on the failure path, not every scan.
- The capability DTO shape is consumed by tests/UI; adding fields is
  backward-compatible, renaming is not.

## Out of scope

- A full telemetry pipeline or per-rule error history.
- Changing the `/health` authentication model.
- Reopening the first campaign's closed findings.
