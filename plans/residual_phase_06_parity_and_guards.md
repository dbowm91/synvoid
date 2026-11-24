# Residual Phase 06: Parity Suite, Repo Guards, and Handler Tests

Status: **IMPLEMENTED (2026-11-20)**. Evidence — **A (parity):**
`crates/synvoid-honeypot/tests/honeypot_mesh_parity.rs` runs the *same*
exact-port/pause/resume/rate-limit assertions in both feature profiles
(`cargo test -p synvoid-honeypot` 246 = 230 lib + 2 parity + 9 responses + 5
runtime, identical with `--features mesh`); each profile adds one test — the
mesh-only facade driving the controller's shared `PortManager` (pause/resume/
disable/enable with empty-then-restored exact ports, and the runner still
owned while disabled), and the standalone-only controller lifecycle that is
compiled only with the `mesh` feature off and pins `last_control_source =
admin`. `crates/synvoid-yara/tests/executor_parity.rs` (5 passed) drives a
fake bounded backend (the real in-process engine behind
`max_scan_input_bytes`; no child process, no socket): at-bound acceptance,
above-bound refusal, whole-input coverage by bounded windows (a marker in the
last window is found), the lane-too-large plan refused before any scan,
identical `YaraMatchMetadata` from the in-process and bounded backends, and
last-generation retention on a digest mismatch and on a compile failure.
`scripts/verify-feature-matrix.sh` runs the eight affected-package commands
with and without `mesh` and fails on the first non-zero exit (**exit 0**:
honeypot 246/246, upload 143/150, http 97+2+28+14, yara 59+5+8, and both
`cargo check -p synvoid --no-default-features` profiles). **B (gate):**
`verify_steps()` gained `honeypot-control` (runs the parity suite in both
profiles) with a both-profile `--list` guard (`-ge 2`),
`honeypot-admin` (`cargo test -p synvoid --lib --features
mesh,dns,icmp-filter admin::handlers::honeypot`, six tests, `--list -ge 6`),
and `yara-executor-modes` (`--list -ge 5`). `feature-matrix` stays out of the
routine lane by design: the script wraps whole `cargo test`/`cargo check`
invocations, has no `--list` output, and therefore cannot satisfy the
zero-test-fails guard every feature step in this lane carries; it also
recompiles four packages in two profiles. The reason is recorded next to the
new steps in `tools/xtask/src/verify.rs`. All new guard commands were
executed verbatim and pass. **C (guards):** four narrow guard files under
`tools/synvoid-repo-guards/tests/` read production code with comments,
string-literal contents, and `#[cfg(test)]` modules stripped
(`support/mod.rs`): `yara_upload_dispatch_guard` (the verdict calls
`disposition(` with the effective policy, never `is_clean`, and maps all
three deny variants), `honeypot_composition_guard`
(`listener_tasks` calls `set_honeypot_runtime`; composition builds
`PortHoneypotController::from_runner` + `HoneypotMeshController::new` over
`port_manager().clone()`; `startup_plan` calls `spawn_owned_runner()` and
`set_honeypot_runtime(Some(..))` and never `spawn_port_honeypot`;
`shutdown_executor` calls `controller.stop()` inside
`stop_honeypot_runtime`, checks `has_task()`, and places Step 8.5 before the
Step 9 abort loop both in code and by step marker), `yara_executor_guard`
(`MalwareScanner`'s field is `Some(Arc<dyn YaraExecutor>)` and not a concrete
scanner, the compatibility `YaraScannerExecutor` adapter is present, and the
only `YaraScanner::` call allowed in either production file is
`load_source_text`; composition parses `YaraExecutionMode` and selects all
three modes), and `mesh_honeypot_control_auth_guard`
(`authorize_honeypot_control` takes the registered `(role, key)` pair,
rejects `UnknownPeer`, requires `MeshNodeRole::GLOBAL`, verifies with
`MeshMessageSigner::verify_with_public_key`, bounds the timestamp by
`REPLAY_WINDOW_SECS`, and never mentions `signer_public_key`/`source_role`;
the handler reads `.peers`/`.get(peer_id)`, dedupes `(peer, request_id)`, and
passes `registered_view` — not the claimed fields — to the decision). Each
was mutation-checked locally and restored: `is_clean()` branch and
`FailClosed` policy substitution (dispatch guard failed both times);
`synthetic let _unused_honeypot_runtime` in `listener_tasks` and
`controller.stop()` → `is_running()` in shutdown (composition guard failed
both times); `YaraScanner::new` in `init_waf` and a `MalwareScanner` field of
`Option<Arc<YaraScanner>>` (executor guard failed both times); an
`authorize_honeypot_control` call passing
`signer_public_key`/`source_role`, and `if false` replacing the `GLOBAL`
check (mesh-auth guard failed both times). `cargo test -p
synvoid-repo-guards --profile ci` = 179 passed / 33 binaries; the same count
under `cargo nextest`. **D (admin handler):** six `#[cfg(test)]` tests in
`src/admin/handlers/honeypot.rs` cover `configured_enabled` vs
`realized_running` (configured-but-not-started, disabled, and absent
runtimes), a running controller's `active_ports` plus the init-error
`last_error` and the `storage_path` source, all four control commands
(`Applied` + state change), an unknown command and out-of-range durations
(`InvalidRejected`, state unchanged), a config PUT rejected with 400 with no
mutation and no `main.toml` written, a valid PUT applied + persisted + pushed
to the live controller (relative storage resolved, exact ports, bind address,
`mesh_control_enabled`, rotation), and a construction failure (a directory as
the SQLite path) reporting `Failed` with `local_store_mutated = false` while
the old runner keeps serving its old port and database. Run:
`cargo test -p synvoid --lib --features mesh,dns,icmp-filter --profile ci
admin::handlers::honeypot` → 6 passed. `cargo test -p synvoid-yara` 72
(59 + 5 + 8); `cargo fmt --all -- --check` clean; `cargo check -p xtask` and
`cargo xtask verify --dry-run` show the new steps.

Known observation for the closeout: a mesh pause is realized in the admin
status as `paused` with empty `active_ports`, but the admin `pause_reason`
record stays admin-owned, so a peer's reason appears only in the mesh
status. Still open for **Phase 08**: the closeout document
(`architecture/yara_honeypot_residual_corrective_closeout.md`), the
`plans/roadmap.md` status updates and both campaign roadmaps' statuses, the
`/health` `upload.capabilities.last_error` runtime reporting (R8), and the
documentation follow-ups already listed on the campaign roadmap
(`docs/HONEYPOT.md` responder metrics, `docs/CONFIGURATION.md` /
`config/main.toml.example` `mesh_control_enabled`, `docs/UPLOADS.md`
auto-window/coverage policy).

Audit: residual **R6** (Medium, evidence/gate gap).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_residual_corrective_roadmap.md`.
Predecessor: Phases 01–05 (the behavior they establish is what this phase
pins).
Depends on: Phases 01–05.

## The finding

The first campaign has strong per-crate evidence but not a gate:

- no single suite proves the standalone and mesh profiles for both features;
- no repo guard prevents the dispatch from returning to `is_clean()`, the
  controller from being detached, or the upload path from constructing a
  concrete `YaraScanner`;
- no admin handler unit tests cover the new status/control/config responses;
- no closeout document records the residuals and evidence.

This is the difference between "the tests pass today" and "the contracts stay
true."

## Design

### A. Standalone/mesh parity suite

Create `crates/synvoid-honeypot/tests/honeypot_mesh_parity.rs` (or extend
`honeypot_runtime.rs` with `#[cfg(feature = "mesh")]`):

- the same exact-port/pause/resume/rate-limit assertions run with and without
  the `mesh` feature;
- a mesh-only test builds `HoneypotMeshController` over the shared
  `PortManager`, pauses/resumes, and asserts the admin status agrees;
- a non-mesh test asserts the admin controller works with no mesh symbols.

Create `crates/synvoid-yara/tests/executor_parity.rs` (or extend the existing
executor tests):

- a fake executor with a bounded `max_scan_input_bytes` proves the windowed
  and lane-too-large paths without a child process;
- the same fixture through in-process and the fake backend returns identical
  `YaraMatchMetadata`;
- a digest mismatch/reload failure retains the last generation.

Root `tests/yara_executor_adapters.rs` (OWNERSHIP `class = "composition"`):

- spawn the real jail child and the CPU worker on temp sockets where the
  environment supports it; load/scan/unload; assert metadata equivalence;
- skip explicitly when the binary/socket is unavailable, with a visible skip
  reason, never a silent zero-test pass.

Feature commands (one script or `verify_steps` entries):

```bash
cargo test -p synvoid-honeypot --profile ci
cargo test -p synvoid-honeypot --features mesh --profile ci
cargo test -p synvoid-upload --profile ci
cargo test -p synvoid-upload --features mesh --profile ci
cargo test -p synvoid-http --profile ci
cargo test -p synvoid-yara --profile ci
cargo check -p synvoid --no-default-features --profile ci
cargo check -p synvoid --no-default-features --features mesh --profile ci
```

Add a small `scripts/verify-feature-matrix.sh` that runs these and fails on the
first non-zero exit, so local verification matches CI without relying on the
reader's memory.

### B. `verify_steps()` entries

Follow the DNS campaign pattern (`tools/xtask/src/verify.rs:165-207`):

- `yara-upload-policy` (already added);
- `yara-executor-modes` → the executor parity target;
- `honeypot-runtime` (already added);
- `honeypot-control` → the controller lifecycle target;
- `honeypot-admin` → `cargo test -p synvoid --lib admin::handlers::honeypot`;
- `feature-matrix` → the script above.

Each needs a `--list` count guard; a suite that silently runs zero cases fails.

### C. Repo guards

Add to `tools/synvoid-repo-guards/tests/`:

1. **`yara_upload_dispatch_guard`** — strip comments/strings from
   `crates/synvoid-http/src/upload_validation_dispatch.rs`; assert the verdict
   calls `disposition(` and does not branch on `is_clean()`.
2. **`honeypot_composition_guard`** — assert
   `src/server/listener_tasks.rs` calls `set_honeypot_runtime`, and
   `src/worker/unified_server/init_waf.rs` constructs the controller/mesh
   facade. Also assert the shutdown executor calls `controller.stop()` before
   the abort step (Phase 04).
3. **`yara_executor_guard`** — assert `crates/synvoid-upload/src/malware_scanner.rs`
   and `src/worker/unified_server/init_waf.rs` use `dyn YaraExecutor`/
   `YaraExecutionMode` and do not construct a concrete `YaraScanner` in the
   production path (allow the in-process compatibility constructor).
4. **`mesh_honeypot_control_auth_guard`** (Phase 02) — assert the handler
   verifies the registered peer key/role, checks the timestamp/request_id, and
   does not use `signer_public_key`/`source_role` for authorization.

Keep guards textual but narrow; strip comments and strings to avoid false
positives.

### D. Admin handler unit tests

In `src/admin/handlers/honeypot.rs` `#[cfg(test)]`:

- `create_test_state()` (pattern at `src/admin/state.rs:1329`) with a
  `HoneypotRuntime` whose controller has a temp DB and a free exact port;
- `get_honeypot_status`: disabled → `configured_enabled=false,
  realized_running=false`; running → active ports; failed init → `last_error`;
- `control_honeypot`: `enable`/`pause`/`resume`/`disable` return `Applied` and
  change state; unknown command → `InvalidRejected`; invalid duration → 400;
- `update_honeypot_port_config`: invalid config → 400 and no mutation; valid
  config → applied + persisted; construction failure → `Failed` and old runner
  alive.

### E. Closeout

Write `architecture/yara_honeypot_residual_corrective_closeout.md`:

- R1–R8 with the closing phase and evidence;
- exact test counts/commands for both feature profiles;
- the two-node control/rule-delivery evidence;
- `cargo deny`/`cargo xtask verify` outcome;
- residual risks (windowed coverage, worker-local control, dependency patch).

Update `plans/roadmap.md` statuses and the two campaign roadmaps.

## Test plan

- Run every suite in both feature profiles; record counts.
- `cargo xtask test guards` after adding guards.
- `scripts/verify-feature-matrix.sh` exits 0.
- The new `verify_steps` steps pass their guards.
- Handler tests cover the three response shapes and the invalid-input paths.
- Closeout numbers match the actual run (no copy-paste from an earlier tree).

## Acceptance criteria

- One script/suite proves standalone and mesh behavior for both features.
- The dispatch/controller/executor/mesh-auth guards fail on a deliberate
  regression (verify by reverting a line locally, then restore).
- Admin status/control/config truth is covered by unit tests.
- `verify_steps()` includes the new suites with count guards.
- The closeout records evidence and residuals honestly.

## Risks

- Feature-matrix runs increase compile time; scope them to the affected crates
  and reuse `-p` with explicit features.
- Textual guards are brittle; strip comments/strings and match the smallest
  stable expression.
- Jail/CPU adapter tests need a built binary/socket; make skips explicit and
  visible, not a green zero-test run.
- Handler tests that bind real ports can collide; use ephemeral/free ports and
  `127.0.0.1`.

## Out of scope

- Adding new product features; this phase only pins the behavior.
- Full multi-node integration beyond the existing mesh harness.
