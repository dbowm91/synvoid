# YARA and Honeypot Residual Corrective Closeout

Status: **CLOSED — 2026-11-21**.
Campaign: `plans/yara_honeypot_residual_corrective_roadmap.md`.
Predecessor: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Baseline: `81aad073`. Implementation is intentionally uncommitted in the
working tree (owner instruction: no commit, no push).
Terminal phase plan: `plans/residual_phase_08_health_and_closeout.md`.

This campaign closed the eight residuals (R1–R8) the first YARA/honeypot
campaign recorded. Two were feature gaps that blocked the advertised mesh
story, one could drop the final honeypot storage batch at shutdown, one blocked
the routine verification gate entirely, and one left `/health` unable to report
a runtime scan failure. All eight are closed; every remaining limit is stated
in "Remaining limits" rather than implied to be solved.

## Residual map

| ID | Residual | Closing phase | Primary evidence |
|---|---|---|---|
| R1 | `PortManager` selected responders but the listener always sent the detector banner; `response_mode` was inert. | 01 | `crates/synvoid-honeypot/src/runner.rs` / `listener.rs`; responder selection tests; default banner byte-equivalence |
| R2 | No peer honeypot control; `HoneypotMeshController` was a local-only facade. | 02 | `crates/synvoid-mesh/src/mesh/honeypot_control.rs`; `crates/synvoid-mesh/tests/mesh_honeypot_control.rs` (two-node harness); `src/honeypot_port/mod.rs` sink |
| R3 | Mesh-approved YARA rules never reached a running worker. | 03 | `src/supervisor/mesh.rs`, `src/supervisor/ipc.rs`, `crates/synvoid-ipc/src/ipc.rs`, `src/worker/common.rs`; single-frame bound |
| R4 | The initial honeypot runner was a `legacy_handles` entry aborted at shutdown instead of drained. | 04 | `PortHoneypotController::attach_task`, `HoneypotRuntime::spawn_owned_runner`, shutdown Step 8.5 |
| R5 | Full-file scans above the jail/CPU lane cap failed closed even though bounded windowing existed. | 05 | `UploadValidator::execute_scan_in_bounded_windows`; `YaraExecutor::max_scan_input_bytes`; coverage reporting |
| R6 | No dedicated standalone/mesh parity suite, repo guards, admin handler tests, or closeout. | 06 + 08 | Parity/guard suites and `verify_steps` entries; this closeout |
| R7 | `cargo xtask verify` stopped at `dependency-policy` on `RUSTSEC-2026-0573`. | 07 | `Cargo.lock` (wasmtime 48.0.9 / 36.0.21); `cargo deny` green |
| R8 | `/health` `upload.capabilities.last_error` was a startup snapshot; runtime scan/reload failures were invisible. | 08 | Live `UploadHealth` in `synvoid-upload`; capability serialization reads it |

## What each phase changed

### R1 — responder response selection (Phase 01)

`PortHoneypotRunner::new` now builds a populated `HoneypotResponderRegistry`
(vulnerable-app responders for ssh/http/mysql/redis/elasticsearch/docker/
jenkins/tomcat, plus `static`) and the accepted socket carries
`Option<Arc<dyn HoneypotResponder>>` to `handle_connection`, which consults it
before the detector banner. The signed-off decision was **opt-in**: the banner
remains the default until `response_mode.mode` selects responders, and the
default path is pinned byte-identical by test. The Phase 01 follow-up (model
construction with an empty registry through the controller) is closed: Phase
02 builds the registry in `PortHoneypotController::new`, and a
start/stop/start test asserts the configured responder survives a
controller-driven restart.

### R2 — signed peer honeypot control (Phase 02)

`HoneypotControl` is oneof field 184 of `MeshMessage`. The receiver resolves
the sender from the authenticated `MeshPeerRegistry`, requires
`MeshNodeRole::GLOBAL`, and verifies Ed25519 over
`"honeypot-control-v1" | request_id | command | reason | duration_secs |
timestamp | source_node_id` with every variable field length-prefixed. It
rejects unknown peers, non-global roles, source mismatch, missing/bad
signature, out-of-window timestamps, and duplicate `(peer, request_id)` in a
bounded 4096-entry / 600 s cache; every rejection is recorded in a bounded
audit log. Message-supplied role and public key are advisory and ignored.
`MeshApplicationCapabilities.honeypot_control` is a late-bound slot; the root
binds `MeshHoneypotControlSink`, which applies Enable/Disable/Pause/Resume
through the worker's `PortHoneypotController` and then records
`source = mesh:<node>` so the admin status cannot mistake a peer action for an
operator action. `[honeypot_port].mesh_control_enabled` defaults to false and
is re-read at apply time; a disabled gate or empty slot is a typed failure.

### R3 — mesh YARA delivery to running workers (Phase 03)

`Message::MasterYaraRulesUpdate { version, rules_text, digest_sha256 }` carries
a supervisor-approved `(version, source)` snapshot. The authority is built in
`SupervisorProcess::new` (when `[tunnel.mesh]` and `mesh.yara_rules` are
enabled, same config conversion and validator as the standalone control plane),
stored on `SupervisorState`, and attached to the `ProcessManager` the
supervisor owns. An apply pump feeds a `tokio::sync::watch` (newest only) and
calls `ProcessManager::broadcast_yara_rules`, which retains the message for
late joiners and fans out over the live async worker connections. Workers
re-bound the text, require `sha256(rules_text) == digest_sha256`, recompile in
the selected executor (`in_process`/`jail`/`cpu_offload`), and swap only on
success. A digest or compile failure retains both the active generation and the
worker snapshot. No compiled blob is ever produced, sent, or accepted; the
source text is the authority (GHSA-2jx3-ff3v-j7jj stays closed).

Full path: **supervisor process → owning `ProcessManager` → live worker
connection** (`src/supervisor/ipc.rs` drains the pending-generation channel per
connection iteration), with two late-join paths: `ProcessManager` replays the
retained generation to a worker that registers after the apply, and the
connection sends `latest_yara_rules()` after the startup handshake, which the
worker applies during startup sync.

The rule-text bound is the **single signed IPC frame budget**, not the compiler
limit: `MAX_IPC_MESSAGE_SIZE` (1,048,576) − `SIGNED_MESSAGE_OVERHEAD` (60) −
version (128) − digest (64) − 32 bytes of postcard tags/length prefixes =
**1,048,292 bytes** (`crates/synvoid-ipc/src/ipc.rs`). It is below the 2 MiB
jail compiler limit, so an accepted generation is always deliverable. Over-bound
text is refused at decode and at broadcast (counter + log, never the text); no
generation is split across frames.

### R4 — honeypot task ownership and shutdown drain (Phase 04)

`PortHoneypotController::attach_task` adopts the startup runner and
`HoneypotRuntime::spawn_owned_runner` is the single composition start. The
initial runner is no longer a `legacy_handles` entry, so shutdown Step 9 cannot
abort a draining writer; `shutdown_executor` Step 8.5 calls
`controller.stop()` under a 10 s budget before the abort fallback.

### R5 — large-upload lane bounds (Phase 05)

`YaraExecutor::max_scan_input_bytes()` declares each lane's per-scan bound
(in-process `usize::MAX`, jail `JAIL_MAX_SCAN_INPUT_BYTES` = 4 MiB, CPU
`CPU_YARA_MAX_SCAN_INPUT_BYTES` = 64 MiB − 64 KiB envelope). A `full`-mode
request above the bound auto-windows through the same bounded layout as
`windowed`, clamps configured windows to the lane cap, reports
`scan_mode = Windowed` with the real `coverage_ratio`/`window_count`/
`scanned_bytes` (never `Full`), and increments
`yara_full_mode_lane_windowed_total{lane}` / `yara_window_clamped_total`. It
fails closed with a typed `LaneInputBoundError` when the window plan would be
incomplete. Cross-window signatures are explicitly not matched; `docs/UPLOADS.md`
states the boundary.

### R6 — parity suite, guards, handler tests (Phase 06, closed by Phase 08)

`crates/synvoid-honeypot/tests/honeypot_mesh_parity.rs` runs the same
exact-port/pause/resume/rate-limit assertions in both feature profiles, with
one mesh-only facade test and one standalone-only controller-lifecycle test
pinning `last_control_source = admin`. `crates/synvoid-yara/tests/
executor_parity.rs` drives every execution mode over the same source.
`verify_steps()` gained a `honeypot-control` step that runs the parity suite in
both profiles with `--list` count guards. Four narrow repo guards strip
comments/strings and fail if the upload dispatch returns to `is_clean()`, the
honeypot controller stops being attached/stopped, the upload module leaves the
executor seam, or mesh honeypot authorization weakens. Admin handler tests
(status/control/config truth) run in `src/admin/handlers/honeypot.rs`.
Phase 08 supplies the terminal closeout this phase deferred.

### R7 — dependency-policy unblock (Phase 07)

`cargo update -p wasmtime@48.0.8 --precise 48.0.9` moved the YARA-transitive
line (pulley 48.0.x, `wasmtime-environ`, `wasmtime-internal-*`, cranelift
0.135.x) and cleared `RUSTSEC-2026-0573`. The advisory database in use also
flagged the direct 36.0.20 LTS line, so
`cargo update -p wasmtime@36.0.20 --precise 36.0.21` cleared
`RUSTSEC-2026-0566`/`-0569`/`-0571`. `RUSTSEC-2026-0543` marks `chrono 0.4.45`
unmaintained with **no patched release**; it is recorded as a documented
exception with path, capability, exposure, owner, review/re-audit dates, and a
removal condition in `deny.toml` and `.cargo/audit.toml`. No version-patched
advisory is ignored. Phase 07 recorded `cargo deny check` green and
`cargo xtask verify` passing the dependency step; those two gate commands were
not re-run in Phase 08 (they are unchanged by the health/DTO work).

### R8 — runtime upload health and closeout (Phase 08)

`synvoid-upload` now exposes a live `UploadHealth` handle:

- `UploadHealthStage` is `scan`, `reload`, or `mesh_delivery`;
- `UploadHealthError` carries `at` (unix seconds), `stage`, and a message
  truncated to `UPLOAD_HEALTH_MESSAGE_MAX_BYTES` (256) on a UTF-8 boundary;
- `UploadValidator` holds `Arc<UploadHealth>` and records:
  - `execute_scan` on a scanner error (plain and bounded-window paths) and on
    "scan requested but no scanner attached", classified with
    `safe_scan_failure_reason` (no payload, path, or rule text);
  - `reload_yara_rules_if_needed` / `load_yara_generation` on load, compile,
    digest, timeout, queue, and I/O failure, plus the version-bump-with-no-
    acceptable-source branch;
  - `apply_yara_rules_source` on a mesh-delivered generation that fails to
    compile/load.
- Policy: the last failure is retained with its timestamp until a **success in
  the same stage** clears it. A successful scan does not hide a still-broken
  rule reload, and vice versa. The successful-scan path only takes the write
  lock when that stage actually has an error to clear.

`UploadCapabilities` no longer stores `last_error` as a snapshot: it owns the
live `Arc<UploadHealth>` and serializes `last_error`, `last_error_at`, and
`last_error_stage` at render time (manual `Serialize`), keeping
`config_requested` and `realized` with their existing meaning. `/health`'s
`upload.capabilities` therefore reports the current worker state, not the
startup value; an admin-layer test attaches the capability report, records a
failure afterwards, and asserts `/health` renders it
(`src/admin/mod.rs::health_tests`). Failure text is classified (`rule compilation failed`,
`rule digest mismatch`, `YARA scan failed`, …); the detailed error stays in
logs/metrics because `/health` is unauthenticated.

The honeypot admin status gained three additive fields:
`last_control_command` (operator vocabulary `enable`/`disable`/`pause`/
`resume`), `last_control_source` (`admin` or `mesh:<node>`), and
`last_control_time` (unix seconds). Tests pin `admin` after an HTTP control
command and `mesh:<node>` after a command applied through
`MeshHoneypotControlSink`, and assert a mesh pause reports the mesh-provided
reason in `pause_reason`.

The two pre-existing `--no-default-features` warnings are fixed by feature
gating, not suppression: `SupervisorProcess::new` only binds the state
mutably inside the mesh block, and `run_http_server_inner` only reads the
config guard inside the mesh block.

## Verification measured in this phase

Two feature profiles, commands executed from the workspace root. Counts are
from this run (they intentionally differ from counts recorded in earlier phase
plans as tests have since been added).

| Command | Result |
|---|---|
| `cargo test -p synvoid-upload --profile ci` | 146 passed (0 failed) |
| `cargo test -p synvoid-upload --features mesh --profile ci` | 153 passed (0 failed) |
| `cargo test -p synvoid --lib --features mesh,dns,icmp-filter --profile ci admin::handlers::honeypot` | 8 passed (0 failed) |
| `cargo test -p synvoid --lib --features mesh,dns,icmp-filter --profile ci admin` | 136 passed (0 failed) |
| `cargo test -p synvoid --lib --features mesh,dns,icmp-filter --profile ci upload` | 2 passed (0 failed) |
| `cargo test -p synvoid-mesh --test mesh_honeypot_control --profile ci` | 6 passed (0 failed) |
| `cargo check -p synvoid --profile ci --all-targets` | passed (`Finished ci profile`, no errors) |
| `cargo check -p synvoid --no-default-features --profile ci --all-targets` | passed; only pre-existing warnings in untouched files |
| `cargo check -p synvoid --no-default-features --features mesh --profile ci --lib` | passed; zero warnings |
| `cargo clippy -p synvoid-upload -p synvoid --profile ci --all-targets -- -D warnings` | passed (`-D warnings`; dependency-crate warnings are not denied) |
| `cargo fmt --all -- --check` | passed (`fmt-ok`) |

`--no-default-features` still emits pre-existing warnings in files this phase
did not own (`init_mesh.rs` test bindings, `admin_smoke_flow` unused binding).
Neither touched file (`src/supervisor/process.rs`, `src/server/mod.rs`) emits a
warning in any profile above.

### Final campaign gate (2026-11-21)

After the last two stale root guards were repaired, the routine contract was run
end to end from the workspace root:

| Command | Result |
|---|---|
| `cargo xtask verify` | **44 steps, 44 passed, 0 failed** (1008 s), including `dependency-policy`, `clippy --workspace --all-targets -- -D warnings`, `repo-guards`, `security-regression`, `root-guards` (651 tests), the three new feature steps (`honeypot-control`, `honeypot-admin`, `yara-executor-modes`) and their `--list` count guards |
| `cargo clippy --workspace --profile ci --all-targets -- -D warnings` | passed (2 m 17 s) |
| `cargo fmt --all -- --check` | passed |
| `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo audit` | exit 0, 12 allowed (transitive unmaintained/unsound) warnings, no vulnerability |

Suites measured during the campaign (each at its final source state):
honeypot 246 (both profiles), upload 146 / 153 mesh, yara 72, http 97 + 2 + 28,
ipc 321, mesh 1208, config 309, repo guards 179, admin handler 8, root guards
651.

## Two-node mesh control evidence

`crates/synvoid-mesh/tests/mesh_honeypot_control.rs` assembles a GLOBAL sender
and an EDGE receiver over loopback QUIC with strict mutual TLS using the
shared `two-node` fixture. Six tests:

- `global_pause_and_resume_apply_on_the_edge` — a signed pause and resume from
  the global node reach the edge's recording sink;
- `advisory_role_and_key_are_ignored_but_edge_senders_are_rejected` — a
  message-supplied role/key cannot authorize, and a non-global sender is
  rejected;
- `unknown_source_bad_signature_and_stale_timestamp_are_rejected` — each
  negative path is audited;
- `duplicate_request_id_is_applied_once` — replay dedupe applies once;
- `disabled_gate_and_empty_slot_are_typed_and_audited` — a disabled gate and an
  unbound sink are typed failures, not false successes;
- `golden_round_trip_pins_every_field_and_the_oneof_number` — wire stability
  for field 184.

The worker-side attribution is additionally covered by
`src/admin/handlers/honeypot.rs::status_attributes_mesh_control_commands_and_pause_reason`,
which applies a command through the real `MeshHoneypotControlSink` and asserts
the admin status reports `mesh:node-b` and the peer-provided pause reason.

## Pre-existing defects found and fixed

These were not in R1–R8, but were found while making the residuals real. They
are recorded rather than silently absorbed:

1. **Supervisor broadcasts were silent no-ops.** `set_unified_server_worker_ipc*`
   had no production caller, so the `ProcessManager` sync-IPC registry was
   always empty and every supervisor broadcast (config reload, certificate
   reload, YARA) delivered nothing to live workers. Delivery now uses the
   connection the supervisor actually holds (`src/supervisor/ipc.rs`), with a
   live-connection test. This affects earlier campaigns' reload claims, not
   only YARA.
2. **Global/origin peer authentication decoded hex keys as base64.**
   `validate_global_node`, `validate_origin_node`, and `verify_signature` in
   `crates/synvoid-mesh/src/mesh/peer_auth.rs` decoded the published identity
   key with `base64::URL_SAFE_NO_PAD`, while node identities are published as
   hex; a hex key failed as "invalid public key encoding". They now use
   `decode_node_public_key`, which accepts hex or base64 and enforces the
   32-byte length, so authentication and node-id binding agree on encoding.
3. **Stale repo guards blocked the gate.** `new_root_test_ownership_guard`
   found the committed DNS truthfulness test missing from `tests/OWNERSHIP.toml`;
   `internal_ip_rules_have_exactly_one_definition` read the rule set from the
   wrong file; `root_dependency_entitlement_guard` caught the first campaign's
   new root consumers and a stale root `hkdf` dependency. The ownership entry,
   the guard's source path, and the entitlement allowlist were corrected, and
   the unused `hkdf` root dependency was removed (it remains owned by
   `synvoid-dns`/`synvoid-mesh`/`synvoid-tunnel`).
4. **Two more stale guards, found by the first full gate run of this campaign**
   (`root-guards`, 651 tests):
   - `mesh_task_ownership_guard::iter78_complete_request_forwarded_not_headers_only`
     asserted the literal `write_all(&head.header_bytes)`, which no longer
     exists: the backend write is `write_all(&upstream_head)` after
     `rebuild_upstream_head(&head.header_bytes, …)`. The guard now pins that
     real invariant (header included, body streamed). The literal was already
     absent at `HEAD`, so this guard had been failing before this campaign.
   - `cli_admin_guard::attach_mesh_remains_a_thin_orchestration_wrapper` counted
     81 lines against a threshold of 80. Rather than raise the threshold, the
     optional-policy startup block was extracted into `start_optional_mesh`
     with identical behaviour.
   Root guards now run 651/651.

## Remaining limits

Recorded honestly; none is hidden behind a "closed" label.

- **The mesh datagram dispatcher is dead.**
  `MeshTransport::start_datagram_handler` has no production caller and the
  datagram receive loop discards datagrams, so `handle_incoming_datagram` never
  runs. Honeypot control is delivered on the acknowledged stream path (with
  `MeshAck`); UDP remains deferred by owner decision.
- **The supervisor process runs no mesh transport.** Peer `YaraRuleAnnounce`
  ingestion still happens only in `run_mesh_agent_mode`, which owns no workers.
  The supervisor's `YaraRulesManager` is live and reaches workers through the
  programmatic/mesh-approval apply path; announcing a rule *to* the supervisor
  needs the mesh control plane started there (a separate composition change).
- **Control is worker-local.** `MeshHoneypotControlSink` maps a command onto
  the one worker's controller; there is no cross-worker IPC fan-out. A
  deployment with several unified-server workers controls the worker that
  received the message.
- **Windowed coverage is partial by construction.** Auto-windowed `full` scans
  do not match signatures spanning a window boundary; `/health`-visible
  coverage fields (`scan_mode`, `coverage_ratio`, `window_count`,
  `scanned_bytes`) report that truth.
- **`spawn_port_honeypot` still exists but has no production caller.**
  `src/worker/unified_server/init_waf.rs` keeps the helper, and repo guards
  fail if `startup_plan.rs` calls it again; the owned-runner path is the only
  composition start.
- **Upload health's `mesh_delivery` stage covers the apply call only.**
  Pre-apply rejections in `src/worker/common.rs` (invalid version length,
  over-bound text, digest mismatch) are recorded in
  `waf::yara_rule_snapshot()` and logs, but do not pass through
  `apply_yara_rules_source`, so they do not become `/health`
  `upload.capabilities.last_error`. The detailed reason remains in the worker
  snapshot and logs.
- **The mesh pause reason is preserved while the pause is active.** The sink
  stores the peer-provided reason in both `pause_reason` and the last-command
  record; when no reason is supplied it uses `mesh_control` (never the admin
  default `operator`). After a resume or duration expiry, `pause_reason`
  clears, and the reason is not re-exposed as a separate durable status field.
- **`/health` is unauthenticated.** Upload-health messages are therefore
  classified, bounded, and free of payload/client/rule text; the full error
  text is only in logs/metrics.

## Status bookkeeping

- `plans/roadmap.md`: both YARA/honeypot sections are marked complete, and the
  residual corrective section carries the phase table with all eight phases
  implemented.
- `plans/yara_honeypot_residual_corrective_roadmap.md`: status is **COMPLETE**
  and the phase table records every closing phase.
- `plans/yara_honeypot_operational_truthfulness_roadmap.md`: status is
  **COMPLETE via this corrective** (parity and closeout delivered as residual
  Phases 06 and 08).
- `plans/residual_phase_08_health_and_closeout.md`: status is
  **IMPLEMENTED (2026-11-21)**.
- `docs/API_REFERENCE.md`: the honeypot status field list names
  `last_control_command`, `last_control_source`, and `last_control_time`, and
  the mesh-pause reason behavior.
