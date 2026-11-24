# Phase 07: Honeypot Control Plane

Status: **PROPOSED** — not started.
Audit: finding **H4** (High); mesh facade gap noted here.
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Predecessor: Phase 05 (runtime handle + health) and Phase 06 (`PortManager`,
ports, admission).
Depends on: Phases 05, 06.

## Decision

The first draft proposed retiring `HoneypotMeshController`. The resolved
decision is **wire it**: the admin controller, the mesh facade, and the runner
share one `PortManager` and one control state, so a pause from either surface
is visible to both. There is no peer-to-peer honeypot control message in the
mesh protocol today, so the mesh facade is the local control surface of a
mesh-enabled build and the seam a future authenticated command would call; it
is not a new wire message in this campaign. The mesh threat-intel publisher
(`init_mesh.rs`) stays as the mesh data path.

## Finding

The honeypot control plane is advertised but disconnected.

- `AdminState` is built with `port_honeypot_controller: None` and
  `port_honeypot_runner: None`
  (`src/admin/state.rs:388-389`). The setters that could attach them
  (`with_port_honeypot_controller`, `with_port_honeypot_runner`,
  `with_honeypot_state`, `:552-575`) have **no call sites** in the workspace.
- `GET /api/honeypot/status` therefore always returns
  `{enabled:false, paused:false, active_ports:[], total_connections:0}`
  (`src/admin/handlers/honeypot.rs:175-197`), even while the runner is
  listening.
- `POST /api/honeypot/control` always returns 404
  (`:220-224`) because the controller is `None`.
- `PUT /api/honeypot/config` persists `main.toml` and broadcasts a reload, but
  the running runner is never touched (`:91-137`). With the `mesh` feature the
  worker rejects hot reload outright
  (`src/worker/unified_server/lifecycle.rs:360-377`) while the response still
  says `Applied`.
- The command branches `enable`, `pause`, `resume` are explicit no-ops
  (`:231-236`) yet the handler returns `Applied` and "Command … executed
  successfully" (`:262-273`).
- `PortHoneypotController::update_config` only mutates its own stored config
  (`crates/synvoid-honeypot/src/controller.rs:32-36`); it has no path to the
  runner.
- A runner instance is a single terminal lifecycle
  (`crates/synvoid-honeypot/src/runner.rs:100-130`): after `disable` stops it,
  the handler has no way to construct a new one, so `enable` could never work
  even if the controller were wired.
- `HoneypotMeshController` (`crates/synvoid-honeypot/src/mesh_control.rs:29`)
  has no call site; it owns a separate `PortManager` and a separate status
  copy, so wiring it without sharing state would create two truths.

The endpoints are documented as functional (`docs/API_REFERENCE.md:495-520`).

## Required design

### A. One controller, one `PortManager`

Rework `PortHoneypotController` (the reusable crate type) to own the runner
lifecycle and the shared `PortManager` created in Phase 06:

```rust
pub struct ControllerState {
    pub runner: Option<Arc<PortHoneypotRunner>>,
    pub task: Option<tokio::task::JoinHandle<()>>,
    pub started_at: Option<Instant>,
    pub paused: bool,
    pub pause_reason: Option<String>,
    pub pause_until: Option<Instant>,
    pub last_error: Option<String>,
    pub last_command: Option<HoneypotControlCommand>,
    pub last_command_at: Option<u64>,
    pub total_connections_seen: u64,
}
```

Methods:

- `new(config, port_manager)` — no runner (used when disabled or when
  construction failed). The `PortManager` is shared with the mesh facade.
- `from_runner(runner, port_manager)` — attach an existing runner.
- `async start(&self) -> Result<(), String>`:
  - reject if a runner is active;
  - construct a **new** `PortHoneypotRunner` from the current config and the
    shared `PortManager` (the only way to restart a terminal runner);
  - spawn `runner.run()`, store the task;
  - wait for readiness: poll `active_ports()`/`last_error()` for up to a
    bounded deadline (e.g. 2 s); if no port bound and an error is present,
    stop the runner, clear state, and return the error.
- `async stop(&self) -> Result<(), String>`:
  - idempotent when not running;
  - call `runner.stop()`, await the task with a timeout, then clear;
  - cache the connection count before clearing.
- `async pause(&self, reason: &str, duration: Option<u32>)`:
  - call `port_manager.pause(reason)`, set `pause_until`; the runner observes
    `is_paused()` and closes its listeners;
  - if `duration` is set, spawn a timer that resumes only if the pause token
    still matches (the existing `HoneypotMeshController` logic is the model,
    `mesh_control.rs:66-121`).
- `async resume(&self)` — `port_manager.resume()` and notify the runner.
- `async update_config(&self, config: PortHoneypotConfig) -> Result<(), String>`:
  - construct the prospective runner **before** stopping the old one, so a bad
    storage path or a port change cannot leave the honeypot down;
  - if running: stop the old, swap the config, start the new; on failure,
    restore the old runner (or report that the old config remains active);
  - if not running: store the config and return.
- `fn capabilities(&self) -> HoneypotCapabilities` — the DTO from Phase 05,
  with `paused`, `pause_reason`, `pause_until`, `last_command`, `last_error`,
  and `active_ports`.
- `fn status(&self) -> HoneypotStatus` — a stable DTO for the admin response.

The runner's pause hook: `run()` checks `port_manager.is_paused()` before
selecting ports and while waiting; paused → `listener.shutdown()`, await the
accept tasks, then wait for `resume` or `stop`. `stop()` during pause must win.

### B. Attach the controller to the admin state

- `HoneypotRuntime` (Phase 05) gains
  `controller: Arc<PortHoneypotController>` and `port_manager: Arc<PortManager>`.
- `build_port_honeypot` constructs the controller from the runner (or an empty
  controller when disabled/failed) and stores it in the runtime.
- `src/server/listener_tasks.rs` calls a new
  `AdminState::set_honeypot_runtime(runtime)` after `build_admin_state`
  (same place as `set_dns_health`, `:214-218`). The setter fills
  `state.honeypot.port_honeypot_controller`,
  `state.honeypot.port_honeypot_runner`, and a new
  `state.honeypot.port_manager` (or the controller exposes it).
- This is a composition-root change; no request-path module learns a concrete
  runner type.

### C. Handlers tell the truth

`src/admin/handlers/honeypot.rs`:

- `get_honeypot_status`:
  - always 200 when the admin state exists;
  - body: `configured_enabled`, `realized_running`, `paused`,
    `pause_reason`, `pause_until`, `active_ports`, `listener_count`,
    `total_connections`, `storage_path`, `last_error`, `last_command`.
  - `total_connections` is the current DB count (cached across a stop).
- `control_honeypot`:
  - `disable` → `controller.stop().await`;
  - `enable` → `controller.start().await`;
  - `pause` → `controller.pause(reason, duration).await`;
  - `resume` → `controller.resume().await`;
  - unknown → `InvalidRejected`;
  - validate `reason` length and `duration_secs` (e.g. 1..=86 400);
  - return `Applied` only on `Ok`; `Failed` with the error otherwise;
  - audit record includes the command, reason, duration, source
    (admin vs mesh), and result.
  - Runtime-only semantics: control commands do not rewrite `main.toml`.
    `status` reports `configured_enabled` vs `realized_running`, so the
    divergence is visible.
- `update_honeypot_port_config`:
  - validate (Phase 04) before touching state;
  - map to the runtime config (Phase 04/06);
  - call `controller.update_config(...).await`;
  - persist `main.toml` only after the runtime apply succeeded; on failure,
    return `Failed` and leave the file unchanged;
  - return `Applied` with the new active ports, not just "updated";
  - keep the audit event.

### D. Mesh facade

1. `HoneypotMeshController` is constructed from the same `Arc<PortManager>` and
   the same `HoneypotStatus`/control state as the admin controller. It is not a
   second source of truth.
2. The admin controller delegates `pause`/`resume`/`enable`/`disable` to the
   shared control functions; the mesh facade calls the same functions. A pause
   from either surface is visible in `PortManager::is_paused()` and in both
   status DTOs, and the audit/log records the source.
3. Wire it in the mesh-enabled composition (`init_mesh` or the startup plan's
   mesh section) behind `#[cfg(feature = "mesh")]`. Standalone builds do not
   construct it; the admin controller is the only surface.
4. Keep the existing mesh threat publisher (`announce_honeypot_indicator`,
   `init_mesh.rs:814`) as the mesh data path. The facade is control, not
   threat intel.
5. Do **not** add a new `MeshMessage` variant in this phase. There is no
   existing command envelope to reuse; a peer control message needs its own
   authentication/authorization/replay design and is out of scope until
   requested. The facade is the seam it would call.

### E. Single owner for the task

- Remove the separate `spawn_port_honeypot` legacy handle
  (`src/worker/unified_server/startup_plan.rs:199-202`); the controller owns
  the task.
- Add `controller.stop().await` to the worker shutdown path so the writer
  drains (the runner's `run()` already shuts the writer down; the controller
  awaits the task).
- If the worker exits without calling stop, the runtime drops the task; the
  storage writer may lose its final batch. The explicit stop is required.
- Register the controller stop in the same shutdown executor that drains other
  services (`src/worker/unified_server/shutdown_executor.rs`).

## Test plan

### Crate (controller + runner, real loopback, temp DB)

1. `start` → status running, active ports non-empty, `start` again → error.
2. `stop` → not running, active ports empty; `start` after stop → a new runner
   with a new connection; connection count carried over from the same DB.
3. `pause` → `PortManager` paused, active ports empty, connections refused;
   `resume` → ports active again.
4. `pause(duration=1s)` → auto-resume after the delay; a manual `resume`
   before the timer cancels the auto-resume.
5. `update_config` with new ports while running → new ports active, old ports
   closed.
6. `update_config` with an unwritable storage path → error, old runner still
   running, old ports still active.
7. Shutdown: `stop` awaits the run task and the writer drains (a queued
   connection is persisted).

### Admin handlers

1. Status with a running controller returns the actual ports/count/paused.
2. Status with a failed init returns `configured_enabled=true`,
   `realized_running=false`, `last_error`.
3. `control` for each command returns `Applied` and changes the controller
   state; unknown command returns `InvalidRejected`.
4. `control` on a controller with no runner (`disabled`) returns a truthful
   `Failed`/`InvalidRejected`, not 404 and not a false success.
5. `PUT /config` with valid new ports applies, persists, and returns the new
   ports; with invalid config returns 400 and leaves both runtime and file
   unchanged; with a construction failure returns `Failed` and leaves the old
   runner.
6. `admin_route_contract`/OpenAPI updated for the new response fields and
   status codes.

### Mesh facade

1. With `--features mesh`: construct the facade over the same `PortManager`;
   `pause` via the facade changes the admin status and the runner's listeners;
   `resume` restores them; the audit/source is recorded.
2. Without the feature: the facade type is absent from the composition; the
   admin controller still works.
3. The mesh threat publisher remains wired and is not blocked by a paused
   honeypot (indicator publishing is independent of listener state).

### Guard

A repo guard that `src/` constructs and attaches the controller (e.g. asserts
`set_honeypot_runtime` has a call site outside tests). This is the regression
anchor for the disconnected state.

## Acceptance criteria

- `GET /api/honeypot/status` reflects the process, not a constant.
- `POST /api/honeypot/control` implements `enable`, `disable`, `pause`,
  `resume`, honors `duration_secs`, and never reports success for a no-op.
- `disable` → `enable` works without a worker restart.
- `PUT /api/honeypot/config` changes the live ports or returns a failure; it
  never claims `Applied` while the runtime is unchanged.
- The controller and the mesh facade share one `PortManager`; pause state is
  consistent across both surfaces.
- The controller owns the runner task and the shutdown path drains it.
- Standalone and mesh builds both compile and pass their control tests.
- The docs and OpenAPI match the behavior.

## Out of scope

- A new authenticated peer-to-peer honeypot control message.
- Persisting control commands to `main.toml` (unless the chosen alternative
  says otherwise).
- Multi-worker coordination: the admin panel is worker-local
  (`architecture/admin_control_plane_authority.md`); N workers each have their
  own controller. Do not claim cluster-wide control.

## Risks

- Restarting a runner creates a new SQLite connection and writer. The old one
  must drain before the new one takes over; the lifecycle test covers it.
- `start()` readiness polling can report a bind failure that would have
  resolved on a retry. Report the error with the port and let the operator
  retry; do not silently substitute ports.
- Control is worker-local. With multiple unified workers, an operator sees one
  worker at a time; the status must say so (the admin panel already has this
  limitation).
- Sharing one `PortManager` across the admin and mesh facades means a pause
  from either source affects both. That is intentional, but the audit record
  must name the source.
- Mesh feature gating must not leak into the standalone build; keep the facade
  construction in a `#[cfg(feature = "mesh")]` block and test both profiles.
