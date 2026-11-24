# Residual Phase 04: Honeypot Task Ownership and Shutdown Drain

Status: **IMPLEMENTED (2026-11-20)**.
Audit: residual **R4** (Medium, lifecycle/data-loss risk).

**Evidence (implemented 2026-11-20).** Every runner task now has one owner:
`PortHoneypotController::attach_task` adopts the startup runner, and
`HoneypotRuntime::spawn_owned_runner` is the single composition-path start
(called once from `startup_plan.rs` Phase 7). `spawn_port_honeypot` has no
caller on the worker path and the controller never registers a
`legacy_handles` entry, so Step 9 cannot abort a draining writer.
`shutdown_executor` gained Step 8.5 (`stop_honeypot_runtime`, 10 s budget,
`Drained`/`Failed`/`TimedOut`/no-op outcomes) before the abort step; disabled
or failed runtimes return `NotRunning` in microseconds. Drain is proven
end-to-end in `controller::tests::stop_drains_a_connection_queued_at_shutdown`
(a real TCP connection whose row is still buffered because the writer's flush
interval is suppressed; `stop()` persists it and the runner reaches the
terminal `Stopped` lifecycle), and ordering is proven by
`shutdown_executor::tests::shutdown_stops_the_honeypot_before_aborting_remaining_handles`
(source-level: Step 8.5 precedes Step 9, and `startup_plan.rs` no longer
contains `spawn_port_honeypot`). Root tests
`honeypot_port::tests::startup_runner_is_owned_by_the_controller_exactly_once`
and `::disabled_runtime_does_not_spawn_a_runner` cover one-task ownership,
`is_running`/`active_ports` agreement, refusal of a second start, and
stop→start (admin enable) without overlapping writers. Validation:
`cargo test -p synvoid-honeypot` 244 passed (230 lib + 9 + 5) with and without
`--features mesh`; `cargo test -p synvoid --lib --features mesh,dns,icmp-filter
honeypot` 19 passed; `cargo test -p synvoid --lib shutdown` 55 passed;
`cargo check -p synvoid --profile ci --all-targets` and
`cargo clippy -p synvoid-honeypot -p synvoid --profile ci --all-targets --
-D warnings` clean. Deviation: `spawn_port_honeypot` is left in `init_waf.rs`
(dead on the worker path) because that file is owned by a concurrent phase;
delete it there once ownership is free.
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_residual_corrective_roadmap.md`.
Predecessor: first campaign Phase 07 (controller).
Depends on: Phase 02 if mesh control also changes the controller; otherwise
independent.

## The finding

The initial honeypot runner is not owned by the controller, and shutdown
aborts it instead of draining it.

- `startup_plan.rs:199-203` calls `spawn_port_honeypot` and pushes the
  `JoinHandle` into `legacy_handles`.
- `src/worker/unified_server/mod.rs:508` moves `legacy_handles` into
  `state.task_handles`.
- `shutdown_executor.rs:355-366` aborts and awaits every remaining handle:

  ```rust
  for handle in handles_to_await {
      handle.abort();
      let _ = handle.await;
  }
  ```

- The controller's `task` field is `None` for this initial runner
  (`from_runner`), so `controller.stop()` signals the runner but cannot await
  the writer drain. Later runners created by `controller.start()` are owned
  and awaited correctly.

The result: a connection queued in the honeypot writer can be lost at worker
shutdown, and an admin disable/enable across this boundary can overlap the old
writer with a new one.

## Design

### A. One owner for every runner task

1. Add `PortHoneypotController::attach_task(&self, task: JoinHandle<()>)`:
   store it in the existing `task` field; reject/overwrite only at startup.
   `stop()` already takes and awaits the task with a 10 s timeout.
2. In `build_port_honeypot`, after constructing the controller from the
   runner, spawn the run task there and attach it:

   ```rust
   let task = tokio::spawn({ let runner = runner.clone(); async move { runner.run().await } });
   controller.attach_task(task);
   ```

   The function is `async` and runs on the worker runtime; a spawn failure is
   not a thing, but a missing runtime would panic — composition runs inside
   the worker runtime, so this is safe. Keep the readiness/health path.
3. Remove the `spawn_port_honeypot` call from `startup_plan` and the
   `legacy_handles.push(handle)` entry. Delete `spawn_port_honeypot` if it has
   no other caller (tests can use `controller.start()`).
4. `HoneypotRuntime` already carries the controller; `DataPlaneServices`
   already carries the runtime, so the shutdown executor can reach it.

### B. Shutdown ordering

Add a step in `shutdown_executor::execute_worker_shutdown` **before** Step 9
(abort remaining handles), after the task-registry shutdown:

```rust
if let Some(runtime) = state.data_plane.honeypot_runtime.as_ref() {
    match tokio::time::timeout(
        Duration::from_secs(10),
        runtime.controller.stop(),
    ).await {
        Ok(Ok(())) => tracing::info!("Honeypot stopped and drained"),
        Ok(Err(e)) => tracing::warn!("Honeypot stop failed: {e}"),
        Err(_) => tracing::warn!("Honeypot stop timed out; writer may not have drained"),
    }
}
```

- The controller's `stop` awaits the run task; `run` shuts the writer down and
  drains queued records (`crates/synvoid-honeypot/src/runner.rs` teardown).
- Because the task is no longer in `task_handles`, Step 9 cannot abort it.
- If the controller was never started (disabled/failed), `stop` is idempotent
  and returns quickly.
- Keep a bounded timeout so a stuck SQLite write cannot hang worker shutdown.

### C. Admin enable/disable across the boundary

- The initial runner is now controller-owned, so `disable` awaits the drain
  before `enable` creates a new runner.
- `update_config` already constructs the prospective runner before stopping
  the old one; with the attached task, the stop is awaited.
- Do not call `runner.stop()` directly from handlers; always go through the
  controller.

### D. Tests

1. **Drain**: start a controller on a temp DB/exact port; open a connection and
   send a request; immediately `controller.stop()`; assert the connection row
   is persisted (writer drained) and the task joined.
2. **Shutdown step**: call the new shutdown helper with a runtime whose
   disabled controller is `None`/no runner; assert it returns quickly and does
   not panic.
3. **Task ownership**: `controller.stop()` after the initial `build` path
   awaits the task (no abort); a second `start()` after `stop()` works.
4. **No double start**: `build_port_honeypot` starts the runner once; the
   controller's `is_running` and `active_ports` agree.
5. Root shutdown test if feasible: construct a worker state with a temp
   honeypot runtime and call the shutdown executor; assert the stop step ran
   before the abort step (log/order or a test hook).

## Acceptance criteria

- Every honeypot runner task is owned by the controller, including the
  startup runner.
- Worker shutdown calls `controller.stop()` and awaits the writer drain before
  aborting remaining tasks.
- A queued connection is persisted across shutdown/stop.
- Admin `disable` → `enable` does not overlap writers; the new runner starts
  after the old task exits.
- Disabled/failed runtimes are no-ops at shutdown.

## Risks

- Shutdown ordering: stopping the honeypot before other services may delay
  shutdown by up to the timeout; keep 10 s and log.
- A controller that is dropped without `stop` still aborts its task; the
  shutdown step is the required path.
- The initial spawn must happen on the worker runtime; if composition changes
  to a non-runtime context, return a typed init error instead of panicking.

## Out of scope

- Making the writer restartable (a runner remains one terminal lifecycle).
- Changing storage retention/flush policy.
- Multi-worker node-wide control semantics (Phase 02).
