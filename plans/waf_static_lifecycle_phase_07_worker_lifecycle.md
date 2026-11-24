# Lifecycle Phase 07: Honeypot Shutdown Ownership and Worker Queue Bounds

Status: **PLANNED** (2026-11-24). No code changes.
Audit: findings **F5**, **F6** (Medium) and **F13** (Low) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: `plans/residual_phase_04_honeypot_task_ownership.md` (that phase
made the runner owned and drainable; this one closes the two gaps it left).
Depends on: nothing. Decision **D6** (bounded wait, then a distinct drop
reason) was signed off 2026-11-24.

## The findings

**F5 — in-flight handlers lose their final record.** `start_on_ports` tracks
only the accept loops in its `JoinSet` (`crates/synvoid-honeypot/src/listener.rs:236-266`).
Each accepted connection is handled by a detached task
(`listener.rs:348-364`), and its record is written at the end of the handler
(`:634`). On shutdown the accept loops break, `start_on_ports` returns, and the
runner closes the writer (`crates/synvoid-honeypot/src/runner.rs:525`), whose
intake closes at `crates/synvoid-honeypot/src/storage_writer.rs:179`. A handler
finishing after that fails closed and the row is dropped; the log line says
"queue full" (`listener.rs:635`), which is not the actual reason.

This narrows a claim from the previous campaign rather than contradicting it:
the drain test proves a **queued** row survives shutdown, which remains true.
The gap is rows that never reach the queue because their handler outlived
intake.

**F6 — a timed-out stop detaches the runner.** `HoneypotController::stop` takes
the runner and the `JoinHandle` before awaiting them
(`crates/synvoid-honeypot/src/controller.rs:253-254`). When the ten-second
bound expires (`:260-265`) the handle is dropped, which detaches the task, and
the early return skips `port_manager.resume()` and the pause-state clearing
(`:268-270`). The controller then owns no task and the ports stay paused.

**F13 — the compression queue is uncapped and fails silently.** It is a plain
`Vec` (`src/worker/cpu_task/state.rs:34`), pushed once per requested encoding
(`src/worker/response_builder.rs:159`, `:513`), drained wholesale every ten
seconds (`:601-605`, scheduled at `src/worker/cpu_task/mod.rs:455-479`). A
poisoned lock makes the drain return without a log (`:604`) and the push
silently drop (`if let Ok`), so background compression can stop permanently
with no signal.

## Design

### A. Track handlers, and stop admitting before waiting

Decision D6 (signed off 2026-11-24): wait for in-flight handlers within the
existing shutdown budget, then count and report what was abandoned. Do not trade
the wait for a silent loss.

- Move the `active_connections` increment **before** the `tokio::spawn`
  (`listener.rs:348-349`); today it happens inside the task, so a handler that
  has not been polled yet is invisible to any wait and the count can read zero
  prematurely.
- Add a `shutting_down: AtomicBool` set first in `shutdown()`
  (`listener.rs:367-375`); `admit_and_spawn` checks it before admission and
  drops the connection with a counted outcome, so no new handler starts during
  the wait.
- Replace the bare spawn with a tracked task using the crate's existing
  pattern: an `Arc<tokio::sync::Notify>` (already used for pause in
  `crates/synvoid-honeypot/src/rotation.rs:52`) plus the existing
  `active_connections` counter, with `wait_idle(timeout)` waiting on the
  notify while the counter is non-zero. Do **not** add `tokio-util` for
  `TaskTracker`: it is not a dependency of this crate, and root dependency
  ownership is ledgered.
- In `start_on_ports`, after the `JoinSet` drains the accept loops, call
  `wait_idle(grace)` before returning. `grace` should be
  `min(connection_timeout_ms + 1s, 5s)`: a handler older than its own connection
  timeout is already abnormal.
- Record `honeypot_shutdown_handlers_drained` and
  `honeypot_shutdown_handlers_abandoned`, and change the drop message at
  `:635` to distinguish `writer closed` from `queue full` (the writer error
  type already distinguishes them — propagate it instead of formatting a
  string).

### B. Keep the controller's ownership deterministic

- Do not `take()` the runner handle until the stop path is committed to
  terminating it. Take the task handle, call `runner.stop()`, then await with
  the existing bound.
- On timeout: `task.abort()`, await the aborted task, record
  `honeypot_stop_timeout_total`, and return a typed error naming the aborted
  state. Never drop a `JoinHandle` without aborting — that is what detaches.
- Run cleanup unconditionally: `port_manager.resume()` and clearing
  `pause_reason`/`pause_until` happen on success, timeout, and abort alike
  (a small guard struct, or explicit calls in every exit path, enforced by a
  test).
- `stop()` stays idempotent: a second call on an already-stopped controller
  returns `Ok` without touching state.

### C. Bound the compression queue

- Replace `Vec<CompressionTask>` with a `VecDeque` plus
  `max_compression_queue` (default 1024) and a dedupe set keyed by
  `(site_id, path, encoding)`, so a request storm on one asset cannot queue
  thousands of identical tasks.
- On overflow, drop the **newest** request with
  `minifier_compression_queue_dropped_total{reason="full"}`; the asset is
  re-queued on its next request, whereas dropping the oldest would starve
  earlier work indefinitely.
- On a poisoned lock, log at error with the lock name, increment
  `minifier_compression_degraded`, and expose `minifier.compression =
  "degraded"` in health. Do not silently return.

### D. Tests

1. **Drain**: a handler gated by a test barrier is released during shutdown;
   its record is persisted and the drained counter increments (fails today).
2. **Admission stops**: connections offered after `shutdown()` are refused and
   counted, and no handler task is created.
3. **Count-before-spawn**: with a saturated runtime, a queued handler is still
   counted by `active_connections`.
4. **Stop timeout**: a runner that ignores stop for longer than the bound is
   aborted; `stop()` returns the typed error; `port_manager` is resumed and
   pause state cleared; no task remains owned or detached.
5. **Idempotence**: a second `stop()` returns `Ok`.
6. **Queue bound**: enqueue above the bound drops the newest with the metric;
   duplicates of one `(site, path, encoding)` collapse to one task.
7. **Poison**: a poisoned queue lock sets the degraded health field and logs,
   instead of returning silently.

## Acceptance criteria

- No accepted connection's record is lost silently at shutdown; a handler still
  running when the grace expires is counted as abandoned with a truthful reason.
- A stop that times out leaves no detached runner, and always restores the
  paused port manager.
- The compression queue is bounded, deduplicated, and its degradation is
  observable.
- The existing Phase 04 drain test still passes unchanged.

## Risks

- Waiting for handlers extends shutdown by up to the grace; the bound is small
  and the runner's stop already has a ten-second budget.
- A handler blocked in a read can hold the wait; the connection timeout is the
  natural bound, and the abandoned counter is the honest fallback.
- Aborting a runner mid-flush could lose the current batch; the abort happens
  only after `stop()` signalled, and the writer's flush is awaited by the
  runner. Prefer waiting the full bound over shrinking it.

## Out of scope

- Changing the honeypot storage schema or batch sizes.
- Adding a shutdown signal to the CPU worker's queue task beyond the existing
  drain flag.
