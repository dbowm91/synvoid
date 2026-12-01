# Lifecycle Phase 07: Honeypot Shutdown Ownership and Worker Queue Bounds

Status: **IMPLEMENTED (2026-11-26)**.
Audit: findings **F5**, **F6** (Medium) and **F13** (Low) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: `plans/residual_phase_04_honeypot_task_ownership.md` (that phase
made the runner owned and drainable; this one closes the two gaps it left).
Depends on: nothing. Decision **D6** (bounded wait, then a distinct drop
reason) was signed off 2026-11-24.

**Evidence (implemented 2026-11-26).** Listeners now track handlers instead of
detaching them. `admit_and_spawn` installs an `ActiveConnectionGuard` — an RAII
counter released even on panic — *before* `tokio::spawn`, so a handler queued on
a saturated runtime is already visible to a waiting shutdown. Admission is
guarded by an `RwLock<()>` whose read side is held only across the synchronous
count-and-spawn section, and `shutdown` takes the write side before broadcasting,
so no handler can start once the wait begins; rejected connections are counted
as `honeypot_connections_rejected_shutdown_total`. `shutdown()` then calls
`drain_shutdown_handlers`, which waits on a `Notify` (`notified()` enabled before
the counter is read, so a completion between the read and registration cannot be
missed) for `min(connection_timeout_ms + 1s, 5s)`, records
`honeypot_shutdown_handlers_drained` per handler that finished in time and
`honeypot_shutdown_handlers_abandoned` for the count still running when the
bound expired, and deduplicates the outcome across concurrent callers. The
untruthful drop message is gone: `try_write_record`'s `TrySendError` is now
matched, so `honeypot_storage_drops_total{reason="queue_full"}` and
`{reason="writer_closed"}` are separable; the legacy unlabelled
`honeypot_storage_drops` counter is kept alongside them so existing dashboards
keep their total.

This phase deliberately changes a public signature: `PortHoneypotListener::shutdown`
is now `async`. A drain placed only inside `start_on_ports` would never run,
because the runner's `biased` `select!` drops that future when shutdown wins the
race; the drain therefore lives in `shutdown()`, which `runner.rs` now awaits in
all three arms (shutdown, pause, rotation). Root crates were re-checked for the
signature change. The drain is mutation-verified rather than assumed: the test
asserts that `shutdown` has **not** returned while a tracked handler is still
held at a barrier (50 ms bound, handler cannot proceed before release), and
removing the drain from `shutdown()` makes it fail with "shutdown must not
return while a tracked handler is still running". The first version of this test
passed without the drain — it only proved the counter and the record, not the
wait — so the lead strengthened it; the plan's "fails today" claim is only true
of the strengthened form.

`HoneypotController::stop` no longer takes ownership it may fail to honour. A
`stop_lock` serializes concurrent stops; an empty controller returns `Ok`
without touching state, which is the idempotence case. The runner is cloned and
signalled, never `take()`n before the outcome is known; the task handle moves
into a `StopTaskGuard` whose `Drop` aborts a still-owned task (so cancellation
cannot detach it). On a timeout the task is aborted *and awaited*,
`honeypot_stop_timeout_total` is incremented, and the typed
`ControllerStopError::AbortedAfterTimeout` is returned after — not instead of —
cleanup: `port_manager.resume()`, clearing `pause_reason`/`pause_until`, and
`record_command` run on success, timeout, and abort alike. The public `stop()`
keeps its `Result<(), String>` boundary and converts the typed error there.
That residual is now closed (2026-11-30). If the *stop future itself* is
cancelled mid-await (an admin request dropped by its client), the cleanup runs
anyway: `runner.take()`, `port_manager.resume()`, pause-state clearing,
`record_command` and the ownership flag all live in a `StopCleanup` guard whose
`Drop` covers success, timeout, abort and cancellation alike, so there is no
exit path that can skip them. `cancelled_stop_still_restores_pause_state` aborts
the stop future while it waits on the runner and asserts the port manager is
resumed and pause state cleared; removing the guard's body makes it fail with
"a cancelled stop must still resume the port manager".

The compression queue is bounded and observable. `CompressionQueue` holds a
`VecDeque` plus a dedupe set keyed by `(site_id, location_identity, path,
encoding)` and
`max_compression_queue` (default 1024, asserted by test); both worker enqueue
sites and the drain route through one helper, so production and tests exercise
the same logic. Overflow drops the **newest** task
(`minifier_compression_queue_dropped_total{reason="full"}`) and leaves the
queued work in place; a duplicate collapses
(`minifier_compression_queue_deduplicated_total`). A poisoned queue lock no
longer returns silently: it logs at error naming the lock, increments
`minifier_compression_degraded`, and sets an `AtomicBool` carried through
`CpuWorkerState` — including across the reload path — into `CpuOffloadStats`.
Consequence of the plan's own dedupe key: a newer `source_version` queued while
an older entry for the same asset is pending is collapsed, and the older entry
may miss its minified-cache lookup and be skipped; the asset re-queues on its
next request, so this self-heals within a drain interval.

Deviation from the plan's wording: `minifier.compression = "degraded"` is **not**
in `/health`. The queue lives in the CPU worker process and the admin `/health`
endpoint is served by a process with no handle to it — adding the field there
would create a key that can never be set. It is instead reported as
`minifier_compression` (`"healthy"`/`"degraded"`) by `/stats/cache`, fed by the
worker's existing heartbeat; the IPC field carries `#[serde(default)]` and the
admin-ui type defaults too, so an older worker does not break the response. The
counter is named `minifier_compression_degraded` without a `_total` suffix
because the plan names it that way.

Validation: `cargo test -p synvoid-honeypot --profile ci` and the same with
`--features mesh` both reported 235 lib + 2 + 9 + 5 integration, 0 doc tests
(as measured when this phase landed; the 2026-11-30 stop-guard closure added
one controller test, so the lib total is now 236);
`cargo test -p synvoid --lib honeypot` 27, `minifier` 24, `response_builder` 15,
`cpu_task::state` 4; `cargo check -p synvoid --profile ci --lib --tests` clean
(it also proves the async `shutdown` change reaches root callers); scoped
`cargo clippy -p synvoid-honeypot --all-targets` clean with `-D warnings`;
`cargo fmt --all -- --check` clean. No dependency was added; the wait uses
`tokio::sync::Notify`, not `tokio-util`. The existing Phase 04 drain test is
unchanged and still passes.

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
  `(site_id, location_identity, path, encoding)`, so a request storm on one
  asset cannot queue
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
