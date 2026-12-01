# Reload Phase 03: Distribution — Supervisor Fan-Out

Status: **IMPLEMENTED (2026-11-30)**.
Audit: finding **R3** (High) of
`plans/waf_reload_truthfulness_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_reload_truthfulness_corrective_roadmap.md`.
Predecessor: `plans/waf_static_lifecycle_phase_01_waf_policy_reload.md`
(its closeout claims the admin, the supervisor branch and the wrapper are one
reload path; the audit found no distribution at all).
Depends on: Phase 02 (the worker-side receiver must be the shared function).
Decision **D-R3** was signed off 2026-11-30: option A, supervisor-mediated
fan-out, is implemented and binding.

**Evidence (implemented 2026-11-30).** `SupervisorCommand::ReloadConfig`
(`src/supervisor/commands.rs`) and the supervisor gRPC `ReloadConfig`
(`src/supervisor/api.rs`) both call one helper,
`crate::supervisor::reload::reload_supervisor_and_broadcast`
(`src/supervisor/reload.rs`), which re-reads the supervisor's own configuration
with `reload_from_disk()` (logging main/site failures instead of hiding them)
and then broadcasts. The gRPC route previously called `reload_all()` (site
files only) and returned a hardcoded success; it now returns the same
delivery-truthful sentence and derives `success` from the report.
`ProcessManager::broadcast_config_reload` returns
`ConfigReloadDelivery { sent, failed, unconnected }`, counting the CPU worker
and every unified-server worker from the registry (a registered worker with no
live IPC is `unconnected`, an IPC write error is `failed`, a successful write
is `sent` — never "applied"). The reply is delivery-truthful:
`"Config reload delivery: N sent, M failed, K unconnected (T registered
worker(s))."` plus any supervisor-side reload note. `update_supervisor_config`
no longer writes the dead `.worker_reload` marker or calls the unreachable
`pm.reload_config()`; `update_main_config` no longer claims workers were
reloaded. `docs/PROCESS_MANAGEMENT.md` splits **Fleet reload** from **Local
reload**, and `docs/CONFIGURATION.md`, `docs/API_REFERENCE.md` and
`docs/DEPLOYMENT.md` match. **Additional defect found by the new tests and
fixed:** `CommandResponse` was `#[serde(untagged)]`, and Postcard is not
self-describing, so every supervisor reply — including `--rehash` and
`--status` — failed to deserialize with
`CommandError::ReceiveFailed("This is a feature that PostCard will never
implement")`. The enum now uses the default discriminated representation and a
Postcard round-trip test pins it. Evidence:
`cargo test -p synvoid --lib --profile ci supervisor` — pass, including
`rehash_broadcasts_to_every_registered_worker`,
`rehash_counts_unconnected_workers` and
`rehash_with_the_default_one_worker_delivers` (each asserts the exact delivery
reply and that every stub worker received `Message::MasterConfigReload` with
the config dir), plus the two tests this plan promised and the audit found
missing: `worker_applies_broadcast_reload` and
`worker_uses_its_own_config_directory_when_the_message_path_differs` (the IPC
arm's apply step against a real `WafHandle` + temp config dir; the second also
proves a mismatched message path still applies through the worker's own
manager), and `local_admin_reload_message_names_the_worker_and_direction`
(generation named; `--rehash` only when `worker_count > 1`).
`cargo test -p synvoid-ipc --lib` — 138 passed
(`command_response_round_trips_through_postcard`);
`cargo test -p synvoid-repo-guards --test supervisor_reload_guard` — 1 passed;
the guard now also requires the gRPC body to use the shared helper, contain no
`reload_all()`, and contain no hardcoded `success: true`.
The plan's ack option was not implemented: the IPC protocol has no
acknowledgement for `MasterConfigReload`, so the reply stays delivery-truthful
as the plan permits.

## The finding

**R3 — the documented reload reaches no worker, and the admin route reaches one
process.** Three facts combine:

1. `AdminState.process.process_manager` is always `None`: `AdminState::new`
   sets it at `src/admin/state.rs:418`, and `with_process_manager` (`:586`) is
   defined but never called anywhere in the workspace. Every
   `if let Some(ref pm) = state.process.process_manager { pm.broadcast_config_reload(..) }`
   block (eight call sites, including `src/admin/handlers/config.rs:142`) is
   therefore unreachable.
2. `SupervisorCommand::ReloadConfig` (`src/supervisor/commands.rs:49-57`)
   locks `state.config`, calls `reload_all()`, and replies
   `"Configuration reloaded"`. It never touches `pm`, although the handler
   already receives `Arc<ProcessManager>` (`:8-12`) and the process manager owns
   `broadcast_config_reload` (`crates/synvoid-ipc/src/manager.rs:1825-1850`).
   `synvoid --rehash` / `systemctl reload` sends exactly this command
   (`src/supervisor/cli_commands.rs:182-201`; the
   `SupervisorCommand::ReloadConfig => Signal::SIGHUP` mapping is at
   `crates/synvoid-ipc/src/command.rs:171`), so the documented fleet reload
   applies nothing to any worker.
3. Every unified-server worker process runs `spawn_admin_service`
   (`src/server/mod.rs:531`), which binds the admin address with
   `bind_tcp_reuse` (`src/server/listener_tasks.rs:139`,
   `crates/synvoid-platform/src/socket_bind.rs:53-70`) — `SO_REUSEPORT`
   whenever the kernel supports it. With `unified_server_workers = N`
   (`crates/synvoid-ipc/src/manager.rs:987-990`), a `POST /config/reload`
   reaches one of N workers; the other N−1 keep their old `WafCore` and their
   own `ConfigManager` copy.

Deployment default, verified 2026-11-30: the effective count is
`defaults.worker_pool.workers.max(1)` copied into
`process_manager.unified_server_workers` (`src/supervisor/process.rs:743`),
and `WorkerPoolDefaults::default().workers` is `1`
(`crates/synvoid-config/src/defaults.rs:1059`). The supervisor states the model
directly: "the canonical data plane is a single `UnifiedServerWorker` …
Additional workers only isolate faults — they do not share sessions, CSRF
tokens, or the admin rate-limit budget, and the admin panel observes one worker
at a time" (`src/supervisor/process.rs:163-175`). A second worker requires
`allow_multi_worker = true`
(`crates/synvoid-config/tests/worker_pool_defaults.rs:7,49-60`), and
`unified_server_workers > 1` is rejected for HTTP/3
(`docs/CONFIGURATION.md:548-551`). Fact 3 is therefore an opt-in topology, not
the default. Facts 1 and 2 are not opt-in: `--rehash` is inert with one worker
too, and that is the documented fleet command in the shipped `systemd` unit.

The campaign-edited documentation states the opposite:
`docs/PROCESS_MANAGEMENT.md:299` says both routes "Reload… and distribute it to
running workers; in a non-mesh worker the WAF policy is rebuilt/swapped". The
admin UI and operators are told a fleet reload exists.

## Design

### A. The supervisor broadcasts

In `src/supervisor/commands.rs`, `ReloadConfig`:

1. reload the supervisor's own `ConfigManager` from disk. Use the Phase 01
   `reload_from_disk` so `main.toml` is really re-read, and log failures
   instead of replying success. The supervisor's copy matters because it is
   what a restarted worker loads; it serves no traffic itself.
2. `let report = pm.broadcast_config_reload(config_dir).await;` where
   `config_dir` is `state.config.read().await.config_dir.clone()`.
3. reply `CommandResponse::Ok(format!("Reload sent to {sent} workers ({failed} failed)"))`
   or a structured variant. Do not reply "Configuration reloaded": nothing has
   been applied yet at that point.

Extend `ProcessManager::broadcast_config_reload` to return a count instead of
`()`. The current body sends to the CPU worker and every unified-server IPC it
holds; count `sent`, `failed`, and `unconnected` (workers in the registry with
no live IPC). The reply must be able to say "sent to 3 of 4" rather than
implying acknowledgement.

### B. The worker applies through the shared function

Already delivered by Phase 02: the `MasterConfigReload` arm calls
`reload_waf_policy(&waf, &shared_config, worker_count)` and logs the outcome.
This phase adds one thing: on failure, send a `WorkerError` / structured ack
back to the supervisor so the rehash reply can report a failed worker rather
than only a failed send. If the IPC protocol has no ack for this message, keep
the log-only path and make the supervisor reply say "sent", not "applied" —
that is still truthful. Do not invent a new message type unless the protocol
already has a generic ack.

### C. The local admin route says it is local

`POST /config/reload` remains worker-local by design (the admin has a
`WafHandle` for its own process only). Change the success message to name the
worker and the generation, and, when `worker_count > 1`, add:
"Other workers keep their current policy; run `synvoid --rehash` to reload
every worker." The response already carries the generation; keep it.

The `update_supervisor_config` handler
(`src/admin/handlers/config.rs:895-928`) writes `.worker_reload` and calls
`pm.reload_config()`; no process reads that file (grep for `worker_reload`
finds only the write) and `pm` is always `None` there. Delete both, and make
the message name `synvoid --rehash` as the way to apply it.

### D. Documentation becomes true

Split the reload row in `docs/PROCESS_MANAGEMENT.md:299` into:

- **Fleet reload** — `synvoid --rehash` / `systemctl reload`: supervisor
  re-reads config, broadcasts to every registered worker, reports how many
  were sent to and how many failed; workers apply through the shared reload
  and report the generation on `/health`.
- **Local reload** — `POST /api/config/reload`: this worker only; same
  generation semantics; use the fleet route for the rest.

Mirror the split in `docs/CONFIGURATION.md:121,160` and the API reference
entry for `/config/reload`. State the unconnected-worker limit: a worker
without a live IPC at broadcast time is not notified and applies the file on
its next start.

## Rejected alternative: an honest local-only contract

The alternative was to keep only the admin route and document that reload is
per-worker: rewrite the three docs, make `--rehash` refuse instead of claiming
success, and delete the dead `.worker_reload` write and the unreachable
broadcast blocks. It is cheaper and avoids "sent" versus "applied" ambiguity,
but it was rejected for two reasons: `SO_REUSEPORT` makes "call the admin
endpoint on each worker" non-deterministic, so the practical instruction would
be "restart every worker"; and with the default one-worker topology the
supervisor fan-out is what finally makes the shipped `systemctl reload` path
do anything at all. The decision is recorded here so a later reader does not
re-open it as an oversight.

## Tests

- `rehash_with_the_default_one_worker_delivers`: a `ProcessManager` with one
  unified worker receives the message and the reply says one was sent. This is
  the shipped topology; keep it separate from the multi-worker case so a
  regression that only breaks the default is visible.
- `rehash_broadcasts_to_every_registered_worker`: build a `ProcessManager` with
  stub IPC streams for one CPU worker and two unified workers, call the
  supervisor command handler, assert every stream received
  `Message::MasterConfigReload` with the config dir, and assert the reply
  reports 3 sent.
- `rehash_counts_unconnected_workers`: register a worker without an IPC and
  assert the reply distinguishes "sent" from "registered".
- `worker_applies_broadcast_reload`: drive the IPC arm with a
  `MasterConfigReload` against a `WafHandle` and a temp config dir; assert the
  handle's generation advanced and the edited policy is served. This overlaps
  Phase 02's function test; keep the IPC-level one because it proves the arm
  wires the directory and the manager.
- `local_admin_reload_message_names_the_worker_and_direction`: handler test
  asserting the message contains the generation and, when `worker_count > 1`,
  the `--rehash` sentence.
- Repo guard: `src/supervisor/commands.rs` `ReloadConfig` contains
  `broadcast_config_reload`, and no admin handler depends on
  `state.process.process_manager` being `Some` for a reload to happen (or the
  guard records the dead branches as removed).

## Exit criteria

- `synvoid --rehash` sends `MasterConfigReload` to every registered worker and
  reports how many were sent to and how many failed.
- With the default one-worker deployment, `--rehash` delivers the reload to
  that worker and `/health` reports the new generation; the multi-worker case
  is the same path with more recipients.
- Each worker applies through `reload_waf_policy` and reports the new
  generation on `/health`.
- `POST /config/reload` states that it is local and names the generation.
- No doc claims distribution without a route that performs it.
- The dead `.worker_reload` write and the unreachable admin broadcast blocks
  are removed or explicitly registered as dead.

## Out of scope

- Moving the admin service into the supervisor process.
- Acknowledgement of application (as opposed to delivery) if the IPC protocol
  has no suitable message; the reply must then be delivery-truthful.
- Workers that are not connected at broadcast time; document the limit.
- Mesh policy propagation.

## Risks

- `ProcessManager::broadcast_config_reload` holds each worker's IPC mutex while
  sending; a slow/blocked worker can delay the loop. It already does this; if
  the count extension touches it, keep the per-send lock and add no wait.
- A worker that reconnects after the broadcast keeps its startup policy until
  the next reload; `/health` makes the divergence visible, and the docs must
  say so.
- `SO_REUSEPORT` admin distribution is platform-dependent: where reuse-port is
  unavailable, the first worker owns the admin port and the others log "Admin
  API failed to bind; control plane disabled". The docs' local-reload section
  should name that consequence.
