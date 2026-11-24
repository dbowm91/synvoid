# Residual Phase 03: Mesh YARA Rule Delivery

Status: **IMPLEMENTED (2026-11-20, revised 2026-11-21: live supervisor wiring, late-join replay, single-frame bound)**.

Evidence: Mesh-approved generations now reach every running unified-server
worker by IPC push, from the supervisor process that owns the workers.
`Message::MasterYaraRulesUpdate { version, rules_text, digest_sha256 }` is
appended last in `Message` (every existing postcard variant index is
unchanged) and validated at decode: `rules_text` is bounded by
`MAX_YARA_RULES_TEXT_BYTES`, `version` must be non-empty and ≤
`JAIL_MAX_ID_LEN` (128), and `digest_sha256` must be 64 lowercase hex
characters; `category()` reports `SupervisorCommand`.

The rule-text bound is the **single signed IPC frame budget**, not the compiler
limit: `MAX_IPC_MESSAGE_SIZE` (1,048,576) − `SIGNED_MESSAGE_OVERHEAD` (60) −
version (128) − digest (64) − 32 bytes of postcard tags/length prefixes =
**1,048,292 bytes**. That is deliberately below
`synvoid_jail_protocol::JAIL_MAX_RULES_BYTES` (2 MiB): a source the compiler
would accept must still fit the transport that carries it to a running worker,
so the decode bound can never accept a generation the broadcast would then
refuse. A message at exactly the bound is proven to cross one frame; anything
larger is refused both at decode and at
`ProcessManager::broadcast_yara_rules` (which logs `rules_bytes` and
`rules_bound`, never the text, and increments
`yara_rules_delivery_refused_count()`). Splitting a generation across frames is
not done and no partial frame is ever written.

The authority is constructed where the workers are: `SupervisorProcess::new`
builds `YaraRulesManager` from `state.config` through
`supervisor::mesh::build_supervisor_yara_rules_manager` when
`[tunnel.mesh].enabled` and `mesh.yara_rules.enabled` (same config conversion,
node identity, execution-boundary validator and background tasks as the
standalone control plane; `data_dir = None`), stores it on `SupervisorState`,
and binds `attach_yara_rule_delivery` to the `ProcessManager` it owns. The
manager notifies only when `apply_rules` / `apply_rules_from_feed` stores a
content-different generation (an identical-text version bump stores the version
and notifies nothing), using its own sha256 (`current_generation()` exposes
`(version, source, digest)`). The listener feeds a `tokio::sync::watch` (newest
only; an apply storm cannot queue full rule texts), pushes an already-active
generation once on attach, and the pump calls
`ProcessManager::broadcast_yara_rules` (retains the message, fans out to any
registered sync IPC) and publishes the same message on
`SupervisorState::yara_rule_updates`.

That channel is the live transport. A worker's supervisor connection is an
async stream owned by `supervisor::ipc`, and the `ProcessManager`'s sync IPC
registry is not populated by it (pre-existing: `set_unified_server_worker_ipc*`
had no production caller, so supervisor broadcasts were silent no-ops). Each
connection iteration drains the channel with `try_recv` and writes pending
generations (`flush_pending_yara_updates`), preferring the newest after a lag,
so the generation reaches the worker without a restart and without abandoning a
partially read inbound frame. Late join is covered twice:
`ProcessManager::set_unified_server_worker_ipc[_arc]` replays the retained
generation to a worker that registers after an apply, re-reading the retained
value until stable so a concurrent apply wins; and the connection sends
`latest_yara_rules()` after the startup handshake and PID verification, which
the worker applies during its startup sync (`request_initial_blocklist` now
applies `MasterYaraRulesUpdate` instead of dropping it).

Worker-side, `worker::common::apply_mesh_yara_rules_update` re-bounds the input,
requires `sha256(rules_text) == digest_sha256`, then
`UploadValidator::apply_yara_rules_source` compiles the source in the selected
executor (`in_process` / `jail` / `cpu_offload`) and swaps only on success. A
digest mismatch or compile failure records the reason in `last_error`
(surfaced by `UploadCapabilities`, and the worker refreshes the server health
snapshot), increments the reload-failure metric, and leaves both the executor's
active generation and `WorkerYaraRuleSnapshot` untouched, so a worker never
loses its rules. Success stores `(version, source, digest)`, clears the error,
and logs the version and digest prefix only. The dead seam is real:
`waf::set_yara_rules` stores an `Arc<dyn YaraRuleSnapshotProvider>`,
`get_yara_rules` returns it, `yara_rule_snapshot()` installs the worker
snapshot once, `init_waf::mesh_provider()` yields it, and
`load_upload_rules_source` uses a bounded present generation as the initial
source; without one the configured/bundled source stays the baseline.
`startup_plan.rs` no longer hands the unrelated manager type to
`RequestServices` (a reader-less slot); the upload provider is the worker's
rule authority. No compiled bytes are produced, sent, or accepted by the
delivery path.

Tests: 11 in `crates/synvoid-ipc` (6 message: framing round-trip, bound is
exactly one frame, exact/over-bound rejection, bad version, bad digest; 5
`ProcessManager`: deliver to a registered worker, no-op without workers,
refusal of malformed/over-bound generations with the counter, replay to a
worker registered after a broadcast, and no replay when nothing was retained);
5 in `crates/synvoid-mesh/tests/yara_rule_delivery.rs` (notify once with
source + digest, no notify on an identical-text version bump, direct apply,
no-listener apply, digest binding); 5 in `src/supervisor/mesh.rs`
(supervisor-mode authority from `main.toml` config, supervisor-mode delivery to
a registered worker socket and to a live async worker connection, attach-time
delivery of a restored generation, no authority when mesh or mesh YARA is
disabled) plus 1 in `src/supervisor/ipc.rs` (pending generation written to the
worker connection); 6 in `src/worker/common.rs`; 4 in `src/waf/yara_snapshot.rs`;
3 in `worker/unified_server/init_waf.rs`; and 3 in `crates/synvoid-upload`
(explicit apply loads once and reports `mesh`, compile failure retains the
previous generation with `last_error`, provider reload failure reported).

One limit is explicit: the supervisor process runs no mesh transport in this
tree (the mesh control plane is started only by `run_mesh_agent_mode`, which
owns no workers), and the admin YARA handlers are served by workers that hold
no `YaraRulesManager`. The supervisor authority's runtime trigger is therefore
the programmatic/mesh-approval path (`apply_rules` / `approve_submission` /
`apply_rules_direct`), not a peer announce; the delivery mechanism from that
authority to running workers is live and covered end to end, while ingesting
`YaraRuleAnnounce` in the supervisor needs the mesh control plane started
there (a separate composition change).

Audit: residual **R3** (High, feature gap).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_residual_corrective_roadmap.md`.
Predecessor: first campaign Phase 03 (`YaraExecutor` seam) and the supervisor's
mesh `YaraRulesManager`.
Depends on: nothing; the executor reload path is already mode-agnostic.

## The finding

Mesh-approved YARA rules never reach a running worker.

- `YaraRulesManager` is constructed in the **supervisor**
  (`src/supervisor/mesh.rs:326-347`), where it receives `YaraRuleAnnounce` /
  `YaraRuleSyncResponse` / `YaraRuleSubmission` and keeps the approved source in
  `local_rules` (`crates/synvoid-mesh/src/mesh/yara_rules.rs`).
- The worker's `waf::set_yara_rules` is a no-op and `get_yara_rules` returns
  `None` (`src/waf/mod.rs:1392-1407`); `startup_plan.rs:318` therefore passes
  `None`, and `init_waf.rs`'s `mesh_provider()` never constructs a provider.
- The worker loads the configured/bundled source once at startup. Its
  `reload_yara_rules_if_needed` is called per validation but has no provider to
  read from.
- The manager can persist to `<data_dir>/yara_rules/current_rules.yar` +
  `version.txt` (`yara_rules.rs:365-430`), but the supervisor constructs it
  with `data_dir = None`, so it does not.

The YARA wire protocol (announce/sync/ack/submission) already carries source
text and signatures; the missing link is supervisor → worker delivery.

## Design

### A. Recommended: IPC push with a worker-local snapshot

1. **IPC message** in `crates/synvoid-ipc/src/ipc.rs`:

   ```rust
   MasterYaraRulesUpdate {
       version: String,
       rules_text: String,
       digest_sha256: String,
   }
   ```

   Bound `rules_text` (e.g. 2 MiB, matching the mesh/jail rule caps) and
   `version` (id length) during decode; reject oversized/malformed messages
   before they reach WAF.

2. **Supervisor hook**: add an apply callback to `YaraRulesManager` (or a
   `tokio::sync::broadcast`/`mpsc` of `(version, source)`) invoked after a
   successful `apply_rules`/mesh announce/sync stores a new generation. The
   supervisor's mesh control plane has the `ProcessManager`; register a
   listener that calls a new
   `ProcessManager::broadcast_yara_rules(version, source, digest)` which sends
   `MasterYaraRulesUpdate` to every unified-server worker, mirroring
   `broadcast_config_reload` (`crates/synvoid-ipc/src/manager.rs:1576`).
   - Do not broadcast compiled bytes; the source text is the executable input.
   - If there are no workers, the broadcast is a no-op; the next worker starts
     from the configured/shared source.

3. **Worker handler** (`src/worker/common.rs` / `unified_server/lifecycle.rs`
   IPC loop):
   - verify `sha256(rules_text) == digest_sha256` (constant-time helper exists
     in `synvoid-yara`/`synvoid-upload`);
   - store the `(version, source)` in a worker-local snapshot
     (`crate::waf::set_yara_rule_snapshot`), replacing the no-op
     `set_yara_rules`;
   - call the upload validator's mode-agnostic reload (directly, or set the
     provider and call `reload_yara_rules_if_needed`). The reload compiles in
     the selected executor (in-process/jail/CPU); a failure retains the
     previous generation and records `last_error`;
   - never deserialize compiled bytes and never accept a source over the
     bound.

4. **Provider**: add `WorkerYaraRuleSnapshot` implementing
   `YaraRuleSnapshotProvider` (`src/waf/yara_snapshot.rs`) over the snapshot.
   `init_waf::mesh_provider()` returns it when present, so the existing
   per-validation `reload_yara_rules_if_needed` continues to work even if the
   immediate reload is missed (e.g. a version update before the validator is
   built).

5. **Ordering**: the worker may receive an update before `init_upload_validator`
   has built the validator. Store the snapshot first; the startup composition
   uses it as the initial source when present, otherwise the configured
   directory/bundled source. This also makes a worker restart pick up the last
   approved generation.

6. **Health/audit**: report `realized.rules_source = "mesh"`, the version, and
   `last_error`; log the source node/version on apply.

### B. Alternative: shared rules directory

- Configure `YaraRulesManager` with `data_dir = Some(<persistence data dir>)`
  (or a dedicated `yara_rules.data_dir`); call `save_rules_to_disk` after an
  apply.
- Point the worker's `yara_rules_dir` at `<data_dir>/yara_rules` and add a
  file-backed provider that reads `version.txt` + `current_rules.yar` when the
  version changes (the validator already calls the reload per validation).
- Pros: no new IPC message; survives restarts via disk.
- Cons: requires a shared filesystem for multi-host/worker deployments; file
  permissions and atomic writes need care; no immediate push unless a file
  watcher is added.

Recommended: **A**. It works for jail/CPU, needs no shared FS, and the source
is recompiled locally.

## Test plan

### Unit

- A fake `YaraRuleSnapshotProvider` whose version changes triggers exactly one
  `executor.load` with the new source; a `None` source keeps the previous
  generation.
- Digest mismatch is rejected before the executor is called; the previous
  generation remains active and `last_error` is set.
- Oversized `rules_text`/`version` is rejected at IPC decode.
- A compile failure in the selected executor (invalid syntax) retains the
  previous generation.
- The worker snapshot is used as the initial source when present; otherwise the
  configured/bundled source is loaded.

### Integration

- Supervisor-side `YaraRulesManager::apply_rules` → broadcast → a fake worker
  IPC receiver → `MasterYaraRulesUpdate` → worker snapshot/validator reload.
  Assert the new rule matches a fixture that the old rule did not.
- Real two-process/worker test if the harness supports it: start a worker with
  a known rule, apply a new rule through the supervisor's manager, scan the
  fixture without restarting, assert the new match.
- Mesh feature and non-mesh builds both compile; the non-mesh worker has no
  provider and keeps the startup source.

### Negative

- A message with a wrong digest, oversized text, or a version change whose
  source fails to compile does not replace the active generation.
- A message from a non-mesh build / no supervisor is ignored (no panic).
- The worker never reads `compiled_rules` or deserializes a compiled blob.

## Acceptance criteria

- A mesh-approved rule version reaches a running worker and its selected
  executor without a restart.
- A bad digest/source retains the last-known-good generation and is visible in
  `last_error`/metrics.
- Standalone workers still load the configured/bundled source.
- Jail/CPU modes receive the same source text; no compiled bytes cross IPC.
- The worker's validation path uses the provider when present.

## Risks

- IPC is local/trusted, but the worker must still validate digest/size and
  fail closed; a compromised supervisor is out of the trust model.
- Rule text can be up to 2 MiB; broadcast to many workers multiplies memory.
  Keep the mesh rule cap, batch only the latest generation, and do not queue
  unbounded updates.
- Reloading while scans are in flight must be atomic per executor; the jail/CPU
  registries already swap on successful compile. Do not unload the old set
  before the new one is ready.
- The supervisor's `YaraRulesManager` is created with `data_dir = None`; a
  shared-directory fallback needs a deliberate data-dir config, not a guessed
  path.
- A worker that starts before the supervisor has any approved rules should not
  fail; it uses the configured/bundled source and waits for the first update.

## Out of scope

- Changing the mesh rule approval/signature policy (already in `YaraRulesManager`).
- Compiled-rule distribution (deliberately removed in Phase 36).
- Rule hot-reload for the FileManager module (unmounted).
