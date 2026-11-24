# YARA and Honeypot Residual Corrective Roadmap

Status: **COMPLETE** (2026-11-21). All eight residuals (R1–R8) are closed and
the campaign closeout is
`architecture/yara_honeypot_residual_corrective_closeout.md`.
Baseline: the uncommitted implementation on top of `81aad073` (see
`plans/yara_honeypot_operational_truthfulness_roadmap.md`).
Audit: residuals **R1–R8** below, derived from the first campaign's closeout
report and a read-only trace of the mesh, worker, and shutdown paths.
Registered in: `plans/roadmap.md`.

## Why this corrective exists

The first campaign made the two features truthful on their primary paths, but
it deliberately left several limits. They are not cosmetic: two of them block
the advertised mesh story, one can drop the final honeypot storage batch, and
one blocks the routine verification gate entirely.

- The mesh protocol has no honeypot command, so `HoneypotMeshController` is a
  shared local facade rather than peer control.
- Mesh-approved YARA rules live in the supervisor's `YaraRulesManager`; the
  worker's `waf::get_yara_rules()` is a hard-coded `None`, so a running
  executor never receives them.
- The initial honeypot runner is registered as a legacy handle and **aborted**
  at shutdown, not stopped through the controller.
- Jail/CPU lanes reject uploads above their input caps in full-file mode.
- Standalone/mesh parity and the repo guards are evidence, not yet a suite.
- `cargo xtask verify` still stops at `RUSTSEC-2026-0573` before any feature
  step, and the `/health` upload block cannot report a runtime scan error.

## Residual index

| ID | Sev | Residual | Phase |
|---|---|---|---|
| R1 | Medium | `PortManager` selects responders, but the listener still sends the detector banner; `response_mode` is unused. | 01 |
| R2 | High (feature) | No peer honeypot control: `HoneypotMeshController` is local-only; no `MeshMessage` variant, authorization, or replay policy. | 02 |
| R3 | High (feature) | Mesh-approved YARA rules never reach a running worker: `waf::set_yara_rules` is a no-op and `get_yara_rules` returns `None`. | 03 |
| R4 | Medium | The initial honeypot runner is a `legacy_handles` entry; shutdown aborts it instead of draining through the controller. | 04 |
| R5 | Medium | Full-file scans above the lane cap (jail 4 MiB, CPU 64 MiB) fail closed; only explicit `windowed` mode avoids it. | 05 |
| R6 | Medium | No dedicated standalone/mesh parity suite, repo guards, admin handler tests, or closeout for the first campaign. | 06 |
| R7 | High (gate) | `cargo xtask verify` fails at `dependency-policy`: `RUSTSEC-2026-0573` (wasmtime 48.0.8 via yara-x 1.23.0); the advisory requires ≥48.0.9. | 07 |
| R8 | Low | `/health` `upload.capabilities.last_error` is a startup snapshot; runtime scan/reload errors are not reflected. | 08 |

## What the research established

### R1 — responders

`PortManager::select_ports` returns `(u16, Arc<dyn HoneypotResponder>)`
(`crates/synvoid-honeypot/src/rotation.rs:144-190`). The runner maps it to ports
and discards the responder (`runner.rs`, `select_ports` collection). The
listener's `handle_connection` sends only
`ProtocolDetector::get_banner_for_service` (`listener.rs:296-340`). The
`HoneypotResponder`/`HoneypotResponderRegistry` traits
(`responses.rs:80-145`) and `ResponseModeConfig` (`config.rs:355-360`) are
therefore dead in the live path. The fix is plumbing, not design: one
`Option<Arc<dyn HoneypotResponder>>` must travel with each accepted socket and
be consulted before the banner.

### R2 — mesh honeypot control

The mesh proto already has a `oneof payload` with fields up to 183 and
authenticated gossip patterns (`HotThreatGossip` at 774, `BlocklistEventGossip`
at 800, `YaraRuleAnnounce` at 893) that carry `source_node_id`, `source_role`,
`signature`, and `signer_public_key`. Dispatch is a match in
`transport_peer.rs:1985+`; `MeshApplicationCapabilities`
(`transport_peer.rs:214-220`) is the narrow application seam. `MeshNodeRole`
is a bitflags newtype in `crates/synvoid-config/src/mesh.rs:77-87`
(`GLOBAL = 0b010`).

There is no honeypot command message and no application sink. The safe design
is a signed `HoneypotControl` message (new field 184), authorized only for a
**registered** global node, with replay dedupe and an explicit config gate that
defaults to disabled. Do not trust the message-supplied role/key; resolve the
sender from the authenticated peer registry.

### R3 — mesh YARA delivery

`YaraRulesManager` lives in the supervisor
(`src/supervisor/mesh.rs:326-347`), writes approved source to
`<data_dir>/yara_rules/current_rules.yar` + `version.txt`
(`yara_rules.rs:365-430`), and broadcasts `YaraRuleAnnounce`/`YaraCompiledRule
Announce` text. The worker's `waf::set_yara_rules` is a no-op and
`get_yara_rules` returns `None` (`src/waf/mod.rs:1392-1407`), so
`startup_plan.rs:318` passes `None` and `init_waf.rs`'s `mesh_provider()`
never yields a provider. The worker loads a startup snapshot and
`reload_yara_rules_if_needed` has no source to reload.

Two viable corrections:

1. **IPC push (recommended)**: a bounded `MasterYaraRulesUpdate` from the
   supervisor's manager apply hook to every worker; the worker stores
   `(version, source)` in a worker-local snapshot provider and calls the
   mode-agnostic reload. No shared filesystem, works for jail/CPU, and the
   source text is recompiled locally (never a compiled blob).
2. **Shared directory**: configure the manager with a `data_dir`, save the
   approved source, point the worker's rules dir at it, and add a file-backed
   provider. Simpler transport, but requires a shared FS and a file watch or
   per-validation version check.

### R4 — task ownership

`startup_plan.rs:199-203` calls `spawn_port_honeypot` and pushes the handle
into `legacy_handles`; `src/worker/unified_server/mod.rs:508` moves those into
`state.task_handles`; `shutdown_executor.rs:355-366` **aborts** and awaits
every remaining handle. The controller's task field is `None` for this initial
runner, so `controller.stop()` signals but cannot await the writer drain.

The correction is to attach the initial task to the controller, remove the
legacy handle, and add a shutdown step that calls `controller.stop().await`
before Step 9 (abort). The controller already owns later runners; this makes
one owner for all of them.

### R5 — large uploads

`JAIL_MAX_SCAN_INPUT_BYTES = 4 MiB`
(`crates/synvoid-jail-protocol/src/lib.rs:44`); the CPU task payload cap is
64 MiB. `MalwareScanner::scan_bytes_windowed` is already executor-aware and
calls `executor.scan` per window (`malware_scanner.rs:510-578`), but the
`Full` path calls `scan` with the whole file, so a large upload on `jail` or
`cpu_offload` becomes `ScanIndeterminate` (fail closed) unless the operator
chose `windowed`.

Correction options:

1. **Auto-window on the lane bound** (recommended for availability): add
   `YaraExecutor::max_scan_input_bytes()`, and when `Full` exceeds it, scan
   the existing bounded windows, report `scan_mode = Windowed` and
   `coverage_ratio`, and emit a metric. Cross-window signatures are not
   matched; document that.
2. **Fail closed with a clear message** (recommended for strictness): return
   `ScanIndeterminate` naming the lane bound and the `windowed` option; add a
   config validation warning when `max_size` exceeds the selected lane's cap.
3. Raise the jail input cap to 64 MiB: increases child memory and needs a
   SVJL protocol/limit review; not recommended.

### R6 — parity and guards

The first campaign has evidence (221+5 honeypot with/without mesh, 130/137
upload, no-default-features checks) but no single suite, no repo guards, no
admin handler unit tests, and no closeout. The corrective should add a
feature-matrix script or `verify_steps` entries plus guards that fail if the
dispatch, controller attachment, or executor seam regresses.

### R7 — dependency policy

`cargo deny check advisories` reports `RUSTSEC-2026-0573` for wasmtime 48.0.8,
reached through yara-x 1.23.0 → synvoid-yara. The advisory solution is
**≥48.0.9, <49.0.0** (or ≥49.0.6 / ≥50.0.2). A dry run of
`cargo update -p wasmtime@48.0.8 --precise 48.0.9` resolves cleanly and
updates only the 48.0.x cranelift/pulley family. yara-x 1.24.0 (published)
depends on wasmtime **48.0.10** and is the fallback if the minimal patch is
insufficient.

`deny.toml` has no ignore for this advisory; the correct fix is the lock
update, not an ignore. This unblocks `cargo xtask verify` before any feature
step.

### R8 — runtime health

`UploadCapabilities` is built once in `init_upload_validator`; `last_error` is
always `None`. Add a small `Arc<UploadHealth>` (atomics + `RwLock` for the
last message) updated by `execute_scan`/`reload_yara_rules_if_needed`, and read
it in `capabilities()`. Record only the last error and a counter; do not put
per-upload data in `/health`.

## Phase order

| Phase | Plan | Closes | Depends on | Status (2026-11-21) |
|---|---|---|---|---|
| 01 | `residual_phase_01_responder_responses.md` | R1 | — | Implemented |
| 02 | `residual_phase_02_mesh_honeypot_control.md` | R2 | 01 (handler/controller stable) | Implemented |
| 03 | `residual_phase_03_mesh_yara_delivery.md` | R3 | — | Implemented (live supervisor wiring, late-join replay, single-frame bound) |
| 04 | `residual_phase_04_honeypot_task_ownership.md` | R4 | 02 (controller lifecycle) | Implemented |
| 05 | `residual_phase_05_large_upload_bounds.md` | R5 | — | Implemented |
| 06 | `residual_phase_06_parity_and_guards.md` | R6 | 01–05 | Implemented |
| 07 | `residual_phase_07_dependency_policy.md` | R7 | — (can run first) | Implemented |
| 08 | `residual_phase_08_health_and_closeout.md` | R8, closeout | all | Implemented (2026-11-21) |

Phase 07 is independent and should run first: it is a small lock update that
unblocks the full gate for every later phase. Phases 01, 03, and 05 are
independent and can proceed in parallel by file ownership; 02 and 04 share the
honeypot controller/lifecycle files and should be sequential.

## Decisions (signed off 2026-11-20)

All five decisions are closed and binding for the phase plans:

1. **Responder default — opt-in.** The detector banner stays the default;
   responder bytes are used only when `response_mode.mode` selects them
   (`"responder"` / cycling after fixtures). Default behavior must remain
   byte-identical to today, proven by test.
2. **Mesh control scope — global node only.** A `HoneypotControl` message is
   accepted only from a registered peer whose authenticated role includes
   `MeshNodeRole::GLOBAL`; org scoping is out of scope. The message carries a
   signature, is replay-deduped, and is gated by a config flag that defaults
   to disabled. Message-supplied role/key are never trusted.
3. **Mesh YARA delivery — IPC push.** The supervisor's apply hook pushes a
   bounded `(version, source)` snapshot to each worker; the worker recompiles
   locally and reloads through the mode-agnostic path. No shared filesystem,
   no compiled blobs over the wire.
4. **Large-upload policy — auto-window with coverage reporting.** A `Full`-mode
   request above the selected executor's input bound scans the existing bounded
   windows, reports `scan_mode = Windowed` and a truthful `coverage_ratio`,
   emits a metric, and documents that cross-window signatures are not matched.
   The `windowed` mode is unchanged.
5. **Dependency fix — minimal lock patch.** `cargo update -p wasmtime@48.0.8
   --precise 48.0.9` only; yara-x 1.24.0 is the fallback if a test or advisory
   requires it. No `deny.toml` ignore.

## Exit criteria

- A configured responder produces its bytes for a matching connection, and
  the banner remains the fallback; the default path is byte-equivalent to
  today until the policy says otherwise.
- A global node can pause/resume/disable/enable another node's honeypot over
  the mesh only when signed, authorized, replay-checked, and enabled; all
  negative cases are rejected and audited.
- A mesh-approved YARA version reaches a running worker and its selected
  executor without a restart; a bad digest/source retains the previous
  generation.
- The initial and later honeypot runners are stopped through the controller at
  shutdown; a queued connection is persisted, and no task is aborted mid-drain.
- A full-mode upload above the lane cap either scans bounded windows with a
  truthful coverage report or fails closed with an actionable message — never
  an opaque scan error.
- A standalone/mesh parity suite and repo guards run in the gate; admin
  handler tests cover status/control/config truth.
- `cargo deny check` and `cargo xtask verify` pass (or the only remaining
  failure is unrelated and documented).
- `/health` reports the last upload scan/reload error without per-upload data.

## Follow-ups discovered during implementation

- **Phase 01 → Phase 02 (closed 2026-11-20).** `PortHoneypotRunner::new` builds
  the populated `HoneypotResponderRegistry`, but `PortHoneypotController::start`
  / `update_config` constructed runners through a `PortManager` built with an
  empty registry, so `response_mode.mode = "responder"` fell back to the banner
  after a controller-driven enable/disable. Phase 02 now builds
  `HoneypotResponderRegistry::with_builtin_responders()` in
  `PortHoneypotController::new`, and a start/stop/start test asserts the
  configured responder (not the banner) on both runners.
- **Phase 02 (recorded, not fixed): the mesh datagram dispatcher is dead.**
  `MeshTransport::start_datagram_handler` (`transport_peer.rs:1879`) has no
  production caller, and the datagram listener loop discards received
  datagrams, so `handle_incoming_datagram` never runs. Honeypot control was
  therefore delivered on the live acknowledged **stream** path (with
  `MeshAck`); its datagram arm is compiled but uncovered. This is a
  pre-existing mesh defect unrelated to R1–R8 and UDP is deferred by owner
  decision, so it is recorded here for a future campaign rather than fixed in
  this one.
- **Phase 03 (closed differently than planned): one signed frame bounds the
  delivered rule set.** The plan asked for a 2 MiB decode bound, but a signed
  IPC frame is 1 MiB. Rather than accept text that can never be delivered, the
  bound is now a single frame-safe value (`MAX_YARA_RULES_TEXT_BYTES` =
  1,048,292 bytes, derived from `MAX_IPC_MESSAGE_SIZE` minus the signed
  envelope, version and digest), asserted at compile time both to fit one frame
  and to stay under the 2 MiB jail compiler limit. Over-bound text is rejected
  at decode *and* at broadcast, with a log and counter; nothing is split across
  frames and no accepted message is undeliverable.
- **Phase 03 (recorded, pre-existing composition gap): the supervisor process
  runs no mesh transport.** `YaraRulesManager` is attached to the supervisor's
  owning `ProcessManager`, so the programmatic and mesh-approval apply paths
  (`apply_rules`, `approve_submission`, `apply_rules_from_feed`) now reach live
  workers end to end. A peer `YaraRuleAnnounce`, however, is still ingested only
  in `run_mesh_agent_mode`, which owns no workers. Closing that needs the mesh
  control plane started in the supervisor process — a separate composition
  change, deliberately not bundled here.
- **Phase 03 (fixed, pre-existing bug found on the way): supervisor broadcasts
  were silent no-ops.** `set_unified_server_worker_ipc*` had **no production
  caller**, so the `ProcessManager` sync-IPC registry was always empty and every
  supervisor broadcast (config reload, certificate reload, YARA) delivered
  nothing to live workers. Delivery now goes over the connection the supervisor
  actually holds (`src/supervisor/ipc.rs` loop), with a live-connection test.
  This affects the earlier campaigns' config/cert reload claims, not only YARA.
- **Phase 01 → Phase 06.** `docs/HONEYPOT.md`'s metrics table does not list
  `honeypot_responder_selected_total`, `honeypot_responder_empty_fallback_total`
  or `honeypot_responder_error_total`; the docs/closeout phase owns them.
  `docs/CONFIGURATION.md` / `config/main.toml.example` also need the new
  `[honeypot_port] mesh_control_enabled` gate (Phase 02), and
  `docs/UPLOADS.md` needs the auto-window/coverage policy (Phase 05).

## Gate repairs found during Phase 07 (2026-11-20)

Making `cargo xtask verify` runnable exposed three pre-existing failures that
are not part of the eight residuals but block the same gate. They were repaired
narrowly and are recorded here rather than silently absorbed:

1. `new_root_test_ownership_guard` failed because the committed
   `tests/dns_truthfulness_contract.rs` had no `[[test]]` entry in
   `tests/OWNERSHIP.toml`. The entry was added with its owners and reason.
2. `internal_ip_rules_have_exactly_one_definition` read the live internal-IP
   rule set from `crates/synvoid-dns/src/server/mod.rs`, but the committed
   definition lives in `DnsFirewall::from_runtime`
   (`crates/synvoid-dns/src/firewall.rs`). The guard now reads the file that
   holds the definition; the duplicate-builder check is unchanged.
3. `root_dependency_entitlement_guard` caught the first campaign's new root
   consumers (`src/sandbox`, `src/honeypot_port`, `src/admin`, `src/server`) that
   `architecture/root_dependency_ownership.md` did not entitle, plus a stale
   root `hkdf` dependency with zero root uses. The allowlists were updated and
   `hkdf` was removed from the root manifest (it remains owned by
   `synvoid-dns`/`synvoid-mesh`/`synvoid-tunnel`).

## Verification model

- Crate suites plus the new parity/guard suites; two-node mesh harness for
  control and rule delivery; feature matrix with/without `mesh`.
- Dependency gate: `cargo deny check`, `cargo xtask verify`.
- New `verify_steps()` entries for the responder, mesh-control, YARA-delivery,
  large-upload, and parity suites, each with a `--list` count guard.
- Repo guards: dispatch disposition, controller/mesh attachment, executor
  seam, mesh control authorization.
- Closeout: `architecture/yara_honeypot_residual_corrective_closeout.md`.
