# YARA and Honeypot Operational Truthfulness Roadmap

Status: **COMPLETE** (2026-11-21) — decisions resolved 2026-11-20. Phases
01–07 are implemented in the working tree (uncommitted). This campaign's Phase
08 (standalone/mesh parity) and Phase 09 (documentation/gate closeout) were
delivered by the successor residual corrective as its Phases 06 and 08; the
terminal closeout is
`architecture/yara_honeypot_residual_corrective_closeout.md`. No phase remains
open in this campaign.
Baseline: `81aad073`.
Audit: this document's findings index (Y1–Y5, H1–H9). Evidence was collected
read-only: `cargo test -p synvoid-yara --profile ci` (54 unit + 8 integration),
`cargo test -p synvoid-honeypot --profile ci` (220), and two temporary probes
(removed; tree clean).
Registered in: `plans/roadmap.md`.

## Resolved decisions

The four open decisions from the first draft are closed. They are binding for
the phase plans:

1. **Honeypot default:** `enabled = false` in the persisted model. The runtime
   `PortHoneypotConfig` already defaults disabled; the config model and the
   shipped example will match. Operators opt in explicitly.
2. **Config surface:** add `storage_path`, `bind_address`, and
   `rotation_interval_secs` to `[honeypot_port]` (Phase 04), plus validation.
3. **Validator init failure:** fail worker startup when scanning is requested
   and the validator/executor cannot be built (Phase 02). The
   `scan_with_yara = false` escape stays explicit.
4. **Dead components:** **wire them, do not retire.** `PortManager`,
   `HoneypotMeshController`, `RateLimitedPortHoneypot`, the responder
   registry, and the CPU offload YARA scanner become live path components
   (Phases 03, 06, 07). The FileManager module is the exception: it is
   unmounted today and is not a live YARA lane; Phase 03 records its
   disposition rather than pretending it is wired.

"Either can work independently, or in a mesh" is interpreted as:

- both features must compile and function in a standalone build (no `mesh`
  feature, no peers) and in a `mesh` build;
- mesh adds YARA rule distribution and honeypot threat-intel publishing; it
  must not be a prerequisite for local scanning or local honeypot control;
- peer-to-peer honeypot **control** over the mesh is not in the existing
  protocol (there is no `MeshMessage` variant for it). Phase 07 wires
  `HoneypotMeshController` as the shared local control facade and keeps the
  mesh threat path; a new authenticated peer control message is out of scope
  unless requested. Phase 08 proves the feature matrix either way.

## Research evidence

The review was read-only. Evidence gathered at `81aad073`:

- `cargo test -p synvoid-yara --profile ci`: 54 unit + 8 integration tests
  passed (engine bounds, reload, digest binding, PE detection).
- `cargo test -p synvoid-honeypot --profile ci`: 220 tests passed (listener
  admission, protocol detection, storage writer, retention, threat intel).
- Temporary probe (removed): `PortHoneypotRunner` with a temp DB and a
  loopback port accepted a real TCP request and persisted a record.
- Temporary probe (removed): `PortHoneypotRunner::new` with the runtime
  default config returned `Permission denied (os error 13)` for uid 1000
  because `/var/lib/synvoid` does not exist and is not writable.
- Static trace: `get_upload_validator()?` on `None`
  (`upload_validation_dispatch.rs:43`), `is_clean()` excludes `Indeterminate`
  (`synvoid-upload/src/lib.rs:164-170`), the validator's fail-open contract
  test expects `Ok` (`:2771-2786`).
- Static trace: no call site for `with_port_honeypot_controller`,
  `with_port_honeypot_runner`, or `with_honeypot_state`; `JailClient` is never
  constructed; `create_file_manager_router` has no caller.
- Static trace: `PortManager` is referenced only by `mesh_control.rs` and its
  tests; `RateLimitedPortHoneypot` and `HoneypotResponder` have no caller in
  `listener.rs`; `CpuTaskKind::YaraScan` is special-cased in the async CPU
  task pool (`synvoid-static-files/src/client.rs:931-936`) but no producer
  sends it.
- Environment: `XDG_DATA_DIRS=/usr/local/share:/usr/share:/var/lib/snapd/desktop`
  on the review host, which exposes H8 when `PlatformPaths::data_dir()` is
  used.

## Why this campaign exists

A read-only review of the two security features found three structural gaps,
not a list of edge cases:

1. **A policy decision is made twice.** `UploadValidator::validate_bytes`
   applies `yara_failure_policy` and returns `Ok` for `fail_open`
   (`crates/synvoid-upload/src/lib.rs:578-590`), but the HTTP dispatch
   re-decides with `ValidationResult::is_clean()`
   (`crates/synvoid-http/src/upload_validation_dispatch.rs:49`), which excludes
   `Indeterminate` by definition (`crates/synvoid-upload/src/lib.rs:164-170`).
   The configured policy therefore loses to a presentation helper.
2. **Security controls fail silently.** If the upload validator cannot be
   built, startup logs a warning and registers nothing
   (`src/worker/unified_server/init_waf.rs:83-86`); the dispatch then returns
   `None` for every upload (`:43`), disabling size, MIME, and malware checks
   with no health signal. The honeypot has the same shape: a runner that fails
   to construct (the default `/var/lib/synvoid/honeypot.db` is unwritable for a
   non-root service account) is logged at `warn!` and becomes `None`
   (`src/worker/unified_server/init_waf.rs:129-137`), with no `/health` field
   to reveal that `enabled = true` did not become a listening socket.
3. **Advertised surfaces are not connected.** The honeypot admin controller is
   never constructed, the YARA execution lanes have no callers, and the port,
   admission, and responder components sit beside the live listener instead of
   in it. Wiring them is the subject of Phases 03, 06, and 07.

## Findings index

Severity is the review's; evidence is file:line at `81aad073`.

| ID | Sev | Finding | Phase |
|---|---|---|---|
| Y1 | High | `fail_open` is ineffective at the HTTP boundary; scan failures are denied and mislabeled "malware detected". | 01 |
| Y2 | High (latent) | Upload-validator init failure silently disables all upload validation; no health/capability report. | 02 |
| Y3 | Medium | A YARA scan timeout releases its concurrency permit while the blocking scan keeps running; the configured scan bound is not a hard bound. | 02 |
| Y4 | Medium | YARA jail, CPU-offload, and FileManager lanes are implemented and tested but unreachable; the CPU worker compiles rules for a task kind nothing sends. | 03 |
| Y5 | Low | `yara_rules_dir` is CWD-relative and unset by default; docs/examples imply `rules/` is used while the bundled rules are. | 03 |
| H1 | High | Honeypot storage path is hard-coded to `/var/lib/synvoid/honeypot.db`, is not operator-configurable, and fails with EACCES for a non-root account; the failure is swallowed. | 04 |
| H2 | High | Honeypot startup failure is invisible: no `/health` capability, no metric, no admin state. | 05 |
| H3 | Medium | Configured `ports` are collapsed to a min/max range and only one listener runs at a time; `num_honeypot_ports` is not realized. | 06 |
| H4 | High | Honeypot admin control plane is disconnected: status always disabled, control 404, config PUT never applies, `enable`/`pause`/`resume` are no-ops that report success, and `disable` cannot be reversed. | 07 |
| H5 | Medium | Honeypot is enabled by default in the persisted model while the docs say disabled, binds `0.0.0.0`, and picks ports in 8080–9090. | 05 |
| H6 | Low/Medium | `protocols` accepts `udp`, but only TCP is served; config validation does not reject or report it. | 04 |
| H7 | Low | A dead duplicate `HoneypotPortConfig` (`enabled: false`, different ports) sits unexported in `defaults.rs`; a docs example still shows port `103306`. | 04/09 |
| H8 | Medium (pre-existing) | `PlatformPaths::data_dir()` treats `XDG_DATA_DIRS` (a colon-separated search path) as one directory; on this host it resolves to `/usr/local/share:/usr/share:/var/lib/snapd/desktop`. The honeypot must not inherit it; the platform fix is a follow-up. | 04 (mitigation) |
| H9 | Medium | `HoneypotResponder`/`HoneypotResponderRegistry` and `RateLimitedPortHoneypot` are not used by the listener; `PortManager` returns responders that the live path ignores. | 06 |

## Current state at the baseline

| Layer | State at `81aad073` |
|---|---|
| YARA live path | `UploadValidator` → `MalwareScanner` → concrete `YaraScanner`, default-on, enforced before proxying (`backend_dispatch.rs:508`) |
| YARA failure policy | `fail_closed`/`quarantine_on_error` enforced; `fail_open` returns `Ok` but is denied by the dispatch |
| YARA startup | Validator-init failure is a `warn!`; uploads become unvalidated |
| YARA execution bound | Queue + semaphore + timeout, but a timed-out scan releases its permit early |
| YARA lanes | in-process (live); jail (no caller); CPU (no producer); FileManager (router unmounted) |
| Honeypot core | Listener, protocol detection, storage, responders, threat intel; 220 tests; a real loopback connect persists a record (probe) |
| Honeypot port model | runner-local random pick; `PortManager` unused |
| Honeypot admission | listener semaphores; `RateLimitedPortHoneypot` unused |
| Honeypot responses | protocol-detector banners only; responder registry unused |
| Honeypot admin | controller never constructed; status disabled; control 404; config PUT persistence-only |

## Phase order

| Phase | Plan | Closes | Depends on |
|---|---|---|---|
| 01 | `yara_upload_policy_phase_01_http_disposition.md` | Y1 | — |
| 02 | `yara_upload_policy_phase_02_startup_and_bounds.md` | Y2, Y3 | 01 |
| 03 | `yara_upload_policy_phase_03_executor_wiring.md` | Y4, Y5 | 01, 02 |
| 04 | `honeypot_runtime_phase_04_config_and_storage.md` | H1, H6, H7, H8 (mitigation) | — |
| 05 | `honeypot_runtime_phase_05_startup_truth_and_health.md` | H2, H5 | 04 |
| 06 | `honeypot_runtime_phase_06_port_model_and_admission.md` | H3, H9 | 04, 05 |
| 07 | `honeypot_runtime_phase_07_control_plane.md` | H4 | 05, 06 |
| 08 | `honeypot_runtime_phase_08_standalone_mesh_parity.md` | feature-matrix proof | 03, 07 |
| 09 | `honeypot_runtime_phase_09_docs_and_gate.md` | residuals, docs, gates | all |

Phase 01 is independent and should land first. Phase 03 is the largest YARA
change because it introduces the `YaraExecutor` seam; it must keep
`in_process` as the default and behavior for the default configuration. The
honeypot phases are ordered so a working storage path exists before health
claims realization, and `PortManager` exists before the control plane
advertises/controls it. Phase 08 is the explicit standalone/mesh proof the
decision requires; Phase 09 is the gate and documentation.

## Implementation status (2026-11-20)

| Phase | Status | Evidence |
|---|---|---|
| 01 YARA disposition | Implemented | `UploadDisposition` + `ValidationResult::disposition`; dispatch uses it; upload 3 tests, HTTP 3 tests. |
| 02 YARA startup/bounds | Implemented | `init_upload_validator` returns a capability outcome and fails startup; `/health` `upload.capabilities`; permit moved into the blocking task; deterministic timeout test. |
| 03 YARA executor wiring | Implemented | `YaraExecutor` seam; `in_process`/`jail`/`cpu_offload`; CPU pool moved to `synvoid-ipc`; bounded CPU registry; mode-aware reload; resolved rules dir. Tests: yara 57+8, upload 130 (137 mesh), ipc 307, jail-runtime 7, static-files 39; clippy `-D warnings` clean. |
| 04 Honeypot config/storage | Implemented | 7-field config, validation (6 tests), data-dir resolver avoiding H8, dead duplicate removed, admin PUT validates. |
| 05 Honeypot startup/health | Implemented | Default `enabled = false`; `HoneypotRuntime` exists in disabled/failed/running states; `/health` `honeypot.capabilities`; construction failure is an error + metric. |
| 06 Honeypot ports/admission | Implemented; responder selection closed by residual Phase 01 | `PortManager` is the port source; exact ports are simultaneous; shared caps; `RateLimitedPortHoneypot` installs the limiter in the accept path; 5 integration tests. The listener now consults the configured responder before the banner (opt-in mode; banner remains the default). |
| 07 Honeypot control plane | Implemented locally; peer control closed by residual Phase 02 | Controller start/stop/pause/resume/update_config; admin status/control/config wired; `HoneypotMeshController` shares the same `PortManager`; pause/resume/restart/mesh-facade tested. Signed, authorized, replay-deduped peer control was added by the residual corrective. |
| 08 Standalone/mesh parity | Complete via residual Phase 06 | Dedicated `honeypot_mesh_parity` and `executor_parity` suites, repo guards, and `verify_steps` count guards run in both feature profiles. |
| 09 Docs/gate | Complete via residual Phases 06–08 | Docs/config/example updated; admin handler tests, repo guards, parity suites, dependency gate, and the terminal closeout (`architecture/yara_honeypot_residual_corrective_closeout.md`) are in place. |

## Residuals after the first implementation pass

- **Responder bytes**: `PortManager` selects responders and the runner records
  them, but the listener still sends the protocol-detector banner. Byte-level
  responder selection needs an equivalence test before it changes defaults.
- **Peer honeypot control**: `HoneypotMeshController` shares the admin
  `PortManager` and is live/shared, but there is no peer command in
  `MeshMessage`; remote control is a separate authenticated protocol feature.
- **Mesh rule delivery**: the executor seam and mesh snapshot reload are
  tested, but the worker's `waf::get_yara_rules()` remains `None`
  (pre-existing control-plane relegation), so mesh-delivered rules are not
  pushed into a running worker. This is tracked by the mesh campaign, not
  faked here.
- **Startup runner task ownership**: the initial runner is spawned through
  `spawn_port_honeypot` and tracked as a legacy handle, while the controller
  owns later runners. An admin disable/enable across that boundary relies on
  SQLite WAL for the overlapping writers; the controller-owned path is fully
  drained and tested.
- **Input bounds**: jail scans are bounded by SVJL's 4 MiB input; CPU-offload
  scans by the 64 MiB CPU-task payload. Larger uploads fail closed under the
  configured policy rather than falling back.
- **`/health` last_error**: the upload capability block is a startup snapshot;
  runtime scan errors surface through the policy and metrics.

These six residuals are registered, with a read-only trace of each path and
eight ordered corrective phase plans, in
`plans/yara_honeypot_residual_corrective_roadmap.md` (also in
`plans/roadmap.md`). The dependency-policy blocker found at closeout is the
same corrective's Phase 07.

## Exit criteria

- `fail_open` allows an upload whose scan failed; `fail_closed` and
  `quarantine_on_error` deny it; real malware is denied under every policy; no
  scan failure is reported as "malware detected".
- A validator/executor that cannot be built stops worker startup with a typed
  error, or exposes `scan_requested` vs `scan_realized` and denies uploads.
- A timed-out scan holds its concurrency permit until the scan exits; the test
  is deterministic, not "timeout or clean".
- YARA execution mode is selectable (`in_process`, `jail`, `cpu_offload`); each
  mode returns the same match metadata, fails closed when its backend is
  unavailable, and is reported in `/health`.
- Mesh-delivered YARA rule updates reach the selected executor; standalone
  loads the configured directory or bundled rules.
- `/health` reports `upload.capabilities` and `honeypot.capabilities` with
  `config_requested` and `realized` separated, plus `last_error`.
- A default non-root install either starts the honeypot at a writable path or
  reports why it did not; the default is disabled.
- `ports = [a, b, c]` means exactly those ports are listening simultaneously,
  or startup reports the subset; `num_honeypot_ports` is honored in random
  mode; rotation and pause go through `PortManager`.
- Per-port responders are used for responses; `RateLimitedPortHoneypot`
  rejects over-limit connections with the configured limiter.
- `enable`, `disable`, `pause`, `resume`, and config PUT change runtime
  behavior and report the outcome truthfully; status reflects the running
  process.
- Both features compile and pass their suites with `--no-default-features` and
  with `--features mesh`; mesh adds distribution/intel, not a prerequisite.
- Docs and repo guards match the runtime and fail on regression.

## Non-goals

- Peer-to-peer honeypot control over a new mesh message (unless requested;
  Phase 07 is local control + mesh intel).
- UDP honeypot transport; H6 is about telling the truth.
- Changing the WAF's fail-closed posture for real malware.
- Mounting the FileManager module. If it is mounted later, its YARA backend
  must use the executor seam; Phase 03 records this.
- Publishing any crate or changing `Cargo.lock` beyond what the chosen
  executor needs. No new external dependency is expected; the CPU pool already
  exists in `synvoid-static-files` and can be extracted or mirrored.

## Verification model

- Crate suites: `synvoid-yara`, `synvoid-honeypot`, `synvoid-upload`,
  `synvoid-http`, `synvoid-config`, `synvoid-static-files` (CPU pool).
- New contract suites, registered in `verify_steps()` with `--list` count
  guards (the DNS campaign's pattern):
  - `yara_upload_policy` (HTTP disposition matrix + end-to-end fail-open),
  - `yara_executor_modes` (in-process, jail child, CPU worker, metadata
    equivalence),
  - `honeypot_runtime` (config/storage/ports/rotation/pause, real sockets),
  - `honeypot_control` (admin + mesh facade, standalone and mesh).
- Feature matrix in Phase 08: `cargo check/test --no-default-features`,
  `--features mesh`, and the default profile for the affected packages.
- Repo guards in `tools/synvoid-repo-guards/tests/`:
  - dispatch guard: the upload path must consult a disposition function, not
    `is_clean()`, for the policy verdict;
  - composition guard: `src/` must construct and attach the honeypot
    controller and the selected YARA executor (no test-only wiring).
- `/health` integration tests for both capability blocks.

## Risks

- The executor abstraction touches the upload hot path. Keep `in_process` the
  default and prove metadata/behavior equivalence before switching any test or
  deployment; do not let the jail/CPU modes change the default policy.
- CPU protocol additions (`YaraLoad`/`YaraUnload`, metadata in the scan
  response) are wire changes. Bound the rule text, digest it, version it, and
  keep the existing framing tests green.
- Jail mode adds a supervised child process. Fail fast on spawn/load failure;
  do not silently fall back to in-process (that would defeat the isolation
  choice).
- `PortManager` adoption changes rotation and pause semantics. The runner and
  the controller must share one `PortManager`, or pause state diverges.
- Responder wiring changes what a connection receives. Keep the detector
  banner as the fallback and make the responder path explicit per port/mode,
  or prove equivalence for the default configuration.
- Expanding `[honeypot_port]` changes a documented four-field contract; serde
  defaults keep old files parsing, but docs and the admin DTO must move
  together.
- H8 is recorded, not fixed. Phase 04's resolver avoids
  `PlatformPaths::data_dir()`; the platform fix needs its own scope, tests, and
  migration note.
- Feature-matrix testing costs compile time; keep the parity phase's commands
  targeted to the affected packages, not a full-workspace duplicate.
