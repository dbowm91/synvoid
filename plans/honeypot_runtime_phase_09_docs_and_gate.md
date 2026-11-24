# Phase 09: Documentation, API Truth, and Verification Gate

Status: **PROPOSED** — not started.
Audit: residuals from every finding; docs drift called out by **Y5**, **H5**,
**H7**, and the control-plane/executor claims in **H4**, **H9**, **Y4**.
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Predecessor: Phases 01–08 (this phase records what they made true).
Depends on: all prior phases.

## Why this phase exists

The review's recurring failure mode is a green suite and a confident document
describing behavior the process does not have:

- `docs/UPLOADS.md:149` says `fail_open` allows the upload; the HTTP dispatch
  denied it.
- `docs/HONEYPOT.md:48` says the honeypot is disabled by default; the struct
  default was `true` (`:73` admits it).
- `docs/HONEYPOT.md:95-97` says `num_honeypot_ports` controls simultaneous
  ports; the runner ran one.
- `docs/API_REFERENCE.md:495-520` documents control commands that returned
  404.
- `docs/HONEYPOT.md:53` still shows port `103306` (invalid `u16`) with a
  correction note at `:123`.
- `docs/SANDBOXING.md` and `docs/releasing.md` describe a YARA jail that the
  upload path never called; after Phase 03 the mode is real, so the docs must
  say how to select it and what happens when it fails.

Phase 09 is the gate that makes these statements testable, not a prose
cleanup.

## Documentation matrix

| File | Changes |
|---|---|
| `docs/HONEYPOT.md` | Default state (`enabled = false`); the seven persisted fields and their resolution; `ports` = simultaneous exact listeners; `PortManager` rotation only in random mode; storage path resolution; the rate limiter; responder behavior and fallback; control is runtime-only and worker-local; pause/resume/disable/enable semantics; mesh facade vs standalone; `/health` capability example; remove the `103306` example and its correction note. |
| `docs/API_REFERENCE.md` | `/api/honeypot/status` fields (`configured_enabled`, `realized_running`, `paused`, `active_ports`, `listener_count`, `total_connections`, `storage_path`, `last_error`); control commands with real outcomes, duration, source, and error codes; `PUT /config` apply-vs-persist semantics; no 404 for a missing controller. |
| `docs/CONFIGURATION.md` | New `[honeypot_port]` fields, defaults, validation rules, UDP rejection, storage/bind resolution; `[defaults.upload] yara_execution` and rules-dir resolution. |
| `docs/UPLOADS.md` | `fail_open`: allow + warn, never "malware detected"; scan-indeterminate message; rules-source precedence and config-dir-relative resolution; startup failure behavior; the three execution modes and their failure semantics. |
| `architecture/upload.md` | The `YaraExecutor` seam; `in_process`/`jail`/`cpu_offload` modes; which lane is live for which config; the CPU load/scan/unload protocol; FileManager's unmounted disposition. |
| `architecture/security_observability.md` (or the health section it points to) | `upload.capabilities` and `honeypot.capabilities` shapes and meaning, including `mode`, `rules_version`, `realized`, and `last_error`. |
| `docs/SANDBOXING.md` | YARA jail selection, required-policy fail-fast, and the fact that it is opt-in, not the default. |
| `crates/synvoid-honeypot/README.md` | Runtime config surface changes; `PortManager`, rate limiter, responder behavior; TCP-only; mesh feature behavior. |
| `CHANGELOG.md` | Breaking/behavior changes: honeypot default, UDP rejection, storage path resolution, control semantics, executor mode selection, CPU `YaraScan` response additions, FileManager disposition. |

## Example configuration

`config/main.toml.example` gains two sections so the shipped example is a
truthful configuration:

```toml
[defaults.upload]
scan_with_yara = true
yara_failure_policy = "quarantine_on_error"
yara_rules_dir = "rules"        # resolved against the config directory
yara_execution = "in_process"   # in_process | jail | cpu_offload

[honeypot_port]
enabled = false                 # opt-in deception service
ports = [10022, 10080, 13306]   # exact simultaneous listeners
protocols = ["tcp"]             # UDP is not implemented
site_scope = "global"
# storage_path = "honeypot.db"  # default: <data_dir>/honeypot.db
# bind_address = "0.0.0.0"      # default when enabled
# rotation_interval_secs = 1800 # random mode only
```

`config/main.toml` (the active prodtest config) is not changed by this plan
except where the operator chooses to adopt the new fields; the example is the
contract.

Add a `synvoid-config` test that deserializes the example's `[honeypot_port]`
and `[defaults.upload]` and validates the section. The existing
`tracked_config_compatibility` test deserializes the example and validates
`config/main.toml`; extend it or add a focused test that resolves `rules`
against the repo root.

## Test and gate registration

### New contract suites

| Suite | Location | Covers |
|---|---|---|
| `yara_upload_policy` | `crates/synvoid-http/tests/yara_upload_policy.rs` | Disposition matrix at the HTTP boundary; fail-open allows; fail-closed/quarantine deny; malware always denies; no "malware detected" for scan failures. Expose the pure classifier from the dispatch module so the integration test can call it. |
| `yara_executor_modes` | `crates/synvoid-yara/tests/executor_modes.rs` (or the owning crate for each backend) | In-process, jail child, and CPU worker load/scan/unload, metadata equivalence, digest mismatch, reload last-known-good, backend-down failure. Mesh snapshot reload is `#[cfg(feature = "mesh")]`. |
| `honeypot_runtime` | `crates/synvoid-honeypot/tests/honeypot_runtime.rs` | Temp-DB construction; `PortManager` modes; exact ports simultaneous; random count; bind shortfall; shared caps; rate limiter; responders; rotation/pause; shutdown drains. |
| `honeypot_control` | `crates/synvoid-honeypot/tests/honeypot_control.rs` | start/stop/enable/disable; pause/resume and auto-resume; update_config success and rollback; connection count continuity; mesh facade shared state (feature-gated). |

Admin handler tests live as `#[cfg(test)]` modules in
`src/admin/handlers/honeypot.rs` and are run by the root lib test step. If a
root integration target is preferred, add it to `tests/OWNERSHIP.toml` with
`class = "composition"` and a reason; domain classification is rejected.

### `verify_steps()` entries

Add, following the DNS campaign's nextest + count-guard pattern
(`tools/xtask/src/verify.rs:165-207`):

```text
yara-upload-policy
  cargo nextest run -p synvoid-http --cargo-profile ci --profile ci \
    --test yara_upload_policy
yara-upload-policy-guard
  test "$(cargo test -p synvoid-http --test yara_upload_policy \
    --profile ci -- --list 2>/dev/null | grep -c ': test$')" -ge 6

yara-executor-modes
  cargo nextest run -p synvoid-yara --cargo-profile ci --profile ci \
    --test executor_modes
yara-executor-modes-guard
  test "$(cargo test -p synvoid-yara --test executor_modes \
    --profile ci -- --list 2>/dev/null | grep -c ': test$')" -ge 8

honeypot-runtime
  cargo nextest run -p synvoid-honeypot --cargo-profile ci --profile ci \
    --test honeypot_runtime
honeypot-runtime-guard
  test "$(cargo test -p synvoid-honeypot --test honeypot_runtime \
    --profile ci -- --list 2>/dev/null | grep -c ': test$')" -ge 8

honeypot-control
  cargo nextest run -p synvoid-honeypot --cargo-profile ci --profile ci \
    --test honeypot_control
honeypot-control-guard
  test "$(cargo test -p synvoid-honeypot --test honeypot_control \
    --profile ci -- --list 2>/dev/null | grep -c ': test$')" -ge 6

honeypot-admin
  cargo test -p synvoid --lib --profile ci admin::handlers::honeypot
honeypot-admin-guard
  test "$(cargo test -p synvoid --lib --profile ci -- --list 2>/dev/null \
    | grep -c 'admin::handlers::honeypot::tests')" -ge 4

honeypot-standalone
  cargo test -p synvoid-honeypot --no-default-features --profile ci
honeypot-mesh
  cargo test -p synvoid-honeypot --features mesh --profile ci
```

Adjust thresholds to the final test count; the guard exists so a suite that
silently runs zero cases fails the gate. The feature-matrix steps belong to
Phase 08's parity contract; Phase 09 registers them in the routine lane.

### Repo guards

`tools/synvoid-repo-guards/tests/`:

1. **`yara_upload_dispatch_guard`** — read
   `crates/synvoid-http/src/upload_validation_dispatch.rs`, strip comments and
   strings, and assert the policy decision calls `disposition(` and does not
   branch on `is_clean()` for the allow/deny verdict. Regression for Y1.
2. **`honeypot_composition_guard`** — assert
   `src/server/listener_tasks.rs` (or the composition root that builds the
   admin state) calls `set_honeypot_runtime` / attaches the controller, and
   that `HoneypotMeshController` is constructed in the mesh-gated composition.
   Textual but narrow; it fails if the wiring is removed again.
3. **`yara_executor_guard`** — assert the upload validator does not construct
   a concrete `YaraScanner` directly (it must go through `YaraExecutor`), and
   that the selected mode is validated. This keeps the lanes from drifting
   back to a single hard-coded path.

### Health integration

Extend the `/health` tests (root or the DNS test pattern,
`crates/synvoid-dns/tests/health_integration.rs:157-213`) with:

- `upload.capabilities.realized.scanner` true for a healthy validator;
- `upload.capabilities.realized.mode` matching the configured executor;
- `honeypot.capabilities` in the disabled, running, and failed states;
- `config_requested` vs `realized` divergence for a runtime-only `enable`
  (config says disabled, realized says running), proving the two fields are
  independent.

## Verification sequence

1. `cargo test -p synvoid-yara --profile ci`
2. `cargo test -p synvoid-honeypot --profile ci`
3. `cargo test -p synvoid-honeypot --features mesh --profile ci`
4. `cargo test -p synvoid-config --profile ci`
5. `cargo test -p synvoid-upload --profile ci`
6. `cargo test -p synvoid-upload --features mesh --profile ci`
7. `cargo test -p synvoid-http --profile ci`
8. `cargo test -p synvoid --lib --profile ci admin::handlers::honeypot`
9. `cargo test --test admin_route_contract --features mesh,dns,icmp-filter --profile ci`
10. `cargo xtask test guards`
11. `cargo fmt --all -- --check`
12. `cargo clippy --workspace --profile ci --all-targets -- -D warnings`
13. `cargo xtask verify` — record the known dependency-policy status. At
    `81aad073` the lane fails at `dependency-policy` on the pre-existing
    `RUSTSEC-2026-0573` (wasmtime via yara-x) before any feature step; this
    campaign does not change `Cargo.lock`. If the advisory is still present,
    run the new steps directly and record the exception in the closeout.

## Closeout

Write `architecture/yara_honeypot_operational_truthfulness_closeout.md` with:

- the finding table and the phase that closed each;
- the resolved decisions and their migration notes: honeypot default
  `false`, the three new fields, fail-fast validator startup, the wired
  `PortManager`/rate limiter/responders/CPU lane, and the local-only mesh
  facade (no peer control message);
- the realized-vs-requested evidence (`/health` snippets, control responses,
  executor modes);
- the exact test counts and commands for both feature profiles;
- the `cargo xtask verify` outcome and any pre-existing blocker;
- residual risks (worker-local control, in-process default, FileManager
  unmounted, H8 platform follow-up, no peer honeypot control).

Update `plans/roadmap.md` statuses from **PROPOSED** to **IMPLEMENTED** and
link the closeout.

## Acceptance criteria

- Every documented behavior in the matrix is covered by a test or a guard.
- `docs/UPLOADS.md`, `docs/HONEYPOT.md`, `docs/API_REFERENCE.md`,
  `docs/CONFIGURATION.md`, and `docs/SANDBOXING.md` agree with the runtime,
  including defaults, executor modes, and failure messages.
- The new suites are registered in `verify_steps()` with count guards.
- The two repo guards fail if the dispatch or the controller wiring regresses.
- The closeout records both feature profiles and the pre-existing
  dependency-policy caveat honestly.

## Risks

- Textual guards are brittle. Strip comments and strings, match the smallest
  stable expression, and keep the guard message pointing at this plan.
- Docs drift during implementation; the closeout should diff the documented
  defaults against the config-model tests.
- Adding root lib test steps increases gate time; keep the admin handler tests
  narrow and prefer crate suites for runtime behavior.
- The feature-matrix steps duplicate compile time; scope them to the affected
  packages and reuse the existing root profile checks.
