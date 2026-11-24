# Phase 03: YARA Execution Lane Wiring

Status: **PROPOSED** — not started.
Audit: findings **Y4** (Medium) and **Y5** (Low).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Predecessor: Phase 01 (disposition) and Phase 02 (startup truth and health).
Depends on: Phases 01, 02.

## Decision

The first draft proposed retiring the unreachable lanes. The resolved decision
is **wire them**: the jail, CPU offload, and in-process paths become selectable
execution modes behind one contract, and the CPU worker keeps its scanner
because it now has a producer.

The FileManager module is the one exception. It is unmounted
(`create_file_manager_router` has no caller), so it is not a live YARA lane in
this campaign. If it is mounted later, its backend must use the same executor
seam; until then, Phase 09 documents the disposition rather than claiming it
is wired.

## Findings

### Y4 — three YARA lanes are implemented and tested but unreachable

Production YARA scanning is in-process: `UploadValidator` →
`MalwareScanner` → a concrete `YaraScanner`, called from the upload dispatch.
Three other lanes exist:

| Lane | Implemented | Reachable from `src/` | Evidence |
|---|---|---|---|
| Jail (`synvoid-yara-jail`) | `YaraJailService`, protocol, digests, limits, child tests | No: `JailClient` is never constructed and `call_yara` has no callers | `crates/synvoid-jail-runtime/src/yara_service.rs`; `src/sandbox/policy.rs:157` |
| CPU offload (`CpuTaskPayload::YaraScan`) | Scanner built at worker start and on reload; handler scans | No: no producer outside `src/worker/cpu_task/` | `src/worker/cpu_task/yara.rs:10`; `mod.rs:116`, `:606`; `dispatch.rs:295` |
| FileManager backend | `UploadFileManagerBackend` with a YARA scanner | No: the module is unmounted | `src/http/file_manager.rs:34`, `:422` |

Two seams already exist and make the wiring tractable:

- the `YaraExecutor` trait (`crates/synvoid-yara/src/executor.rs`: `validate`,
  `load`, `scan`, `unload`, `version`) with an in-process implementation;
- the async CPU task pool in `synvoid-static-files/src/client.rs` already
  special-cases `CpuTaskKind::YaraScan` with single-flight-per-connection
  (`:931-936`), even though nothing sends one.

The direct cost of leaving the lanes unwired is startup time and memory in the
CPU worker (it compiles rules for a task kind nothing sends), plus review
confusion: three "YARA execution boundaries" look live when only one is.

### Y5 — the rules source is CWD-relative and the docs imply otherwise

- `yara_rules_dir` defaults to `None` (`crates/synvoid-config/src/upload.rs:102`),
  which selects the bundled `DEFAULT_MALWARE_RULES`
  (`crates/synvoid-yara/src/engine.rs:166-343`).
- `rules/default.yar` exists but is only read when the directory is configured.
- Validation checks `Path::new(dir).exists()` (`upload.rs:142-150`), and the
  scanner canonicalizes the path (`engine.rs:642`). Both are relative to the
  worker's CWD, not the config directory. A service unit with a different
  `WorkingDirectory` can validate in the supervisor yet fail in the worker, or
  silently fall back (`DirectoryWithFallback`, `engine.rs:509-529`).
- Docs show `yara_rules_dir = "rules/"` as if it were the default
  (`docs/UPLOADS.md:52`, `docs/CONFIGURATION.md:743`), while the shipped
  config fixtures contain no `[defaults.upload]` section.

## Required design

### A. One execution contract

Make `YaraExecutor` the only thing the upload path knows:

1. `MalwareScanner` and `UploadValidator` hold
   `Option<Arc<dyn YaraExecutor>>` instead of `Option<Arc<YaraScanner>>`.
2. Extend the trait with defaulted introspection needed by health and
   provenance:
   - `fn mode(&self) -> YaraExecutionMode` (`InProcess` / `Jail` / `CpuOffload`);
   - `fn provenance(&self) -> Option<YaraRuleProvenance>` (default `None`).
3. Keep `scan` async (it already is). Keep `load`/`unload` synchronous; the
   jail handle call is synchronous, and the CPU executor wraps its async IPC in
   the runtime it is called from. If a caller needs non-blocking reload, add a
   separate async method later; do not make the whole trait async and ripple
   through the validator.
4. `UploadValidator::new_with_executor(config, executor, snapshot_provider)`
   becomes the composition entry point. `new`/`new_with_yara_rules` remain as
   compatibility constructors that build an in-process executor.
5. `reload_yara_rules_if_needed` calls `executor.load(rules_id, digest,
   source, version)` for every mode. The mesh snapshot provider is the source
   when present; otherwise the configured directory/bundled source is loaded
   once at startup.

### B. Mode selection and composition

Add to `[defaults.upload]`:

```toml
yara_execution = "in_process"   # in_process | jail | cpu_offload
```

Default `in_process`; an unknown value fails validation. `init_upload_validator`
builds the executor:

- **in_process**: `InProcessYaraExecutor` (already exists). Load the resolved
  source. This path must remain behaviorally identical to today.
- **jail**: a new `JailYaraExecutor` adapter over the YARA `JailHandle`
  (`src/sandbox/policy.rs`, `synvoid_ipc::resolved_jail_spawn_spec`). Spawn
  only `JailKind::Yara` (the current `JailClient` spawns WASM too; add a
  YARA-only constructor). Use `IsolationPolicy::Required`: spawn/handshake/load
  failure fails worker startup (Phase 02). `load` sends
  `JailOperation::YaraLoadRules` with the digest; `scan` sends `YaraScan` with
  a deadline; `unload` sends `YaraUnload`. Never fall back to in-process.
- **cpu_offload**: a new `CpuYaraExecutor` over the async CPU task pool. The
  pool is currently private to `synvoid-static-files`; extract the generic
  connection pool (or a minimal `YaraScanClient`) into `synvoid-ipc` so both
  static files and upload can use it without a new external dependency.

CPU protocol additions (wire changes, bounded and versioned):

- `CpuTaskPayload::YaraLoad { rules_id, digest_sha256_hex, rules_text, version }`
  and `CpuTaskPayload::YaraUnload { rules_id }`;
- the scan response must carry metadata, not just rule names. The jail
  protocol already defines `YaraMatchDto`; reuse that shape (rule name,
  namespace, tags, category, severity, description) or a structurally equal
  CPU DTO. Keep the existing `YaraScan` request payload for compatibility; the
  response shape change needs a golden test and a documented compatibility
  note.
- the CPU worker keeps a bounded rule-set registry (same limits as the jail:
  `JAIL_MAX_RULESETS`, rule-text bytes, matches), compiles on load, swaps
  atomically, and returns the same metadata as the in-process scanner.

### C. Rules source resolution (Y5)

1. Add `UploadDefaults::resolved_rules_dir(&self, config_dir: &Path)`:
   absolute unchanged; relative joined to `config_dir`; `None` unchanged.
2. Resolve once in `init_upload_validator` and pass the absolute path (or the
   loaded source) to the selected executor. The CPU worker receives the
   resolved path/source, not a CWD-relative string; the jail receives the
   source text.
3. Move the existence check to the resolved path. Keep the config-layer check
   only for absolute paths, or validate the resolved path in the startup
   helper (Phase 02 fails startup on a load error).
4. Add `[defaults.upload]` to `config/main.toml.example` with
   `scan_with_yara = true`, `yara_failure_policy = "quarantine_on_error"`,
   `yara_rules_dir = "rules"`, and `yara_execution = "in_process"`. The
   checked-in `rules/default.yar` is then the example's source; the bundled
   rules remain the fallback.

### D. Failure semantics

- Startup: the selected backend must load the initial rules or startup fails
  (Phase 02). A jail binary that cannot spawn, a CPU socket that is absent, or
  a rules digest that does not match is a startup error, not a warning.
- Runtime: a scan error propagates as `MalwareError::YaraScanError` and the
  upload policy decides (Phase 01). A jail/CPU backend that dies mid-flight is
  an error; do not silently switch to in-process.
- Reload: a failed reload retains the last-known-good generation in every
  mode. The in-process engine already does; the jail keeps its loaded set on a
  compile failure; the CPU worker keeps the old registry entry until the new
  compile succeeds.
- Health: report the realized mode, rules version, source type, and last
  error. A configured `jail` with no live handle is `realized = false`, not a
  silent `in_process`.

### E. Standalone and mesh

- The executor is local in both builds. `in_process` and `cpu_offload` do not
  require mesh; `jail` does not require mesh.
- Mesh supplies rule source text through `YaraRuleSnapshotProvider`
  (`src/waf/yara_snapshot.rs`). `reload_yara_rules_if_needed` pushes the new
  source to the selected executor when the version changes.
- Without mesh, the snapshot provider is `None`; the configured directory or
  bundled source is loaded at startup.
- Phase 08 proves the matrix. This phase must add at least one mesh-gated test
  that a version change reloads a non-in-process executor (or a fake executor
  that records `load` calls), and one non-mesh test for the startup source.

## Test plan

### Executor contract (parameterized over modes)

For each mode that can run in the test environment:

- `load` clean rules → `scan` clean data returns no matches;
- `load` matching rules → `scan` returns the expected metadata (name,
  namespace, category, severity);
- `version` reports the loaded version;
- `load` with a wrong digest fails without replacing the active rules;
- a reload with invalid syntax fails and `scan` still uses the previous set;
- `unload` removes the set and `scan` returns `NoRules`.

### Jail

- Spawn the real YARA jail child (`CARGO_BIN_EXE_synvoid --yara-jail` or the
  dedicated binary) with the test permit; load, scan, unload; assert metadata.
- Kill the child and assert the next scan is a typed error, not a fallback.
- Assert the parent never passes filesystem paths or generic exec to the jail
  (the existing `jail_isolation_guard` covers the policy; add the upload-side
  call-site assertion).

### CPU offload

- Start a CPU worker on a temp socket; `YaraLoad` → `YaraScan` → metadata
  equivalence with the in-process engine; reload; unload.
- Worker absent at startup → startup error under `cpu_offload`.
- Worker killed mid-scan → typed error, last-known-good rules remain.
- Oversized rule text / too many rule sets are rejected with the same bounds as
  the jail.

### Rules source

- `resolved_rules_dir` absolute/relative/None; a relative path resolves under
  a temp config dir, not the process CWD.
- A configured directory with invalid syntax fails startup and names the
  resolved path.

### Mesh / standalone

- A fake `YaraRuleSnapshotProvider` whose version changes triggers exactly one
  `load` on the selected executor; a provider whose source is `None` leaves
  the previous generation.
- Non-mesh: startup loads the configured/bundled source.
- The mesh test is `#[cfg(feature = "mesh")]`; the standalone test runs without
  it.

## Acceptance criteria

- `in_process`, `jail`, and `cpu_offload` are selectable; each returns the same
  match metadata and fails closed when its backend is unavailable.
- `in_process` remains the default and the existing YARA tests pass unchanged.
- The CPU worker has a producer and a bounded load/scan/unload protocol.
- Mesh rule updates reload the selected executor; standalone loads the
  configured source.
- Startup fails if the selected executor cannot load its rules; no silent
  fallback.
- `/health` reports the realized mode and rules version.
- The FileManager disposition is recorded: unmounted, not a live lane; if
  mounted later, it must use the executor seam.

## Out of scope

- Mounting the FileManager module.
- Peer-to-peer YARA rule approval (covered by the existing mesh rule
  governance).
- A new mesh control message.
- Changing the default mode or the default `quarantine_on_error` policy.

## Risks

- The executor abstraction touches the upload hot path. Keep `in_process` the
  default and prove metadata equivalence before any deployment switches.
- CPU protocol additions are wire changes. Bound and digest rule text, version
  the response, and keep old framing tests green.
- Jail mode adds a supervised child. Fail fast on spawn/load failure; a
  fallback to in-process would defeat the isolation choice.
- Extracting the CPU pool can duplicate connection accounting. Move the pool,
  do not copy it; keep `synvoid-static-files` as a thin wrapper.
- Resolving `yara_rules_dir` against the config dir changes behavior for CWD
  deployments; that reliance is the bug, and the migration note belongs in
  Phase 09.
