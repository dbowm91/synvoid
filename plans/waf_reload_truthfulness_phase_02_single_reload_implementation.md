# Reload Phase 02: One Implementation for Every Build Profile and Caller

Status: **IMPLEMENTED (2026-11-30)**.
Audit: findings **R1** (High) and **R7** (Medium) of
`plans/waf_reload_truthfulness_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_reload_truthfulness_corrective_roadmap.md`.
Predecessor: `plans/waf_static_lifecycle_phase_01_waf_policy_reload.md`
(the design introduced the shared function but left the profile split and the
private IPC copy).
Depends on: Phase 01 (the shared function must first read the file it names).
Decision **D-R2** (one implementation in every profile; runtime mesh remains a
typed refusal) is implemented as written.

**Evidence (implemented 2026-11-30).** `runtime_mesh_enabled` in
`src/server/mod.rs` is the only feature-gated read; the *decision* is a normal
return inside `reload_waf_policy` (`hot_reload_unsupported: Some("mesh
enabled: hot reload refused; restart the worker")`, `waf_rebuilt: false`,
generation unchanged). `src/admin/handlers/config.rs::reload_config` is one
unconditional path: no `cfg(feature = "mesh")` / `cfg(not(feature = "mesh"))`,
one call to `reload_waf_policy`, and the outcome maps to `Applied`
(generation + restart-required + failed sites + MIME + detector),
`Failed` (unreadable `main.toml`, no generation claimed) or
`NoOpAlreadyAbsent` (mesh refusal / no worker-local WAF). The MIME reload
moved into the shared function, so no caller reloads it separately.
`UnifiedServer::reload_config` was deleted. The `MasterConfigReload` IPC arm
calls `reload_waf_policy(&waf, &shared_config, worker_count)`, warns when the
message path differs from the worker's config directory instead of building a
second `ConfigManager`, and logs the full outcome; the old
`cfg!(feature = "mesh")` refusal and the private `waf_policy_parts_from(…,
None, None)` projection are gone. Evidence:
`cargo test -p synvoid-repo-guards --test waf_policy_reload_guard` — 4 passed,
including `reload_has_one_implementation_for_every_profile_and_caller`
(one non-test `WafCore::rebuild`, no mesh `cfg` in the handler, no
`reload_all()` in the handler, the IPC arm calls the shared function and
contains no private projection, and `UnifiedServer::reload_config` is absent).
The reload suite runs under the default feature set (which includes `mesh`),
so `reload_reads_main_from_disk` is the regression test for R1 (the handler path
rebuilds policy with runtime mesh disabled in a mesh build), and
`reload_refuses_with_a_typed_outcome_when_mesh_is_enabled` pins the runtime
refusal: `waf_rebuilt == false`, `hot_reload_unsupported` set, generation
unchanged.

## The findings

**R1 — the fix is compiled out of the default build.** `mesh` is a default
feature (`Cargo.toml:25`), so `#[cfg(not(feature = "mesh"))]`
(`src/admin/handlers/config.rs:230`) is not part of a default or full release
build (`docs/RELEASE.md:95`). With runtime mesh disabled — the common case —
the handler passes the runtime check at `:219` and falls into the
`#[cfg(feature = "mesh")]` body at `:264`: `config.reload_all()`, MIME reload,
a `broadcast_config_reload` that cannot fire because
`AdminState.process_manager` is `None`, and the message
`"Hot reload applied: … workers notified"` (`:334`). No `WafCore` is rebuilt.
The handler tests that touch this route
(`tests/admin_smoke_flow.rs:327-340`) assert only the HTTP status, so the
default-feature suite does not notice.

The plan's intent was different: `phase_01:94-96` says a mesh *build* refuses
hot reload with a typed result. The code refuses only when runtime mesh is
enabled, and otherwise reports success without applying.

**R7 — a third projection, and a dead wrapper.** The supervisor IPC branch
(`src/worker/unified_server/lifecycle.rs:374-396`) was given its own rebuild:

```rust
let policy = waf_policy_parts_from(&cm.main, None, None);
let previous = waf.load();
let core = WafCore::rebuild(policy, &previous);
let generation = waf.store(core);
```

`None, None` means unscaled rate limits and `AttackDetectionConfig::default()`
instead of `startup_attack_detection_config()`, so a reload through this branch
would widen per-worker limits by `worker_count` and change the detector body
cap. It also constructs a fresh `ConfigManager` and swaps it into
`shared_config`, discarding any runtime state. It is currently unreachable
because no in-tree sender exists (`broadcast_config_reload` is only called from
admin code whose `process_manager` is always `None`), which is the only reason
this is not already an incident.

The campaign's closeout names three callers of `reload_waf_policy`: this branch,
`UnifiedServer::reload_config`, and the admin route. The second
(`src/server/mod.rs:818`) has no callers either.

## Design

### A. The function owns the refusal

Move the runtime-mesh check into `reload_waf_policy` (`src/server/mod.rs`),
before any mutation:

```rust
let mesh_enabled = runtime_mesh_enabled(&config.read().await);
if mesh_enabled {
    return ReloadOutcome {
        waf_rebuilt: false,
        policy_generation: waf.generation(),
        restart_required: vec![],
        failed: vec![],
        main_reloaded: false,
        mimes_reloaded: false,
        mimes_error: None,
        hot_reload_unsupported: Some("mesh enabled: hot reload refused; restart the worker"),
    };
}
```

`MainConfig.mesh` is itself `#[cfg(feature = "mesh")]`
(`crates/synvoid-config/src/main_config.rs:151-152`), so the *read* needs the
feature gate even though the *decision* no longer does. Put the two arms in one
small helper next to the function:

```rust
#[cfg(feature = "mesh")]
fn runtime_mesh_enabled(cfg: &ConfigManager) -> bool {
    cfg.main.mesh.as_ref().map(|m| m.enabled).unwrap_or(false)
}
#[cfg(not(feature = "mesh"))]
fn runtime_mesh_enabled(_cfg: &ConfigManager) -> bool { false }
```

The refusal is a normal return value, not an error and not a log line. The
admin route maps `hot_reload_unsupported: Some` to
`AdminMutationStatus::NoOpAlreadyAbsent` with the message, which is the shape
`docs/PROCESS_MANAGEMENT.md:302-305` already documents. No `cfg` decides
whether the reload applies: the same function runs in every profile and
refuses at runtime.

### B. One call site in the handler

Collapse `src/admin/handlers/config.rs:205-345` to a single path:

1. `let Some(waf) = state.waf_handle() else { return noop("no worker-local WAF") };`
2. `let outcome = crate::server::reload_waf_policy(&waf, &state.process.config, state.process.worker_count).await;`
3. map the outcome (Phase 01 section C).

Delete both `#[cfg(feature = "mesh")]` blocks that surround this logic,
including the `reload_all`/MIME/broadcast body and the `"Hot reload applied"`
messages. The MIME reload is not lost: it moves into `reload_waf_policy`
(Phase 01's `ReloadOutcome` carries `mimes_reloaded`/`mimes_error`), so the IPC
branch and the admin route both perform it and both report it. A single caller
must not reload MIMEs on its own.

### C. Delete the dead wrapper

Remove `UnifiedServer::reload_config` (`src/server/mod.rs:818-823`). It has no
callers and its doc comment is the false "single reload implementation" claim
that this phase makes true through `reload_waf_policy`. If a future caller
wants a method, it can call the free function with `self.waf`, `self.config`
and `self.worker_count`.

### D. The IPC branch calls the shared function

Replace the body of
`src/worker/unified_server/lifecycle.rs:374-396` with:

```rust
let outcome = crate::server::reload_waf_policy(
    &waf,
    &shared_config,
    state.unified_server.worker_count,
)
.await;
```

Log `policy_generation`, `waf_rebuilt`, `main_reloaded`, `restart_required` and
every `failed` entry. If `config_path` differs from
`shared_config.read().await.config_dir`, log a warning and use the manager's
directory (one source of truth); do not construct a second `ConfigManager`.
The `cfg!(feature = "mesh")` refusal in this branch is removed: the function
refuses at runtime (section A), so the build feature no longer changes
behaviour.

### E. Guard against a fourth copy

Extend `tools/synvoid-repo-guards/tests/waf_policy_reload_guard.rs`:

- exactly one non-test `WafCore::rebuild(` call site in the workspace, inside
  `reload_waf_policy`;
- `src/admin/handlers/config.rs` contains no
  `#[cfg(feature = "mesh")]`/`#[cfg(not(feature = "mesh"))]` between the
  `reload_config` handler and its `reload_waf_policy` call;
- `src/worker/unified_server/lifecycle.rs` contains `reload_waf_policy(`
  inside the `MasterConfigReload` arm and no `waf_policy_parts_from(`;
- `UnifiedServer::reload_config` is absent.

Mutation-test the guard by reintroducing a private `waf_policy_parts_from`
call in a scratch copy and confirming the guard names it.

## Tests

- `reload_refuses_with_a_typed_outcome_when_mesh_is_enabled`: build a
  `ConfigManager` with `mesh.enabled = true`, call `reload_waf_policy`, assert
  `waf_rebuilt == false`, `hot_reload_unsupported.is_some()`, and the
  generation unchanged. This runs under both feature sets because the check is
  runtime.
- `reload_applies_when_mesh_is_disabled_in_a_mesh_build`: same build, mesh
  config absent, edited `main` on disk, assert the decision changes. Under
  `--features mesh` this is the regression test for R1; under
  `--no-default-features` it is the same function.
- Handler-level, default features: a test that builds an `AdminState` with a
  `WafHandle` (the harness already has `with_waf_handle`), calls the handler
  with a mesh-disabled config, and asserts the response body's `status` is
  `Applied` and the handle's generation advanced. If the smoke harness cannot
  host a WAF handle, add the test in `src/admin/handlers/config.rs` under
  `#[cfg(test)]` rather than weakening the assertion to a status code.
- `supervisor_ipc_reload_uses_the_shared_projection`: unit-test the branch
  helper if it is extracted; otherwise the guard plus a test on
  `reload_waf_policy` with `worker_count = 4` asserting the scaled limits
  (`scale_ip_rate_limit` applied) is the executable proof.

## Exit criteria

- A default-feature build applies an admin reload when mesh is disabled, and
  refuses it with a typed outcome when mesh is enabled.
- No handler branch depends on `cfg(feature = "mesh")` to decide policy
  application.
- Only one non-test `WafCore::rebuild` call exists, in the shared function.
- The IPC reload branch calls the shared function and cannot diverge in
  scaling or detector configuration.
- `UnifiedServer::reload_config` is gone.

## Out of scope

- Fanning the reload out to other workers (Phase 03).
- Reading `main.toml` (Phase 01; this phase depends on it).
- Changing the mesh refusal policy itself; only where it is decided.

## Risks

- Removing the mesh body also removes its MIME reload and its
  `broadcast_config_reload` call. Phase 03 reintroduces distribution through
  the supervisor; until then, the IPC branch is the only worker-side receiver.
  Do not leave a doc claiming distribution in the interim.
- The handler's non-mesh branch currently calls `state.waf_handle()`; keep the
  no-handle noop so an admin-only instance still reports that it did nothing.
- `state.unified_server.worker_count` is `pub(crate)` and this code is in the
  same crate; if the field is made private later, expose a getter rather than
  duplicating the count in the IPC state.
