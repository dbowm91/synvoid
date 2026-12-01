# WAF Reload Truthfulness Corrective Roadmap

Status: **IMPLEMENTED** (2026-11-30). All seven phases landed and
`cargo xtask verify` passes (56 steps). The findings below record the state at
audit time; each phase plan carries its own **Evidence** block.
Audit: read-only review of the reload and enforcement path at HEAD `1d008288`
plus the 73 uncommitted paths of
`plans/waf_static_lifecycle_corrective_roadmap.md` (implemented 2026-11-26,
F15/D4 landed 2026-11-30). The review executed `cargo xtask verify`
(56 steps, 56 passed, 62.8 s) and
`cargo check --no-default-features --lib --profile ci` (exit 0), and verified
every finding below against the current sources and against the closed
campaign's own claims.
Registered in: `plans/roadmap.md`.
Predecessor: `plans/waf_static_lifecycle_corrective_roadmap.md` (reopened
2026-11-30 for Phase 01 only; Phases 02–08 remain implemented and are not
questioned here).
Depends on: nothing. Phase 01 is the base for 02–06; Phases 04 and 05 both
touch `src/waf/mod.rs` and must not run concurrently. Phase 07 is terminal.

## Why this corrective exists

The closed campaign was right about the mechanism and wrong about the trigger.
`WafHandle`/`ArcSwap` really does swap a rebuilt core under one generation, and
`reload_waf_policy` really does carry rate-limit counters, the IP feed and the
threat level. But the reload an operator actually invokes does not reach that
code:

- in the default build (`mesh` is a default feature, `Cargo.toml:25`), the
  admin route's shared-reload branch is compiled out. A default/full-profile
  binary (`docs/RELEASE.md:95`) with runtime mesh disabled falls into the
  `#[cfg(feature = "mesh")]` body and returns
  `"Hot reload applied: … workers notified"`
  (`src/admin/handlers/config.rs:334`) without rebuilding a core;
- the shared function rebuilds from the in-memory `MainConfig`, and
  `ConfigManager::reload_all()` re-reads site files only
  (`crates/synvoid-config/src/lib.rs:245-255`). Editing `main.toml` and
  reloading therefore cannot change policy, and the listener before/after diff
  is dead code;
- no in-tree caller fans a reload out to the workers:
  `AdminState.process_manager` is always `None`
  (`src/admin/state.rs:418`; `with_process_manager` at `:586` has no caller),
  and the documented `synvoid --rehash` route reloads only the supervisor's
  own copy (`src/supervisor/commands.rs:49-57`). The default is one
  unified-server worker, so `--rehash` is inert in the default topology; with
  the opt-in multi-worker mode, each worker binds the admin port with
  `SO_REUSEPORT`, so `POST /config/reload` applies to one worker at a time;
- the supervisor IPC branch added by the campaign is a third, divergent copy
  of the projection (`waf_policy_parts_from(&cm.main, None, None)`, no
  worker-count scaling, default detector body cap), and the
  `UnifiedServer::reload_config` wrapper the campaign named as a shared caller
  has no callers at all.

Deployment default, verified 2026-11-30: the effective count is
`defaults.worker_pool.workers.max(1)` copied into
`process_manager.unified_server_workers` (`src/supervisor/process.rs:743`),
and `WorkerPoolDefaults::default().workers` is `1`
(`crates/synvoid-config/src/defaults.rs:1059`). The supervisor says it outright:
"the canonical data plane is a single `UnifiedServerWorker` … Additional
workers only isolate faults — they do not share sessions, CSRF tokens, or the
admin rate-limit budget, and the admin panel observes one worker at a time"
(`src/supervisor/process.rs:163-175`). A second worker requires
`allow_multi_worker = true`
(`crates/synvoid-config/tests/worker_pool_defaults.rs:7,49-60`;
`config/main.toml` and the example ship `false`), and
`unified_server_workers > 1` is rejected for HTTP/3
(`docs/CONFIGURATION.md:548-551`). This does not weaken R3: `--rehash` is inert
in the canonical one-worker deployment too, and R1 can leave the default build
with no working reload at all.

The consequence is the failure the campaign was opened to remove: a success
message and an unchanged decision. The remaining findings are reload-adjacent
truthfulness (state the plan said would be carried, a typed outcome that
always says success), an ASN pipeline no production path can supply a provider
to, and low-severity bounds/identity gaps the audit surfaced alongside them.

## Finding index

| ID | Sev | System | Finding | Phase |
|---|---|---|---|---|
| R1 | High | Reload | In default and full builds the admin reload never rebuilds the WAF and reports `Hot reload applied … workers notified`. The fix exists only under `#[cfg(not(feature = "mesh"))]` (`src/admin/handlers/config.rs:205-263`), while `mesh` is a default feature (`Cargo.toml:25`). | 02 |
| R2 | High | Reload | `reload_waf_policy` rebuilds from in-memory `main`; `reload_all()` re-reads sites only (`crates/synvoid-config/src/lib.rs:245-255`), so a disk edit to `main.toml` + `POST /config/reload` bumps the generation and changes nothing. The listener diff (`src/server/mod.rs:839-842`) is consequently always empty. | 01 |
| R3 | High | Reload | No in-tree caller fans a reload out to the workers. The default is one unified-server worker (`crates/synvoid-config/src/process.rs:60-62`; multi-worker is opt-in behind `allow_multi_worker` and documented as advanced mode — `docs/PROCESS_MANAGEMENT.md:34`, ADR-003), but `--rehash` reloads only the supervisor's own config in every deployment (`src/supervisor/commands.rs:49-57`), so it is inert even with one worker. In the opt-in multi-worker mode, the per-process `SO_REUSEPORT` admin bind makes the admin route 1/N. The campaign-edited doc claims distribution (`docs/PROCESS_MANAGEMENT.md:299`). | 03 |
| R4 | Medium | Reload | HTTP/1.1 pins one policy generation per connection: the accept loop loads before spawn (`src/http/server/accept_loop.rs:117-122`) and TLS/H1 stores the snapshot in the per-connection context (`src/tls/server.rs:611-616`); only TLS/H2 loads per request (`:841`). The phase plan (`phase_01:181-184`) and closeout (`:17`) claim per request. | 04 |
| R5 | Medium | Reload | `WafCore::rebuild` carries `auth_manager` but drops `challenge_manager` and `error_page_manager`, both explicitly required by the phase plan's carry list (`phase_01:77-80`). Consequence: challenge attempts/honeypot tracking reset, and the admin's startup theme handle (`src/server/listener_tasks.rs:175-176`) is orphaned, so `PUT /theme` (`src/admin/handlers/theme.rs:312`) silently stops applying after any reload. | 04 |
| R6 | Medium | Reload | `ReloadOutcome` always reports success: `reload_all()` results are discarded and `waf_rebuilt: true` is hardcoded (`src/server/mod.rs:840,876`); `hot_reload_unsupported` is never set (`:883`); detector rebuild failure is only logged (`src/waf/mod.rs:642-647`). | 01 |
| R7 | Medium | Reload | The supervisor IPC branch hand-rolls a private projection (`src/worker/unified_server/lifecycle.rs:374-396`): no worker-count scaling, default attack-detector body cap. It is latent because no in-tree sender exists, but it contradicts the "single reload implementation" claim and is a trap for the first caller. `UnifiedServer::reload_config` (`src/server/mod.rs:818`) is dead. | 02 |
| R8 | Medium | ASN | ASN enforcement cannot become active in production: `waf_policy_parts_from` hardcodes `geoip: None` (`src/waf/mod.rs:396`), and the only provider construction is a test seam (`:2019-2027`). A configured `[geoip]` database therefore still reports `waf.asn = "no_geoip"` — a false diagnosis, not a silent allow. | 05 |
| R9 | Low | Reload/Worker | `[tcp]`/`[udp]` flood and connection-cap edits are sticky and unnamed in `restart_required`; legacy `Message::{Minify,GetCompressed}Request` payloads silently use `location_identity: 0` (`crates/synvoid-ipc/src/ipc.rs:2396-2423`); `Superseded` compares only the version string (`src/waf/rule_feed.rs:703-710`); `is_newer_version` stalls on non-numeric segments (`crates/synvoid-utils/src/ip_utils.rs:139-171`); `discard_pending` bypasses `refresh_guard`; the legacy minifier sweep collects an unbounded `Vec` and the 256 MiB budget is a constant (`minifier.rs:193-221,245`). | 06 |
| R10 | Low | Records | `docs/testing/verification-contract.md` says "22 Cargo invocations" at `:53` and "10" at `:138`; the "what it proves" table has no rows for the six campaign steps; the finding index still labels F15 `Unverified` (`plans/waf_static_lifecycle_corrective_roadmap.md:67`); Phase 03 has no Evidence block. | 07 |
| R11 | Low | Static | Pre-existing, surfaced while auditing the campaign's static claims: `Range: bytes=-N` never returns 206 (`crates/synvoid-static-files/src/lib.rs:812-828`), directory listings bypass `finish` and carry no validator (`:935-942`), a zero-byte `.gz` sidecar is served as valid gzip, and `If-None-Match` uses substring matching (`:769`). | 07 |

R11 is not a regression of the closed campaign and is scheduled here only
because it sits in the same response path; R1–R10 are the campaign's own
unfinished or untrue claims.

## Decisions (D-R3 and D-R4 signed off 2026-11-30)

The closed campaign's D1–D6 remain binding where they are implemented. Six
new decisions were needed. **D-R3 and D-R4 were signed off 2026-11-30 as
option A** (supervisor fan-out; per-request H1 refresh) and are binding for
Phases 03 and 04. The remaining four are the plans' defaults and are
implemented as written unless overridden; none of them changes scope.

| ID | Decision | Resolution | Phase |
|---|---|---|---|
| D-R1 | Reload failure semantics | Fail closed: an unreadable/invalid `main.toml` keeps the previous core, does not bump the generation, and returns `waf_rebuilt: false` with the parse error. A failed *site* file applies the rest and is reported as a partial reload. | 01 |
| D-R2 | Build-profile unification | One implementation in every profile. The runtime-mesh refusal is decided inside `reload_waf_policy` and returned as `hot_reload_unsupported: Some(...)`; no `cfg` decides whether a reload applies. | 02 |
| D-R3 | Fleet distribution | **Signed off 2026-11-30 — option A.** Supervisor-mediated fan-out: `--rehash` broadcasts `MasterConfigReload` to every registered worker and reports the number notified; each worker applies through the shared function. `POST /config/reload` stays worker-local and says so. | 03 |
| D-R4 | HTTP/1.1 snapshot scope | **Signed off 2026-11-30 — option A.** Per request, via a refresh closure on the H1 service; `None` in tests keeps the existing stub path. | 04 |
| D-R5 | ASN provider | Build the provider from `[geoip]` in the shared projection; keep `no_geoip` only when no database is configured or it fails to load, and log the path. | 05 |
| D-R6 | Legacy IPC identity | Fail closed: legacy `Minify`/`GetCompressed` payloads resolve only when the site has exactly one location; a multi-location site returns a typed error and a counter. Do not silently use location 0. | 06 |

## Phase table

| Phase | Plan | Closes | Depends on | Status |
|---|---|---|---|---|
| 01 | `waf_reload_truthfulness_phase_01_reload_application.md` | R2, R6 | — | Implemented 2026-11-30 |
| 02 | `waf_reload_truthfulness_phase_02_single_reload_implementation.md` | R1, R7 | 01 | Implemented 2026-11-30 |
| 03 | `waf_reload_truthfulness_phase_03_reload_distribution.md` | R3 | 02 | Implemented 2026-11-30 |
| 04 | `waf_reload_truthfulness_phase_04_snapshot_scope_and_state_carry.md` | R4, R5 | 01 | Implemented 2026-11-30 |
| 05 | `waf_reload_truthfulness_phase_05_asn_provider.md` | R8 | 01 | Implemented 2026-11-30 |
| 06 | `waf_reload_truthfulness_phase_06_worker_and_feed_bounds.md` | R9 | 01 | Implemented 2026-11-30 |
| 07 | `waf_reload_truthfulness_phase_07_records_and_static_ranges.md` | R10, R11 | 02, 04 | Implemented 2026-11-30 |

Phases 01 and 02 are sequential because 02 replaces the three call sites with
the function 01 corrects. Phase 03 follows 02 because the worker side of the
broadcast is the shared function; the supervisor side can start in parallel.
Phases 04–06 are independent of 02/03; 06 extends the outcome 01 introduces,
and 04 and 05 both touch `src/waf/mod.rs`, so those two must not run
concurrently. Phase 07 is terminal and depends on the wording produced by 02
and 04.

## Exit criteria

- Editing `main.toml` on disk and calling `POST /config/reload` changes the
  decision the WAF makes, in a default-feature build, and the response names
  the generation actually applied.
- An unreadable `main.toml` leaves the previous core serving, does not advance
  the policy generation, and returns a non-`Applied` status with the reason.
  A failed detector rebuild is reported in the outcome rather than only
  logged, and the reload that produced it says so.
- With runtime mesh enabled, the reload is a typed refusal in every build
  profile, not a success message.
- `synvoid --rehash` reaches every registered worker, each worker reports the
  new generation on `/health`, and the command reports how many were notified.
- An HTTP/1.1 request sent on a connection established before a reload sees the
  new policy, or the connection-scoped choice is documented and pinned.
- A reload preserves in-flight challenge state and keeps the admin theme handle
  live.
- A configured GeoIP database makes `waf.asn = "active"`; no database keeps
  `no_geoip` with the counter and names the missing path at startup.
- A legacy IPC minify request on a multi-location site fails closed; a
  same-version, different-pattern feed republish cannot bind the stale
  generation; `Range: bytes=-N` returns 206 with the correct `Content-Range`.
- `cargo xtask verify` covers each new behaviour with a named step or an
  existing-suite test, and the guards fail when the fix is reverted.

## Audit follow-up (2026-12-01)

A post-implementation audit (three read-only reviewers plus the lead) checked
the seven phases against the code rather than the tests. It confirmed the core
claims and found gaps the gate does not cover. The corrective was implemented
in the same worktree before this record was closed:

| Finding | Where | Resolution |
|---|---|---|
| High: the supervisor gRPC `ReloadConfig` called `reload_all()` (site files only) and returned a hardcoded success | `src/supervisor/api.rs` | one shared helper (`src/supervisor/reload.rs`) used by the IPC command and gRPC; the response is delivery-truthful and `success` is derived; the guard now covers this file |
| Medium: a deleted site file was reported but kept serving, and a renamed site left its old id serving the old config | `crates/synvoid-config/src/lib.rs` | `reload_from_disk` now drops removed sites and re-keyed stale ids; tests for both |
| Medium: startup hardcodes the challenge machinery off while the reload rebuilt it from policy, so the first reload silently enabled challenges | `src/waf/assembly.rs`, `src/waf/mod.rs` | startup assembly is the single source; `rebuild` carries live state only (`carry_state_from`); a challenge edit is named in `restart_required` |
| Medium: a configured-but-unloadable GeoIP database reported `asn = active` | `src/waf/mod.rs`, `src/waf/asn_tracker.rs` | `active` requires a list-only provider or a database that loaded; unloadable reports `no_geoip`, fires the counter and warns with the path |
| Medium: `update_supervisor_config` mutated memory before validating | `src/admin/handlers/config.rs` | memory is updated only after a successful write |
| Medium (UI): settings saves discarded the server message; `/health` `waf.*` was never shown; a stale comment described the old R1 status | `admin-ui/src/pages/{settings,system_status}.rs`, `services/api.rs` | saves show the server message; a WAF policy card shows generation/ASN/provider source; the comment matches the statuses |
| Medium (records): the two Phase 03 tests promised in the plan did not exist | `src/worker/unified_server/lifecycle.rs`, `src/admin/handlers/config.rs` | `worker_applies_broadcast_reload`, `worker_uses_its_own_config_directory_when_the_message_path_differs`, `local_admin_reload_message_names_the_worker_and_direction` added |
| Low: `/health` loaded the handle twice; the config docs described fixed minifier bounds and the old dedupe key; architecture docs described `reload_all` as the hot-reload path | `src/admin/mod.rs`, `docs/`, `architecture/` | single snapshot; docs corrected |

Deliberately left as documented residuals: the remaining unreachable
`AdminState.process_manager` blocks (cert/serverless/mesh handlers, all silent
no-ops because the field is never set), the legacy-location metric counting per
resolver call, multi-range requests serving only the first slice, the tagged
`CommandResponse` mixed-version limit, and `restart_required_diff`'s
`Option<toml::Value>` comparison (a future `#[serde(skip_serializing)]` field in
one of the diffed tables would be invisible; none exists today).

## Out of scope

- Reworking `NeutralServiceContext`'s generic over the WAF; Phase 04 uses a
  per-service refresh closure instead.
- Moving the admin service into the supervisor process or changing the process
  topology; Phase 03 uses the existing `ProcessManager` and IPC messages.
- Mesh-side policy propagation; runtime mesh reload stays refused.
- The static path's metadata TOCTOU and the worker resolver's
  canonicalise-then-open race, both already documented as residual.
- Any new dependency. `tokio-util` remains forbidden; the reload work needs
  none.
- Re-auditing Phases 02–08 of the closed campaign; their findings were
  confirmed or corrected in the 2026-11-30 review, and only the defects that
  touch the reload/static response path are carried here.

## Order and file ownership

Phase 01 (`src/server/mod.rs`, `crates/synvoid-config/src/lib.rs`,
`src/waf/mod.rs` tests) must land first. Phase 02 then touches
`src/admin/handlers/config.rs`, `src/worker/unified_server/lifecycle.rs` and
the guard. Phase 03 touches `src/supervisor/commands.rs`,
`crates/synvoid-ipc/src/manager.rs`, `src/admin/handlers/config.rs` and the
docs. Phase 04
touches `src/http/server/accept_loop.rs`, `src/tls/server.rs`,
`src/http/eggserve_h1.rs`, `src/admin/handlers/theme.rs` and
`crates/synvoid-challenge`. Phase 05 touches `src/waf/mod.rs`,
`src/waf/asn_tracker.rs` and `config/main.toml.example`. Phase 06 touches
`src/waf/rule_feed.rs`, `crates/synvoid-utils/src/ip_utils.rs`,
`crates/synvoid-ipc/src/ipc.rs`, `src/worker/response_builder.rs` and
`crates/synvoid-static-files/src/minifier.rs`. Phase 07 is docs plus
`crates/synvoid-static-files/src/lib.rs`.
