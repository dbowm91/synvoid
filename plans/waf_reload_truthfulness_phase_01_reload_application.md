# Reload Phase 01: Reload Applies the Configuration It Names

Status: **IMPLEMENTED (2026-11-30)**.
Audit: findings **R2** (High) and **R6** (Medium) of
`plans/waf_reload_truthfulness_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_reload_truthfulness_corrective_roadmap.md`.
Predecessor: `plans/waf_static_lifecycle_phase_01_waf_policy_reload.md`
(reopened; this phase supplies the disk read that plan assumed `reload_all`
already performed).
Depends on: nothing. Decision **D-R1** (fail closed on an unreadable `main`)
is implemented as the plan's default.

**Evidence (implemented 2026-11-30).** `ConfigManager::reload_from_disk()`
(`crates/synvoid-config/src/lib.rs`) parses and validates `main.toml` into a
temporary value, assigns it only on success, then re-reads the sites through
`discover_sites()`. **Amended 2026-12-01** — discovery only inserts, so the
first implementation reported a deleted site but kept serving it and left a
renamed site's old id serving the old config; the reload now drops a site whose
file disappeared (reported as a failure) and drops the stale id when a file
re-keys to a new domain, so a reload matches a restart.
`ReloadReport`/`ReloadError` carry the per-site and per-file outcomes. `ConfigManager` derives `Clone` so the reload can snapshot
the configuration for the startup-only diff. `reload_waf_policy`
(`src/server/mod.rs`) snapshots, calls `reload_from_disk`, returns
`waf_rebuilt: false` with the path and parse error and **without** storing a
core when the main file is unreadable, computes `restart_required_diff` from
the before/after pair, reloads the MIME table (moved out of the deleted mesh
branch), and rebuilds only after the config write lock is released.
`ReloadOutcome` gained `failed`, `main_reloaded`, `mimes_reloaded`,
`mimes_error` and `detector_error`; `WafCore::rebuild` returns
`RebuiltCore { core, detector_error }` so a detector rebuild failure reaches
the caller, and an empty/whitespace feed pattern is rejected rather than
installed as a match-everything detector. Evidence: `cargo test -p synvoid
--lib --profile ci waf::reload_tests` — 10 passed
(`reload_reads_main_from_disk`,
`reload_keeps_the_previous_core_when_main_is_unreadable`,
`reload_reports_a_listener_change_after_main_reload`,
`reload_reports_site_failures_without_hiding_them`,
`reload_detector_failure_is_reported`, plus the five pre-existing tests; the
suite is 19 after Phases 04–05 add their carry/ASN cases);
`cargo test -p synvoid-config --lib reload_from_disk` — 4 passed
(`reload_from_disk_reads_main_and_discovers_sites`,
`reload_from_disk_leaves_main_intact_on_parse_error`,
`reload_from_disk_discovers_new_site_files`,
`reload_from_disk_reports_a_removed_site_file`). Section A of Phase 06
(`restart_required_diff` naming `[tcp]`, `[udp]`, connection limits and
`[defaults.theme]`) landed with this function and is covered by Phase 06's
record.

## The findings

**R2 — the reload input is not the file the operator edited.**
`reload_waf_policy` (`src/server/mod.rs:832-884`) locks the manager and calls
`cfg.reload_all()`. `ConfigManager::reload_all`
(`crates/synvoid-config/src/lib.rs:245-255`) iterates `self.sites` and calls
`reload_site` for each; it never touches `main.toml` or `self.main`.
`waf_policy_parts_from(&cfg.main, …)` then projects the **old** `main`, so the
new core is a rebuild of the policy that was already serving. The admin
response nevertheless says `"Configuration reloaded; WAF policy generation N
applied."` (`src/admin/handlers/config.rs:258-261`) and `/health` shows a new
generation.

Two corollaries matter for the exit criteria:

- the listener diff (`before`/`after` around `cfg.reload_all()` at
  `src/server/mod.rs:839-842`) compares `cfg.main`, which cannot change, so
  `restart_required` is always empty for a listener edit;
- the same is true for every `[defaults.*]` WAF key (rate limits, blocked
  endpoints, bot settings, ASN config), so the documented "edit the file, then
  `POST /config/reload`" workflow
  (`docs/CONFIGURATION.md:160`, `docs/PROCESS_MANAGEMENT.md:299`) cannot apply
  them. `PUT /config/main` happens to work because it calls `load_main` into
  the same manager first; that is not the documented flow.

The reload tests pass because they construct the edited `MainConfig` in memory
and call `reload_waf_policy` directly; none of them exercises a file edit.

**R6 — the outcome cannot express failure.** `cfg.reload_all()` returns
`Vec<(String, Result<(), String>)>` and the value is dropped
(`src/server/mod.rs:840`). `ReloadOutcome.waf_rebuilt` is the literal `true`
(`:876`), and `hot_reload_unsupported` is the literal `None` (`:883`). A
detector rebuild failure is logged and swallowed (`src/waf/mod.rs:642-647`).
The admin route therefore has no failure path: a broken site file or a failed
detector rebuild produces the same "applied" response as a successful reload.

## Design

### A. One disk read, parsed before any mutation

Add to `ConfigManager`:

```rust
/// Re-read main.toml and every site file from disk.
/// main.toml is parsed into a temporary value first: a parse/validate
/// failure leaves `self.main` and every site unchanged.
pub fn reload_from_disk(&mut self) -> Result<ReloadReport, ReloadError>;
```

`ReloadReport { sites: Vec<(String, Result<(), String>)>, discovered: usize }`.
`ReloadError` carries the `main.toml` path and the parse/validation message.
Use `MainConfig::from_file` (the same call `load_main` makes at
`crates/synvoid-config/src/lib.rs:138-144`), run `MainConfig::validate` (the
call `PUT /config/main` already makes at
`src/admin/handlers/config.rs:106-111`), and assign only when both succeed;
then `discover_sites()` to pick up added/removed files, then `reload_site` for
every known domain. `discover_sites` already returns per-file results; fold
them into the same report so "new site file is broken" is not silently a
zero-site reload.

Do not change `load_main`'s semantics; `PUT /config/main` depends on them.

### B. `reload_waf_policy` uses the report

Rewrite the body of `src/server/mod.rs:832-884`:

1. take `before = normalize_http_listeners(&cfg.main, &cfg.sites)` **before**
   the reload;
2. `let report = cfg.reload_from_disk()`; on `Err` return
   `ReloadOutcome { waf_rebuilt: false, policy_generation: waf.generation(),
   failed: vec![(main path, message)], restart_required: vec![] }` **without**
   storing a core;
3. on success, take `after`, compute `listener_changed`, build policy from the
   new `cfg.main` with the existing worker-count scaling and
   `startup_attack_detection_config()`;
4. `let previous = waf.load(); let core = WafCore::rebuild(policy, &previous);`
   and `let generation = waf.store(core);`
5. reload MIMEs, because the step the mesh block used to perform is otherwise
   lost when Phase 02 collapses the branches: if `[mimes] enabled`, call
   `crate::mime::reload_mimes_from_file` and record `mimes_reloaded`/`mimes_error`
   (the existing code at `src/admin/handlers/config.rs:270-290` is the shape).
   This is a process-global static, so it must run in the shared function, not
   in one caller;
6. return `waf_rebuilt: true`, `policy_generation: generation`,
   `restart_required` (listeners first, plus anything Phase 06 adds),
   `failed: report.failed_sites()`, and the MIME fields.

`ReloadOutcome` gains `failed: Vec<(String, String)>`, `main_reloaded: bool`,
`mimes_reloaded: bool` and `mimes_error: Option<String>`. Every constructor and
test that builds it is updated (the function, the IPC branch removed by Phase
02, and the tests). Keep the type in `src/waf/mod.rs` next to `ApplyError`.

### C. The admin route reports the outcome it got

In the non-mesh branch (which Phase 02 makes unconditional), map the outcome:

- `failed` empty and `waf_rebuilt` → `AdminMutationStatus::Applied`, message
  naming the generation and any `restart_required`;
- `failed` non-empty → `status: Applied` **only** if the core was rebuilt, with
  the failed site list appended to the message; the operator must be able to
  see a partial reload without reading logs;
- main unreadable → `AdminMutationStatus::Failed` with the parse message; do
  not return a generation. Do not claim the previous generation "applied".
  Keep the endpoint's JSON shape; the authoritative field is `status`, and the
  test asserts on it rather than on an HTTP code.

Phase 02 owns the single code path; this phase lands the outcome mapping on it.

### D. Startup uses the same projection

Startup already uses `waf_policy_parts_from` + `startup_attack_detection_config`
(`src/server/resources.rs:322-336`); no change. The point of the phase is that
the reload now feeds that function from the same file startup reads.

## Tests

In `src/waf/mod.rs` (`reload_tests`) and `crates/synvoid-config`:

- `reload_reads_main_from_disk`: build a temp config dir with a valid
  `main.toml`, construct the `ConfigManager`, rewrite the file to add a
  blocked endpoint, call `reload_waf_policy`, assert the decision is now
  `Drop` and the generation advanced. Removing the disk read (restoring
  `reload_all()` only) must fail this test.
- `reload_keeps_the_previous_core_when_main_is_unreadable`: write invalid TOML,
  reload, assert `waf_rebuilt == false`, `policy_generation` unchanged, the
  previously blocked endpoint still blocked, and `failed` names the path.
- `reload_reports_a_listener_change_after_main_reload`: add an
  `[[http.listeners]]` entry to the file, reload, assert
  `restart_required` is non-empty. This is the test that proves the listener
  diff is no longer dead.
- `reload_reports_site_failures_without_hiding_them`: break one site file,
  assert the core still rebuilds and the report names the site.
- `reload_detector_failure_is_reported`: with an invalid rule feed installed,
  assert the outcome carries the detector error rather than only a log line.
- Config-crate tests: `reload_from_disk_leaves_main_intact_on_parse_error`,
  `reload_from_disk_discovers_new_site_files`.

Mutation check: each test above must fail when its corresponding construct is
removed (disk read, failure return, listener diff, report propagation). Record
the failing message in the phase evidence when implemented.

## Exit criteria

- A `main.toml` edit applied through `POST /config/reload` changes the
  decision, with the generation in the response.
- An invalid `main.toml` leaves the old core serving, does not bump the
  generation, and returns a non-`Applied` status naming the file.
- A listener edit is named in `restart_required`.
- A failed site file is visible to the caller.
- No `ReloadOutcome` is constructed with a hardcoded success field.

## Out of scope

- Which build profiles reach this function (Phase 02) and how it is
  distributed across workers (Phase 03).
- Carrying challenge/error-page state across the swap (Phase 04).
- Flood/connection-cap keys in `restart_required` (Phase 06).
- Changing `ConfigManager::load_main` or the `PUT /config/main` contract.

## Risks

- `discover_sites` may now load a site file that `reload_site` then reloads
  again; the report must not double-count. Load once and reuse the result.
- The admin `AdminMutationStatus` mapping is consumed by the admin UI; changing
  a success body to `Failed` is a contract change, so the phase adds a UI type
  note only if the UI distinguishes it today (it does not, per
  `admin-ui/src/types/mod.rs`).
- A reload now does more I/O (main + site files) under the config write lock;
  keep the lock scoped to the parse/assign and build the policy after dropping
  it if borrow rules allow, or document the added latency as bounded by config
  size.
