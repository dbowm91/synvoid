# Lifecycle Phase 08: Guards, Documentation, and Closeout

Status: **IMPLEMENTED (2026-11-26)**.
Audit: campaign closeout for findings F1–F15 of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: Phases 01–07.
Depends on: all preceding phases implemented.

**Evidence (implemented 2026-11-26).** The routine contract now covers this
campaign: twelve steps were added to `verify_steps()` in
`tools/xtask/src/verify.rs` — six run steps (`waf-policy-reload`,
`static-representation`, `minifier-cache-identity`, `worker-path-containment`,
`waf-rule-feed`, `honeypot-shutdown`) and six `--list` floor guards at 5 / 29 /
24 / 15 / 29 / 235. The floors are the counts measured before the steps were
written, not projections, and use `-ge` so adding tests does not break the gate.
They are registered in `docs/testing/verification-contract.md`, where the
pre-existing "10 Cargo invocations" count was corrected to 22.

Five repository guards were added under `tools/synvoid-repo-guards/tests/`
(`asn_enforcement_guard.rs` was already contributed by Phase 06, so it is not
duplicated): `waf_policy_reload_guard.rs`, `static_representation_guard.rs`,
`minifier_cache_key_guard.rs`, `honeypot_handler_ownership_guard.rs`,
`rule_feed_apply_guard.rs`. Every one is mutation-tested in the sense the plan
requires — the product construct was removed or altered, the guard was observed
to fail with a specific message, and the construct was restored and the guard
re-run green. Three of the plan's guard descriptions did not match the
implemented shape and were adjusted to the real invariant rather than to the
plan's text:

- `honeypot_handler_ownership_guard` cannot assert "no bare `tokio::spawn`" —
  the tracked handler legitimately spawns. It asserts instead that the spawn in
  `admit_and_spawn` is preceded by the `ActiveConnectionGuard::new`
  construction, which is the property D6 depends on.
- `rule_feed_apply_guard` cannot reference `apply_rules`: Phase 05 deleted it, so
  `apply_pending` is the only pending→applied transition. The guard also had to
  distinguish `load_from_disk`, which legitimately writes feed status when
  restoring persisted state — an earlier version of the guard matched
  `applied_at.saturating_add(1)` as a substring and failed to detect the
  mutation it existed to catch.
- `static_representation_guard` exempts the range branch, which returns a `206`
  outside the representation funnel by design.

`docs/API_REFERENCE.md`, `docs/CONFIGURATION.md`, `docs/ARCHITECTURE.md`,
`docs/PROCESS_MANAGEMENT.md`, `docs/HONEYPOT.md`, `docs/RELEASE.md` and
`config/main.toml.example` now describe implemented behaviour, and each was
written against the source rather than the plans. Three of the plans' design
statements were wrong or stale and are documented as they actually are:
compression degradation is reported by `/stats/cache` as
`minifier_compression`, not by `/health` (the admin process has no handle to the
CPU worker's queue); the reload HTTP body is an `AdminMutationResult<String>`,
not a serialized `ReloadOutcome` (the typed outcome is internal); and
`cache_max_bytes` (256 MiB), the CPU-lane read limit (100 MiB) and the
compression queue bound (1024) are fixed, not TOML keys. The ASN defaults table
was added to the example, which previously had no `[defaults.asn_scraping]` at
all, and `cargo test -p synvoid-config --test tracked_config_compatibility`
proves the deserializer accepts it.

Deliberately left alone: `config/main.toml.example` still contains a
`[defaults.flood]` table that nothing reads. `docs/CONFIGURATION.md` now states
this plainly and points at the real keys (`[tcp]`). Rewriting that table is a
config-layout decision outside this campaign, so it is recorded as an open
defect in the closeout rather than changed here.

The closeout is `architecture/waf_static_lifecycle_corrective_closeout.md`:
finding → phase → executable proof for F1–F15, the verification counts, what was
proven by execution versus by reading, the defects found and fixed outside the
phase list, and what remains untrue or unproven (the mixed-version upgrade
ordering for multi-location sites, the compression dedupe key's
`source_version` blind spot, and the IPC trust boundary). The campaign status in
this roadmap and in `plans/roadmap.md` is `COMPLETE` with that path.

Three items that this phase originally recorded as open were closed on
2026-11-30 rather than left in the closeout: **F15/D4** (the CPU lane now
resolves the location the handler matched, fails closed on a stale index, and
is covered by six regressions plus a mutation-tested guard), the **cancelled
stop** cleanup (moved into a `Drop` guard, with a test that fails when the guard
body is removed), and the **inert `[defaults.flood]` table** (its thresholds now
live in the top-level `[tcp]` table that `MainConfig.tcp` actually feeds). The
closeout, both roadmaps and the Phase 03/07 evidence paragraphs were updated to
match, so no document still describes F15 as deferred.

Validation at closeout: `cargo xtask verify` — **56 steps, 56 passed, 0 failed,
0 skipped** (`Duration: 1282.4s`), including the new steps and guards. Two
gate failures were fixed on the way, neither caused by this campaign and both
recorded in the closeout: `thiserror` was used from `src/worker`, which is not
an entitled consumer in `architecture/root_dependency_ownership.md` (fixed by
writing the error impls by hand rather than widening the ledger), and
RUSTSEC-2026-0592 in `url` 2.5.8 (fixed with `cargo update -p url --precise
2.5.9`; a plain `cargo update -p url` reports "Locking 0 packages" and leaves
the vulnerable version in place).

## Scope

This phase adds the evidence surface the campaign's exit criteria require: the
contract steps that fail when a defect returns, the repo guards that catch the
source shapes, the operator-facing documents, and the terminal closeout. No
behaviour changes belong here; if a guard exposes a real gap, that gap is fixed
in its own phase and this phase records the fix.

## A. Contract steps

Add to `verify_steps()` in `tools/xtask/src/verify.rs`, following the existing
convention (a named step, a test target, and the `--list` count guard that
fails if the target's test list shrinks):

| Step | Target | Covers |
|---|---|---|
| `waf-policy-reload` | Phase 01 tests | reload changes a decision; state survives; mesh refusal is explicit |
| `static-representation` | Phase 02 tests | length equals served bytes for all four representations; validator/304; range restriction |
| `minifier-cache-identity` | Phase 03 tests | stale source invalidates every encoding; reload reconciliation; byte budget; cold-miss metric |
| `worker-path-containment` | Phase 04 tests | traversal, symlink escape, oversized source, invalid site id |
| `waf-rule-feed` | Phase 05 tests | apply reports the applied version; no-op check; concurrent refresh consistency |
| `honeypot-shutdown` | Phase 07 tests | in-flight drain, timed-out stop, queue bound |

Register the same steps in `docs/testing/verification-contract.md` with the
counts the `--list` guard enforces.

## B. Repository guards

Each guard lives in `tools/synvoid-repo-guards/tests/`, follows the existing
source-inspection style, and must be **mutation-tested** (delete the real
construct, watch the guard fail, restore):

- `waf_policy_reload_guard.rs` — the reload path constructs and swaps a
  `WafCore`; a `ConfigManager`-only reload fails the guard. Also assert the
  policy struct is built with an exhaustive literal (no `..Default`).
- `static_representation_guard.rs` — `Content-Length` is computed from the
  selected representation's body, not from the source read; the sidecar and
  minified returns share one representation type.
- `minifier_cache_key_guard.rs` — `CacheKey` carries a source-version field and
  every `CacheKey` literal in the worker supplies it.
- `asn_enforcement_guard.rs` — `check_request_full` calls `check_asn`. D5 was
  decided as wire, so the retirement branch is not guarded; a future retirement
  must delete this guard together with the config surface.
- `honeypot_handler_ownership_guard.rs` — `admit_and_spawn` does not contain a
  bare `tokio::spawn`; the handler path is wrapped by the tracker.
- `rule_feed_apply_guard.rs` — `apply_rules`/`apply_pending` writes
  `current_version` and `last_update` from the applied generation.

If a new source file needs an owner, update `tests/OWNERSHIP.toml`. No new
dependency is expected: `arc-swap` is already a root dependency
(`Cargo.toml:106`) and Phase 07 uses the honeypot crate's existing
`tokio::sync::Notify`. If a phase does add one, update
`architecture/root_dependency_ownership.md` and the entitlement ledger in the
same change.

## C. Documentation

- `docs/API_REFERENCE.md` — reload outcome (`restart_required`,
  `policy_generation`), rule-feed check/apply response shape, ASN health fields.
- `docs/CONFIGURATION.md` — `cache_max_bytes`, `cpu_task_max_source_bytes`,
  any compression-queue bounds, and the explicit statement that listener
  changes remain restart-required.
- `docs/ARCHITECTURE.md` (or the static-files section) — one paragraph on
  representations: one body chosen, then described; validators per
  representation; ranges only on identity.
- `docs/PROCESS_MANAGEMENT.md` — what a config reload does and does not apply,
  and what the mesh refusal means.
- `docs/HONEYPOT.md` — shutdown drains in-flight handlers within a bounded
  grace and reports abandoned handlers; the storage guarantee is "queued and
  in-flight within the grace", not "every connection forever".
- `docs/RELEASE.md` — only if the phase ships the corrected ETag: note that
  clients will revalidate cached static assets once.
- `config/main.toml.example` — every new knob, with its default, commented.

## D. Closeout

Write `architecture/waf_static_lifecycle_corrective_closeout.md` containing:

- the finding → phase → evidence mapping for F1–F15 and decisions D1–D6;
- the measured test counts per suite and the exact `cargo xtask verify` line;
- what was verified by execution versus by reading;
- the limits that remain (for example: IPC authentication is still a separate
  trust boundary; the h1 writer's framing behaviour is now covered by a test
  rather than changed);
- any defect found while implementing and fixed outside the phase list, with
  its evidence, rather than silently absorbed.

Update the campaign status line in this roadmap to `COMPLETE` and the section
in `plans/roadmap.md` to match, with the closeout path.

## Acceptance criteria

- Every High and Medium finding has at least one executable test that fails
  when its fix is reverted, plus a repo guard where the shape is
  source-visible.
- `cargo xtask verify` runs the new steps and passes; `cargo clippy
  --workspace --profile ci --all-targets -- -D warnings`, `cargo fmt --all --
  --check`, `cargo deny check` and `cargo audit` pass.
- Each document listed above reflects the implemented behaviour, not the
  planned behaviour.
- The closeout states what remains unverified in plain terms.

## Out of scope

- New feature work.
- Reorganising the plan archive.
