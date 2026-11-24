# Lifecycle Phase 08: Guards, Documentation, and Closeout

Status: **PLANNED** (2026-11-24). No code changes.
Audit: campaign closeout for findings F1–F15 of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: Phases 01–07.
Depends on: all preceding phases implemented.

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
