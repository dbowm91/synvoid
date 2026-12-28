# Code Quality and Comment House Style Roadmap

Status: **COMPLETE** (opened 2026-12-24, completed 2026-12-25).
Registered in: `plans/roadmap.md`.
Baseline: `work/http3-admin-qualification` at `14cee58f`.

## Purpose

Cut comment bloat and planning artifacts across all first-party Rust so comments
help agents and humans without carrying stale history. Codify the house style
as a binding doc, an agent skill, and a mechanical guard. Fix pre-existing
clippy failures and a bounded set of high-confidence code-quality issues from
the four-slice review, with zero behavior or performance regressions.

Comment house style: [`architecture/code_style.md`](../architecture/code_style.md).
Agent skill: [`code_style`](../.opencode/skills/code_style/SKILL.md).
Guard: [`comment_house_style.rs`](../tools/synvoid-repo-guards/tests/comment_house_style.rs).

## Baseline (2026-12-24)

- 1,407 `.rs` files / 645,503 lines; 16,829 inline `//` lines; 26,328 doc
  comment lines; 54 block-comment lines.
- 1,649 `Phase N` comment lines across 427 files; 16 `plans/` references; 49
  `audit finding` references; 776 decorative separator lines; 187 inline
  comment runs >= 6 lines; 445 doc runs >= 10 lines.
- `cargo fmt --all -- --check`: clean.
- `cargo clippy --workspace --all-targets --profile ci -- -D warnings`: failed
  on 5 lints in `crates/synvoid-honeypot` and 1 `private_interfaces` lint in
  `src/supervisor/product_telemetry_bridge.rs`.

## Phase 01 — House style, guard, skill, docs

Files: `architecture/code_style.md`, `.opencode/skills/code_style/SKILL.md`,
`tools/synvoid-repo-guards/tests/comment_house_style.rs`, `AGENTS.md`,
`architecture/overview.md`, `architecture/developer_tooling.md`.

Actions:

1. Define the house style: why-only comments, run-length caps (inline 6, doc
   10), no planning artifacts or history, no commented-out code/placeholders/
   banners, short doc links, preserve safety/security/perf invariants and
   doctest fences, standard Rust style, no new broad allows.
2. Add a Rust-aware comment extractor guard with negative fixtures; enforce
   banned planning markers, run lengths, decorative banners, and comment
   budgets; exclude `third-party/` and non-source artifacts.
3. Add the `code_style` skill and link it from `AGENTS.md`.

Acceptance: guard and its negative fixtures pass; docs markdown links resolve;
`cargo fmt --check` clean.

## Phase 02 — Whole-codebase comment sweep

Every first-party `.rs` file under `src/`, `crates/`, `tests/`, `benches/`,
`examples/`, `tools/`, `fuzz/`, `admin-ui/src/`, `pqc/`, plus root `build.rs` is
reviewed in disjoint subagent slices. Subagents rewrite comments with judgment;
no bulk regex/sed deletion.

Rules: delete planning/history/stale/line-by-line narration; collapse a
section's explanation to one place; keep concise why/invariant/safety notes;
preserve doctest fences and public-API contract docs; do not edit code behavior
in this phase.

Targets: zero planning artifacts, placeholders, and decorative banners; all
inline runs <= 6 and doc runs <= 10; ratchet budgets to post-sweep totals; at
least 40% fewer inline comment lines and 25% fewer doc comment lines than the
baseline.

Acceptance: guard passes with tightened budgets; diff spot-checks show semantic
comments preserved; fmt + clippy remain clean.

## Phase 03 — Code-quality fixes

### 03A Lint baseline

- Fix the five `synvoid-honeypot` clippy lints (derive `Default`, merge identical
  branches, `or_default`, remove redundant local).
- Make `PRODUCT_INVENTORY` private instead of exposing a private-enum type.
- Re-run workspace clippy to zero warnings.

### 03B Dead code, duplication, and safety hygiene

Bounded low/medium-risk items verified by the four-slice review:

| Area | Change |
|---|---|
| DNS | Delete orphaned `sharded_cache.rs`/`zone_manager.rs`; delete dead `dns_unix_timestamp_secs`, `socket_addr_v4`, builder `capacity`, `estimate_record_size`; gate/remove test-only encoder surface and unread fields; remove dead `rrl_window` and dedupe RRL consume; remove stale `_now`; extract Prometheus push helper; dedupe repeated test helpers into `tests/support/response.rs`. |
| Mesh | Delete dead `transport_rate_limit.rs` + decl; delete zero-caller handlers/accessors and reserved consts/types; share `sanitize_*_name` body; share vote deserialization; replace file-scoped clippy allows with narrow fixes. |
| Other crates | Delete dead `REDIRECT_PARAM_AC`; dead `is_public_ip`; dead plugin-runtime host-fn stubs; dead serverless sync loader/registrar with shared loader helper; dead admin `cleanup_if_needed`; websocket dead fields/allow; dedupe http3 `BoxError` alias; block-store sibling-path helper. |
| Root `src/` | Delete dead `admin/prometheus_exporter.rs` and `worker/connection.rs`; `#[cfg(test)]` mesh admin helpers; delete phantom config; make eggserve trailer lock poison-tolerant; fix non-TLS admin persist labels; dedupe `format_bind_address`; remove stale blanket `allow(dead_code)` where compilation proves live. |

No per-request allocation, locking, or indirection is added. Any item that
cannot be verified by compile + focused tests is reverted rather than kept.

### 03C Considered and deferred

Hotspots not changed to protect behavior/performance: large-function splits in
`synvoid-ipc::Message::validate`, DNS query dispatch, mesh startup phases, TLS
`serve`, CPU dispatch, and WAF request path; typed-error API migrations across
config/geoip/honeypot/mesh; deleting reserved `hierarchical_routing`; large
file/module splits (`wasm_runtime`, `block-store`, mesh transport). Also
deferred: extracting a shared missing-SOA packet builder (kept in place to avoid
changing wire bytes); deleting the orphaned, uncompiled duplicate
`crates/synvoid-dns/src/rate_limiter.rs` (not declared by `src/mod.rs`; the live
implementation is `crates/synvoid-dns/src/server/rate_limit.rs`, and the file is
referenced by `architecture/standalone_crate_dependency_baseline.json`); and
removing remaining `#![allow(dead_code)]` markers where compilation does not
prove the covered surface live. Recorded here so the review is complete and the
deferral is explicit.

## Phase 04 — Verification and closeout

- `cargo fmt --all -- --check`
- `cargo test -p synvoid-repo-guards --profile ci`
- `cargo clippy --workspace --all-targets --profile ci -- -D warnings`
- Targeted tests for every changed area (honeypot, dns, mesh, platform/listener,
  admin contract, etc.) and doctests if doc fences changed.
- `cargo xtask verify` (or documented subsets if a step is environment-blocked).
- Record final comment metrics, guard counts, and test evidence here.

## Evidence

Completed 2026-12-25.

### Comment house style

- Guard-equivalent final scan: 1,345 first-party `.rs` files, 10,037 inline
  `//` lines, 19,121 doc comment lines (29,158 total).
- Baseline: 16,829 inline, 26,328 doc comment lines (43,157 total). Reduction:
  -40.4% inline, -27.4% doc, -32.4% total; both targets (>=40% inline, >=25% doc)
  and zero planning-artifact/run/banner violations were met.
- Guard budgets ratcheted to the measured totals:
  `INLINE_LINE_BUDGET = 10_037`, `DOC_LINE_BUDGET = 19_121` in
  `tools/synvoid-repo-guards/tests/comment_house_style.rs`.
- `cargo test -p synvoid-repo-guards --test comment_house_style --profile ci`:
  6/6 passed. Full repo-guards suite
  (`cargo test -p synvoid-repo-guards --profile ci --no-fail-fast`): 46 test
  files passed.

### Code quality

- 03A: fixed the five `synvoid-honeypot` clippy lints and made
  `PRODUCT_INVENTORY` private; workspace clippy is clean under
  `cargo clippy --workspace --all-targets --profile ci -- -D warnings`.
- 03B: deleted dead DNS files (`sharded_cache.rs`, `zone_manager.rs`), removed
  live `rrl_window` usage and deduped RRL consumption in
  `crates/synvoid-dns/src/server/rate_limit.rs`, extracted the DNS Prometheus
  push helper, deduped DNS test helpers into `tests/support/response.rs`, and
  deleted dead DNS symbols. Deleted mesh dead file/types
  (`transport_rate_limit.rs` plus dead handlers/accessors) and shared
  `sanitize_*_name` plus vote deserialization. Removed dead `REDIRECT_PARAM_AC`,
  `is_public_ip`, plugin host-fn stubs, serverless sync loader/registrar with a
  shared loader helper, admin `cleanup_if_needed`, stale websocket fields, and
  duplicated http3 `BoxError`; added the block-store `sibling_persist_path`
  helper. Deleted root `admin/prometheus_exporter.rs` and
  `worker/connection.rs`, gated mesh admin helpers under `#[cfg(test)]`,
  removed phantom config, made eggserve trailer locking poison-tolerant, fixed
  non-TLS admin persist labels, centralized `format_bind_address`, and
  narrowed file-scoped clippy allows.
- 03C deferrals and remaining scope are recorded above; no per-request
  allocation, locking, or indirection was added.

### Verification

- `cargo fmt --all -- --check`: clean.
- `cargo xtask verify`: 56/56 steps passed, 0 failed, 0 skipped.
- `cargo xtask verify-full`: fmt, workspace clippy, all five feature-profile
  checks, and minimal-tests passed. `nextest-all` ran the workspace suite with
  9,251 passed, 2 failed, 12 skipped; both failures were pre-existing stale
  tests and were fixed:
  - `tests/dns_zone_startup_activation.rs` now expects `REFUSED` on a firewall
    block, matching the shared admission gate (and `docs/FEATURE_STATUS.md` +
    `AGENTS.md` were corrected from the stale silence claim).
  - `tests/eggserve_h1_differential.rs` now tests permit release between
    sequential requests, matching the non-blocking admission contract.
- Also fixed before that run: `tests/integration_test.rs` `test_body_size_limit`
  was aligned with the `AttackDetector` cap contract under both default and
  `--no-default-features` profiles.
- After the fixes:
  `cargo test --profile ci --test dns_zone_startup_activation the_public_profile_answers_loopback_with_refused -- --exact`
  passed; `cargo test --profile ci --test eggserve_h1_differential config_admission_releases_permit_between_requests -- --exact`
  passed; `cargo test --profile ci --test integration_test waf_attack_detection_tests::test_body_size_limit -- --exact`
  passed for default and `--no-default-features`. A final full `verify-full`
  replay (including doctests) was started but canceled by the session host
  before completion and is not claimed as passed.
