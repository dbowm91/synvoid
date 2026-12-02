# Security Audit Corrective Phase 01: Anomaly Mode Is Reachable

Status: **IMPLEMENTED (2026-12-02)** — `[attack_detection.anomaly_scoring]` is a `MainConfig` table, projected onto the detector policy at startup and reload, validated at load, and reported by name on `/health`. Decision signed off 2026-12-02.
Audit: finding **C1** (High) of
`plans/waf_security_audit_followup_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_audit_followup_corrective_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_04_detection_truthfulness.md`
(implemented 2026-12-01). Its Evidence is accurate about the type and its own
implementation note records the gap this phase closes; its Risks section
assumes an operator can select `enforce`, which this phase makes true.
Depends on: nothing. Decision **D-C1 = A1** (signed off 2026-12-02): a global
`[attack_detection.anomaly_scoring]` table only — not the whole detector table
and not a per-site knob.

## The finding

`docs/ATTACK_DETECTION.md:356-378`, added by `1efdf295`, documents
`[attack_detection.anomaly_scoring]` with `mode = "enforce"` and a `threshold` as
the operator surface for `AnomalyMode::Enforce`. No such table exists:

- `MainConfig` (`crates/synvoid-config/src/main_config.rs:74-150`) has no
  `attack_detection` field.
- Unknown top-level keys are ignored deliberately, and a test pins it
  (`crates/synvoid-config/src/main_config.rs:581-585`). A `main.toml` carrying
  the documented table therefore loads silently and does nothing.
- The only producer of the detector policy is
  `startup_attack_detection_config()` (`src/waf/mod.rs:426-431`), which starts
  from `AttackDetectionConfig::default()` and only clears
  `max_request_body_size`.
- Every call site passes that value or `None` (`src/server/mod.rs:983`,
  `src/server/resources.rs:329`; `src/worker/unified_server/lifecycle.rs:1272`
  passes `None`).
- The phase's own note says "the WAF projection never deserializes an
  `[attack_detection]` section"
  (`plans/waf_security_audit_phase_04_detection_truthfulness.md:79-82`) while
  its Risks section describes "an operator turning on `Enforce`" (`:233-236`).

Consequence at HEAD: `resolved_mode()` (`crates/synvoid-waf/src/attack_detection/config.rs:114`)
always returns `Telemetry`, `synvoid_waf_anomaly_mode` is always `1`, and
`synvoid_waf_anomaly_enforced_total` never increments. The threshold has one
reader (`crates/synvoid-waf/src/attack_detection/mod.rs:662`) and no writer, so
W2 is closed in the type and open in the product.

## Design

### A. A config-side DTO (D-C1 option A)

`crates/synvoid-config` must not depend on `synvoid-waf`, so the table is
modelled locally and projected at composition:

- `MainConfig` gains `#[serde(default)] pub attack_detection: MainAttackDetectionConfig`.
- `MainAttackDetectionConfig { anomaly_scoring: MainAnomalyScoringConfig }`.
- `MainAnomalyScoringConfig { enabled: Option<bool>, mode: Option<AnomalyModeName>, threshold: u32 }`
  with `threshold` defaulting to `100`, mirroring
  `AnomalyScoringConfig` (`crates/synvoid-waf/src/attack_detection/config.rs:76-101`).
- `AnomalyModeName` is a local `off | telemetry | enforce` enum with
  `#[serde(rename_all = "snake_case")]`; an unknown string is a serde error, which
  is the behaviour an operator needs.

### B. Projection

Replace `startup_attack_detection_config()` with
`startup_attack_detection_config(main: &MainConfig) -> AttackDetectionConfig`:
keep `AttackDetectionConfig::default()` as the base, keep
`max_request_body_size = None`, and map the DTO onto
`config.anomaly_scoring` (`enabled`, `mode`, `threshold`). The startup and
reload call sites already hold `main`, so no plumbing is added beyond the
argument. A reload that edits the table must produce the same value as a
restart; `restart_required_diff` does not list it because it is reloadable.

### C. Validation

`MainAnomalyScoringConfig::validate()` runs wherever the rest of the config is
validated and rejects:

- both `enabled` and `mode` set (`attack_detection.anomaly_scoring`), matching
  `AnomalyScoringConfig::validate()`'s contract — this is the in-tree caller
  that function has never had; do not call across the crate boundary, mirror
  the rule;
- `threshold = 0` when `mode = "enforce"`, which would block every medium hit;
- `mode = "enforce"` with `enabled = false` is already the both-set error.

### D. Truth in the docs and on `/health`

Keep the section, state that the table lives in `main.toml` (a `[site.*]`
spelling is ignored), and that the mode is process-wide. In the `/health` `waf`
block, report the resolved mode name beside the existing gauge so a reader can
see `telemetry` where they configured `enforce`.

**Not selected (2026-12-02):** deleting the section and recording the mode as
programmatic-only (B), moving the whole detector table under
`[attack_detection]` (A2), and a per-site mode (C). A1 is the smallest change
that makes the documented knob real; the other three stay recorded here in case
the operator later wants the wider model.

## Tests

- `main_config_parses_anomaly_scoring_mode_and_threshold` — the documented
  TOML block round-trips through `MainConfig::from_toml_str`.
- `unknown_anomaly_mode_is_a_config_error` — `mode = "enforc"` fails with the
  field name.
- `configtest_rejects_both_enabled_and_mode`.
- `configtest_rejects_zero_threshold_in_enforce`.
- `startup_policy_carries_the_configured_mode` (`src/waf/mod.rs`) —
  `waf_policy_parts_from` with `enforce` yields a detector whose mode is
  `Enforce` and whose gauge value is `2`.
- `default_config_resolves_to_telemetry` — regression: absent table keeps
  today's verdicts.
- `enforce_blocks_at_the_configured_threshold_end_to_end` — a medium-confidence
  hit below the threshold passes; at the threshold it blocks and increments
  `synvoid_waf_anomaly_enforced_total{reason="score_threshold"}`.

## Exit criteria

- A `main.toml` with the documented table changes the resolved mode; without
  it the mode stays `Telemetry`.
- `docs/ATTACK_DETECTION.md` describes a schema that parses, and the phase 04
  Risks premise is true.
- `crates/synvoid-config` still does not depend on `synvoid-waf` or
  `synvoid-http`; no new dependency.

## Risks and non-goals

- A configuration that already carried the documented-but-ignored table starts
  applying on upgrade. That is the intent, but it changes decisions without a
  config diff: note it in `CHANGELOG.md` and rely on the startup mode log.
- Adding one top-level table does not justify global `deny_unknown_fields`;
  the tolerance test stays.
- Per-site anomaly configuration remains a non-goal: a site's
  `[site.attack_detection]` table is a different knob and is not extended.
- The mode is resolved once per `AttackDetector`, as phase 04 established; this
  phase does not make it dynamic inside a request.

## Evidence

- **Design A — the config-side DTO (D-C1 = A1).**
  `crates/synvoid-config/src/main_config.rs`: `AnomalyModeName`
  (`off`/`telemetry`/`enforce`, `#[serde(rename_all = "snake_case")]`),
  `MainAnomalyScoringConfig { enabled: Option<bool>, mode: Option<AnomalyModeName>,
  threshold: u32 }` with `threshold` defaulting to `100`, and
  `MainAttackDetectionConfig { anomaly_scoring }`. `MainConfig` gains
  `#[serde(default)] pub attack_detection: MainAttackDetectionConfig`. An
  unknown `mode` string is a serde error naming
  `attack_detection.anomaly_scoring.mode` and the three accepted values, not a
  silent fallback — a custom `deserialize_anomaly_mode_name` produces the field
  name because serde's default message would only name the value.
- **Design B — projection.** `src/waf/mod.rs`:`startup_attack_detection_config(main_config)`
  keeps `AttackDetectionConfig::default()` as the base, keeps
  `max_request_body_size = None`, and maps the DTO onto
  `config.anomaly_scoring` (`enabled`, `mode`, `threshold`).
  `waf_policy_parts_from` falls back to it when no explicit policy is passed
  (`src/waf/mod.rs:521`), which is how the worker path that used to pass `None`
  (`src/worker/unified_server/lifecycle.rs`) now resolves the configured policy
  — so a reload and a restart produce the same value. `src/server/mod.rs:983`
  and `src/server/resources.rs:329` pass the `MainConfig` explicitly. The table
  is not listed in `restart_required_diff`, because it is reloadable.
- **Design C — validation.** `MainAnomalyScoringConfig::validate()` runs from
  `MainConfig::validate()`, so `from_toml_str` and `--configtest` both reach it.
  It rejects `enabled` **and** `mode` set together (field
  `attack_detection.anomaly_scoring`, mirroring
  `AnomalyScoringConfig::validate`'s contract without calling across the crate
  boundary) and `threshold = 0` with `mode = "enforce"` (field
  `attack_detection.anomaly_scoring.threshold`), which would otherwise block
  every medium hit.
- **Design D — truth in the docs and on `/health`.** `docs/ATTACK_DETECTION.md`
  describes the schema that now parses, states that the table lives in
  `main.toml` at the top level (a `[site.*]` spelling is ignored) and that the
  mode is process-wide. `src/admin/mod.rs:519-520` reports
  `anomaly_mode` (the resolved name) beside `synvoid_waf_anomaly_mode` (the
  0/1/2 gauge), so an operator who configured `enforce` can see `telemetry` when
  the table did not parse. `CHANGELOG.md` records that a configuration which
  already carried the documented-but-ignored table starts applying on upgrade.
- **Tests.** `crates/synvoid-config/src/main_config.rs`:
  `main_config_parses_anomaly_scoring_mode_and_threshold`,
  `unknown_anomaly_mode_is_a_config_error`,
  `configtest_rejects_both_enabled_and_mode`,
  `configtest_rejects_zero_threshold_in_enforce`.
  `src/waf/mod.rs` (`reload_tests`): `startup_policy_carries_the_configured_mode`
  — asserts the resolved mode is `Enforce`, the gauge value is `2`, and the
  threshold survives the projection.
  `crates/synvoid-waf/src/attack_detection/mod.rs` (`anomaly_decision_tests`):
  `default_config_resolves_to_telemetry` and
  `enforce_blocks_at_the_configured_threshold_end_to_end`, which installs a
  `metrics::Recorder` to assert a medium hit below the threshold passes, the
  same hit at the threshold blocks, and
  `synvoid_waf_anomaly_enforced_total{reason="score_threshold"}` increments.
- **Verification.** `cargo test --profile ci -p synvoid-config --lib anomaly`
  → 2 passed; `--lib configtest_rejects` → 4 passed, including both anomaly
  guards; `cargo test --profile ci -p synvoid --lib
  startup_policy_carries_the_configured_mode` → 1 passed;
  `cargo test --profile ci -p synvoid-waf --lib
  enforce_blocks_at_the_configured_threshold_end_to_end` → 1 passed, and
  `--lib default_config_resolves_to_telemetry` → 1 passed.
  `cargo check --profile ci -p synvoid --lib` and `--all-targets` are clean
  (only the pre-existing `third-party/minify-html-compat` warnings).
- **Dependency rule honoured.** `crates/synvoid-config/Cargo.toml` still lists
  only `synvoid-config-model` among SynVoid edges — no `synvoid-waf`, no
  `synvoid-http`. The DTO is modelled locally and projected at composition, as
  the design required. No new external dependency was added.
- **Revert guards.** Executed: dropping the `anomaly_scoring.validate()` call
  from `MainConfig::validate` makes `configtest_rejects_both_enabled_and_mode`
  fail (panic at `main_config.rs:639`, `exit 101`), and the file was restored
  byte-for-byte. The other named tests in this phase are covered by inspection
  of the projection and resolution order, not by an executed reversal; that is
  recorded rather than implied.
- **Honesty note.** The worker that implemented this phase was terminated after
  the code landed and before it ran its own revert matrix. The test results
  above, and the two guard reversals in `GUARD-RESULTS`, were executed by the
  orchestrator on the final tree. Only the reversals actually listed there were
  run; the remaining named tests are covered by the inspection argument in the
  campaign roadmap, not by an executed reversal.
