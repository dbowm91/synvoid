# Security Audit Phase 04: Detection Truthfulness

Status: **IMPLEMENTED (2026-12-01)**.
Audit: findings **W2** (Medium), **W3** (Medium) and **W5a** of
`plans/waf_security_multiservice_audit_followup_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_03_request_body_coverage.md`
(independent; both touch `check_request_sync`, so land 03 first if they are
worked concurrently).
Depends on: nothing. Decisions **D-A4** and **D-A5** are the plan's defaults.

**Corrective open (2026-12-01).** The post-implementation review found that
the `enforce` mode this phase introduced is not reachable from configuration:
the table documented in `docs/ATTACK_DETECTION.md` is not a field of
`MainConfig`, unknown top-level keys are ignored, and
`startup_attack_detection_config()` builds defaults only. The type-level work
stands; the operator surface is scheduled in
`plans/waf_security_audit_corrective_phase_01_anomaly_mode_reachability.md`.

**Evidence (implemented 2026-12-01).**
A: `AnomalyMode { Off, Telemetry, Enforce }`
(`crates/synvoid-waf/src/attack_detection/config.rs:41`, `as_str`/`gauge_value`
at `:56`) replaces the one boolean that meant both "keep scanning" and
"scoring is on", and `AnomalyScoringConfig` (`config.rs:76`) keeps `enabled`
as an `Option<bool>` alias (`true` -> `Telemetry`, `false` -> `Off`) beside an
optional `mode`, resolved by `resolved_mode()` (`config.rs:114`);
`AnomalyScoringConfig::validate()` (`config.rs:125`), delegated from
`AttackDetectionConfig::validate()` (`config.rs:262`), rejects a config that
sets both knobs. `AttackDetector` resolves the mode once in `new()`
(`attack_detection/mod.rs:215`), sets the `synvoid_waf_anomaly_mode` gauge
(0/1/2, `:216`) and logs it (`:217`), so a reload cannot mix modes inside one
request; `anomaly_off` (`:345`) keeps `Off`'s first-hit early return at all
eight sites, and `decide_anomaly` (`:636`) records `synvoid_waf_anomaly_score`
in `Telemetry` and `Enforce`, blocks in `Enforce` at
`total_score >= threshold` or on any `AttackConfidence::High` winner, counts
`synvoid_waf_anomaly_enforced_total{reason}` (`:662`), and otherwise returns the
`attack_priority` winner unchanged — `threshold` now has exactly one reader and
it is only reachable in `Enforce`.
B: `check_http2_smuggling` takes `pseudo_headers: Option<&[(&str, &str)]>`
(`request_smuggling.rs:214`) and hands it to `check_pseudo_header_manipulation`
through `and_then` (`:220`), so `None` skips exactly that check while
`check_header_splitting`, `check_h2_downgrade_attack` and
`check_h2_body_smuggling` keep running; the WAF call site passes `None` with the
hyper reason inline (`attack_detection/mod.rs:424`) and the empty-slice call is
gone; `check_pseudo_header_manipulation` documents that no in-tree caller can
supply raw pseudo-headers and that `Some(...)` is the entry point a lower-level
H2 path would use (`request_smuggling.rs:208`).
C: the free `detect_in_headers` takes `&HeaderScanPolicy`
(`detector_common.rs:283`, `:286`) and scans every header the policy allows
(`:295`) instead of a fixed `SECURITY_HEADERS` list — a fixed list would drop a
configured `scan` entry that is not in it — and
`LibInjectionDetector::detect_in_headers` (`libinjection.rs:77`) forwards the
caller's policy (`:87`) instead of building `HeaderScanPolicy::default()`.
Tests: `attack_detection::anomaly_decision_tests::{
anomaly_mode_off_returns_the_first_hit,
anomaly_mode_telemetry_keeps_the_priority_winner_and_does_not_block_on_score,
anomaly_mode_enforce_blocks_at_the_threshold_and_not_below_it,
anomaly_mode_enforce_still_blocks_a_high_confidence_hit_below_threshold,
anomaly_mode_enforce_reports_nothing_for_a_clean_request}`;
`attack_detection::config::anomaly_mode_tests::{
default_is_telemetry_with_the_historical_threshold,
anomaly_enabled_true_maps_to_telemetry, anomaly_enabled_false_maps_to_off,
explicit_mode_parses_and_wins_over_the_default,
set_both_enabled_and_mode_is_a_config_error, mode_gauge_values_are_stable}`;
`attack_detection::request_smuggling::tests::{
h2_smuggling_without_pseudo_headers_still_runs_header_splitting,
h2_smuggling_still_runs_the_downgrade_check_without_pseudo_headers,
h2_smuggling_uses_supplied_pseudo_headers}`;
`attack_detection::libinjection::tests::{
libinjection_scans_a_custom_header_and_skips_a_configured_skip_header,
default_policy_does_not_scan_an_unlisted_header}`. The `Off`/`Telemetry`
decisions are pinned against the payloads the previous code already returned,
which is what keeps the default verdicts unchanged.
Deviations: (a) `PatternDetector::detect_in_security_headers`,
`detect_in_headers` and `detect_in_all_headers` (`detector_common.rs:332`,
`:370`, `:412`) still build `HeaderScanPolicy::default()`: every production
detector overrides them through `check_*_internal`, which already filters on
`self.header_scan_policy` (`attack_detection/mod.rs:744`+), so threading the
policy there would change no reachable verdict and the plan's "and the same for
`detect_in_security_headers`" is not applied; (b) `LibInjectionDetector` has no
production caller in this workspace — it is re-exported at
`attack_detection/mod.rs:39` and libinjection runs inside
`SqliDetector`/`XssDetector` — so the exit criterion is pinned by the direct
unit tests rather than by an end-to-end config test; (c)
`AttackDetectionConfig::validate()` has no in-tree call site to hook, because
the WAF projection never deserializes an `[attack_detection]` section
(`waf_policy_parts_from(..., None)` builds it from
`startup_attack_detection_config()`), so the both-set rejection is exposed and
documented for callers that do deserialize; (d) call sites outside this
phase's edit boundary still treat `enabled` as a `bool` —
`crates/synvoid-waf/tests/wave10_test.rs:9,16,18,19,187`,
`crates/synvoid-waf/tests/execution_model_parity.rs:21`,
`benches/bench_normalization.rs:289` and
`benches/bench_attack_detection_wave10.rs:28` — and need a one-line
`Some(...)`/`resolved_mode()` migration before those targets compile, and
`docs/ATTACK_DETECTION.md` mode documentation from the Risks section is still
owed.
Validation: `cargo test --profile ci -p synvoid-waf --lib` — 251 passed, 0
failed, 16 of them new — and `cargo clippy --profile ci -p synvoid-waf --lib --
-D warnings` clean, both run in a detached worktree of this commit because the
shared working tree was mid-edit by other agents; `rustfmt --edition 2021` was
applied to all five files.

## The findings

**W2 — anomaly scoring is on by default and decides nothing.**
`AnomalyScoringConfig` defaults to `enabled: true, threshold: 100`
(`crates/synvoid-waf/src/attack_detection/config.rs:44-55`). The only read is
`anomaly_enabled` at `attack_detection/mod.rs:330`; `total_score` accumulates
at `:343,373,387,458,472,566,591` and is returned to a caller that logs it
(`src/waf/mod.rs:1189`). `threshold` is never compared anywhere in the
workspace.

What "enabled" actually does today is change the scan strategy: disabled
returns on the first hit, enabled keeps scanning so the highest-priority hit
wins. That is a real behaviour, but it is not anomaly scoring, and the config
says otherwise.

**W3 — the HTTP/2 smuggling branch is unreachable.**
`check_http2_smuggling(headers, &[], body)` (`attack_detection/mod.rs:407`)
passes an empty slice for `pseudo_headers`; `check_pseudo_header_manipulation`
(`request_smuggling.rs:231`) is the first thing `check_http2_smuggling` calls
(`:212`), so that branch can never report. The other three checks in the same
function (`check_header_splitting`, `check_h2_downgrade_attack`,
`check_h2_body_smuggling`) are reachable and useful, which is why the dead
call does not show up as "smuggling protection missing" in tests.

`http::request::Parts` does not carry pseudo-headers; hyper has already
normalized them. There is no argument to pass from this layer.

**W5a — libinjection ignores the header scan policy.**
`detect_in_headers` (`detector_common.rs:276-315`) builds
`HeaderScanPolicy::default()` at `:285` and iterates a fixed
`SECURITY_HEADERS` list, so `[attack_detection.header_scan] scan/skip` is
ignored for the libinjection detector (`libinjection.rs:81`). Every other
detector goes through `check_*_internal` and honours
`self.header_scan_policy` (`attack_detection/mod.rs:685+`).

## Design

### A. Anomaly scoring gets truthful modes (D-A4)

Replace the boolean with a mode that says what it does:

    pub enum AnomalyMode { Off, Telemetry, Enforce }
    pub struct AnomalyScoringConfig {
        pub mode: AnomalyMode,   // default Telemetry
        pub threshold: u32,      // default 100, only read in Enforce
    }

Backwards compatibility is a mapping, not a deprecation period without
behaviour: `enabled = true` -> `Telemetry`, `enabled = false` -> `Off`. Keep
parsing `enabled` as an alias so existing configs load unchanged; validation
rejects a config that sets both.

Mode semantics:

| Mode | Scanning | Decision | Cost |
|---|---|---|---|
| `Off` | early return on first hit | first hit wins | lowest |
| `Telemetry` (default) | full scan, priority selection | unchanged from today | today's cost |
| `Enforce` | full scan | block when `total_score >= threshold`; a `High`-confidence hit blocks regardless | today's cost + threshold check |

`Enforce` never weakens a confirmed hit: `AttackConfidence::High` short-circuits
the threshold. That is the property that makes the mode safe to leave
available — a single high-confidence SQLi still blocks at score 50 with
`threshold = 100`.

Telemetry exports `synvoid_waf_anomaly_score` (histogram) and
`synvoid_waf_anomaly_mode` (gauge, 0/1/2). Enforcement exports a
`synvoid_waf_anomaly_enforced_total` counter with the trigger reason.

### B. H2: make the limitation explicit (D-A5)

Change the signature so "not available at this layer" cannot be mistaken for
"no pseudo-headers present":

    pub fn check_http2_smuggling(
        &self,
        headers: &HeaderMap,
        pseudo_headers: Option<&[(&str, &str)]>,
        body: Option<&[u8]>,
    ) -> Option<AttackDetectionResult>

`None` skips `check_pseudo_header_manipulation` and runs the other three
checks; the WAF call passes `None` with a comment naming hyper as the reason.
Delete the empty-slice call. Add a doc comment on
`check_pseudo_header_manipulation` stating that no current caller can supply
raw pseudo-headers and that a real H2 path is a separate project (recorded as
a non-goal in the roadmap).

If a lower-level H2 inspection ever lands, it calls the same function with
`Some(...)` and nothing else changes.

### C. libinjection honours the configured policy

Thread the policy through the free helpers:

    pub fn detect_in_headers<F>(
        headers: &HeaderMap,
        check_header: F,
        policy: &HeaderScanPolicy,
        normalizer: Option<&InputNormalizer>,
        detect: impl FnMut(&[u8], InputLocation) -> Option<AttackDetectionResult>,
    ) -> Option<AttackDetectionResult>

and the same for `detect_in_security_headers`. `libinjection.rs:81` passes
`&self.header_scan_policy` (constructed at `attack_detection/mod.rs:210`).
The free helpers keep their default-policy behaviour only where the caller is
a test.

## Tests

- `anomaly_mode_off_returns_the_first_hit`.
- `anomaly_mode_telemetry_keeps_the_priority_winner_and_does_not_block_on_score`.
- `anomaly_mode_enforce_blocks_at_the_threshold_and_not_below_it`.
- `anomaly_mode_enforce_still_blocks_a_high_confidence_hit_below_threshold` —
  the no-weakening property.
- `anomaly_enabled_true_maps_to_telemetry` / `anomaly_enabled_false_maps_to_off`.
- `set_both_enabled_and_mode_is_a_config_error`.
- `h2_smuggling_without_pseudo_headers_still_runs_header_splitting` — the
  reachable checks keep firing.
- `libinjection_scans_a_custom_header_and_skips_a_configured_skip_header`.

## Exit criteria

- `threshold` has at least one reader (grep) and that reader is only reachable
  in `Enforce`.
- The empty-slice call is gone; `check_pseudo_header_manipulation` has no
  caller that claims to have data it does not have.
- A config that sets `[attack_detection.header_scan] scan = ["x-custom"]`
  produces a libinjection hit on `x-custom` and a configured skip does not.
- No change to default decisions: with default config, the verdict for every
  case in the detector suite is identical before and after.

## Risks and non-goals

- **Mode naming is operator-visible.** Ship the alias, document the three
  modes in `docs/ATTACK_DETECTION.md`, and log the resolved mode at startup.
- **Enforce tuning.** Weights are the existing scores; no retuning in this
  phase. An operator turning on `Enforce` with the default threshold of 100
  gets "two medium hits or one high hit", which must be stated in the docs.
- **Non-goal: real H2 pseudo-header inspection.** Needs an inbound H2 stack.
- **Non-goal: per-site anomaly config.** Global only; per-site detector
  configuration already exists and is a different knob.

