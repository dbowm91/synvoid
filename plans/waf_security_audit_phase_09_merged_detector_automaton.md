# Security Audit Phase 09: Merged Detector Scanning (Gated)

Status: **PROPOSED** — not started, gated. Do not schedule until Phase 07's
numbers are recorded.
Audit: finding **O8** (performance) of
`plans/waf_security_multiservice_audit_followup_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_07_waf_hot_path.md` (the
allocation baseline must be stable before this is measured).
Depends on: 07. Gate **D-A9**.

**Status note (2026-12-01).** Phase 07 landed only partially (O2/O3/O4/O7 and
the O10 user-agent allocation; O1 and O9 are deferred — see that plan's
Evidence), so the allocation baseline this phase is gated on does not exist
yet. The gate was **not measured** in this window: the workspace compiled
continuously while eight phases landed, and a benchmark number taken under that
load would be worse than no number. This plan therefore stays **PROPOSED**,
blocked on (a) Phase 07's remaining items and (b) a quiet host for the
`bench_attack_detection` / `waf-small` / `waf-body` runs. It is neither shipped
nor closed WONTFIX: D-A9 requires numbers for either outcome, and none were
taken.

## The finding

`check_request_sync` runs up to eleven detectors over path, query, scanned
headers and body (`crates/synvoid-waf/src/attack_detection/mod.rs:540-600`).
Each detector owns its own `AhoCorasick` automaton
(`PatternDetector::patterns`, `detector_common.rs`) and scans the same input
again. The fast-path `RegexSet` (`is_fast_path_safe`) already proves the shape
of the problem: one scan over the same values is enough to answer "is there
anything to look at".

The measured cost is real but the fix is the riskiest item in this campaign:
the record from `benchmarks/multi_service/results/2026-11-11` shows
`waf-body` at 788% CPU on 16 vCPUs. That number is from revision `d507fef` and
a different workload than production, so it justifies measuring, not
rewriting.

## Design

The phase is split into two steps with separate gates, because the cheap
version captures most of the value and the expensive version changes matching
semantics.

### Step 1 — one combined automaton as a gate (default)

Build, per resolved policy (the same two policies the code already caches —
global and site variant), one `AhoCorasick` containing every pattern from every
detector that exposes `PatternDetector::patterns`, with the detector identity
as the match kind.

Use it exactly where `is_fast_path_safe` is used today:

    if combined.is_empty_of_matches(&inputs) { return (None, 0); }

If nothing matches, every detector would have returned `None`, because each
detector's search is a subset of this automaton. If anything matches, run the
existing per-detector path unchanged.

Why this is safe: the gate can only produce false *positives* (a pattern that
belongs to a detector whose post-filter would reject it), which costs the
current path, never a false negative. No detector semantics change, no
per-detector code changes, and the existing corpus must produce identical
verdicts by construction.

Why it must replace, not supplement, the `RegexSet`: keeping both means two
scans. The combined automaton is a strict superset of the fast-path patterns
for the pattern-based detectors; the `RegexSet` remains only for the
non-pattern detectors' heuristics if any of those are not representable.

Cost: one automaton per policy, built at detector construction (already off the
request path) and carried with the site detector cache. Memory is the sum of
the patterns already held twice today (per detector and per automaton).

### Step 2 — per-pattern dispatch (gated separately)

Only if Step 1 shows that the remaining scan cost dominates:

- add `detect_from_match(pattern_id, input, location)` to `PatternDetector`,
  so a detector reuses the match the combined automaton already found instead
  of rescanning;
- keep every post-filter (confidence, context checks) exactly as it is;
- the automaton becomes the dispatcher: for each match, call the owning
  detector's `detect_from_match` in the established detection order and stop
  at the first accepted result as today.

The ordering constraint is the risk: today the order is "smuggling, JWT, then
detectors in config order" and the anomaly path selects by
`attack_priority`. Step 2 must preserve both, which is why it is not part of
Step 1.

## Gate (D-A9)

Step 1 ships only if, on the same host and profile:

- `waf-small` p99 improves by at least 15%, or `waf-body` CPU drops by at least
  15% at equal rps; **and**
- the verdict corpus is identical (same matches, same attack types, same
  locations) across the detector test suite and the `fuzz` targets.

If Step 1 misses the gate, close it as WONTFIX and record the numbers in this
plan's Evidence block. A negative result is a valid outcome; the finding then
stops being an open task and becomes a documented decision.

Step 2 is scheduled only with a fresh sign-off and its own numbers.

## Tests

- `combined_gate_never_suppresses_a_detector_match` — property test over the
  corpus: for every input where any detector returns Some, the gate says
  "match".
- `combined_gate_returns_early_On_a_benign_corpus` — the gate is actually
  taken.
- `verdicts_are_identical_with_and_without_the_gate` — run the full detector
  suite twice.
- `patterns_are_not_duplicated_across_policies` — memory sanity.
- Step 2 only: `dispatch_preserves_attack_priority_order`.

## Exit criteria

- Gate decision recorded with numbers, host, SHA and profile.
- If shipped: `cargo xtask verify` green and the detector corpus unchanged.
- If not shipped: this plan is closed WONTFIX with the measurement attached,
  and the roadmap's O8 row is annotated.

## Risks and non-goals

- **False negatives are the only unacceptable failure.** The gate design makes
  them structurally impossible; the property test is the proof, not the
  argument.
- **Memory.** Sum-of-patterns is already resident; the automaton adds a
  compiled representation per policy. Measure RSS with 1000 sites.
- **Non-goal: rewriting detector heuristics.** This phase moves the scan, not
  the rules.
- **Non-goal: parallel detection.** No fanout; the pipeline stays synchronous.
