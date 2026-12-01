# Security Audit Phase 03: Request Body Coverage and Encoding

Status: **IMPLEMENTED (2026-12-01)**, one design line revised 2026-12-01
(the standalone detector keeps its own cap; only the application-side copy was
deleted).
Audit: findings **W4** (High), **W5b**, **W5c** of
`plans/waf_security_multiservice_audit_followup_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_01_challenge_verification.md` is
independent; `plans/waf_reload_truthfulness_phase_05_asn_provider.md`
(implemented) is unrelated but shares the "do not claim coverage you do not
have" rule.
Depends on: nothing. Decision **D-A3** (fail closed on encoded request bodies)
is the plan's default.

**Evidence (implemented 2026-12-01).** Verified read-only against the working tree.

- **A — fail closed on request `Content-Encoding`.** `FramingError::UnsupportedContentEncoding`
  (`crates/synvoid-http/src/framing.rs:108`) is rendered `415` by `FramingError::status`
  (`framing.rs:117`, arm at `framing.rs:119`; every frame/authority variant stays `400`) and
  projected onto `EnforcementReason::BodyBlocked` by `candidate` (`framing.rs:133`, arm at
  `framing.rs:142-144`), so the enforcement contract stays fail closed.
  `validate_request_content_encoding` (`framing.rs:279`) accepts only an absent header or a
  single case-insensitive `identity` token: a repeated header is refused at
  `framing.rs:286-288`, and any other value — `gzip`, `deflate`, `br`, `zstd`, an unknown token,
  or a comma list — falls through to `framing.rs:296`. The check runs in
  `validate_request_framing` (`framing.rs:387`, call at `framing.rs:393`) and again immediately
  before body collection/streaming in `finalize_request_preparation`
  (`crates/synvoid-http/src/request_preparation.rs:319`, call at `request_preparation.rs:349`,
  ahead of the `collect_and_scan_request_body` call at `request_preparation.rs:379-386`). Both
  `FramingError` render sites use `framing_error.status()` (`request_preparation.rs:107` in
  preflight, `request_preparation.rs:364` in the pre-body arm), so the 415 is not collapsed to
  400 at the edge.
- **B — byte-safe body scanning.** `NormalizedInputs::normalize_all`
  (`crates/synvoid-waf/src/attack_detection/normalizer.rs:893`) decides validity once with
  `std::str::from_utf8` (`normalizer.rs:938`), sets `NormalizationFlags::INVALID_UTF8`
  (`normalizer.rs:959`) when the body is not valid UTF-8, and still exposes the caller's exact
  bytes borrowed and unmodified as `body_bytes` (`normalizer.rs:979`). Nothing in
  `normalize_all` reads `Content-Type`, so a client-supplied type label cannot switch scanning
  off.
- **C — raw pass for the lossy-only detectors.** `raw_body_pattern_pass`
  (`crates/synvoid-waf/src/attack_detection/mod.rs:931`) runs the detector's own compiled
  automaton (`PatternDetector::patterns().find`) over `body_bytes`, stamps
  `InputLocation::PostBody`, and is gated on `INVALID_UTF8` (`mod.rs:936-941`), so a body the
  lossy view can corrupt is still scanned in bytes. It is wired into command injection
  (`mod.rs:1005`), path traversal (`mod.rs:1059`), RFI (`mod.rs:1100`), SSRF (`mod.rs:1140`) and
  XXE (`mod.rs:1180`). SQLi and XSS already scanned bytes through their own `detect_raw`
  (`sqli.rs:34`, called at `mod.rs:779`; `xss.rs:34`, called at `mod.rs:861`).
- **D — one owner for the body cap.** The `body_size:` interception is gone from
  `check_attack` (`src/waf/mod.rs:1231`), with the removal documented in place
  (`src/waf/mod.rs:1288-1293`), and the detector-side synthesis is gone from the synchronous
  scan core `check_request_sync` (`crates/synvoid-waf/src/attack_detection/mod.rs:327`, note at
  `mod.rs:367-374`). `BodyPolicyError::status` (`crates/synvoid-http/src/body_policy.rs:28`)
  is now the single 413 mapping (`body_policy.rs:31`), with the message at
  `body_policy.rs:37`, and `finalize_request_preparation` renders both from the error in one
  arm (`request_preparation.rs:391-403`). `AttackDetectionConfig::max_request_body_size`
  (`crates/synvoid-waf/src/attack_detection/config.rs:174`) is documented as a standalone/test
  seam only (`config.rs:164-173`); the surviving caps are inside `check_body_fragments`
  (`mod.rs:1336`) and `check_body_only_via_normalized` (`mod.rs:1489`).
- **Tests.** All six named tests exist: `request_with_gzip_content_encoding_is_rejected_415`
  (`framing.rs:440`), `request_with_identity_content_encoding_is_accepted` (`framing.rs:470`),
  `oversize_body_is_413_from_the_pipeline_and_is_not_counted_as_an_attack`
  (`body_policy.rs:271`; its WAF stub panics if an oversize body is ever scanned),
  `invalid_utf8_body_sets_the_flag_and_is_bytes_scanned` (`mod.rs:1910`),
  `content_type_does_not_disable_body_scanning` (`mod.rs:1990`) and
  `standalone_detector_still_honours_its_own_cap` (`mod.rs:2011`); the supporting
  `binary_body_is_not_normalized_as_text` is at `mod.rs:1956`.
- **Verification actually run (2026-12-01).** By the lead: `cargo test --profile ci -p
  synvoid-http` → 116 lib + 2 + 28 + 14 passed, and `cargo test --profile ci -p synvoid-waf
  --lib` → 277 passed. This evidence pass re-read the code only and did not re-run the
  suites: a fresh `cargo test --profile ci -p synvoid-waf --lib normalizer` was started but the
  `ci`-profile build did not finish inside the read-only verification budget, so the numbers
  above are the lead's run alone. No source file was modified.
- **Deviations.** (1) The five detectors do not call a `detect_raw` method — only SQLi and XSS
  have one — they share `raw_body_pattern_pass`, which runs the same compiled automaton over the
  same bytes and stamps `InputLocation::PostBody`; no second pattern set was introduced.
  (2) The raw pass is not universal: SSTI (`mod.rs:904`), LDAP injection (`mod.rs:1224`), XPath
  injection (`mod.rs:1270`) and open redirect (`mod.rs:1316`) still scan only the lossy text
  view, so the plan's "make the raw pass universal" wording overstates the landed coverage.
  (3) `invalid_utf8_body_sets_the_flag_and_is_bytes_scanned` proves the flag, the borrowed bytes
  and the pre-existing SQLi/XSS byte path, and asserts the path-traversal raw pass does not
  invent a hit; it does not positively exercise a new five-detector hit.
  (4) `body`/`body_raw` remain owned `'static` (`normalizer.rs:938-939`); removing that copy is
  Phase 07's O1 change. (5) The encoding check is evaluated twice by design
  (`framing.rs:393`, `request_preparation.rs:349`), matching the existing transfer-framing
  re-validation.

## The findings

**W4 — a compressed body is opaque to the detector.** No code in the request
path reads `Content-Encoding`: `grep -rn content_encoding crates/synvoid-http/src
src` finds only response-side helpers and a test. `normalize_all` takes the raw
body slice (`normalizer.rs:922`) and hands it to detectors as lossy UTF-8.
`crates/synvoid-http/src/framing.rs:31` says "content-encoding expansion
bounds: enforced by body policy", but the framing module only validates
`Transfer-Encoding` (`SUPPORTED_TRANSFER_CODINGS`, `framing.rs:133`) — there is
no body policy for `Content-Encoding` to enforce.

Consequence: a client that sends `Content-Encoding: gzip` reaches the WAF as
binary noise. If the upstream inflates (nginx `gunzip on`, Apache
`mod_deflate` input filter), the payload is executed without inspection. This
is a bypass class, not a false positive: the detector is honest, the decoder
is missing.

The buffered path also has no content-type gate, so a `multipart/form-data`
upload is normalized and pattern-scanned as if it were text. That is wasted
work rather than a hole — content type is client-controlled, so gating on it
would be a bypass. The fix is byte-safe scanning, not a type allowlist.

**W5b — invalid UTF-8 is labelled as if it were text.** `normalize_all` does
`String::from_utf8_lossy(b).into_owned()` (`normalizer.rs:922`) and never sets
`NormalizationFlags::INVALID_UTF8`, so `strict_normalization` cannot see a
body that was not valid text. The fragment path does set it
(`normalize_fragments`), which makes the buffered path look deliberate when it
is only inconsistent.

**W5c — the body-size 413 is unreachable in production.**
`startup_attack_detection_config` sets `max_request_body_size = None`
(`src/waf/mod.rs:376-380`) because the pipeline owns the cap, so the
`body_size:` branch in `check_attack` (`src/waf/mod.rs:1206-1240`) never fires
in the app. It still carries a 413 render and an attack-score path
(`attack_detection/mod.rs:352-374`) that disagree with each other and with the
pipeline.

## Design

### A. Reject encoded request bodies at framing (D-A3)

Add a request-side check beside the transfer-coding check:

    // crates/synvoid-http/src/framing.rs
    fn validate_request_content_encoding(headers: &HeaderMap) -> Result<(), FramingError> {
        // absent or "identity" only; comma lists are rejected outright
    }

Mapping:

| `Content-Encoding` | Result |
|---|---|
| absent, `identity` | continue |
| `gzip`, `deflate`, `br`, `zstd`, anything else | `FramingError::UnsupportedContentEncoding` -> 415 |
| a list (`gzip, identity`) | 415 |

415 rather than 400 because the media encoding is unsupported, and the error
must be distinguishable in logs from a malformed frame. The check runs before
body streaming starts, so a compressed upload never reaches the detector or
the upstream.

Decoding is **not** implemented here. If an operator needs compressed request
bodies, that is a later feature with its own expansion bound
(`[http] max_decompressed_body_size`), a CPU budget and a bomb guard; the plan
records it as a non-goal so nobody adds a silent inflate.

### B. Byte-safe body scanning

In `normalize_all`:

1. take `std::str::from_utf8(body)` to decide validity; on success set
   `body_raw = Cow::Borrowed` and keep the borrowed normalization. The
   representation change that removes the pooled copy is Phase 07's O1 — this
   phase only needs the validity answer, the flag and the raw pass, so the two
   can land independently;
2. on failure set `INVALID_UTF8`, keep a lossy `Cow` for the text detectors,
   and leave `body_bytes` borrowed from the caller;
3. never gate on `Content-Type`.

Then make the raw pass universal for the pattern detectors: today only the
SQLi and XSS internals call `detect_raw(body_bytes, PostBody)`
(`attack_detection/mod.rs:735,817`). Command injection, path traversal, RFI,
SSRF and XXE scan only the lossy string. Add the same raw call to each
`check_*_internal` that owns a byte-safe pattern set, using the detector's
existing `detect_raw` rather than a second implementation.

### C. One owner for the body cap

Keep the pipeline as the only place that answers "too large":

- delete the `body_size:` interception in `check_attack` and the
  `AttackType::Other` / score-50 construction in `AttackDetector`;
- keep `AttackDetectionConfig::max_request_body_size` only for standalone
  detector use and tests, documented in the field comment as such;
- the pipeline's 413 stays where it is and remains the only counter.

If a future caller needs the detector to enforce a cap (the streaming
scanner), it already receives the resolved limit explicitly
(`attack_detection/mod.rs:1545`) and does not depend on this branch.

## Tests

- `request_with_gzip_content_encoding_is_rejected_415` — and the response
  carries no upstream call.
- `request_with_identity_content_encoding_is_accepted`.
- `invalid_utf8_body_sets_the_flag_and_is_bytes_scanned` — a payload split
  across invalid bytes is detected by the raw pass.
- `binary_body_is_not_normalized_as_text` — asserts the lossy path is used
  only for the text detectors.
- `oversize_body_is_413_from_the_pipeline_and_is_not_counted_as_an_attack`.
- `standalone_detector_still_honours_its_own_cap` — keeps the test seam.
- `content_type_does_not_disable_body_scanning` — a request labelled
  `image/png` carrying a script payload is still detected.

## Exit criteria

- No request with a non-identity `Content-Encoding` reaches routing, the WAF
  body scan or the upstream.
- `fuzz` corpus for the normalizer still passes.
- `cargo test -p synvoid-http` and
  `cargo test -p synvoid --lib --profile ci waf::` green.
- The 413 path has exactly one owner (grep shows no second construction).

## Risks and non-goals

- **Client compatibility.** Some HTTP clients send `Content-Encoding: gzip`
  by default for large POSTs. Rejecting is correct but must be in the
  changelog; the error message should name the header and the supported value.
- **Double scanning.** Adding raw passes to more detectors costs CPU on
  payload-heavy traffic. Measure with `bench_attack_detection` before and
  after; if a detector's raw pass is redundant (its patterns are ASCII-only
  and the lossy path already covers them), do not add it.
- **Non-goal: request decompression.** Explicitly out of scope, as above.
- **Non-goal: upstream response decoding.** Not touched.

