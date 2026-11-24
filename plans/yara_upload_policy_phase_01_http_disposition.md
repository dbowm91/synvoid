# Phase 01: YARA Failure-Policy Disposition at the HTTP Boundary

Status: **PROPOSED** — not started.
Audit: finding **Y1** (High).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Predecessor: none.
Depends on: nothing; this phase is independent and should land first.

## The finding

`fail_open` does not fail open on the only path that serves uploads.

`UploadValidator::validate_bytes` applies the effective
`yara_failure_policy` and, for `FailOpen`, logs the failure and returns
`Ok(ValidationResult)` with `scan_status = Indeterminate` (or `Unavailable`)
(`crates/synvoid-upload/src/lib.rs:578-590`; the scanner branch is
`:449-487`). The unit contract test asserts exactly that
(`:2771-2786`), and even documents that `is_clean()` is false for the result.

The HTTP dispatch then ignores the policy:

```rust
let upload_validator = waf.get_upload_validator()?;
let effective_config = upload_validator.get_effective_config(&path);
...
match upload_validator.validate_bytes(&full_body_arc, &path).await {
    Ok(result) => {
        if result.is_clean() {
            return None;
        }
        // 403 "Upload blocked: malware detected"
```

`is_clean()` is `yara_matches.is_empty() && status in {Clean, Disabled}`
(`crates/synvoid-upload/src/lib.rs:164-170`), so every `Indeterminate` or
`Unavailable` result is treated as malware. The operator sets `fail_open`,
`execute_scan` records `UPLOAD_SCAN_FAIL_OPEN_ALLOWED`, and the request is
still rejected with 403 and a message that names the wrong cause.

The dispatch already holds the effective config (`:44`) but uses it only for
the "scan disabled and no size limit" skip. The decision it needs is one
method call away.

## Root cause

The upload boundary has two owners for one verdict:

- `synvoid-upload` owns the policy and encodes it in `(scan_status,
  scan_error)`.
- `synvoid-http` re-derives the verdict from `is_clean()`, a presentation
  helper whose meaning is "nothing matched and scanning definitely ran", not
  "the configured policy permits this upload".

The validator contract tests are correct and pass; the composition test is the
missing layer, which is why the suite is green.

## Required design

### 1. One disposition type, owned by `synvoid-upload`

Add a public, serializable enum and a pure method. Names are proposals; the
shape is what matters:

```rust
pub enum UploadDisposition {
    Allow,                 // Clean or Disabled
    AllowIndeterminate,    // FailOpen + scan attempted but failed
    AllowUnavailable,      // FailOpen + no scanner
    DenyMalware,           // matches present, any policy
    DenyIndeterminate,     // FailClosed/QuarantineOnError + scan failed
    DenyUnavailable,       // FailClosed/QuarantineOnError + no scanner
}

impl ValidationResult {
    pub fn disposition(&self, policy: UploadScanFailurePolicy) -> UploadDisposition;
}
```

Rules, in order:

1. `!yara_matches.is_empty()` → `DenyMalware` (policy never overrides a real
   match; this preserves `test_real_validate_bytes_malicious_with_fail_open_still_rejects`).
2. `scan_status in {Clean, Disabled}` → `Allow`.
3. `Unavailable` + `FailOpen` → `AllowUnavailable`; otherwise
   `DenyUnavailable`.
4. `Indeterminate` + `FailOpen` → `AllowIndeterminate`; otherwise
   `DenyIndeterminate`.
5. `Malicious` with no matches → `DenyMalware` (defensive; the validator
   normally attaches at least one name).

Do not change `is_clean()`: existing tests and other callers rely on its
narrow meaning. The dispatch simply stops using it for the policy verdict.

### 2. Dispatch uses the disposition

`crates/synvoid-http/src/upload_validation_dispatch.rs`:

- Compute `let disposition = result.disposition(effective_config.yara_failure_policy);`.
- `Allow` / `AllowIndeterminate` / `AllowUnavailable` → log (warn for the two
  allow-with-failure variants, including the scan error) and return `None` so
  the request continues to the upstream.
- `DenyMalware` → 403 "Upload blocked: malware detected".
- `DenyIndeterminate` → 403 "Upload blocked: scan indeterminate", with the
  reason in the log.
- `DenyUnavailable` → 403 "Upload blocked: scanner unavailable".
- Do not increment the fail-open or indeterminate metrics again:
  `execute_scan` already did (`crates/synvoid-upload/src/lib.rs:437-486`).
  The dispatch logs only.

Extract the mapping into a small pure function
(`fn disposition_to_response(...)`) so it can be unit-tested without a
running validator.

### 3. Keep the error path truthful

`UploadValidationError::ScanIndeterminate` remains the error for
`fail_closed`/`quarantine_on_error`. The dispatch's existing error arm is
already correct for those; the only behavior change is the `Ok` +
`FailOpen` case. The `MalwareDetected` arm must not be reachable for a scan
failure.

## Test plan

### Unit matrix (`synvoid-upload`)

Construct `ValidationResult::for_bytes(...)` directly (public,
`crates/synvoid-upload/src/lib.rs:203`) and assert the matrix:

| status | matches | policy | expected |
|---|---|---|---|
| Clean | [] | any | Allow |
| Disabled | [] | any | Allow |
| Malicious | ["r"] | any | DenyMalware |
| Malicious | [] | any | DenyMalware |
| Unavailable | [] | FailOpen | AllowUnavailable |
| Unavailable | [] | FailClosed | DenyUnavailable |
| Unavailable | [] | QuarantineOnError | DenyUnavailable |
| Indeterminate | [] | FailOpen | AllowIndeterminate |
| Indeterminate | [] | FailClosed | DenyIndeterminate |
| Indeterminate | [] | QuarantineOnError | DenyIndeterminate |
| Disabled | ["r"] | any | DenyMalware |

### Contract tests that must stay green

- `test_real_validate_bytes_unavailable_scanner_fail_open`
  (`lib.rs:2771`): `validate_bytes` returns `Ok` and the new
  `disposition` returns `AllowUnavailable`.
- `test_real_validate_bytes_malicious_with_fail_open_still_rejects`
  (`:2827`): real matches still return `MalwareDetected` and the disposition
  is `DenyMalware`.
- `test_real_validate_bytes_unavailable_scanner_quarantine_on_error`
  (`:2788`): `validate_bytes` still returns `ScanIndeterminate`.

### HTTP regression test

In `crates/synvoid-http/src/upload_validation_dispatch.rs`, unit-test the pure
mapping with constructed results:

- `Indeterminate` + `FailOpen` → no response (`None`), even though
  `is_clean()` is false. This test fails on the old code; it is the
  regression anchor.
- `Indeterminate` + `FailClosed` → 403 with "scan indeterminate".
- `Malicious` + `FailOpen` → 403 with "malware detected".
- `Unavailable` + `FailOpen` → no response.

The stub `UploadValidationWaf` can return `None` for `get_upload_validator`
and a fixed string for `render_upload_validation_error_page`; the mapping
function does not need a live validator.

### Optional end-to-end

Once Phase 02 adds a deterministic timeout seam, add one test that drives
`validate_bytes` with a real `YaraScanner` configured to time out, under
`FailOpen`, and asserts the dispatch continues. Until then the matrix plus
the `Unavailable` contract test cover the composition.

## Acceptance criteria

- A `FailOpen` upload whose scan failed is not denied by the dispatch.
- A `FailClosed`/`QuarantineOnError` upload whose scan failed is denied with
  the scan-indeterminate message, not the malware message.
- A real malware match is denied under every policy.
- No duplicate metric increments.
- The new HTTP regression test fails if the dispatch returns to
  `is_clean()`.

## Out of scope

- The startup-failure path and timeout permit (Phase 02).
- Docs wording beyond the behavior table (Phase 09 owns the full docs pass;
  `docs/UPLOADS.md:149` must be corrected when this lands).
- Any change to `is_clean()` semantics.
