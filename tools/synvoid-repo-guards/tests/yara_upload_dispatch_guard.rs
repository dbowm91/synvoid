//! Residual Phase 06 guard: the upload verdict must consult `disposition(`.
//!
//! A preceding campaign made the dispatch honour the configured failure
//! policy. `is_clean()` is the tempting shortcut, but it is false for
//! `Indeterminate`/`Unavailable`, so `fail_open` would silently start denying
//! uploads. The verdict therefore has to be the disposition the validator
//! computed from the effective policy.

mod support;

use synvoid_repo_guards::Violations;

const DISPATCH: &str = "crates/synvoid-http/src/upload_validation_dispatch.rs";

#[test]
fn upload_dispatch_consults_the_disposition_not_is_clean() {
    let code = support::production_code(DISPATCH);
    let mut violations = Violations::new();

    let Some(verdict) = support::call_span(&code, "disposition(") else {
        violations.push(format!(
            "{DISPATCH} no longer calls `disposition(`; the upload verdict must come from the validator's disposition"
        ));
        violations.assert_ok("upload dispatch verdict");
        return;
    };

    if !verdict.contains("yara_failure_policy") {
        violations.push(format!(
            "{DISPATCH} calls `disposition(` without the effective `yara_failure_policy`: {verdict}"
        ));
    }

    if code.contains("is_clean") {
        violations.push(format!(
            "{DISPATCH} branches on `is_clean`; `fail_open` permits `Indeterminate`/`Unavailable` uploads, so the verdict must be the disposition (see upload_validation_dispatch tests)"
        ));
    }

    // The deny branches must stay tied to the disposition's own variants, not
    // to a re-derived status.
    for variant in [
        "UploadDisposition::DenyMalware",
        "UploadDisposition::DenyIndeterminate",
        "UploadDisposition::DenyUnavailable",
    ] {
        if !code.contains(variant) {
            violations.push(format!(
                "{DISPATCH} does not map `{variant}`; a deny disposition must produce its own response"
            ));
        }
    }

    // The allow side must consult `is_allow()` (which covers the policy-aware
    // allow variants) rather than a hard-coded `Allow` comparison alone.
    if !code.contains("is_allow()") {
        violations.push(format!(
            "{DISPATCH} no longer consults `is_allow()`; policy-permitted allow variants must not be re-derived"
        ));
    }

    violations.assert_ok("upload dispatch verdict");
}
