//! Residual Phase 06 guard: the upload path programs against the executor
//! trait, never a concrete `YaraScanner`.
//!
//! Phase 03/05 made the execution mode a real seam: `dyn YaraExecutor` is the
//! scan path, `YaraExecutionMode` is what `/health` reports, and the lane's
//! `max_scan_input_bytes` is what the auto-window policy consults. A concrete
//! `YaraScanner` construction in the production upload path would bypass all
//! three.
//!
//! The documented in-process compatibility constructor is `with_yara`, which
//! *accepts* a pre-built scanner and wraps it in `YaraScannerExecutor`; it
//! constructs nothing here. Static source loading (`YaraScanner::load_source_text`)
//! is allowed because it only reads text so every lane gets identical source
//! and digest.

mod support;

use synvoid_repo_guards::Violations;

const MALWARE_SCANNER: &str = "crates/synvoid-upload/src/malware_scanner.rs";
const INIT_WAF: &str = "src/worker/unified_server/init_waf.rs";

/// `YaraScanner::<name>` call sites permitted in the production code.
const ALLOWED_SCANNER_CALLS: &[&str] = &["load_source_text"];

fn scanner_calls(code: &str) -> Vec<String> {
    let mut calls = Vec::new();
    let mut rest = code;
    while let Some(index) = rest.find("YaraScanner::") {
        let after = &rest[index + "YaraScanner::".len()..];
        let name: String = after
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .collect();
        calls.push(name);
        rest = after;
    }
    calls
}

fn check_file(rel: &str, violations: &mut Violations) {
    let code = support::production_code(rel);

    for call in scanner_calls(&code) {
        if !ALLOWED_SCANNER_CALLS.contains(&call.as_str()) {
            violations.push(format!(
                "{rel} calls `YaraScanner::{call}`; the production upload path must construct backends behind `dyn YaraExecutor` (allowed: {ALLOWED_SCANNER_CALLS:?})"
            ));
        }
    }
}

#[test]
fn upload_scanner_programs_against_the_executor_trait() {
    let code = support::production_code(MALWARE_SCANNER);
    let mut violations = Violations::new();

    // The scanner's own field is the seam: it must hold the trait object, not
    // a concrete `YaraScanner`. This is narrower than a file-wide presence
    // check, which would still pass if only `with_executor` kept the trait.
    match support::span_between(&code, "struct MalwareScanner {", "\n}") {
        Some(fields) if fields.contains("Arc<dyn YaraExecutor>") => {
            if fields.contains("YaraScanner") {
                violations.push(format!(
                    "{MALWARE_SCANNER} `MalwareScanner` stores a concrete `YaraScanner`; the upload path must hold `Arc<dyn YaraExecutor>`"
                ));
            }
        }
        _ => violations.push(format!(
            "{MALWARE_SCANNER} `MalwareScanner` no longer stores `Arc<dyn YaraExecutor>`; the scan path would be backend-specific"
        )),
    }
    if !code.contains("struct YaraScannerExecutor") || !code.contains("Arc<YaraScanner>") {
        violations.push(format!(
            "{MALWARE_SCANNER} lost the documented `YaraScannerExecutor` compatibility adapter"
        ));
    }
    if !code.contains("YaraExecutionMode") {
        violations.push(format!(
            "{MALWARE_SCANNER} no longer reports `YaraExecutionMode`; `/health` and the auto-window policy cannot name the lane"
        ));
    }
    if !code.contains("max_scan_input_bytes") {
        violations.push(format!(
            "{MALWARE_SCANNER} no longer exposes `max_scan_input_bytes`; the upload policy could not window above the lane bound"
        ));
    }
    if !code.contains(".scan(&self.yara_rules_id") {
        violations.push(format!(
            "{MALWARE_SCANNER} no longer scans through the executor with the configured rules id"
        ));
    }
    // The compatibility adapter stays documented and single-purpose: it
    // accepts a pre-built scanner and is the only place `scan_bytes` is called
    // directly.
    if !code.contains("fn with_yara") || !code.contains("YaraScannerExecutor") {
        violations.push(format!(
            "{MALWARE_SCANNER} lost the documented `with_yara`/`YaraScannerExecutor` compatibility constructor"
        ));
    }

    check_file(MALWARE_SCANNER, &mut violations);
    violations.assert_ok("upload executor seam");
}

#[test]
fn worker_composition_selects_the_executor_by_mode() {
    let code = support::production_code(INIT_WAF);
    let mut violations = Violations::new();

    if !code.contains("Arc<dyn YaraExecutor>") {
        violations.push(format!(
            "{INIT_WAF} no longer builds an `Arc<dyn YaraExecutor>`"
        ));
    }
    if !code.contains("YaraExecutionMode::parse") {
        violations.push(format!(
            "{INIT_WAF} no longer parses `YaraExecutionMode`; a typo could silently select the default engine"
        ));
    }
    for variant in [
        "YaraExecutionMode::InProcess",
        "YaraExecutionMode::Jail",
        "YaraExecutionMode::CpuOffload",
    ] {
        if !code.contains(variant) {
            violations.push(format!(
                "{INIT_WAF} does not select `{variant}`; composition must own every mode"
            ));
        }
    }

    check_file(INIT_WAF, &mut violations);
    violations.assert_ok("worker executor selection");
}
