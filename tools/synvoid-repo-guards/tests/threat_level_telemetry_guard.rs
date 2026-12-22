//! Threat-level production telemetry must stay wired into the WAF request path.

mod support;

use synvoid_repo_guards::Violations;

const WAF_CORE: &str = "src/waf/mod.rs";
const SERVICE_ASSEMBLY: &str = "src/server/service_assembly.rs";

#[test]
fn waf_core_feeds_threat_level_telemetry() {
    let code = support::production_code(WAF_CORE);
    let mut violations = Violations::new();

    for needle in [
        "tl.record_request()",
        "tl.record_rate_limit_hit()",
        "tl.record_blocked()",
    ] {
        if !code.contains(needle) {
            violations.push(format!(
                "{WAF_CORE} must call `{needle}` so threat scoring sees live traffic"
            ));
        }
    }

    violations.assert_ok("threat level WAF telemetry");
}

#[test]
fn history_sampler_is_registered() {
    let code = support::production_code(SERVICE_ASSEMBLY);
    let mut violations = Violations::new();

    if !code.contains("record_history_sample()") {
        violations.push(format!(
            "{SERVICE_ASSEMBLY} must schedule `record_history_sample()` on a maintenance task"
        ));
    }

    if !code.contains("shaper.set_threat_level") {
        violations.push(format!(
            "{SERVICE_ASSEMBLY} must call `shaper.set_threat_level` when threat level changes"
        ));
    }

    violations.assert_ok("threat level history sampler");
}
