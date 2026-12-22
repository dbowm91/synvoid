//! Port honeypot AI responders are intentionally unwired in production composition.

mod support;

use synvoid_repo_guards::Violations;

const INIT_WAF: &str = "src/worker/unified_server/init_waf.rs";

#[test]
fn build_port_honeypot_does_not_embed_ai_provider_transport() {
    let code = support::production_code(INIT_WAF);
    let mut violations = Violations::new();

    if code.contains("AiProviderTransport") {
        violations.push(format!(
            "{INIT_WAF} must not construct `AiProviderTransport` until composition owns provider wiring (see docs/FEATURE_STATUS.md)"
        ));
    }

    violations.assert_ok("honeypot AI transport defer");
}
