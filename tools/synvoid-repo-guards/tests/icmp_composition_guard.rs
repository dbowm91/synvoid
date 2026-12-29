//! ICMP filter manager must be composed at startup and handed to admin state.

mod support;

use synvoid_repo_guards::Violations;

const INIT_WAF: &str = "src/worker/unified_server/init_waf.rs";
const STARTUP_PLAN: &str = "src/worker/unified_server/startup_plan.rs";
const LISTENER_TASKS: &str = "src/server/listener_tasks.rs";

#[test]
fn icmp_manager_is_built_during_worker_startup() {
    let init = support::production_code(INIT_WAF);
    let startup = support::production_code(STARTUP_PLAN);
    let mut violations = Violations::new();

    if !init.contains("fn build_icmp_filter") {
        violations.push(format!(
            "{INIT_WAF} no longer defines `build_icmp_filter`; the admin ICMP API would stay uninitialized"
        ));
    }
    if !init.contains("build_manager_from_app_config") {
        violations.push(format!(
            "{INIT_WAF} no longer constructs the manager via `compose::build_manager_from_app_config`"
        ));
    }
    if !startup.contains("build_icmp_filter") {
        violations.push(format!(
            "{STARTUP_PLAN} no longer calls `build_icmp_filter` during worker startup"
        ));
    }
    if !startup.contains("set_icmp_filter") {
        violations.push(format!(
            "{STARTUP_PLAN} no longer attaches the ICMP manager to `UnifiedServer`"
        ));
    }

    violations.assert_ok("icmp startup composition");
}

#[test]
fn admin_state_receives_the_icmp_filter_manager() {
    let code = support::production_code(LISTENER_TASKS);
    let mut violations = Violations::new();

    if !code.contains("get_icmp_filter") {
        violations.push(format!(
            "{LISTENER_TASKS} no longer reads `get_icmp_filter` for admin state construction"
        ));
    }
    if code.contains("#[cfg(feature = \"icmp-filter\")]\n            None,") {
        violations.push(format!(
            "{LISTENER_TASKS} still passes `None` for icmp_filter when the feature is enabled"
        ));
    }

    violations.assert_ok("icmp admin attachment");
}
