//! Residual Phase 06 guard: the honeypot controller is composed and stopped.
//!
//! Three seams have to stay attached or the feature silently regresses:
//!
//! * `src/server/listener_tasks.rs` hands the runtime to the admin state, so
//!   `/honeypot/status` and `/honeypot/control` see the live controller;
//! * the worker composition builds the controller from the runner (and the
//!   mesh facade over the same `PortManager`) and starts the startup runner
//!   through the controller, not as a `legacy_handles` entry;
//! * worker shutdown stops the honeypot through the controller *before* the
//!   abort-remaining-handles step, so a queued writer row is drained rather
//!   than dropped.

mod support;

use synvoid_repo_guards::Violations;

const LISTENER_TASKS: &str = "src/server/listener_tasks.rs";
const STARTUP_PLAN: &str = "src/worker/unified_server/startup_plan.rs";
const INIT_WAF: &str = "src/worker/unified_server/init_waf.rs";
const SHUTDOWN: &str = "src/worker/unified_server/shutdown_executor.rs";

#[test]
fn admin_state_receives_the_honeypot_runtime() {
    let code = support::production_code(LISTENER_TASKS);
    let mut violations = Violations::new();

    if !code.contains("set_honeypot_runtime") {
        violations.push(format!(
            "{LISTENER_TASKS} no longer calls `set_honeypot_runtime`; the admin control/status endpoints would read an empty slot"
        ));
    }

    violations.assert_ok("honeypot admin attachment");
}

#[test]
fn worker_composition_builds_and_attaches_the_controller() {
    let code = support::production_code(INIT_WAF);
    let mut violations = Violations::new();

    if !code.contains("fn build_port_honeypot") {
        violations.push(format!(
            "{INIT_WAF} no longer defines `build_port_honeypot`"
        ));
    }
    if !code.contains("PortHoneypotController::from_runner") {
        violations.push(format!(
            "{INIT_WAF} no longer builds the controller with `PortHoneypotController::from_runner`; the admin/mesh paths would not share the runner's `PortManager`"
        ));
    }
    if !code.contains("HoneypotMeshController::new") {
        violations.push(format!(
            "{INIT_WAF} no longer builds `HoneypotMeshController::new` over the runner's `PortManager`"
        ));
    }
    if !code.contains("HoneypotRuntime::new") {
        violations.push(format!(
            "{INIT_WAF} no longer constructs a `HoneypotRuntime`; disabled/failed/running would not be distinguishable"
        ));
    }
    // One task owner: the mesh facade must be built over the runner's own
    // port model, not a second one.
    if !code.contains("port_manager().clone()") {
        violations.push(format!(
            "{INIT_WAF} no longer passes the runner's `port_manager().clone()` to the mesh facade"
        ));
    }

    violations.assert_ok("honeypot controller composition");
}

#[test]
fn startup_runner_is_controller_owned_not_a_legacy_handle() {
    let code = support::production_code(STARTUP_PLAN);
    let mut violations = Violations::new();

    if !code.contains("set_honeypot_runtime(Some(") {
        violations.push(format!(
            "{STARTUP_PLAN} no longer attaches the honeypot runtime to the unified server"
        ));
    }
    if !code.contains("spawn_owned_runner()") {
        violations.push(format!(
            "{STARTUP_PLAN} no longer calls `spawn_owned_runner()`; the startup runner would not be controller-owned"
        ));
    }
    if code.contains("spawn_port_honeypot") {
        violations.push(format!(
            "{STARTUP_PLAN} spawns the honeypot through `spawn_port_honeypot`; that handle is not owned by the controller, so shutdown would abort it mid-drain"
        ));
    }

    violations.assert_ok("honeypot startup ownership");
}

#[test]
fn shutdown_stops_the_honeypot_before_aborting_remaining_handles() {
    let code = support::production_code(SHUTDOWN);
    let raw = support::read_repo(SHUTDOWN);
    let mut violations = Violations::new();

    let Some(stop_body) = support::span_between(
        &code,
        "pub(crate) async fn stop_honeypot_runtime(",
        "pub async fn execute_worker_shutdown(",
    ) else {
        violations.push(format!(
            "{SHUTDOWN} no longer defines `stop_honeypot_runtime`"
        ));
        violations.assert_ok("honeypot shutdown ordering");
        return;
    };

    if !stop_body.contains("controller.stop()") {
        violations.push(format!(
            "{SHUTDOWN} `stop_honeypot_runtime` does not call `controller.stop()`; the writer would not be drained"
        ));
    }
    if !stop_body.contains("has_task()") {
        violations.push(format!(
            "{SHUTDOWN} `stop_honeypot_runtime` no longer checks `has_task()`; a never-started runtime must be a fast no-op"
        ));
    }

    // Ordering on code, not comments: the stop call must appear before the
    // abort-remaining-handles loop.
    let stop_call = code.rfind("stop_honeypot_runtime(");
    let abort = code.find("handle.abort()");
    match (stop_call, abort) {
        (Some(stop_call), Some(abort)) if stop_call < abort => {}
        (Some(_), Some(_)) => violations.push(format!(
            "{SHUTDOWN} aborts remaining handles before stopping the honeypot; a queued writer row would be dropped"
        )),
        _ => violations.push(format!(
            "{SHUTDOWN} is missing either the `stop_honeypot_runtime(` call or the abort-remaining-handles loop"
        )),
    }

    // The live step marker must still name Step 9, and the stop step must
    // precede it. This mirrors the in-file test so a rename cannot quietly
    // move the honeypot after the abort step.
    const STEP_NINE: &str = "// Step 9: Abort and await any remaining non-migrated task handles.";
    let Some(step_nine) = raw.find(STEP_NINE) else {
        violations.push(format!(
            "{SHUTDOWN} lost the `Step 9: Abort ...` marker; shutdown order is no longer pinned"
        ));
        violations.assert_ok("honeypot shutdown ordering");
        return;
    };
    let Some(stop_step) = raw.find("// Step 8.5: Stop the port honeypot") else {
        violations.push(format!(
            "{SHUTDOWN} lost the `Step 8.5: Stop the port honeypot` marker"
        ));
        violations.assert_ok("honeypot shutdown ordering");
        return;
    };
    if stop_step > step_nine {
        violations.push(format!(
            "{SHUTDOWN} runs the honeypot stop step after Step 9; it must precede the abort step"
        ));
    }

    violations.assert_ok("honeypot shutdown ordering");
}
