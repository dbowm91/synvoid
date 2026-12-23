//! HTTP/3 remains qualified on the single UnifiedServerWorker path until
//! multi-worker QUIC state sharing is proven safe.
use std::fs;

use synvoid_repo_guards::{workspace_root, Violations};

#[test]
fn multi_worker_http3_rejection_is_enforced_at_startup_plan() {
    let source = fs::read_to_string(workspace_root().join("src/server/startup_plan.rs"))
        .expect("startup_plan.rs");

    let mut violations = Violations::new();
    for needle in [
        "worker_count > 1",
        "listener.http3",
        "InvalidFeatureCombination",
        "HTTP/3 with unified_server_workers > 1 is not qualified",
    ] {
        if !source.contains(needle) {
            violations.push(format!(
                "src/server/startup_plan.rs must retain the multi-worker HTTP/3 guard ({needle})"
            ));
        }
    }
    violations.assert_ok("multi_worker_http3_rejection_is_enforced_at_startup_plan");
}
