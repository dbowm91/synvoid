//! Keep the legacy-location sentinel confined to the compatibility adapters and resolver.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

#[test]
fn legacy_location_sentinel_has_only_the_fail_closed_producers_and_resolver() {
    let root = workspace_root();
    let ipc = std::fs::read_to_string(root.join("crates/synvoid-ipc/src/ipc.rs"))
        .expect("read IPC source");
    let worker = std::fs::read_to_string(root.join("src/worker/response_builder.rs"))
        .expect("read response builder source");
    let ipc = prepare_for_scanning(&strip_comments(&ipc));
    let worker = prepare_for_scanning(&strip_comments(&worker));
    let sentinel = "LEGACY_LOCATION_IDENTITY";
    let mut violations = Violations::new();

    if ipc.matches(sentinel).count() != 3 {
        violations.push(format!(
            "IPC must declare and reference the sentinel only in its two legacy conversions; saw {} references",
            ipc.matches(sentinel).count()
        ));
    }
    if worker.matches(sentinel).count() != 2 {
        violations.push(format!(
            "worker must import and use the sentinel only in resolve_location_root; saw {} references",
            worker.matches(sentinel).count()
        ));
    }

    violations.assert_ok("legacy location identity confinement");
}
