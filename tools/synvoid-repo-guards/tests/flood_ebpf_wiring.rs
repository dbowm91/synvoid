//! Ensures the Linux `flood-ebpf` userspace loader is constructed at unified-server startup.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

const COMPOSE: &str = "src/waf/flood/compose.rs";
const RESOURCES: &str = "src/server/resources.rs";
const EBPF_MODULE: &str = "src/waf/flood/ebpf_flood.rs";

#[test]
fn unified_server_builds_shared_flood_protector_for_http_listeners() {
    let root = workspace_root();
    let resources = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(RESOURCES)).expect("read server resources"),
    ));

    let mut violations = Violations::new();
    if !resources.contains("build_listener_flood_protector") {
        violations.push(format!(
            "{RESOURCES} must build a shared listener FloodProtector for HTTP/TCP/UDP accept paths"
        ));
    }
    if !resources.contains("set_flood_protector") {
        violations.push(format!(
            "{RESOURCES} must attach the FloodProtector to WafCore via set_flood_protector"
        ));
    }
    violations.assert_ok("shared listener flood protector");
}

#[test]
fn flood_ebpf_loader_has_gated_startup_construction_site() {
    let root = workspace_root();
    let compose = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(COMPOSE)).expect("read flood compose"),
    ));
    let ebpf = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(EBPF_MODULE)).expect("read ebpf flood module"),
    ));

    let mut violations = Violations::new();
    if !compose.contains("feature = \"flood-ebpf\"") {
        violations.push(format!(
            "{COMPOSE} must gate eBPF flood wiring on the flood-ebpf feature"
        ));
    }
    if !compose.contains("EbpfSynFloodProtector::new") {
        violations.push(format!(
            "{COMPOSE} must construct EbpfSynFloodProtector when the flood-ebpf feature is enabled"
        ));
    }
    if !compose.contains("enable()") {
        violations.push(format!(
            "{COMPOSE} must call enable() to attach the XDP program during startup"
        ));
    }
    if !ebpf.contains("SynFloodBackend") {
        violations.push(format!(
            "{EBPF_MODULE} must implement SynFloodBackend for accept-path fallback integration"
        ));
    }
    violations.assert_ok("flood-ebpf startup wiring");
}

#[test]
fn compose_falls_back_to_userspace_without_kernel_support() {
    let root = workspace_root();
    let compose = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(COMPOSE)).expect("read flood compose"),
    ));

    let mut violations = Violations::new();
    if !compose.contains("SynFloodBackendWrapper::new") {
        violations.push(format!(
            "{COMPOSE} must fall back to SynFloodBackendWrapper::new when eBPF is unavailable"
        ));
    }
    violations.assert_ok("flood compose userspace fallback");
}

#[test]
fn default_flood_ebpf_build_ships_bundled_bytecode() {
    let root = workspace_root();
    let bundled = root.join("assets/ebpf/synvoid-flood.bpf");
    assert!(
        bundled.is_file(),
        "default flood-ebpf builds require checked-in bytecode at {}",
        bundled.display()
    );
    let ebpf = std::fs::read_to_string(root.join(EBPF_MODULE)).expect("read ebpf flood module");
    assert!(
        ebpf.contains("include_bytes!(concat!(env!(\"OUT_DIR\"), \"/synvoid-flood\"))"),
        "{EBPF_MODULE} must embed OUT_DIR bytecode from build.rs"
    );
}
