//! Checks that the admin-router mount state matches its operator-facing
//! authority documentation. A behavioral test cannot establish that an
//! unmounted documented surface is available, so this guard compares the
//! production call sites with the documented shipping marker.

use std::fs;
use std::path::Path;

use synvoid_repo_guards::{workspace_root, Violations};

/// The binding doc that carries the authority model.
const AUTHORITY_DOC: &str = "architecture/admin_control_plane_authority.md";

/// Marker that must exist while the router is unmounted.
const NOT_MOUNTED_MARKER: &str = "Shipping status: NOT MOUNTED IN THE BINARY";

/// The public entry point whose reachability is in question.
const ROUTER_FN: &str = "create_admin_router";

/// Source roots scanned for production callers. `tests/` is excluded: the whole
/// point is that only tests call it.
const SOURCE_ROOTS: &[&str] = &["src"];

/// Does anything outside test code call the router?
fn has_production_caller() -> (bool, String) {
    let root = workspace_root();
    let mut callers = Vec::new();

    for dir in SOURCE_ROOTS {
        let walk = root.join(dir);
        let Ok(_) = std::fs::read_dir(&walk) else {
            continue;
        };
        let mut stack = vec![walk];
        while let Some(current) = stack.pop() {
            let Ok(read) = std::fs::read_dir(&current) else {
                continue;
            };
            for entry in read.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                for (idx, line) in text.lines().enumerate() {
                    let trimmed = line.trim_start();
                    if trimmed.starts_with("//") {
                        continue;
                    }
                    // The definition itself does not count as a caller.
                    if trimmed.contains(&format!("fn {ROUTER_FN}")) {
                        continue;
                    }
                    if trimmed.contains(ROUTER_FN) {
                        callers.push(format!(
                            "{}:{}",
                            path.strip_prefix(&root).unwrap_or(&path).display(),
                            idx + 1
                        ));
                    }
                }
            }
        }
    }

    let mounted = !callers.is_empty();
    (mounted, callers.join(", "))
}

/// The mount state and the documented shipping marker must agree.
#[test]
fn admin_surface_mounting_pairing() {
    let root = workspace_root();
    let doc_path = root.join(AUTHORITY_DOC);
    let mut violations = Violations::new();

    if !Path::new(&doc_path).exists() {
        violations.push(format!(
            "{AUTHORITY_DOC} is in this guard's scope but no longer exists; \
             re-scope the gate rather than letting it silently stop covering it"
        ));
        violations.assert_ok("admin_surface_mounting_pairing");
        return;
    }

    let (mounted, callers) = has_production_caller();
    let doc = fs::read_to_string(&doc_path).unwrap_or_default();
    let declares_not_mounted = doc.contains(NOT_MOUNTED_MARKER);

    if mounted && declares_not_mounted {
        violations.push(format!(
            "`{ROUTER_FN}` now has production caller(s) ({callers}) but \
             {AUTHORITY_DOC} still carries \"{NOT_MOUNTED_MARKER}\". Either the \
             notice is stale or the router is wired; reconcile them in this commit."
        ));
    }

    if !mounted && !declares_not_mounted {
        violations.push(format!(
            "`{ROUTER_FN}` has no production caller (only tests reference it), yet \
             {AUTHORITY_DOC} does not say so. The doc reads as a description of \
             the shipped control plane. Add the \"{NOT_MOUNTED_MARKER}\" notice, \
             or mount the router."
        ));
    }

    violations.assert_ok("admin_surface_is_not_mounted");
}

/// The operator-facing feature matrix must describe the admin API as
/// shipped. This is the document an operator reads to decide what a build
/// actually does. Since the router is mounted, a stale "Not shipped" marker
/// is the drift this gate refuses.
#[test]
fn feature_status_advertises_the_mounted_admin_api() {
    let root = workspace_root();
    let rel = "docs/FEATURE_STATUS.md";
    let mut violations = Violations::new();

    let Ok(text) = fs::read_to_string(root.join(rel)) else {
        violations.push(format!("{rel} could not be read"));
        violations.assert_ok("feature_status_advertises_the_mounted_admin_api");
        return;
    };

    let mut saw_row = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with('|') || !trimmed.contains("Admin HTTP API") {
            continue;
        }
        saw_row = true;
        if trimmed.contains("Not shipped") {
            violations.push(format!(
                "{rel} still marks the Admin HTTP API \"Not shipped\" although \
                 `{ROUTER_FN}` is mounted: {trimmed}"
            ));
        }
    }
    if !saw_row {
        violations.push(format!(
            "{rel} has no Admin HTTP API row; the mounted control plane must be documented"
        ));
    }

    violations.assert_ok("feature_status_advertises_the_mounted_admin_api");
}
