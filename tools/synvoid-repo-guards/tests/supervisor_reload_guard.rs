//! Guard supervisor-mediated config reload distribution and honest admin wording.

use std::fs;

use synvoid_repo_guards::{workspace_root, Violations};

fn function_body<'a>(source: &'a str, signature: &str) -> Option<&'a str> {
    let start = source.find(signature)?;
    let tail = &source[start..];
    let opening = tail.find('{')?;
    let mut depth = 0usize;
    for (offset, byte) in tail[opening..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&tail[opening + 1..opening + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn files_under(path: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![path.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

#[test]
fn reload_distribution_and_admin_messages_stay_truthful() {
    let root = workspace_root();
    let commands = fs::read_to_string(root.join("src/supervisor/commands.rs"))
        .expect("read supervisor commands");
    let admin = fs::read_to_string(root.join("src/admin/handlers/config.rs"))
        .expect("read admin config handler");
    let process_docs = fs::read_to_string(root.join("docs/PROCESS_MANAGEMENT.md"))
        .expect("read process management docs");
    let api = fs::read_to_string(root.join("src/supervisor/api.rs"))
        .expect("read supervisor gRPC control plane");
    let reload_module = fs::read_to_string(root.join("src/supervisor/reload.rs"))
        .expect("read shared supervisor reload module");
    let mut violations = Violations::new();

    let reload_arm = commands
        .split("SupervisorCommand::ReloadConfig => {")
        .nth(1)
        .and_then(|tail| tail.split("SupervisorCommand::HealthCheck =>").next())
        .unwrap_or_default();
    if !reload_arm.contains("reload_supervisor_and_broadcast(") {
        violations.push(
            "ReloadConfig command arm does not use the shared reload+broadcast helper".to_string(),
        );
    }

    // The gRPC control plane is a second reload entry point. It must use the
    // same helper: the pre-corrective body called `reload_all()` (site files
    // only) and returned a hardcoded success.
    match function_body(&api, "async fn reload_config(") {
        Some(body) => {
            if !body.contains("reload_supervisor_and_broadcast(") {
                violations.push(
                    "gRPC reload_config does not use the shared reload+broadcast helper"
                        .to_string(),
                );
            }
            if body.contains("reload_all()") {
                violations.push(
                    "gRPC reload_config still re-reads site files only via reload_all()"
                        .to_string(),
                );
            }
            if body.contains("success: true") {
                violations
                    .push("gRPC reload_config still hardcodes a successful response".to_string());
            }
        }
        None => violations.push("could not find gRPC reload_config body".to_string()),
    }

    for (needle, what) in [
        ("reload_from_disk()", "does not re-read main.toml from disk"),
        ("broadcast_config_reload(", "does not broadcast to workers"),
    ] {
        if !reload_module.contains(needle) {
            violations.push(format!("shared supervisor reload {what}"));
        }
    }

    for (handler, signature) in [
        ("update_main_config", "pub async fn update_main_config("),
        (
            "update_supervisor_config",
            "pub async fn update_supervisor_config(",
        ),
    ] {
        match function_body(&admin, signature) {
            Some(body) => {
                if body.contains("pm.broadcast_config_reload")
                    || body.contains("pm.reload_config()")
                {
                    violations.push(format!(
                        "{handler} retains an unreachable ProcessManager reload call"
                    ));
                }
            }
            None => violations.push(format!("could not find {handler} body")),
        }
    }

    for path in files_under(&root.join("src")) {
        if path.extension().is_some_and(|extension| extension == "rs") {
            if let Ok(source) = fs::read_to_string(&path) {
                if source.contains(".worker_reload") {
                    violations.push(format!(
                        "{} still references the dead .worker_reload marker",
                        path.strip_prefix(&root).unwrap_or(&path).display()
                    ));
                }
            }
        }
    }

    for phrase in ["Fleet reload", "Local reload"] {
        if !process_docs.contains(phrase) {
            violations.push(format!("docs/PROCESS_MANAGEMENT.md is missing `{phrase}`"));
        }
    }

    violations.assert_ok("supervisor config reload distribution");
}
