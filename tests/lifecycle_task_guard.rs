//! Root-test ownership: STATIC_POLICY
//! Long-lived worker and supervisor tasks must be registered, cooperatively
//! cancellable, or explicitly allowlisted with a rationale. Mesh per-event and
//! per-connection spawns are outside this long-lived task audit.

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        if path.join("Cargo.toml").exists() {
            let content = fs::read_to_string(path.join("Cargo.toml")).unwrap_or_default();
            if content.contains("[workspace]") {
                return path;
            }
        }
        if !path.pop() {
            panic!("Could not find workspace root");
        }
    }
}

fn collect_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !dir.exists() {
        return files;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            files.extend(collect_rs_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    files
}

/// Strip string literals, line comments (`//`), and block comments (`/* */`).
/// Preserves string content (used by background/supervisor spawn audits).
fn strip_comments(content: &str) -> String {
    let mut result = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '/' if chars.peek() == Some(&'/') => {
                while let Some(&next) = chars.peek() {
                    if next == '\n' {
                        break;
                    }
                    chars.next();
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut depth = 1;
                while depth > 0 {
                    match chars.next() {
                        Some('/') if chars.peek() == Some(&'*') => {
                            chars.next();
                            depth += 1;
                        }
                        Some('*') if chars.peek() == Some(&'/') => {
                            chars.next();
                            depth -= 1;
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
            }
            '"' => {
                result.push(ch);
                loop {
                    match chars.next() {
                        Some('\\') => {
                            result.push('\\');
                            if let Some(c) = chars.next() {
                                result.push(c);
                            }
                        }
                        Some('"') => {
                            result.push('"');
                            break;
                        }
                        Some(c) => result.push(c),
                        None => break,
                    }
                }
            }
            _ => result.push(ch),
        }
    }
    result
}

/// Strip comments AND string-literal contents (string bodies are discarded).
/// Used by the unified-server lifecycle audits to avoid false matches inside
/// string constants.
fn strip_comments_and_strings(content: &str) -> String {
    let mut result = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '/' if chars.peek() == Some(&'/') => {
                while let Some(&next) = chars.peek() {
                    if next == '\n' {
                        break;
                    }
                    chars.next();
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut depth = 1;
                while depth > 0 {
                    match chars.next() {
                        Some('/') if chars.peek() == Some(&'*') => {
                            chars.next();
                            depth += 1;
                        }
                        Some('*') if chars.peek() == Some(&'/') => {
                            chars.next();
                            depth -= 1;
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
            }
            '"' => loop {
                match chars.next() {
                    Some('\\') => {
                        chars.next();
                    }
                    Some('"') => break,
                    Some(_) => {}
                    None => break,
                }
            },
            _ => result.push(ch),
        }
    }
    result
}

/// Strip `#[cfg(test)] mod tests { ... }` blocks so test-only spawns are ignored.
fn strip_cfg_test_modules(content: &str) -> String {
    let mut result = String::with_capacity(content.len());
    let mut depth: i32 = 0;
    let mut in_test_module = false;
    let mut chars = content.chars().peekable();

    while let Some(ch) = chars.next() {
        if !in_test_module {
            result.push(ch);
            if ch == '#' {
                let rest: String = chars.clone().take(20).collect();
                if rest.starts_with("[cfg(test)]") {
                    let mut skip = String::new();
                    skip.push(ch);
                    for _ in 0..11 {
                        skip.push(chars.next().unwrap_or('\0'));
                    }
                    result.push_str(&skip[1..]);
                    // Skip any additional #[...] attributes before mod
                    loop {
                        let remaining: String = chars.clone().take(20).collect();
                        let trimmed = remaining.trim_start();
                        if trimmed.starts_with("#[") {
                            // Consume the attribute without adding to result
                            for c in chars.by_ref() {
                                if c == ']' {
                                    break;
                                }
                            }
                        } else {
                            break;
                        }
                    }
                    let remaining: String = chars.clone().take(10).collect();
                    if remaining.trim_start().starts_with("mod ")
                        || remaining.trim_start().starts_with("mod{")
                    {
                        in_test_module = true;
                        depth = 0;
                        loop {
                            let c = chars.next().unwrap_or('\0');
                            if c == '{' {
                                depth = 1;
                                break;
                            }
                            if c == ';' {
                                break;
                            }
                        }
                    }
                }
            }
        } else {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth <= 0 {
                        in_test_module = false;
                    }
                }
                _ => {}
            }
        }
    }
    result
}

fn enclosing_function(content: &str, line_num: usize) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    for i in (0..line_num).rev() {
        let line = lines[i].trim();
        for prefix in &["pub async fn ", "async fn ", "pub fn ", "fn "] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let name = rest
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .split('<')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

fn is_in_test_or_dead_code(content: &str, line_num: usize) -> bool {
    let lines: Vec<&str> = content.lines().take(line_num).collect();
    let mut cfg_test_depth: i32 = -1;
    let mut cfg_any_depth: i32 = -1;
    let mut brace_depth: i32 = 0;

    for line in &lines {
        if line.contains("#[cfg(test)]") {
            cfg_test_depth = brace_depth;
        }
        if line.contains("#[cfg(any())]") {
            cfg_any_depth = brace_depth;
        }
        for c in line.chars() {
            match c {
                '{' => brace_depth += 1,
                '}' => {
                    brace_depth -= 1;
                    if cfg_test_depth >= 0 && brace_depth <= cfg_test_depth {
                        cfg_test_depth = -1;
                    }
                    if cfg_any_depth >= 0 && brace_depth <= cfg_any_depth {
                        cfg_any_depth = -1;
                    }
                }
                _ => {}
            }
        }
    }

    cfg_test_depth >= 0 || cfg_any_depth >= 0
}

fn has_cancel_select(content: &str) -> bool {
    content.contains("select!")
        && (content.contains("shutdown")
            || content.contains("cancel")
            || content.contains("running")
            || content.contains("child_token")
            || content.contains("is_running"))
}

/// Read a file relative to the workspace root.
fn read_file(path: &str) -> String {
    let root = workspace_root();
    let full = root.join(path);
    fs::read_to_string(&full).unwrap_or_else(|e| panic!("Failed to read {}: {}", full.display(), e))
}

/// Extract a section of a file starting from the first occurrence of `marker`.
fn find_section<'a>(content: &'a str, marker: &str) -> &'a str {
    let start = content
        .find(marker)
        .unwrap_or_else(|| panic!("Marker '{}' not found in content", marker));
    &content[start..]
}

/// Recursively find all `.rs` files under the given directories.
fn rust_files_under(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                files.extend(rust_files_under(&[path]));
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    files
}

/// Collect lines with their 1-indexed line numbers from cleaned text.
#[allow(dead_code)]
fn cleaned_lines(cleaned: &str) -> Vec<(usize, &str)> {
    cleaned
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect()
}

// Allowlist: (file_suffix, function_name) where tokio::spawn is acceptable

const SPAWN_FUNCTION_ALLOWLIST: &[(&str, &str)] = &[
    // One-shot initialization spawns
    ("init_mesh.rs", "init_mesh_and_threat_intel"),
    ("init_apps.rs", "spawn_granian_supervisors"),
    ("feed_client.rs", "start_background_fetching"),
    // Port honeypot has internal shutdown_tx
    ("init_waf.rs", "spawn_port_honeypot"),
    // Shared connection heartbeat (fire-and-forget, documented as known issue)
    ("state.rs", "start_shared_connection_heartbeat"),
    // Combined shutdown signal propagation (short-lived)
    ("mod.rs", "register_mesh_generation_support"),
];

/// Files where interval loops must have cancellation select.
const INTERVAL_AUDIT_PATHS: &[&str] = &["src/waf/threat_intel/"];

#[test]
fn tokio_spawn_in_worker_paths_has_owner_or_is_allowlisted() {
    let root = workspace_root();

    let mut violations = Vec::new();

    let dirs = ["src/worker/unified_server/", "src/waf/threat_intel/"];

    for dir in &dirs {
        let path = root.join(dir);
        for file in collect_rs_files(&path) {
            let content = fs::read_to_string(&file).unwrap_or_default();
            let cleaned = strip_cfg_test_modules(&content);
            let cleaned = strip_comments(&cleaned);
            let rel_path = file.strip_prefix(&root).unwrap_or(&file);
            let path_str = rel_path.to_string_lossy();

            for (line_num, line) in cleaned.lines().enumerate() {
                let trimmed = line.trim();
                if !trimmed.contains("tokio::spawn") {
                    continue;
                }

                if is_in_test_or_dead_code(&cleaned, line_num + 1) {
                    continue;
                }

                let func_name = enclosing_function(&cleaned, line_num + 1).unwrap_or_default();

                let allowed = SPAWN_FUNCTION_ALLOWLIST
                    .iter()
                    .any(|(suffix, func)| path_str.ends_with(suffix) && func_name == *func)
                    || path_str.contains("task_registry"); // Registry module itself

                if !allowed {
                    violations.push(format!(
                        "{}:{}: tokio::spawn in '{}' without owner registration",
                        path_str,
                        line_num + 1,
                        func_name
                    ));
                }
            }
        }
    }

    if !violations.is_empty() {
        panic!(
            "Found tokio::spawn calls without owner registration in worker paths:\n{}",
            violations.join("\n")
        );
    }
}

#[test]
fn interval_loops_have_cancellation_select() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for dir in INTERVAL_AUDIT_PATHS {
        let path = root.join(dir);
        for file in collect_rs_files(&path) {
            let content = fs::read_to_string(&file).unwrap_or_default();
            let cleaned = strip_cfg_test_modules(&content);
            let cleaned = strip_comments(&cleaned);

            let lines: Vec<&str> = cleaned.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                if !line.contains("interval(") {
                    continue;
                }

                let context_start = i.saturating_sub(5);
                let context_end = (i + 20).min(lines.len());
                let context: Vec<&str> = lines[context_start..context_end].to_vec();
                let context_str = context.join("\n");

                if context_str.contains("loop {") && !has_cancel_select(&context_str) {
                    let rel_path = file.strip_prefix(&root).unwrap_or(&file);
                    violations.push(format!(
                        "{}:{}: interval loop without cancellation select",
                        rel_path.to_string_lossy(),
                        i + 1
                    ));
                }
            }
        }
    }

    if !violations.is_empty() {
        panic!(
            "Found interval loops without cancellation select:\n{}",
            violations.join("\n")
        );
    }
}

#[test]
fn threat_feed_client_has_cancellation() {
    let root = workspace_root();
    let feed_path = root.join("src/waf/threat_intel/feed_client.rs");
    assert!(feed_path.exists(), "ThreatFeedClient file not found");

    let content = fs::read_to_string(&feed_path).unwrap();
    let cleaned = strip_comments(&content);

    assert!(
        cleaned.contains("select!"),
        "ThreatFeedClient::start_background_fetching must use tokio::select! for cancellation"
    );
    assert!(
        cleaned.contains("shutdown") || cleaned.contains("child_token"),
        "ThreatFeedClient must reference shutdown signal"
    );
    assert!(
        cleaned.contains("fn shutdown"),
        "ThreatFeedClient must expose shutdown() method"
    );
    assert!(
        cleaned.contains("fn join"),
        "ThreatFeedClient must expose join() method"
    );
}

#[test]
fn worker_task_registry_exists() {
    let root = workspace_root();
    let registry_path = root.join("src/worker/task_registry.rs");
    assert!(
        registry_path.exists(),
        "WorkerTaskRegistry module not found at src/worker/task_registry.rs"
    );

    let content = fs::read_to_string(&registry_path).unwrap();
    assert!(
        content.contains("pub struct WorkerTaskRegistry"),
        "WorkerTaskRegistry struct not found"
    );
    assert!(
        content.contains("pub fn spawn_critical"),
        "spawn_critical method not found"
    );
    assert!(
        content.contains("pub fn spawn_background"),
        "spawn_background method not found"
    );
    assert!(
        content.contains("pub async fn shutdown_and_join"),
        "shutdown_and_join method not found"
    );
    assert!(
        content.contains("pub fn child_token"),
        "child_token method not found"
    );
    assert!(
        content.contains("pub fn spawn_critical_result"),
        "spawn_critical_result method not found"
    );
    assert!(
        content.contains("pub fn subscribe_exits"),
        "subscribe_exits method not found"
    );
    assert!(
        content.contains("pub struct NamedTaskExit"),
        "NamedTaskExit struct not found"
    );
    assert!(
        content.contains("pub struct TaskId"),
        "TaskId struct not found"
    );
    assert!(
        content.contains("UnexpectedCompletion"),
        "UnexpectedCompletion variant not found"
    );
}

#[test]
fn managed_service_trait_exists() {
    let root = workspace_root();
    let registry_path = root.join("src/worker/task_registry.rs");
    let content = fs::read_to_string(registry_path).unwrap();

    assert!(
        content.contains("pub trait ManagedService"),
        "ManagedService trait not found"
    );
    assert!(
        content.contains("fn name(&self) -> &'static str"),
        "ManagedService::name not found"
    );
    assert!(
        content.contains("fn shutdown(&self)"),
        "ManagedService::shutdown not found"
    );
    assert!(
        content.contains("async fn join(&self)"),
        "ManagedService::join not found"
    );
}

#[test]
fn server_run_task_is_registry_owned() {
    let content = read_file("src/worker/unified_server/startup_plan.rs");
    assert!(
        content.contains("spawn_critical_result") && content.contains("server_run"),
        "Server run task must be registered under WorkerTaskRegistry via spawn_critical_result"
    );
}

#[test]
fn exit_receiver_subscribed_before_task_spawning() {
    let content = read_file("src/worker/unified_server/startup_plan.rs");
    let subscribe_pos = content
        .find("subscribe_exits()")
        .expect("subscribe_exits not found");
    let spawn_pos = content
        .find("spawn_heartbeat_task")
        .expect("spawn_heartbeat_task not found");
    assert!(
        subscribe_pos < spawn_pos,
        "Exit receiver must be subscribed before supervised tasks are spawned"
    );
}

#[test]
fn supervision_loop_handles_noncritical_exits() {
    let content = read_file("src/worker/unified_server/supervision_loop.rs");
    assert!(
        content.contains("is_fatal_exit"),
        "Supervision loop must use is_fatal_exit to distinguish critical from noncritical exits"
    );
    assert!(
        content.contains("Non-fatal task exit")
            || content.contains("nonfatal")
            || content.contains("non-fatal"),
        "Supervision loop must log non-fatal task exits"
    );
}

#[test]
fn bandwidth_persist_task_has_final_flush() {
    let content = read_file("src/worker/unified_server/lifecycle.rs");
    let persist_loop_end = content
        .find("persist_global_bandwidth_tracker();")
        .expect("persist call not found");
    let second_persist =
        content[persist_loop_end + 1..].find("persist_global_bandwidth_tracker();");
    assert!(
        second_persist.is_some(),
        "Bandwidth persist task must have a final flush after the main loop"
    );
}

#[test]
fn no_unmanaged_server_join_handle() {
    let content = read_file("src/worker/unified_server/startup_plan.rs");
    let has_raw_spawn =
        content.contains("tokio::spawn") && content.contains("unified_server.run()");
    let has_server_run_in_registry =
        content.contains("spawn_critical_result") && content.contains("server_run");
    if has_raw_spawn {
        panic!(
            "Server run task should not be spawned via raw tokio::spawn — use WorkerTaskRegistry"
        );
    }
    assert!(
        has_server_run_in_registry,
        "Server run must be registered as a critical result task"
    );
}

#[test]
fn spawn_server_run_task_removed() {
    let content = read_file("src/worker/unified_server/lifecycle.rs");
    assert!(
        !content.contains("pub fn spawn_server_run_task"),
        "spawn_server_run_task should be removed — server run is now registry-owned"
    );
    assert!(
        content.contains("spawn_critical_result"),
        "lifecycle.rs must reference spawn_critical_result as the replacement"
    );
}

// Coordinated shutdown guardrails

#[test]
fn master_shutdown_begins_intent_before_running_stop() {
    let content = read_file("src/worker/unified_server/shutdown_executor.rs");
    // Scope to composition-root shutdown procedure to avoid supervision loop's running.stop().
    let composition_root_start = content
        .find("composition-root shutdown procedure")
        .expect("composition-root shutdown procedure not found");
    let composition_section = &content[composition_root_start..];
    let begin_shutdown_pos = composition_section
        .find("begin_coordinated_shutdown")
        .expect("begin_coordinated_shutdown not found in composition root");
    let running_stop_pos = composition_section
        .find("state.running.stop()")
        .expect("running.stop() not found in composition root");
    assert!(
        begin_shutdown_pos < running_stop_pos,
        "begin_coordinated_shutdown must be called before running.stop() in the composition root"
    );
}

#[test]
fn shutdown_complete_sent_from_composition_root() {
    let content = read_file("src/worker/unified_server/shutdown_executor.rs");
    // The composition root sends ShutdownComplete after shutdown_and_join.
    assert!(
        content.contains("shutdown_and_join"),
        "shutdown_and_join must be called before sending shutdown complete"
    );
    assert!(
        content.contains("notify_supervisor_of_shutdown"),
        "composition root must call notify_supervisor_of_shutdown to send shutdown complete"
    );
}

#[test]
fn ipc_loop_emits_lifecycle_event_not_inline_shutdown() {
    let content = read_file("src/worker/unified_server/lifecycle.rs");
    // The IPC loop should set a lifecycle event for MasterShutdown, not do shutdown directly.
    assert!(
        content.contains("WorkerLifecycleEvent::MasterShutdown"),
        "IPC loop must emit WorkerLifecycleEvent::MasterShutdown"
    );
    // The IPC loop should not call running.stop() for MasterShutdown.
    // (It may still reference running for the pre-loop check.)
    let master_shutdown_section = content
        .split("WorkerLifecycleEvent::MasterShutdown")
        .nth(1)
        .expect("MasterShutdown event not found");
    assert!(
        !master_shutdown_section.contains("state.running.stop()"),
        "IPC loop must not call running.stop() in MasterShutdown handler — that's the composition root's job"
    );
}

#[test]
fn worker_shutdown_cause_has_exit_code() {
    let content = read_file("src/worker/task_registry.rs");
    assert!(
        content.contains("fn exit_code(&self) -> i32"),
        "WorkerShutdownCause must have an exit_code() method"
    );
}

#[test]
fn server_exit_distinguishes_expected_unexpected() {
    let content = read_file("src/worker/task_registry.rs");
    assert!(
        content.contains("ServerExitedUnexpectedly"),
        "WorkerShutdownCause must have ServerExitedUnexpectedly variant"
    );
    assert!(
        content.contains("ServerStoppedForShutdown"),
        "WorkerShutdownCause must have ServerStoppedForShutdown variant"
    );
}

#[test]
fn begin_shutdown_and_broadcast_are_separate() {
    let content = read_file("src/worker/task_registry.rs");
    assert!(
        content.contains("pub fn begin_shutdown(&self)"),
        "WorkerTaskRegistry must have begin_shutdown() method"
    );
    assert!(
        content.contains("pub fn broadcast_shutdown(&self)"),
        "WorkerTaskRegistry must have broadcast_shutdown() method"
    );
}

#[test]
fn exit_code_derived_from_shutdown_cause() {
    let content = read_file("src/worker/unified_server/shutdown_executor.rs");
    assert!(
        content.contains("exit_code_for_shutdown_cause"),
        "Final exit code must be derived from exit_code_for_shutdown_cause"
    );
    // worker_exit_code should not be used for the final exit decision.
    assert!(
        !content.contains("worker_exit_code.load"),
        "worker_exit_code should not be used for final exit code — use WorkerShutdownCause"
    );
}

#[test]
fn graceful_fields_consumed_by_drain() {
    let content = read_file("src/worker/unified_server/shutdown_executor.rs");
    assert!(
        content.contains("graceful") && content.contains("drain_timeout"),
        "Graceful and drain_timeout must be consumed by the shutdown path"
    );
}

// Lifecycle event channel and acknowledgement guardrails

#[test]
fn ipc_lifecycle_uses_channel_not_shared_state() {
    let content = read_file("src/worker/unified_server/lifecycle.rs");
    // Must not have Arc<RwLock<Option<WorkerLifecycleEvent>>> in the IPC loop.
    assert!(
        !content.contains("Arc<tokio::sync::RwLock<Option<WorkerLifecycleEvent>>>"),
        "IPC loop must not use Arc<RwLock> for lifecycle events — use a channel"
    );
    // Must have LifecycleRequest or mpsc channel for lifecycle signaling.
    assert!(
        content.contains("LifecycleRequest") || content.contains("mpsc::channel"),
        "IPC loop must use LifecycleRequest or mpsc channel for lifecycle signaling"
    );
}

#[test]
fn ipc_loop_exit_cause_removed() {
    let content = read_file("src/worker/unified_server/lifecycle.rs");
    assert!(
        !content.contains("IpcLoopExitCause"),
        "IpcLoopExitCause must be removed — replaced by lifecycle channel"
    );
    assert!(
        !content.contains("IpcLoopExit"),
        "IpcLoopExit enum must be removed — lifecycle events are the replacement"
    );
}

#[test]
fn resize_cause_routes_to_resize_ack() {
    let content = read_file("src/worker/unified_server/supervisor_notify.rs");
    assert!(
        content.contains("UnifiedServerWorkerResizeAck"),
        "Resize cause must route to UnifiedServerWorkerResizeAck"
    );
    // Verify WorkerResize is handled in the shutdown notification mapping.
    assert!(
        content.contains("WorkerResize"),
        "Resize acknowledgement must handle WorkerResize cause"
    );
}

#[test]
fn legacy_handles_awaited_after_abort() {
    let content = read_file("src/worker/unified_server/shutdown_executor.rs");
    // Must have the pattern: take handles, then abort+await in a loop.
    assert!(
        content.contains("handle.await"),
        "Legacy handles must be awaited after abort"
    );
    // Verify take+abort+await pattern.
    assert!(
        content.contains("std::mem::take"),
        "Legacy handles must be taken from the vector before abort"
    );
}

#[test]
fn fatal_causes_send_worker_error() {
    let content = read_file("src/worker/unified_server/supervisor_notify.rs");
    assert!(
        content.contains("WorkerError"),
        "Fatal causes must send WorkerError to supervisor"
    );
    // Must have SupervisorShutdown match arm for clean shutdown notification.
    assert!(
        content.contains("SupervisorShutdown =>"),
        "SupervisorShutdown must have its own match arm"
    );
}

#[test]
fn lifecycle_ack_after_begin_shutdown() {
    // The begin_coordinated_shutdown helper encapsulates both begin_shutdown()
    // and lifecycle acknowledgement in the correct order. Verify the helper
    // is called from the composition root shutdown executor.
    let content = read_file("src/worker/unified_server/shutdown_executor.rs");

    assert!(
        content.contains("begin_coordinated_shutdown"),
        "Composition root must call begin_coordinated_shutdown for shutdown intent + lifecycle ack"
    );
}

#[test]
fn supervision_selects_lifecycle_events() {
    let content = read_file("src/worker/unified_server/supervision_loop.rs");
    assert!(
        content.contains("lifecycle_rx.recv()"),
        "Supervision loop must select over lifecycle_rx.recv()"
    );
}

#[test]
fn fatal_task_exits_not_converted_to_supervisor_disconnected() {
    let content = read_file("src/worker/unified_server/supervision_loop.rs");
    // The supervision loop should use map_task_exit_to_shutdown_cause, not
    // directly construct SupervisorDisconnected for task failures.
    assert!(
        content.contains("map_task_exit_to_shutdown_cause"),
        "Supervision loop must use map_task_exit_to_shutdown_cause for fatal exits"
    );
    // Verify the exit handling uses map_task_exit_to_shutdown_cause:
    // either is_fatal_exit is not used directly, or map_task_exit_to_shutdown_cause is used.
    assert!(
        !content.contains("is_fatal_exit") || content.contains("map_task_exit_to_shutdown_cause"),
        "Fatal exit handling must go through map_task_exit_to_shutdown_cause"
    );
}

#[test]
fn registry_exit_channel_closed_reachable_from_lag_and_closure() {
    let content = read_file("src/worker/task_registry.rs");
    assert!(
        content.contains("map_exit_recv_error_to_shutdown_cause"),
        "map_exit_recv_error_to_shutdown_cause must exist"
    );
    assert!(
        content.contains("map_lifecycle_channel_closed"),
        "map_lifecycle_channel_closed must exist"
    );
}

#[test]
fn lifecycle_channel_closure_no_fake_master_shutdown() {
    let content = read_file("src/worker/unified_server/supervision_loop.rs");
    // The old pattern manufactured MasterShutdown when lifecycle_rx returned None.
    // Now it should use map_lifecycle_channel_closed which returns RegistryExitChannelClosed.
    assert!(
        !content.contains("MasterShutdown") || content.contains("map_lifecycle_channel_closed"),
        "Lifecycle channel closure must not synthesize MasterShutdown"
    );
}

#[test]
fn ipc_lifecycle_sends_not_ignored() {
    let content = read_file("src/worker/unified_server/lifecycle.rs");
    assert!(
        content.contains("request_lifecycle_transition"),
        "request_lifecycle_transition helper must exist"
    );
    // Verify the old let _ = lifecycle_tx.send pattern is replaced.
    let spawn_section = find_section(&content, "pub fn spawn_ipc_loop");
    assert!(
        spawn_section.contains("request_lifecycle_transition"),
        "spawn_ipc_loop must use request_lifecycle_transition"
    );
}

#[test]
fn supervisor_disconnected_only_from_ipc_disconnect() {
    let content = read_file("src/worker/unified_server/lifecycle.rs");
    // The IPC loop should send SupervisorDisconnected via request_lifecycle_transition
    // on connection loss, which is the ONLY path to this event.
    let err_section = find_section(&content, "ConnectionLost");
    assert!(
        err_section.contains("SupervisorDisconnected"),
        "IPC connection loss must produce SupervisorDisconnected"
    );
}

#[test]
fn cause_specific_worker_error_branches_reachable() {
    let content = read_file("src/worker/unified_server/supervisor_notify.rs");
    // The shutdown procedure must have explicit match arms for each cause type.
    assert!(
        content.contains("WorkerShutdownCause::CriticalTaskExit"),
        "CriticalTaskExit branch must exist in shutdown procedure"
    );
    assert!(
        content.contains("WorkerShutdownCause::ServerExitedUnexpectedly"),
        "ServerExitedUnexpectedly branch must exist in shutdown procedure"
    );
    assert!(
        content.contains("WorkerShutdownCause::RegistryExitChannelClosed"),
        "RegistryExitChannelClosed branch must exist in shutdown procedure"
    );
}

#[test]
fn supervision_outcome_enum_exists() {
    let content = read_file("src/worker/task_registry.rs");
    assert!(
        content.contains("pub enum SupervisionOutcome"),
        "SupervisionOutcome enum must exist"
    );
    assert!(
        content.contains("Lifecycle {"),
        "SupervisionOutcome must have Lifecycle variant"
    );
    assert!(
        content.contains("DirectCause("),
        "SupervisionOutcome must have DirectCause variant"
    );
}

#[test]
fn should_notify_supervisor_excludes_supervisor_disconnected() {
    let content = read_file("src/worker/task_registry.rs");
    let method_start = content
        .find("fn should_notify_supervisor")
        .expect("method not found");
    let method_body = &content[method_start..method_start + 300];
    assert!(
        !method_body.contains("SupervisorDisconnected"),
        "should_notify_supervisor must not include SupervisorDisconnected"
    );
    // But it must include ServerExitedUnexpectedly.
    assert!(
        method_body.contains("ServerExitedUnexpectedly"),
        "should_notify_supervisor must include ServerExitedUnexpectedly"
    );
}

// Shutdown intent and lifecycle error cleanup guardrails

#[test]
fn supervision_loop_does_not_call_running_stop() {
    let content = read_file("src/worker/unified_server/supervision_loop.rs");
    assert!(
        !content.contains("state.running.stop()"),
        "Supervision loop must not call state.running.stop() — the composition root handles teardown"
    );
}

#[test]
fn begin_shutdown_encapsulated_in_helper() {
    let content = read_file("src/worker/unified_server/lifecycle.rs");
    assert!(
        content.contains("pub async fn begin_coordinated_shutdown"),
        "begin_coordinated_shutdown helper must exist in lifecycle.rs"
    );
    // The helper must call begin_shutdown on the registry.
    let helper_start = content
        .find("pub async fn begin_coordinated_shutdown")
        .expect("helper not found");
    let helper_section = &content[helper_start..helper_start + 500];
    assert!(
        helper_section.contains("begin_shutdown()"),
        "Helper must call begin_shutdown()"
    );
    assert!(
        helper_section.contains("ack.send(())") || helper_section.contains("lifecycle_ack"),
        "Helper must acknowledge the lifecycle request"
    );
}

#[test]
fn lifecycle_transition_calls_use_question_mark() {
    let content = read_file("src/worker/unified_server/lifecycle.rs");
    let spawn_start = content
        .find("pub fn spawn_ipc_loop")
        .expect("spawn_ipc_loop not found");
    let spawn_section = &content[spawn_start..];

    let transition_count = spawn_section
        .matches("request_lifecycle_transition")
        .count();
    assert!(
        transition_count >= 3,
        "spawn_ipc_loop must have at least 3 request_lifecycle_transition calls, found {}",
        transition_count
    );

    // Must NOT have `let _ = request_lifecycle_transition` pattern.
    assert!(
        !spawn_section.contains("let _ = request_lifecycle_transition"),
        "Terminal lifecycle transition calls must use `?`, not `let _ =`"
    );
}

#[test]
fn server_exited_unexpectedly_carries_detail() {
    let content = read_file("src/worker/task_registry.rs");
    assert!(
        content.contains("ServerExitedUnexpectedly(NamedTaskExit)"),
        "ServerExitedUnexpectedly must carry NamedTaskExit for diagnostic detail"
    );
}

// Supervisor spawn allowlist

/// Approved (file, function) pairs where `tokio::spawn` is permitted.
const SUPERVISOR_SPAWN_FUNCTION_ALLOWLIST: &[(&str, &str)] = &[
    // --- src/supervisor/task_registry.rs ---
    // Task registration internals; test code also uses tokio::spawn.
    ("task_registry.rs", ""),
    // --- src/supervisor/process.rs ---
    // Registry registration spawns (spawn task + register with SupervisorTaskRegistry).
    ("process.rs", "run"),
    ("process.rs", "run_supervisor_ipc_accept_loop"),
    ("process.rs", "run_supervisor_control_api_task"),
    // --- src/supervisor/api.rs ---
    // Delayed shutdown trigger — short-lived utility spawn.
    ("api.rs", "stop"),
    // --- src/supervisor/mesh.rs ---
    // Mesh topology/DHT background tasks — documented exception, not yet
    // integrated into registry.
    ("mesh.rs", ""),
    // --- src/supervisor/ipc.rs ---
    // Per-connection handler — short-lived cert-reload broadcast utility spawn.
    ("ipc.rs", "handle_worker_connection_internal"),
];

/// Files that are fully allowlisted (any function may contain tokio::spawn).
const SUPERVISOR_FULLY_ALLOWLISTED_FILES: &[&str] = &[
    "src/supervisor/task_registry.rs", // task registration internals + tests
    "src/supervisor/mesh.rs",          // documented mesh exception
];

#[test]
fn supervisor_tokio_spawns_are_allowlisted() {
    let root = workspace_root();
    let supervisor_dir = root.join("src/supervisor");
    let files = collect_rs_files(&supervisor_dir);

    assert!(
        !files.is_empty(),
        "No .rs files found under src/supervisor/ — is the directory present?"
    );

    let mut violations = Vec::new();

    for file in &files {
        let content = fs::read_to_string(file).unwrap_or_default();
        let cleaned = strip_cfg_test_modules(&content);
        let cleaned = strip_comments(&cleaned);
        let rel_path = file.strip_prefix(&root).unwrap_or(file);
        let path_str = rel_path.to_string_lossy();

        for (line_num, line) in cleaned.lines().enumerate() {
            let trimmed = line.trim();
            if !trimmed.contains("tokio::spawn") {
                continue;
            }

            if is_in_test_or_dead_code(&cleaned, line_num + 1) {
                continue;
            }

            let func_name = enclosing_function(&cleaned, line_num + 1).unwrap_or_default();

            let fully_allowed = SUPERVISOR_FULLY_ALLOWLISTED_FILES
                .iter()
                .any(|suffix| path_str.ends_with(suffix));

            if fully_allowed {
                continue;
            }

            let allowed = SUPERVISOR_SPAWN_FUNCTION_ALLOWLIST
                .iter()
                .any(|(suffix, func)| {
                    path_str.ends_with(suffix) && (func.is_empty() || func_name == *func)
                });

            if !allowed {
                violations.push(format!(
                    "{}:{}: unapproved tokio::spawn in '{}' — add to allowlist or migrate to registry",
                    path_str,
                    line_num + 1,
                    func_name,
                ));
            }
        }
    }

    if !violations.is_empty() {
        panic!(
            "Found unapproved tokio::spawn calls in supervisor paths:\n{}",
            violations.join("\n")
        );
    }
}

#[test]
fn spawn_allowlist_entries_are_live() {
    let root = workspace_root();
    let supervisor_dir = root.join("src/supervisor");

    for (file_suffix, func_name) in SUPERVISOR_SPAWN_FUNCTION_ALLOWLIST {
        let matching_files: Vec<PathBuf> = collect_rs_files(&supervisor_dir)
            .iter()
            .filter(|p| p.to_string_lossy().ends_with(file_suffix))
            .cloned()
            .collect();

        assert!(
            !matching_files.is_empty(),
            "SUPERVISOR_SPAWN_FUNCTION_ALLOWLIST file suffix '{}' matches no files under src/supervisor/ — \
             entry is stale",
            file_suffix
        );

        if !func_name.is_empty() {
            let content = fs::read_to_string(&matching_files[0]).unwrap_or_default();
            let cleaned = strip_comments(&content);
            let func_pattern = format!("fn {}(", func_name);
            assert!(
                cleaned.contains(&func_pattern),
                "SUPERVISOR_SPAWN_FUNCTION_ALLOWLIST function '{}' not found in '{}' — \
                 entry is stale or function was renamed",
                func_name,
                file_suffix
            );
        }
    }
}

#[test]
fn fully_allowlisted_files_are_live() {
    let root = workspace_root();
    let supervisor_dir = root.join("src/supervisor");
    let all_files = collect_rs_files(&supervisor_dir);

    for file_suffix in SUPERVISOR_FULLY_ALLOWLISTED_FILES {
        let exists = all_files
            .iter()
            .any(|p| p.to_string_lossy().ends_with(file_suffix));
        assert!(
            exists,
            "SUPERVISOR_FULLY_ALLOWLISTED_FILES entry '{}' matches no files under src/supervisor/ — \
             entry is stale",
            file_suffix
        );
    }
}

#[test]
fn process_run_method_has_no_bare_spawns() {
    let root = workspace_root();
    let path = root.join("src/supervisor/process.rs");
    if !path.exists() {
        eprintln!("skipping: src/supervisor/process.rs not found");
        return;
    }

    let content = fs::read_to_string(&path).unwrap();
    let cleaned = strip_comments(&content);

    let run_start = cleaned
        .find("pub fn run(")
        .or_else(|| cleaned.find("pub async fn run("));
    let Some(start) = run_start else {
        eprintln!("skipping: no pub fn run() found in process.rs");
        return;
    };

    let mut brace_depth = 0;
    let mut found_open = false;
    let mut run_body = String::new();
    for ch in cleaned[start..].chars() {
        match ch {
            '{' => {
                brace_depth += 1;
                found_open = true;
                run_body.push(ch);
            }
            '}' => {
                brace_depth -= 1;
                run_body.push(ch);
                if found_open && brace_depth == 0 {
                    break;
                }
            }
            _ => {
                run_body.push(ch);
            }
        }
    }

    // Each spawn must be followed by registration of its JoinHandle. Named
    // registered entry points are also recognized so legitimate anonymous
    // telemetry and bridge closures remain allowed.
    let allowed_spawn_targets = [
        "run_supervisor_ipc_accept_loop",
        "run_supervisor_control_api_task",
        "supervisor_eggbench_telemetry_exporter",
        "supervisor_eggbench_telemetry_bridge",
    ];

    let bare_spawns: Vec<_> = run_body
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("tokio::spawn"))
        .filter(|(_, l)| {
            // Allow spawns that call registered task functions (registry pattern:
            // tokio::spawn(function_call) followed by supervisor_tasks.register()).
            !allowed_spawn_targets.iter().any(|name| l.contains(name))
        })
        .map(|(i, _)| i + 1)
        .collect();

    assert!(
        bare_spawns.is_empty(),
        "src/supervisor/process.rs run() contains bare tokio::spawn at relative lines {:?} \
         — tasks must be registered via the task registry, not spawned ad-hoc",
        bare_spawns,
    );
}

#[test]
fn server_runtime_does_not_leak_lifecycle_handles() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let roots = [repo.join("src/server"), repo.join("src/plugin")];
    let mut offenders = Vec::new();

    for file in rust_files_under(&roots) {
        let text = std::fs::read_to_string(&file).unwrap();
        let cleaned = strip_comments_and_strings(&text);
        for (idx, line) in cleaned.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.contains("std::mem::forget") || trimmed.contains("mem::forget") {
                offenders.push(format!("{}:{}: {}", file.display(), idx + 1, trimmed));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "server/plugin lifecycle handles must be owned, not leaked.\n\
         Found mem::forget in production code — replace with explicit Drop or RAII ownership.\n\n\
         Offenders:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn tokio_spawns_require_reason_comments() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let roots = [repo.join("src/server"), repo.join("src/plugin")];
    let mut unreasoned = Vec::new();

    for file in rust_files_under(&roots) {
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();

        let mut in_test_module = false;
        let mut test_module_depth = 0u32;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();

            if trimmed.contains("#[cfg(test)]") {
                in_test_module = true;
                test_module_depth = 0;
                continue;
            }

            if in_test_module {
                for ch in trimmed.bytes() {
                    match ch {
                        b'{' => test_module_depth += 1,
                        b'}' => {
                            if test_module_depth == 0 {
                                in_test_module = false;
                            } else {
                                test_module_depth -= 1;
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }

            // Skip comments and attributes (but NOT string content — those are real code)
            if trimmed.starts_with("//") || trimmed.starts_with("#[") {
                continue;
            }
            if !trimmed.contains("tokio::spawn") {
                continue;
            }
            // Check if this line or any of the 5 preceding lines has a reason comment
            let has_reason = (idx.saturating_sub(5)..=idx).any(|i| {
                let l = lines[i].trim();
                l.contains("// reason:") || l.contains("//reason:")
            });
            if !has_reason {
                unreasoned.push(format!("{}:{}: {}", file.display(), idx + 1, trimmed));
            }
        }
    }

    assert!(
        unreasoned.is_empty(),
        "Every tokio::spawn in server/plugin must have a `// reason:` comment.\n\
         Add `// reason: <owner or rationale>` on the spawn line or within 5 lines above it.\n\
         This prevents untracked fire-and-forget tasks that cannot be cleanly shut down.\n\n\
         Unreasoned spawns:\n{}",
        unreasoned.join("\n")
    );
}

#[test]
fn unified_server_runtime_handles_are_integrated() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mod_rs = repo.join("src/server/mod.rs");
    let text = std::fs::read_to_string(&mod_rs).unwrap();
    let cleaned = strip_comments_and_strings(&text);
    assert!(
        cleaned.contains("UnifiedServerRuntimeHandles::new()")
            || cleaned.contains("UnifiedServerRuntime::"),
        "UnifiedServerRuntimeHandles must be instantiated in run(), not left as dead code"
    );
}

#[test]
fn server_long_lived_spawns_go_through_registration() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let server_dir = repo.join("src/server");
    let mut offenders = Vec::new();

    // Files where direct tokio::spawn is allowed (infrastructure/short-lived)
    let allowed_files: &[&str] = &[
        "runtime_handles.rs",
        "plugin_runtime.rs",
        "waf_handler.rs",
        "mod.rs", // short-lived ACME cert reload callback
    ];

    for file in rust_files_under(&[server_dir]) {
        let file_name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if allowed_files.contains(&file_name) {
            continue;
        }

        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let cleaned = strip_comments_and_strings(&text);
        let cleaned_line_strings: Vec<String> = cleaned.lines().map(|s| s.to_string()).collect();
        let cleaned_lines_vec: Vec<(usize, &str)> = cleaned_line_strings
            .iter()
            .enumerate()
            .map(|(i, s)| (i + 1, s.as_str()))
            .collect();

        let mut in_test_module = false;
        let mut test_module_depth = 0u32;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();

            if trimmed.contains("#[cfg(test)]") {
                in_test_module = true;
                test_module_depth = 0;
                continue;
            }

            if in_test_module {
                for ch in trimmed.bytes() {
                    match ch {
                        b'{' => test_module_depth += 1,
                        b'}' => {
                            if test_module_depth == 0 {
                                in_test_module = false;
                            } else {
                                test_module_depth -= 1;
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }

            // Only check lines that actually contain tokio::spawn
            if !trimmed.contains("tokio::spawn") {
                continue;
            }
            // Skip if it's in a comment
            if trimmed.starts_with("//") {
                continue;
            }

            let has_registration = (idx.saturating_sub(10)..=idx.min(cleaned_lines_vec.len() - 1))
                .any(|i| {
                    let l = cleaned_lines_vec[i].1;
                    l.contains("spawn_registered")
                        || l.contains("spawn_registered_unit")
                        || l.contains("handles.register(")
                });

            if !has_registration {
                offenders.push(format!("{}:{}: {}", file.display(), idx + 1, trimmed));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "Long-lived server spawns must use spawn_registered/register.\n\
         Direct tokio::spawn is only allowed in runtime_handles.rs, plugin_runtime.rs,\n\
         waf_handler.rs, and test modules.\n\n\
         Offenders:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn plugin_runtime_owner_is_stored_for_runtime_lifetime() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mod_rs = repo.join("src/server/mod.rs");
    let text = std::fs::read_to_string(&mod_rs).unwrap();
    let cleaned = strip_comments_and_strings(&text);

    // The pattern: `let plugin_owner = ...` must appear (mut not required —
    // the inner block uses its own `let mut owner` for mutable operations)
    assert!(
        cleaned.contains("let plugin_owner ="),
        "PluginRuntimeOwner must be created as a local variable in run(), not immediately dropped"
    );

    // Check that it's dropped after shutdown_and_join
    assert!(
        cleaned.contains("drop(plugin_owner)"),
        "PluginRuntimeOwner must be explicitly dropped after shutdown_and_join to ensure it lives for the full runtime lifetime"
    );
}

#[test]
fn allowed_files_exist_on_disk() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let server_dir = repo.join("src/server");
    let allowed_files: &[&str] = &[
        "runtime_handles.rs",
        "plugin_runtime.rs",
        "waf_handler.rs",
        "mod.rs",
    ];
    for name in allowed_files {
        let path = server_dir.join(name);
        assert!(
            path.exists(),
            "allowed_files entry '{}' does not exist at {} — remove stale entry or update allowlist",
            name,
            path.display()
        );
    }
}
