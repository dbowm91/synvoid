//! Guard tracked ownership of every admitted honeypot handler task.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

const LISTENER_SOURCE: &str = "crates/synvoid-honeypot/src/listener.rs";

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

fn check_handler_ownership(source: &str) -> Result<(), String> {
    let prepared = prepare_for_scanning(&strip_comments(source));
    let body = function_body(&prepared, "async fn admit_and_spawn(")
        .ok_or_else(|| "admit_and_spawn body not found".to_string())?;
    let guard = body
        .find("ActiveConnectionGuard::new(")
        .ok_or_else(|| "admit_and_spawn does not construct ActiveConnectionGuard".to_string())?;
    let mut cursor = 0usize;
    let mut spawn_count = 0usize;
    while let Some(relative) = body[cursor..].find("tokio::spawn(") {
        spawn_count += 1;
        let spawn = cursor + relative;
        if spawn < guard {
            return Err(
                "tokio::spawn in admit_and_spawn is not preceded by ActiveConnectionGuard::new"
                    .to_string(),
            );
        }
        cursor = spawn + "tokio::spawn(".len();
    }
    if spawn_count == 0 {
        return Err("admit_and_spawn handler spawn not found".to_string());
    }
    if !body.contains("let _active_guard = active_guard") {
        return Err("handler task does not retain the ActiveConnectionGuard".to_string());
    }
    Ok(())
}

#[test]
fn admitted_handler_spawn_is_owned_by_active_connection_tracker() {
    let root = workspace_root();
    let source =
        std::fs::read_to_string(root.join(LISTENER_SOURCE)).expect("read honeypot listener source");
    let mut violations = Violations::new();
    if let Err(error) = check_handler_ownership(&source) {
        violations.push(error);
    }
    violations.assert_ok("honeypot handler task ownership");
}

#[test]
fn synthetic_bare_handler_spawn_is_rejected() {
    let source = r#"
        impl PortHoneypotListener {
            async fn admit_and_spawn(&self) {
                tokio::spawn(async move { handle_connection().await; });
            }
        }
    "#;
    let error = check_handler_ownership(source).expect_err("bare spawn must fail");
    assert!(
        error.contains("does not construct ActiveConnectionGuard"),
        "unexpected diagnostic: {error}"
    );
}
