//! Ensures FastCGI streaming is wired from the HTTP proxy dispatch into `execute_stream`.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

const DISPATCH: &str = "crates/synvoid-http/src/fastcgi_php_backend_dispatch.rs";
const STREAMING_DISPATCH: &str = "crates/synvoid-http/src/fastcgi_streaming_dispatch.rs";
const POLICY: &str = "crates/synvoid-http/src/fastcgi_streaming_policy.rs";

#[test]
fn fastcgi_streaming_proxy_dispatch_invokes_execute_stream() {
    let root = workspace_root();
    let main_dispatch = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(DISPATCH)).expect("read fastcgi php dispatch"),
    ));
    let streaming_dispatch = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(STREAMING_DISPATCH)).expect("read streaming dispatch"),
    ));
    let policy = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(POLICY)).expect("read streaming policy"),
    ));

    let mut violations = Violations::new();
    if !main_dispatch.contains("feature = \"fastcgi_streaming\"") {
        violations.push(format!(
            "{DISPATCH} must gate the streaming branch on the fastcgi_streaming feature"
        ));
    }
    if !main_dispatch.contains("try_streaming_fastcgi_or_php_backend") {
        violations.push(format!(
            "{DISPATCH} must call try_streaming_fastcgi_or_php_backend before the buffered pool.execute path"
        ));
    }
    if !streaming_dispatch.contains("execute_stream") {
        violations.push(format!(
            "{STREAMING_DISPATCH} must call FastCgiPool::execute_stream for the production proxy path"
        ));
    }
    if !policy.contains("should_stream_fastcgi_response") {
        violations.push(format!(
            "{POLICY} must expose should_stream_fastcgi_response for config-gated streaming"
        ));
    }
    if !policy.contains("wants_streaming_responses") {
        violations.push(format!(
            "{POLICY} must consult FastCgiConfig::wants_streaming_responses"
        ));
    }
    violations.assert_ok("fastcgi streaming proxy wiring");
}
