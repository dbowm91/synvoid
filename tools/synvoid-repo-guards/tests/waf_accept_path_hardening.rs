//! Guards for WAF accept-path hardening: global rate limit on HTTP/HTTPS and
//! flood protector attachment to `WafCore` at startup.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

const HTTP_ACCEPT: &str = "src/http/server/accept_loop.rs";
const TLS_SERVER: &str = "src/tls/server.rs";
const HTTP3_SERVER: &str = "crates/synvoid-http3/src/server.rs";
const RESOURCES: &str = "src/server/resources.rs";

#[test]
fn reverse_proxy_accept_loops_invoke_global_rate_limit() {
    let root = workspace_root();
    let http = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(HTTP_ACCEPT)).expect("read http accept loop"),
    ));
    let tls = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(TLS_SERVER)).expect("read tls server"),
    ));
    let http3 = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(HTTP3_SERVER)).expect("read http3 server"),
    ));

    let mut violations = Violations::new();
    if !http.contains("accept_global_rate_action") {
        violations.push(format!(
            "{HTTP_ACCEPT} must call RateLimiterManager::accept_global_rate_action on accept"
        ));
    }
    if !tls.contains("accept_global_rate_action") {
        violations.push(format!(
            "{TLS_SERVER} must call RateLimiterManager::accept_global_rate_action before TLS handshake work"
        ));
    }
    if !http3.contains("accept_global_rate_action") {
        violations.push(format!(
            "{HTTP3_SERVER} must call accept_global_rate_action before QUIC handshake work"
        ));
    }
    violations.assert_ok("reverse-proxy accept global rate limit");
}

#[test]
fn waf_core_receives_listener_flood_protector_at_startup() {
    let root = workspace_root();
    let resources = prepare_for_scanning(&strip_comments(
        &std::fs::read_to_string(root.join(RESOURCES)).expect("read server resources"),
    ));

    let mut violations = Violations::new();
    if !resources.contains("set_flood_protector") {
        violations.push(format!(
            "{RESOURCES} must attach the TCP pool FloodProtector to WafCore via set_flood_protector"
        ));
    }
    violations.assert_ok("WafCore flood protector attachment");
}
