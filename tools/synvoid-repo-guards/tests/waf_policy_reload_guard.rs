//! Guard the WAF reload path and its exhaustive policy projection.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

const SERVER_SOURCE: &str = "src/server/mod.rs";
const WAF_SOURCE: &str = "src/waf/mod.rs";
const ADMIN_CONFIG_SOURCE: &str = "src/admin/handlers/config.rs";
const LIFECYCLE_SOURCE: &str = "src/worker/unified_server/lifecycle.rs";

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

fn brace_body(source: &str, start: usize) -> Option<&str> {
    let opening = source[start..].find('{')? + start;
    let mut depth = 0usize;
    for (offset, byte) in source[opening..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&source[opening + 1..opening + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn check_reload_and_policy(server: &str, waf: &str) -> Result<(), String> {
    let server = prepare_for_scanning(&strip_comments(server));
    let waf = prepare_for_scanning(&strip_comments(waf));
    let reload = function_body(&server, "pub async fn reload_waf_policy(")
        .ok_or_else(|| "reload_waf_policy body not found".to_string())?;
    let rebuild = reload
        .find("WafCore::rebuild(")
        .ok_or_else(|| "reload_waf_policy does not rebuild a WafCore".to_string())?;
    let swap = reload
        .find("waf.store(")
        .ok_or_else(|| "reload_waf_policy does not swap the rebuilt WafCore".to_string())?;
    if rebuild >= swap {
        return Err("rebuilt WafCore must be constructed before waf.store(...)".to_string());
    }

    let projection = function_body(&waf, "pub fn waf_policy_parts_from(")
        .ok_or_else(|| "waf_policy_parts_from body not found".to_string())?;
    let literal_start = projection
        .find("WafPolicyParts {")
        .ok_or_else(|| "waf_policy_parts_from does not construct WafPolicyParts".to_string())?;
    let literal = brace_body(projection, literal_start)
        .ok_or_else(|| "WafPolicyParts literal is not brace-balanced".to_string())?;
    let compact: String = literal.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("..Default::default()") || compact.contains("..default()") {
        return Err(
            "WafPolicyParts construction must be an exhaustive literal, not ..Default::default()"
                .to_string(),
        );
    }

    // Keep the projection exhaustive as the policy type evolves: Rust enforces
    // field completeness at compile time, while this list catches accidental
    // replacement with a default-update literal at the source boundary.
    for field in [
        "rate_config",
        "memory_config",
        "bot_config",
        "endpoint_config",
        "waf_config",
        "whitelist",
        "attack_detection_config",
        "auth_manager",
        "threat_level_config",
        "ip_feed_config",
        "probe_config",
        "suspicious_words_config",
        "upstream_errors_config",
        "traffic_shaping_config",
        "bandwidth_config",
        "asn_scraping_config",
        "geoip",
        "geoip_identity",
        "data_dir",
        "test_mode",
        "tarpit_defaults",
        "error_pages",
        "error_page_theme",
    ] {
        if !compact.contains(&format!("{field}:"))
            && !compact.contains(&format!("{field},"))
            && !compact.ends_with(field)
        {
            return Err(format!(
                "WafPolicyParts literal is missing `{field}`; scanned: {compact}"
            ));
        }
    }
    Ok(())
}

#[test]
fn reload_rebuilds_and_swaps_waf_core_from_exhaustive_policy() {
    let root = workspace_root();
    let server = std::fs::read_to_string(root.join(SERVER_SOURCE)).expect("read server source");
    let waf = std::fs::read_to_string(root.join(WAF_SOURCE)).expect("read WAF source");
    let mut violations = Violations::new();
    if let Err(error) = check_reload_and_policy(&server, &waf) {
        violations.push(error);
    }
    violations.assert_ok("WAF policy reload wiring");
}

/// One implementation for every build profile and caller.
fn check_single_implementation(server: &str, admin: &str, lifecycle: &str) -> Result<(), String> {
    let server = prepare_for_scanning(server);
    let admin = prepare_for_scanning(admin);
    let lifecycle = prepare_for_scanning(lifecycle);

    // Exactly one non-test rebuild call site, and it is the shared function.
    let reload = function_body(&server, "pub async fn reload_waf_policy(")
        .ok_or_else(|| "reload_waf_policy body not found".to_string())?;
    if reload.matches("WafCore::rebuild(").count() != 1 {
        return Err("reload_waf_policy must contain exactly one WafCore::rebuild call".to_string());
    }
    let outside =
        server.matches("WafCore::rebuild(").count() - reload.matches("WafCore::rebuild(").count();
    if outside != 0 {
        return Err(format!(
            "{outside} WafCore::rebuild call(s) outside reload_waf_policy; \
             a second reload implementation is how R7 happened"
        ));
    }
    if server.contains("fn reload_config(") {
        return Err(
            "UnifiedServer::reload_config is back; the free function is the only reload entry \
             point"
                .to_string(),
        );
    }

    // No build feature may decide whether an admin reload applies policy.
    let handler = function_body(&admin, "pub async fn reload_config(")
        .ok_or_else(|| "admin reload_config handler not found".to_string())?;
    for banned in [
        "cfg(feature = \"mesh\")",
        "cfg(not(feature = \"mesh\"))",
        "cfg!(feature = \"mesh\")",
        "reload_all()",
    ] {
        if handler.contains(banned) {
            return Err(format!(
                "admin reload_config must not contain `{banned}`; the shared function owns \
                 the refusal and the disk read"
            ));
        }
    }
    if !handler.contains("reload_waf_policy(") {
        return Err("admin reload_config must call reload_waf_policy".to_string());
    }

    // The supervisor IPC arm must use the shared function, not a private
    // projection.
    let arm_start = lifecycle
        .find("Some(Message::MasterConfigReload { config_path })")
        .ok_or_else(|| "MasterConfigReload arm not found".to_string())?;
    let tail = &lifecycle[arm_start..];
    let arm_end = tail[1..]
        .find("Some(Message::")
        .map(|offset| offset + 1)
        .unwrap_or(tail.len());
    let arm = &tail[..arm_end];
    // The arm delegates to the file-local helper, which calls the shared
    // reload; accepting either name keeps the arm and the helper free to be
    // factored without weakening the "no private projection" rule.
    if !arm.contains("apply_supervisor_config_reload(") && !arm.contains("reload_waf_policy(") {
        return Err(
            "the MasterConfigReload arm must call the shared reload (directly or through \
             apply_supervisor_config_reload); a private projection would diverge in scaling \
             and detector configuration"
                .to_string(),
        );
    }
    if !lifecycle.contains("crate::server::reload_waf_policy(") {
        return Err(
            "the worker's supervisor reload helper must call the shared reload_waf_policy"
                .to_string(),
        );
    }
    if arm.contains("waf_policy_parts_from(") || arm.contains("WafCore::rebuild(") {
        return Err("the MasterConfigReload arm hand-rolls a policy projection; R7".to_string());
    }
    Ok(())
}

#[test]
fn reload_has_one_implementation_for_every_profile_and_caller() {
    let root = workspace_root();
    let server = std::fs::read_to_string(root.join(SERVER_SOURCE)).expect("read server source");
    let admin = std::fs::read_to_string(root.join(ADMIN_CONFIG_SOURCE)).expect("read admin source");
    let lifecycle =
        std::fs::read_to_string(root.join(LIFECYCLE_SOURCE)).expect("read lifecycle source");
    let mut violations = Violations::new();
    if let Err(error) = check_single_implementation(&server, &admin, &lifecycle) {
        violations.push(error);
    }
    violations.assert_ok("single WAF reload implementation");
}

#[test]
fn synthetic_reload_without_core_swap_is_rejected() {
    let server = r#"
        pub async fn reload_waf_policy() {
            config.reload_all();
        }
    "#;
    let waf = r#"
        pub fn waf_policy_parts_from() -> WafPolicyParts {
            WafPolicyParts { rate_config: value, memory_config: value,
                bot_config: value, endpoint_config: value, waf_config: value,
                whitelist: value, attack_detection_config: value, auth_manager: value,
                threat_level_config: value, ip_feed_config: value, probe_config: value,
                suspicious_words_config: value, upstream_errors_config: value,
                traffic_shaping_config: value, bandwidth_config: value,
                asn_scraping_config: value, geoip: value, data_dir: value,
                test_mode: value, tarpit_defaults: value, error_pages: value,
                error_page_theme: value }
        }
    "#;
    let error = check_reload_and_policy(server, waf).expect_err("missing WafCore swap must fail");
    assert!(
        error.contains("does not rebuild a WafCore"),
        "unexpected diagnostic: {error}"
    );
}

#[test]
fn synthetic_default_update_policy_is_rejected() {
    let server = r#"
        pub async fn reload_waf_policy() {
            let core = WafCore::rebuild(policy, &previous);
            waf.store(core);
        }
    "#;
    let waf = r#"
        pub fn waf_policy_parts_from() -> WafPolicyParts {
            WafPolicyParts { rate_config: value, memory_config: value,
                bot_config: value, endpoint_config: value, waf_config: value,
                whitelist: value, attack_detection_config: value, auth_manager: value,
                threat_level_config: value, ip_feed_config: value, probe_config: value,
                suspicious_words_config: value, upstream_errors_config: value,
                traffic_shaping_config: value, bandwidth_config: value,
                asn_scraping_config: value, geoip: value, data_dir: value,
                test_mode: value, tarpit_defaults: value, error_pages: value,
                error_page_theme: value, ..Default::default() }
        }
    "#;
    let error = check_reload_and_policy(server, waf).expect_err("default update must fail");
    assert!(
        error.contains("exhaustive literal"),
        "unexpected diagnostic: {error}"
    );
}
