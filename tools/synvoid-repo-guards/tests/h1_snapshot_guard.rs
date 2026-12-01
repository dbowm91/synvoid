//! Guard H1 per-request WAF refresh and reload carry wiring.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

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

fn check_h1_refresh(source: &str, path: &str) -> Result<(), String> {
    let source = prepare_for_scanning(&strip_comments(source));
    let constructors: Vec<_> = source.match_indices("EggserveH1Service::new").collect();
    if constructors.len() != 1 {
        return Err(format!(
            "{path} must contain exactly one production EggserveH1Service::new call, found {}",
            constructors.len()
        ));
    }
    let start = constructors[0].0;
    let tail = &source[start..];
    let closing = tail
        .find(".with_waf_refresh(")
        .ok_or_else(|| format!("{path} H1 service is not followed by .with_waf_refresh(...)"))?;
    if closing > 600 {
        return Err(format!(
            "{path} .with_waf_refresh(...) is too far from its production constructor"
        ));
    }
    Ok(())
}

fn check_rebuild_carries(source: &str) -> Result<(), String> {
    let source = prepare_for_scanning(&strip_comments(source));
    let rebuild = function_body(&source, "pub fn rebuild(policy: WafPolicyParts,")
        .ok_or_else(|| "WafCore::rebuild body not found".to_string())?;
    for required in ["adopt_theme_handle(", "carry_state_from("] {
        if !rebuild.contains(required) {
            return Err(format!("WafCore::rebuild is missing `{required}`"));
        }
    }
    Ok(())
}

#[test]
fn production_h1_sites_refresh_each_request_and_rebuild_carries_state() {
    let root = workspace_root();
    let plaintext = std::fs::read_to_string(root.join("src/http/server/accept_loop.rs"))
        .expect("read plaintext accept loop");
    let tls = std::fs::read_to_string(root.join("src/tls/server.rs")).expect("read TLS server");
    let waf = std::fs::read_to_string(root.join("src/waf/mod.rs")).expect("read WAF source");

    let mut violations = Violations::new();
    if let Err(error) = check_h1_refresh(&plaintext, "src/http/server/accept_loop.rs") {
        violations.push(error);
    }
    if let Err(error) = check_h1_refresh(&tls, "src/tls/server.rs") {
        violations.push(error);
    }
    if let Err(error) = check_rebuild_carries(&waf) {
        violations.push(error);
    }
    violations.assert_ok("H1 snapshot refresh and WAF reload state carry");
}
