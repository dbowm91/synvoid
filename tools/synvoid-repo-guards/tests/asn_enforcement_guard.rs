//! Static policy guard for ASN enforcement wiring in the WAF request pipeline.
//!
//! Decision D5 (2026-11-24) was "wire it", so `check_request_full` must call
//! `check_asn` and must call it in the cheap-policy stage: after endpoint
//! policy and before honeypot evaluation. Presence alone is not enough — an
//! ASN denial placed after the honeypot/bot/flood stages would still deny the
//! request, but it would no longer short-circuit the expensive stages the
//! decision was placed there to skip.
//!
//! The scanner is exercised against synthetic bodies in both failing shapes so
//! the guard cannot pass vacuously. Comments and `#[cfg(test)]` modules are
//! stripped first, so a fixture or a comment cannot satisfy it.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

const WAF_SOURCE: &str = "src/waf/mod.rs";
const ENDPOINT_CALL: &str = "self.check_endpoint_block(path, method)";
const ASN_CALL: &str = "self.check_asn(ip)";
const HONEYPOT_CALL: &str = "self.check_honeypot(ip, path, method, ua)";

/// Verify the ASN stage sits between endpoint policy and honeypot evaluation
/// inside the production `WafCore::check_request_full` body.
fn check_asn_wiring(source: &str) -> Result<(), String> {
    let prepared = prepare_for_scanning(source);

    let core_impl = prepared
        .find("impl WafCore {")
        .map(|start| &prepared[start..])
        .ok_or_else(|| "WafCore implementation not found".to_string())?;

    // Only the production entry point is `pub`; the trait adapters are not.
    let body = function_body(core_impl, "pub async fn check_request_full(")
        .ok_or_else(|| "WafCore::check_request_full body not found".to_string())?;

    let endpoint = body
        .find(ENDPOINT_CALL)
        .ok_or_else(|| format!("check_request_full is missing `{ENDPOINT_CALL}`"))?;
    let asn = body
        .find(ASN_CALL)
        .ok_or_else(|| format!("check_request_full is missing `{ASN_CALL}`"))?;
    let honeypot = body
        .find(HONEYPOT_CALL)
        .ok_or_else(|| format!("check_request_full is missing `{HONEYPOT_CALL}`"))?;

    if endpoint < asn && asn < honeypot {
        Ok(())
    } else {
        Err(format!(
            "`{ASN_CALL}` must run after endpoint policy and before honeypot \
             evaluation (endpoint={endpoint}, asn={asn}, honeypot={honeypot})"
        ))
    }
}

/// Extract the body of the first function with `signature`, balancing braces.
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

#[test]
fn production_pipeline_calls_asn_between_endpoint_and_honeypot() {
    let repo = workspace_root();
    let source = std::fs::read_to_string(repo.join(WAF_SOURCE)).expect("read WAF source");
    let prepared = prepare_for_scanning(&strip_comments(&source));

    let mut violations = Violations::new();
    if let Err(error) = check_asn_wiring(&prepared) {
        violations.push(error);
    }
    violations.assert_ok("ASN enforcement wiring");
}

#[test]
fn synthetic_pipeline_without_asn_call_is_rejected() {
    let unwired = r#"
        impl WafCore {
            pub async fn check_request_full(&self) {
                self.check_endpoint_block(path, method);
                self.check_honeypot(ip, path, method, ua);
            }
        }
    "#;
    let error = check_asn_wiring(unwired).expect_err("missing call must be rejected");
    assert!(error.contains(ASN_CALL), "unexpected diagnostic: {error}");
}

#[test]
fn synthetic_pipeline_with_misordered_asn_call_is_rejected() {
    // Present but too late: the expensive stages the decision exists to skip
    // have already run.
    let misordered = r#"
        impl WafCore {
            pub async fn check_request_full(&self) {
                self.check_endpoint_block(path, method);
                self.check_honeypot(ip, path, method, ua);
                self.check_asn(ip);
            }
        }
    "#;
    let error = check_asn_wiring(misordered).expect_err("misordered call must be rejected");
    assert!(
        error.contains("must run after endpoint policy"),
        "unexpected diagnostic: {error}"
    );
}

#[test]
fn comment_and_test_fixture_cannot_satisfy_the_guard() {
    let commented = r#"
        impl WafCore {
            pub async fn check_request_full(&self) {
                self.check_endpoint_block(path, method);
                // self.check_asn(ip)
                self.check_honeypot(ip, path, method, ua);
            }
        }

        #[cfg(test)]
        mod tests {
            impl WafCore {
                pub async fn check_request_full(&self) {
                    self.check_endpoint_block(path, method);
                    self.check_asn(ip);
                    self.check_honeypot(ip, path, method, ua);
                }
            }
        }
    "#;
    assert!(
        check_asn_wiring(commented).is_err(),
        "a comment or a test fixture must not satisfy the wiring guard"
    );
}
