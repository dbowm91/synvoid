//! Guard the rule feed's single pending-generation apply transition.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

const RULE_FEED_SOURCE: &str = "src/waf/rule_feed.rs";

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

fn check_apply_transition(source: &str) -> Result<(), String> {
    let prepared = prepare_for_scanning(&strip_comments(source));
    let body = function_body(&prepared, "fn apply_pending(")
        .ok_or_else(|| "RuleFeedManager::apply_pending body not found".to_string())?;
    let apply_rules = body
        .find("apply_rule_set_to_detection(&pending.rules, site_id)")
        .ok_or_else(|| "apply_pending does not apply the pending generation's rules".to_string())?;
    let current_version = body
        .find("*self.current_version.write() = Some(pending.version.clone())")
        .ok_or_else(|| {
            "apply_pending does not record the applied generation version".to_string()
        })?;
    let last_update = body
        .find("*self.last_update.write() = applied_at;")
        .ok_or_else(|| {
            "apply_pending does not record the applied generation timestamp".to_string()
        })?;
    if !(apply_rules < current_version && current_version < last_update) {
        return Err("apply_pending must apply rules before recording that generation's version and timestamp".to_string());
    }

    // Disk restoration is a separate startup path, not a second pending apply.
    // Keep that distinction explicit: it restores `rules` from persisted state.
    let restore = function_body(&prepared, "pub fn load_from_disk(")
        .ok_or_else(|| "load_from_disk restoration path not found".to_string())?;
    if !restore.contains("apply_rule_set_to_detection(&rules.rules, None)")
        || !restore.contains("rules.version.clone()")
        || !restore.contains("rules.applied_at.unwrap_or(rules.timestamp)")
    {
        return Err(
            "load_from_disk must remain a distinct persisted-generation restoration path"
                .to_string(),
        );
    }

    let compact: String = prepared.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("fnapply_rules(") {
        return Err(
            "stale apply_rules transition path is present alongside apply_pending".to_string(),
        );
    }
    if compact
        .matches("apply_rule_set_to_detection(&pending.rules,site_id)")
        .count()
        != 1
    {
        return Err(
            "pending rules must have exactly one pending-to-applied transition".to_string(),
        );
    }
    Ok(())
}

#[test]
fn apply_pending_records_the_generation_it_applies() {
    let root = workspace_root();
    let source =
        std::fs::read_to_string(root.join(RULE_FEED_SOURCE)).expect("read rule-feed source");
    let mut violations = Violations::new();
    if let Err(error) = check_apply_transition(&source) {
        violations.push(error);
    }
    violations.assert_ok("rule-feed applied-generation reporting");
}

#[test]
fn synthetic_apply_without_applied_version_is_rejected() {
    let source = r#"
        impl RuleFeedManager {
            fn apply_pending(&self) {
                apply_rule_set_to_detection(&pending.rules, site_id);
                *self.last_update.write() = applied_at;
            }
            pub fn load_from_disk(&self) {
                apply_rule_set_to_detection(&rules.rules, None);
                *self.current_version.write() = Some(rules.version.clone());
                *self.last_update.write() = rules.applied_at.unwrap_or(rules.timestamp);
            }
        }
    "#;
    let error = check_apply_transition(source).expect_err("missing applied version must fail");
    assert!(
        error.contains("does not record the applied generation version"),
        "unexpected diagnostic: {error}"
    );
}
