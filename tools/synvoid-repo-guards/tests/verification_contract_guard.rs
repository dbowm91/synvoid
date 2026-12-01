//! Guard the verification contract document and the phase records against
//! drift.
//!
//! The contract document is the operator-facing claim about what the gate
//! covers. An earlier revision said "22 Cargo invocations" in one place and
//! "10" in another while omitting half the steps, so a reader who followed it
//! did not run the contract. The counts are now derived from
//! `tools/xtask/src/verify.rs::verify_steps()` by this guard rather than typed
//! by hand.

use std::path::Path;

use synvoid_repo_guards::{strip_comments, workspace_root};

const CONTRACT: &str = "docs/testing/verification-contract.md";
const VERIFY_SOURCE: &str = "tools/xtask/src/verify.rs";

/// Step names the campaign added to the gate. Each must have a row in the
/// "What it proves" table.
const CAMPAIGN_STEPS: [&str; 6] = [
    "waf-policy-reload",
    "static-representation",
    "minifier-cache-identity",
    "worker-path-containment",
    "waf-rule-feed",
    "honeypot-shutdown",
];

/// Body of `fn verify_steps()`, comments stripped.
fn verify_steps_body(source: &str) -> Result<String, String> {
    let source = strip_comments(source);
    let start = source
        .find("fn verify_steps()")
        .ok_or_else(|| "verify_steps() not found in the xtask source".to_string())?;
    let open = source[start..]
        .find('{')
        .ok_or_else(|| "verify_steps() has no body".to_string())?
        + start;
    let mut depth = 0usize;
    for (offset, byte) in source[open..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(source[open + 1..open + offset].to_string());
                }
            }
            _ => {}
        }
    }
    Err("verify_steps() body is not brace-balanced".to_string())
}

/// Split the `vec![...]` literal into its entries at top-level commas,
/// respecting string literals.
fn step_entries(body: &str) -> Vec<String> {
    let start = match body.find("vec![") {
        Some(index) => index + "vec![".len(),
        None => return Vec::new(),
    };
    let mut entries = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for ch in body[start..].chars() {
        if in_string {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                current.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                if depth == 0 && ch == ']' {
                    break;
                }
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                if !current.trim().is_empty() {
                    entries.push(current.trim().to_string());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        entries.push(current.trim().to_string());
    }
    entries
}

/// String literals in an entry, in order.
fn literals(entry: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    let mut escaped = false;
    for ch in entry.chars() {
        match &mut current {
            None => {
                if ch == '"' {
                    current = Some(String::new());
                }
            }
            Some(buffer) => {
                if escaped {
                    buffer.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    out.push(std::mem::take(buffer));
                    current = None;
                } else {
                    buffer.push(ch);
                }
            }
        }
    }
    out
}

fn contract_section<'a>(document: &'a str, heading: &str, next: &str) -> &'a str {
    let start = document.find(heading).unwrap_or(0);
    let tail = &document[start..];
    match tail.find(next) {
        Some(offset) => &tail[..offset],
        None => tail,
    }
}

fn check_contract(document: &str, steps: &[String]) -> Result<(), String> {
    let mut cargo = 0usize;
    for entry in steps {
        let strings = literals(entry);
        let command = strings.get(1).map(String::as_str).unwrap_or("");
        cargo += command.matches("cargo ").count();
    }

    let step_marker = format!("**{} steps**", steps.len());
    if !document.contains(&step_marker) {
        return Err(format!(
            "the contract must state `{step_marker}`; the gate has {} steps",
            steps.len()
        ));
    }
    let cargo_marker = format!("**{cargo} Cargo invocations**");
    if !document.contains(&cargo_marker) {
        return Err(format!(
            "the contract must state `{cargo_marker}`; the gate runs {cargo} Cargo invocations"
        ));
    }

    let proves = contract_section(
        document,
        "### What it proves",
        "### What it deliberately omits",
    );
    for name in CAMPAIGN_STEPS {
        if !steps
            .iter()
            .any(|entry| literals(entry).first() == Some(&name.to_string()))
        {
            return Err(format!(
                "campaign step `{name}` is not in verify_steps(); update this guard with the gate"
            ));
        }
        if !proves.contains(name) {
            return Err(format!(
                "`{name}` has no row in the \"What it proves\" table"
            ));
        }
    }

    for banned in ["22 Cargo invocations", "Cargo invocations: 10"] {
        if document.contains(banned) {
            return Err(format!(
                "the contract still contains the stale claim `{banned}`"
            ));
        }
    }
    Ok(())
}

fn check_phase_evidence(root: &Path) -> Result<(), String> {
    let plans = root.join("plans");
    let entries =
        std::fs::read_dir(&plans).map_err(|error| format!("cannot read plans/: {error}"))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let is_campaign_phase = (name.starts_with("waf_reload_truthfulness_phase_")
            || name.starts_with("waf_static_lifecycle_phase_"))
            && name.ends_with(".md");
        if !is_campaign_phase {
            continue;
        }
        let content = std::fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if content.contains("Status: **IMPLEMENTED") && !content.contains("**Evidence") {
            return Err(format!(
                "{} is IMPLEMENTED but has no **Evidence** block",
                path.display()
            ));
        }
    }
    Ok(())
}

#[test]
fn contract_counts_match_the_gate() {
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join(VERIFY_SOURCE)).expect("read xtask source");
    let document = std::fs::read_to_string(root.join(CONTRACT)).expect("read contract");
    let body = verify_steps_body(&source).expect("verify_steps body");
    let steps = step_entries(&body);
    assert!(
        steps.len() > 1 && steps[0].contains("fmt"),
        "step parser found {} entries; first: {:?}",
        steps.len(),
        steps.first()
    );
    check_contract(&document, &steps).expect("verification contract matches the gate");
}

#[test]
fn implemented_phase_plans_carry_evidence() {
    check_phase_evidence(&workspace_root()).expect("phase plans carry evidence");
}

#[test]
fn step_parser_handles_quoted_guard_commands() {
    let body = r#"vec![
        ("fmt", "cargo fmt --all -- --check"),
        (
            "guard",
            "test \"$(cargo test -p demo -- --list 2>/dev/null | grep -c ': test$')\" -ge 2",
        ),
    ]"#;
    let steps = step_entries(body);
    assert_eq!(steps.len(), 2, "entries: {steps:?}");
    assert_eq!(literals(&steps[1])[0], "guard");
    assert!(literals(&steps[1])[1].contains("cargo test"));
}
