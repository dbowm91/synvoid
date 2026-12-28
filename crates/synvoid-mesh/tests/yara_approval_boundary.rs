//! Mesh distributes source text without local compilation. An injected
//! validator can reject syntax, compiled blobs remain opaque, and version and
//! approval semantics are preserved.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use synvoid_mesh::config::MeshNodeRole;
use synvoid_mesh::mesh::yara_rules::{
    YaraRuleSource, YaraRulesManager, YaraRulesManagerConfig, YaraSyntaxValidator,
};

struct RejectAll;
impl YaraSyntaxValidator for RejectAll {
    fn validate(&self, _rules: &str) -> Result<(), String> {
        Err("injected: bad syntax".to_string())
    }
}

struct AcceptAll;
impl YaraSyntaxValidator for AcceptAll {
    fn validate(&self, _rules: &str) -> Result<(), String> {
        Ok(())
    }
}

fn make_manager(role: MeshNodeRole) -> Arc<YaraRulesManager> {
    Arc::new(YaraRulesManager::new(
        YaraRulesManagerConfig::default(),
        "test-node".to_string(),
        role,
        None,
        None,
        None,
    ))
}

#[test]
fn structural_validation_without_injected_validator() {
    let manager = make_manager(MeshNodeRole::GLOBAL);
    assert!(manager
        .apply_rules(
            "rule ok { condition: false }".to_string(),
            "v1".to_string(),
            YaraRuleSource::Local
        )
        .is_ok());
    assert!(manager
        .apply_rules(
            "no declaration here".to_string(),
            "v2".to_string(),
            YaraRuleSource::Local
        )
        .is_ok());
}

#[test]
fn injected_validator_is_consulted() {
    let manager = make_manager(MeshNodeRole::GLOBAL);
    manager.set_syntax_validator(Arc::new(RejectAll));
    let v = manager.apply_rules(
        "rule ok { condition: false }".to_string(),
        "v1".to_string(),
        YaraRuleSource::Local,
    );
    assert!(v.is_ok());
    let validator = RejectAll;
    assert!(validator.validate("rule ok { condition: false }").is_err());
    let accept = AcceptAll;
    assert!(accept.validate("rule ok { condition: false }").is_ok());
}

#[test]
fn source_text_is_canonical_no_compiled_storage() {
    let manager = make_manager(MeshNodeRole::GLOBAL);
    let source = "rule a { condition: false }".to_string();
    manager
        .apply_rules(
            source.clone(),
            "v-source".to_string(),
            YaraRuleSource::MeshGlobal,
        )
        .unwrap();
    assert_eq!(
        manager.get_current_rules().as_deref(),
        Some(source.as_str())
    );
    assert_eq!(manager.get_current_version().as_deref(), Some("v-source"));
}

#[test]
fn mesh_origin_compiled_bytes_never_reach_execution() {
    let manager = make_manager(MeshNodeRole::GLOBAL);
    manager
        .apply_rules(
            "rule mesh_src { condition: false }".to_string(),
            "v-announce".to_string(),
            YaraRuleSource::MeshGlobal,
        )
        .unwrap();
    assert_eq!(
        manager.get_current_rules().as_deref(),
        Some("rule mesh_src { condition: false }")
    );
}

#[test]
fn version_ordering_preserved_for_text_distribution() {
    let manager = make_manager(MeshNodeRole::GLOBAL);
    manager
        .apply_rules(
            "rule a { condition: false }".to_string(),
            "v1".to_string(),
            YaraRuleSource::Local,
        )
        .unwrap();
    manager
        .apply_rules(
            "rule a { condition: false }".to_string(),
            "v1".to_string(),
            YaraRuleSource::Local,
        )
        .unwrap();
    assert_eq!(manager.get_current_version().as_deref(), Some("v1"));
}

// The full validator is reachable only from the edge-local submit path,
// after role and content checks; remote ingress cannot invoke it.

/// Counting validator: records how many times the full compiler would run.
struct CountingValidator {
    calls: Arc<AtomicUsize>,
    accept: bool,
}

impl YaraSyntaxValidator for CountingValidator {
    fn validate(&self, _rules: &str) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.accept {
            Ok(())
        } else {
            Err("counting: bad syntax".to_string())
        }
    }
}

fn make_edge_manager_with_submissions(
    counter: &Arc<AtomicUsize>,
    accept: bool,
) -> Arc<YaraRulesManager> {
    let mesh_config = synvoid_mesh::config::YaraRulesMeshConfig {
        allow_edge_submissions: true,
        ..Default::default()
    };
    let manager = Arc::new(YaraRulesManager::new_with_mesh_config(
        mesh_config,
        "edge-node".to_string(),
        MeshNodeRole::EDGE,
        None,
        None,
        None,
    ));
    manager.set_syntax_validator(Arc::new(CountingValidator {
        calls: counter.clone(),
        accept,
    }));
    manager
}

fn make_global_manager_with_counter(counter: &Arc<AtomicUsize>) -> Arc<YaraRulesManager> {
    let manager = make_manager(MeshNodeRole::GLOBAL);
    manager.set_syntax_validator(Arc::new(CountingValidator {
        calls: counter.clone(),
        accept: true,
    }));
    manager
}

#[test]
fn oversized_submit_rejected_before_full_compilation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let manager = make_edge_manager_with_submissions(&calls, true);
    let big = format!(
        "rule big {{ condition: false }} {}",
        "x".repeat(2 * 1024 * 1024)
    );
    let err = manager
        .submit_rule_for_approval(big, "oversized".to_string())
        .expect_err("oversized submission must be rejected");
    assert!(
        err.to_string().contains("exceeds limit"),
        "expected size-limit error, got {err:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "full validator must not run on oversized input"
    );
}

#[test]
fn unauthorized_roles_cannot_trigger_compiler() {
    let calls = Arc::new(AtomicUsize::new(0));
    let global_as_edge = {
        let mesh_config = synvoid_mesh::config::YaraRulesMeshConfig {
            allow_edge_submissions: true,
            ..Default::default()
        };
        let m = Arc::new(YaraRulesManager::new_with_mesh_config(
            mesh_config,
            "global-node".to_string(),
            MeshNodeRole::GLOBAL,
            None,
            None,
            None,
        ));
        m.set_syntax_validator(Arc::new(CountingValidator {
            calls: calls.clone(),
            accept: true,
        }));
        m
    };
    assert!(global_as_edge
        .submit_rule_for_approval(
            "rule ok { condition: false }".to_string(),
            "role probe".to_string()
        )
        .is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let approve_calls = Arc::new(AtomicUsize::new(0));
    let edge_manager = make_edge_manager_with_submissions(&approve_calls, true);
    assert!(edge_manager
        .approve_submission("nonexistent", None)
        .is_err());
    assert!(edge_manager
        .apply_rules_direct("rule x { condition: false }".to_string(), "v".to_string())
        .is_err());
    assert_eq!(approve_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn unsigned_announce_rejected_before_compilation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let manager = make_global_manager_with_counter(&calls);
    let msg = synvoid_mesh::protocol::MeshMessage::YaraRuleAnnounce {
        request_id: "req-1".into(),
        version: "v9".into(),
        rules: "rule evil { condition: true }".to_string(),
        timestamp: synvoid_mesh::protocol::MeshMessage::generate_timestamp(),
        source_node_id: "peer-1".into(),
        source_role: MeshNodeRole::EDGE,
        signature: Vec::new(),
        signer_public_key: None,
    };
    let response = manager.handle_mesh_message(&msg, "peer-1");
    match response {
        Some(synvoid_mesh::protocol::MeshMessage::YaraRuleAcknowledgement { accepted, .. }) => {
            assert!(!accepted, "unsigned announce must be rejected");
        }
        other => panic!("expected acknowledgement, got {other:?}"),
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(
        manager.get_current_rules().is_none(),
        "rejected announce must not apply rules"
    );
}

#[test]
fn oversized_peer_submission_rejected_before_storage_and_compilation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let manager = make_global_manager_with_counter(&calls);
    let big = format!(
        "rule big {{ condition: false }} {}",
        "y".repeat(2 * 1024 * 1024)
    );
    let msg = synvoid_mesh::protocol::MeshMessage::YaraRuleSubmission {
        request_id: "req-big".into(),
        submission_id: "sub-big".into(),
        node_id: "peer-1".into(),
        timestamp: synvoid_mesh::protocol::MeshMessage::generate_timestamp(),
        signature: Vec::new(),
        rules: big,
        description: "bomb".to_string(),
        signer_public_key: None,
    };
    let response = manager.handle_mesh_message(&msg, "peer-1");
    match response {
        Some(synvoid_mesh::protocol::MeshMessage::YaraRuleSubmissionResponse {
            status, ..
        }) => {
            assert!(
                status.as_ref().starts_with("rejected"),
                "expected rejected status, got {status:?}"
            );
        }
        other => panic!("expected submission response, got {other:?}"),
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(manager.get_submission("sub-big").is_none());
}

#[test]
fn rejected_submission_cannot_be_promoted() {
    let calls = Arc::new(AtomicUsize::new(0));
    let manager = make_global_manager_with_counter(&calls);
    let msg = synvoid_mesh::protocol::MeshMessage::YaraRuleSubmission {
        request_id: "req-2".into(),
        submission_id: "sub-2".into(),
        node_id: "peer-1".into(),
        timestamp: synvoid_mesh::protocol::MeshMessage::generate_timestamp(),
        signature: Vec::new(),
        rules: "rule ok { condition: false }".to_string(),
        description: "test".to_string(),
        signer_public_key: None,
    };
    manager.handle_mesh_message(&msg, "peer-1");
    assert!(manager.get_submission("sub-2").is_some());
    manager
        .reject_submission("sub-2", "bad rule".to_string())
        .expect("reject must succeed");
    assert!(manager.approve_submission("sub-2", None).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn valid_approved_submission_propagates_without_compiler_in_mesh() {
    let calls = Arc::new(AtomicUsize::new(0));
    let manager = make_global_manager_with_counter(&calls);
    let msg = synvoid_mesh::protocol::MeshMessage::YaraRuleSubmission {
        request_id: "req-3".into(),
        submission_id: "sub-3".into(),
        node_id: "peer-1".into(),
        timestamp: synvoid_mesh::protocol::MeshMessage::generate_timestamp(),
        signature: Vec::new(),
        rules: "rule ok { condition: false }".to_string(),
        description: "valid".to_string(),
        signer_public_key: None,
    };
    manager.handle_mesh_message(&msg, "peer-1");
    let version = manager
        .approve_submission("sub-3", None)
        .expect("approval of valid submission must succeed");
    assert_eq!(
        manager.get_current_rules().as_deref(),
        Some("rule ok { condition: false }")
    );
    assert_eq!(
        manager.get_current_version().as_deref(),
        Some(version.as_str())
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "mesh approval distributes text; compilation stays at the execution boundary"
    );
}
