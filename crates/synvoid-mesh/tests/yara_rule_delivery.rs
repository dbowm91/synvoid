//! Residual Phase 03: mesh-approved YARA generations notify a delivery sink.
//!
//! The supervisor registers a [`YaraRuleApplyListener`]; the manager calls it
//! only when a **new generation** is stored (content changed), never for an
//! identical-text version bump. Delivery carries source text plus the
//! sha256 digest, so workers recompile locally and never accept compiled
//! bytes.

use std::sync::{Arc, Mutex};

use synvoid_mesh::config::MeshNodeRole;
use synvoid_mesh::mesh::yara_rules::{
    YaraRuleApplyListener, YaraRuleSource, YaraRulesManager, YaraRulesManagerConfig,
};

/// Records every notification the manager emits.
#[derive(Default)]
struct RecordingListener {
    calls: Mutex<Vec<(String, String, String)>>,
}

impl RecordingListener {
    fn calls(&self) -> Vec<(String, String, String)> {
        self.calls.lock().expect("listener lock").clone()
    }
}

impl YaraRuleApplyListener for RecordingListener {
    fn on_rules_applied(&self, version: &str, source: &str, digest_sha256: &str) {
        self.calls.lock().expect("listener lock").push((
            version.to_string(),
            source.to_string(),
            digest_sha256.to_string(),
        ));
    }
}

fn make_manager() -> Arc<YaraRulesManager> {
    Arc::new(YaraRulesManager::new(
        YaraRulesManagerConfig::default(),
        "test-node".to_string(),
        MeshNodeRole::GLOBAL,
        None,
        None,
        None,
    ))
}

const RULE_ONE: &str = "rule mesh_delivery_one { condition: true }";
const RULE_TWO: &str = "rule mesh_delivery_two { condition: true }";

#[test]
fn apply_rules_notifies_the_listener_with_source_and_digest() {
    let manager = make_manager();
    let listener = Arc::new(RecordingListener::default());
    manager.set_apply_listener(listener.clone());

    manager
        .apply_rules(
            RULE_ONE.to_string(),
            "mesh-v1".to_string(),
            YaraRuleSource::MeshGlobal,
        )
        .expect("apply");

    let calls = listener.calls();
    assert_eq!(
        calls.len(),
        1,
        "exactly one notification per new generation"
    );
    let (version, source, digest) = &calls[0];
    assert_eq!(version, "mesh-v1");
    assert_eq!(source, RULE_ONE);

    let (active_version, active_source, active_digest) = manager
        .current_generation()
        .expect("generation is stored after apply");
    assert_eq!(&active_version, version);
    assert_eq!(&active_source, source);
    assert_eq!(
        &active_digest, digest,
        "the delivered digest must be the stored generation's digest"
    );
    assert_eq!(digest.len(), 64, "sha256 hex digest");
    assert!(digest
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
}

#[test]
fn identical_text_version_bump_is_not_a_new_generation() {
    let manager = make_manager();
    let listener = Arc::new(RecordingListener::default());
    manager.set_apply_listener(listener.clone());

    manager
        .apply_rules(
            RULE_ONE.to_string(),
            "mesh-v1".to_string(),
            YaraRuleSource::MeshGlobal,
        )
        .expect("first apply");
    // Same content, newer version: the mesh manager records the version but
    // stores no new generation, so nothing is pushed to workers.
    manager
        .apply_rules(
            RULE_ONE.to_string(),
            "mesh-v1b".to_string(),
            YaraRuleSource::MeshGlobal,
        )
        .expect("version-only apply");

    assert_eq!(listener.calls().len(), 1);
    assert_eq!(manager.get_current_version().as_deref(), Some("mesh-v1b"));

    manager
        .apply_rules(
            RULE_TWO.to_string(),
            "mesh-v2".to_string(),
            YaraRuleSource::MeshGlobal,
        )
        .expect("second apply");

    let calls = listener.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].0, "mesh-v2");
    assert_eq!(calls[1].1, RULE_TWO);
}

#[test]
fn apply_without_a_listener_stores_the_generation() {
    let manager = make_manager();
    manager
        .apply_rules(
            RULE_ONE.to_string(),
            "mesh-v1".to_string(),
            YaraRuleSource::Local,
        )
        .expect("apply without a listener must not fail");

    assert_eq!(manager.get_current_version().as_deref(), Some("mesh-v1"));
    assert!(manager.current_generation().is_some());
}

#[test]
fn current_generation_is_absent_before_the_first_apply() {
    let manager = make_manager();
    assert!(manager.current_generation().is_none());
}

#[test]
fn direct_apply_path_notifies_once() {
    let manager = make_manager();
    let listener = Arc::new(RecordingListener::default());
    manager.set_apply_listener(listener.clone());

    manager
        .apply_rules_direct(RULE_TWO.to_string(), "mesh-v9".to_string())
        .expect("global node direct apply");

    let calls = listener.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "mesh-v9");
    assert_eq!(calls[0].1, RULE_TWO);
}
