//! Port honeypot mesh publication must not ship raw payload material.

#[test]
fn mesh_publish_uses_structured_observation_not_legacy_indicator_reason() {
    let runner = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/synvoid-honeypot/src/runner.rs"),
    )
    .expect("runner.rs readable");
    assert!(
        runner.contains("publish_mesh_observation"),
        "runner must publish HoneypotMeshObservation values"
    );
    assert!(
        !runner.contains("publish_indicator("),
        "legacy publish_indicator calls must not return to the mesh path"
    );

    let threat_intel = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/synvoid-honeypot/src/threat_intel.rs"),
    )
    .expect("threat_intel.rs readable");
    assert!(
        threat_intel.contains("fn publish_mesh_observation"),
        "HoneypotThreatPublisher must expose publish_mesh_observation"
    );
    assert!(
        threat_intel.contains("to_mesh_reason_json"),
        "mesh reason must be a structured JSON projection"
    );
}
