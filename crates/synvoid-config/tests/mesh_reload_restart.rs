//! Mesh configuration reload restart reporting.
#![cfg(feature = "mesh")]

use synvoid_config::MeshConfig;
use synvoid_config::{
    mesh_restart_required_diff, restart_required_diff, ConfigManager, MainConfig,
};

fn manager_with_mesh(enabled: bool, port: u16) -> ConfigManager {
    let mut main = MainConfig::default_config();
    main.mesh = Some(MeshConfig {
        enabled,
        port,
        ..MeshConfig::default()
    });
    let mut manager = ConfigManager::new(std::path::PathBuf::from("/tmp/mesh-reload-test"));
    manager.main = main;
    manager
}

#[test]
fn mesh_restart_diff_is_quiet_when_mesh_disabled_on_both_sides() {
    let before = manager_with_mesh(false, 50051);
    let after = manager_with_mesh(false, 50052);
    assert!(!mesh_restart_required_diff(&before, &after));
    assert!(restart_required_diff(&before, &after).is_empty());
}

#[test]
fn mesh_restart_diff_reports_when_runtime_mesh_changes() {
    let before = manager_with_mesh(true, 50051);
    let after = manager_with_mesh(true, 50052);
    assert!(mesh_restart_required_diff(&before, &after));
    assert!(restart_required_diff(&before, &after)
        .iter()
        .any(|msg| msg.contains("[mesh]")));
}
