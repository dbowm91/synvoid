//! Site replication model for multi-POP fleets (Phase 1 M1/M2).

use synvoid_config::MeshConfig;

#[test]
fn fleet_default_disables_mesh_site_replication() {
    let mesh = MeshConfig::default();
    assert!(
        !mesh.site_config_replication,
        "independent POPs default to per-node application"
    );
}

#[test]
fn manual_per_pop_file_edits_are_not_mesh_replication() {
    let mesh = MeshConfig::default();
    assert!(
        !mesh.site_config_replication,
        "hand-editing sites/*.toml on one POP does not use mesh SiteConfigSync; \
         operators need admin/API per POP or site_config_replication=true"
    );
}

#[test]
fn replication_flag_requires_mesh_enabled() {
    let mesh = MeshConfig {
        site_config_replication: true,
        ..Default::default()
    };
    let err = mesh
        .validate()
        .expect_err("replication without mesh is invalid");
    assert!(
        err.field.contains("site_config_replication"),
        "unexpected field: {}",
        err.field
    );
}
