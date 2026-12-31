//! Mesh edge failover startup policy: origins without outbound seeds/peers.

use synvoid_mesh::config::MeshConfig;
use synvoid_mesh::lifecycle::MeshStartupPolicy;

#[test]
fn startup_policy_lenient_without_outbound_peers() {
    let mut cfg = MeshConfig::default();
    cfg.enabled = true;
    assert_eq!(
        MeshStartupPolicy::for_mesh_config(&cfg).require_peer_within_secs,
        0,
        "origins without seeds/peers must not block startup on peer count"
    );
    cfg.seeds
        .push(synvoid_mesh::config::MeshSeedNode::default());
    cfg.role = synvoid_mesh::config::MeshNodeRole::ORIGIN;
    assert_eq!(
        MeshStartupPolicy::for_mesh_config(&cfg).require_peer_within_secs,
        0,
        "pure origins keep lenient startup even when they list outbound seeds"
    );
    cfg.role = synvoid_mesh::config::MeshNodeRole::EDGE;
    assert_eq!(
        MeshStartupPolicy::for_mesh_config(&cfg).require_peer_within_secs,
        60,
        "edges with seeds must wait for a peer"
    );
}
