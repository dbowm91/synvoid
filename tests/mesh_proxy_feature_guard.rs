//! Root feature wiring for mesh routing.
//!
//! Without forwarding root `mesh` to `synvoid-proxy/mesh`, the mesh backend
//! arm is compiled out and mesh-configured sites silently use their direct
//! upstream. The same cfg also disables its unit tests, so this guard pins the
//! manifest edge.
#![cfg(feature = "mesh")]

/// The root `mesh` feature must enable `synvoid-proxy/mesh`.
#[test]
fn root_mesh_feature_enables_proxy_mesh() {
    let manifest = include_str!("../Cargo.toml");
    let mesh_feature = manifest
        .lines()
        .find(|line| line.starts_with("mesh = ["))
        .expect("root Cargo.toml must declare a `mesh` feature");

    assert!(
        mesh_feature.contains("\"synvoid-proxy/mesh\""),
        "root `mesh` must enable `synvoid-proxy/mesh`, otherwise mesh-backed sites \
         fall through to their direct upstream. Found: {mesh_feature}"
    );
}
