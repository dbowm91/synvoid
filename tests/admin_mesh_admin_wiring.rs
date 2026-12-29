//! Admin control plane must receive the worker's live mesh transport (and
//! optional rule-feed manager), or mesh topology and `/rules/*` stay empty.

#![cfg(feature = "mesh")]

use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;

use synvoid::admin::create_admin_router_with_state;
use synvoid::config::admin::{AdminCorsConfig, AdminRateLimitConfig};
use synvoid::config::ConfigManager;
use synvoid::server::listener_tasks::mesh_inner_transport_for_admin;
use synvoid_mesh::config::MeshConfig;
use synvoid_mesh::transport::MeshTransport;
use synvoid_mesh::MeshCertManager;
use synvoid_mesh::MeshTopology;
use tokio::sync::RwLock;

const TEST_TOKEN: &str = "test_admin_token_that_is_at_least_32_chars_long";

fn make_test_mesh_transport() -> Arc<MeshTransport> {
    let config = Arc::new(MeshConfig::default());
    let topology = Arc::new(MeshTopology::new(config.clone()));
    let cert_manager = Arc::new(RwLock::new(MeshCertManager::new(&config)));

    Arc::new(MeshTransport::new(
        config,
        topology,
        cert_manager,
        None,
        None,
        None,
        None,
        None,
        None,
    ))
}

fn disabled_rate_limit() -> AdminRateLimitConfig {
    AdminRateLimitConfig {
        requests_per_minute: u32::MAX,
        burst: u32::MAX,
    }
}

async fn build_router_with_mesh(
    mesh: Option<Arc<MeshTransport>>,
) -> (Router, Arc<synvoid::admin::state::AdminState>) {
    tokio::task::spawn_blocking(move || {
        let config_dir = std::env::temp_dir();
        let config = Arc::new(RwLock::new(ConfigManager::new(config_dir)));
        let (router, state) = create_admin_router_with_state(
            config,
            TEST_TOKEN.to_string(),
            AdminCorsConfig::default(),
            disabled_rate_limit(),
            vec![],
            None,
            None,
            None,
            None,
            None,
            mesh,
            #[cfg(feature = "icmp-filter")]
            None,
        );
        (
            router,
            state.expect("test router build must produce state"),
        )
    })
    .await
    .expect("spawn_blocking should not panic")
}

fn extract_cookie(response: &Response<Body>, cookie_name: &str) -> Option<String> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with(&format!("{}=", cookie_name)))
        .and_then(|c| c.split(';').next())
        .and_then(|c| c.split('=').nth(1))
        .map(|v| v.to_string())
}

fn extract_header(response: &Response<Body>, header: &str) -> Option<String> {
    response
        .headers()
        .get(header)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string())
}

async fn session_login(router: &Router) -> (String, String) {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/session")
                .header("authorization", format!("Bearer {}", TEST_TOKEN))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let session_cookie = extract_cookie(&resp, "synvoid_session").expect("session cookie");
    let csrf_token = extract_header(&resp, "x-csrf-token").expect("csrf");
    (session_cookie, csrf_token)
}

async fn authed_get(router: &Router, uri: &str) -> Response<Body> {
    let (session_cookie, csrf_token) = session_login(router).await;
    router
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("cookie", format!("synvoid_session={}", session_cookie))
                .header("x-csrf-token", csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[test]
fn mesh_inner_transport_for_admin_without_manager_is_none() {
    assert!(mesh_inner_transport_for_admin(None).is_none());
}

#[tokio::test]
async fn mesh_topology_is_not_found_without_transport_on_admin_state() {
    let (router, _) = build_router_with_mesh(None).await;
    let resp = authed_get(&router, "/api/mesh/topology").await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mesh_topology_succeeds_when_transport_is_wired() {
    let transport = make_test_mesh_transport();
    let (router, state) = build_router_with_mesh(Some(transport.clone())).await;
    assert!(state.mesh.mesh_transport.is_some());

    let resp = authed_get(&router, "/api/mesh/topology?include_connections=false").await;
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(json.get("total_peers").is_some());
    assert!(json.get("metrics").is_some());
}