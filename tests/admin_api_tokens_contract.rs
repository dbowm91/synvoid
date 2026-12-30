//! Admin API accepts `[admin].token` and named `[admin.api_tokens]` bearers.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use tower::ServiceExt;

use synvoid::admin::create_admin_router_with_state;
use synvoid::config::admin::{
    AdminApiTokenEntry, AdminApiTokenRole, AdminCorsConfig, AdminRateLimitConfig,
};
use synvoid::config::ConfigManager;

const PRIMARY: &str = "test_admin_token_that_is_at_least_32_chars_long";
const NAMED: &str = "named_api_token_for_ci_tests_32chars!!";

async fn router_with_named_token() -> Router {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut manager = ConfigManager::new(dir.path().to_path_buf());
    manager.main.admin.api_tokens.insert(
        "automation".to_string(),
        AdminApiTokenEntry {
            token: NAMED.to_string(),
            token_env: None,
            ..Default::default()
        },
    );
    let (router, _) = tokio::task::spawn_blocking(move || {
        let config = Arc::new(tokio::sync::RwLock::new(manager));
        create_admin_router_with_state(
            config,
            PRIMARY.to_string(),
            AdminCorsConfig::default(),
            AdminRateLimitConfig {
                requests_per_minute: u32::MAX,
                burst: u32::MAX,
            },
            Vec::new(),
            None,
            None,
            None,
            None,
            None,
            #[cfg(feature = "mesh")]
            None,
            #[cfg(feature = "icmp-filter")]
            None,
        )
    })
    .await
    .expect("router build");
    router
}

#[tokio::test]
async fn read_only_named_token_allows_get_but_not_post() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut manager = ConfigManager::new(dir.path().to_path_buf());
    manager.main.admin.api_tokens.insert(
        "ci".to_string(),
        AdminApiTokenEntry {
            token: "read_only_ci_token_at_least_32_chars!!".to_string(),
            token_env: None,
            role: AdminApiTokenRole::ReadOnly,
        },
    );
    let (router, _) = tokio::task::spawn_blocking(move || {
        let config = Arc::new(tokio::sync::RwLock::new(manager));
        create_admin_router_with_state(
            config,
            PRIMARY.to_string(),
            AdminCorsConfig::default(),
            AdminRateLimitConfig {
                requests_per_minute: u32::MAX,
                burst: u32::MAX,
            },
            Vec::new(),
            None,
            None,
            None,
            None,
            None,
            #[cfg(feature = "mesh")]
            None,
            #[cfg(feature = "icmp-filter")]
            None,
        )
    })
    .await
    .expect("router build");
    let get = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header(
                    "authorization",
                    "Bearer read_only_ci_token_at_least_32_chars!!",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("get");
    assert_eq!(get.status(), StatusCode::OK);

    let put = router
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/config/log-level")
                .header(
                    "authorization",
                    "Bearer read_only_ci_token_at_least_32_chars!!",
                )
                .header("content-type", "application/json")
                .body(Body::from(r#"{"level":"debug"}"#))
                .unwrap(),
        )
        .await
        .expect("put");
    assert_eq!(
        put.status(),
        StatusCode::FORBIDDEN,
        "read-only token must be blocked by bearer scope middleware"
    );
}

#[tokio::test]
async fn admin_named_token_passes_bearer_scope_on_mutating_config_route() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut manager = ConfigManager::new(dir.path().to_path_buf());
    manager.main.admin.api_tokens.insert(
        "carton".to_string(),
        AdminApiTokenEntry {
            token: NAMED.to_string(),
            token_env: None,
            role: AdminApiTokenRole::Admin,
        },
    );
    let (router, _) = tokio::task::spawn_blocking(move || {
        let config = Arc::new(tokio::sync::RwLock::new(manager));
        create_admin_router_with_state(
            config,
            PRIMARY.to_string(),
            AdminCorsConfig::default(),
            AdminRateLimitConfig {
                requests_per_minute: u32::MAX,
                burst: u32::MAX,
            },
            Vec::new(),
            None,
            None,
            None,
            None,
            None,
            #[cfg(feature = "mesh")]
            None,
            #[cfg(feature = "icmp-filter")]
            None,
        )
    })
    .await
    .expect("router build");

    let put = router
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/config/log-level")
                .header("authorization", format!("Bearer {NAMED}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"level":"info"}"#))
                .unwrap(),
        )
        .await
        .expect("put");
    assert_ne!(
        put.status(),
        StatusCode::FORBIDDEN,
        "admin named token must not be blocked by bearer scope middleware"
    );
}

#[tokio::test]
async fn named_api_token_authenticates_admin_routes() {
    let router = router_with_named_token().await;
    let response = router
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header("authorization", format!("Bearer {NAMED}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert!(
        std::str::from_utf8(&body).unwrap().contains("status"),
        "health JSON expected"
    );
}
