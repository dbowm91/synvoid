//! Agent site deploy API — ownership, auth, allowlist, stats scoping.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;

use synvoid::admin::create_admin_router_with_state;
use synvoid::config::admin::{AdminCorsConfig, AdminRateLimitConfig};
use synvoid::config::{AgentCredentialRecord, ConfigManager};
use synvoid_admin::agent::AgentCredentialStore;
use synvoid_admin::auth::hash_admin_token;

const TEST_ADMIN_TOKEN: &str = "test_admin_token_that_is_at_least_32_chars_long";

fn empty_site_metrics() -> synvoid::metrics::SiteMetricsPayload {
    synvoid::metrics::SiteMetricsPayload {
        total_requests: 0,
        blocked: 0,
        challenged: 0,
        proxied: 0,
        errors: 0,
        current_concurrent: 0,
        peak_concurrent: 0,
        avg_latency_ms: 0.0,
        p50_latency_ms: 0.0,
        p95_latency_ms: 0.0,
        p99_latency_ms: 0.0,
        blocked_by_type: std::collections::HashMap::new(),
        upstream_healthy: synvoid::metrics::HealthStatus::Unknown,
        proxy_cache_hits: 0,
        proxy_cache_misses: 0,
        static_cache_hits: 0,
        static_cache_misses: 0,
        bytes_received: 0,
        bytes_sent: 0,
        proxied_bytes_sent: 0,
        proxied_bytes_received: 0,
        mesh_bytes_sent: 0,
        mesh_bytes_received: 0,
        healthy_backends: 0,
        unhealthy_backends: 0,
        total_backends: 0,
        metrics_timestamp_ms: 0,
    }
}

async fn setup_router(
    config_dir: &std::path::Path,
    agent_token_plain: &str,
    agent_id: &str,
) -> (Router, Arc<synvoid::admin::state::AdminState>) {
    let agent_hash = hash_admin_token(agent_token_plain).expect("hash");
    let mut store = AgentCredentialStore::load_from_dir(config_dir);
    store.upsert_record(AgentCredentialRecord {
        id: agent_id.to_string(),
        token_hash: agent_hash,
        enabled: true,
    });
    store.save().expect("save agents");

    let main_toml = config_dir.join("main.toml");
    let mut main_content = std::fs::read_to_string(&main_toml).expect("main.toml");
    if !main_content.contains("[agent_deploy]") {
        main_content.push_str(
            "\n[agent_deploy]\nenabled = true\nupstream_allowlist = [\"http://127.0.0.1\"]\n",
        );
        std::fs::write(&main_toml, main_content).expect("write main");
    }

    let config = Arc::new(tokio::sync::RwLock::new(ConfigManager::new(
        config_dir.to_path_buf(),
    )));

    let (router, state) = tokio::task::spawn_blocking({
        let config = config.clone();
        move || {
            create_admin_router_with_state(
                config,
                TEST_ADMIN_TOKEN.to_string(),
                AdminCorsConfig::default(),
                AdminRateLimitConfig {
                    requests_per_minute: u32::MAX,
                    burst: u32::MAX,
                },
                vec![],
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
        }
    })
    .await
    .expect("spawn");

    let state = state.expect("admin state");
    state
        .agent_credentials
        .write()
        .upsert_record(AgentCredentialRecord {
            id: agent_id.to_string(),
            token_hash: hash_admin_token(agent_token_plain).expect("hash"),
            enabled: true,
        });

    (router, state)
}

async fn body_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

#[tokio::test]
async fn agent_cannot_access_without_token() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sites")).unwrap();
    std::fs::write(
        dir.path().join("main.toml"),
        r#"
[server]
bind_address = "127.0.0.1"

[fallback]
upstream = "http://127.0.0.1:9"

[admin]
enabled = true
token = "test_admin_token_that_is_at_least_32_chars_long"

[logging]
level = "info"

[metrics]
enabled = false

[defaults]

[agent_deploy]
enabled = true
upstream_allowlist = ["http://127.0.0.1"]
"#,
    )
    .unwrap();

    let (router, _) = setup_router(
        dir.path(),
        "agent_secret_token_32_chars_minimum_xx",
        "agent-a",
    )
    .await;
    let resp = router
        .oneshot(
            Request::builder()
                .uri("/api/agent/sites")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn agent_ownership_and_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sites")).unwrap();
    std::fs::write(
        dir.path().join("main.toml"),
        r#"
[server]
bind_address = "127.0.0.1"

[fallback]
upstream = "http://127.0.0.1:9"

[admin]
enabled = true
token = "test_admin_token_that_is_at_least_32_chars_long"

[logging]
level = "info"

[metrics]
enabled = false

[defaults]

[agent_deploy]
enabled = true
upstream_allowlist = ["http://127.0.0.1"]
"#,
    )
    .unwrap();

    let agent_token = "agent_secret_token_32_chars_minimum_xx";
    let (router, state) = setup_router(dir.path(), agent_token, "agent-a").await;

    let bad_upstream = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/agent/sites")
                .header("authorization", format!("Bearer {agent_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"domains":["evil.example"],"default_upstream":"http://evil.example"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_upstream.status(), StatusCode::BAD_REQUEST);

    let create = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/agent/sites")
                .header("authorization", format!("Bearer {agent_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"domains":["app.agent.test"],"default_upstream":"http://127.0.0.1:9001"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::OK);

    let other_token = "other_agent_token_32_chars_minimum_xy";
    state
        .agent_credentials
        .write()
        .upsert_record(AgentCredentialRecord {
            id: "agent-b".into(),
            token_hash: hash_admin_token(other_token).expect("hash"),
            enabled: true,
        });
    let forbidden = router
        .oneshot(
            Request::builder()
                .uri("/api/agent/sites/app.agent.test")
                .header("authorization", format!("Bearer {other_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn agent_stats_are_scoped() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sites")).unwrap();
    std::fs::write(
        dir.path().join("main.toml"),
        r#"
[server]
bind_address = "127.0.0.1"

[fallback]
upstream = "http://127.0.0.1:9"

[admin]
enabled = true
token = "test_admin_token_that_is_at_least_32_chars_long"

[logging]
level = "info"

[metrics]
enabled = false

[defaults]

[agent_deploy]
enabled = true
upstream_allowlist = ["http://127.0.0.1"]
"#,
    )
    .unwrap();

    let agent_token = "agent_secret_token_32_chars_minimum_xx";
    let (router, state) = setup_router(dir.path(), agent_token, "agent-a").await;

    {
        let mut metrics = state.metrics.site_metrics.write();
        metrics.insert("owned.test".into(), empty_site_metrics());
        metrics.insert("foreign.test".into(), empty_site_metrics());
    }
    {
        let mut cfg = state.process.config.write().await;
        let owned =
            synvoid::config::site::SiteConfig::default_fallback_site("http://127.0.0.1:1".into());
        let mut owned = owned;
        owned.ownership.agent_id = Some("agent-a".into());
        owned.site.domains = vec!["owned.test".into()];
        cfg.sites.insert("owned.test".into(), owned);

        let mut foreign =
            synvoid::config::site::SiteConfig::default_fallback_site("http://127.0.0.1:2".into());
        foreign.ownership.agent_id = Some("agent-b".into());
        foreign.site.domains = vec!["foreign.test".into()];
        cfg.sites.insert("foreign.test".into(), foreign);
    }

    let resp = router
        .oneshot(
            Request::builder()
                .uri("/api/agent/stats/sites")
                .header("authorization", format!("Bearer {agent_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    let arr = json.as_array().expect("array");
    let ids: Vec<_> = arr
        .iter()
        .filter_map(|v| v.get("site_id").and_then(|s| s.as_str()))
        .collect();
    assert!(ids.contains(&"owned.test"));
    assert!(!ids.contains(&"foreign.test"));
}

#[tokio::test]
async fn agent_token_cannot_reach_operator_admin_routes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sites")).unwrap();
    std::fs::write(
        dir.path().join("main.toml"),
        r#"
[server]
bind_address = "127.0.0.1"

[fallback]
upstream = "http://127.0.0.1:9"

[admin]
enabled = true
token = "test_admin_token_that_is_at_least_32_chars_long"

[logging]
level = "info"

[metrics]
enabled = false

[defaults]

[agent_deploy]
enabled = true
upstream_allowlist = ["http://127.0.0.1"]
"#,
    )
    .unwrap();

    let agent_token = "agent_secret_token_32_chars_minimum_xx";
    let (router, _) = setup_router(dir.path(), agent_token, "agent-a").await;

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header("authorization", format!("Bearer {agent_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "agent bearer must not reach operator health"
    );

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/stats/summary")
                .header("authorization", format!("Bearer {agent_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/config/reload")
                .header("authorization", format!("Bearer {agent_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn agent_create_response_includes_data_plane_outcome() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sites")).unwrap();
    std::fs::write(
        dir.path().join("main.toml"),
        r#"
[server]
bind_address = "127.0.0.1"

[fallback]
upstream = "http://127.0.0.1:9"

[admin]
enabled = true
token = "test_admin_token_that_is_at_least_32_chars_long"

[logging]
level = "info"

[metrics]
enabled = false

[defaults]

[agent_deploy]
enabled = true
upstream_allowlist = ["http://127.0.0.1"]
"#,
    )
    .unwrap();

    let agent_token = "agent_secret_token_32_chars_minimum_xx";
    let (router, _) = setup_router(dir.path(), agent_token, "agent-a").await;

    let create = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/agent/sites")
                .header("authorization", format!("Bearer {agent_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"domains":["app.agent.test"],"default_upstream":"http://127.0.0.1:9001"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::OK);
    let json = body_json(create).await;
    assert!(json.get("data_plane").is_some());
    assert_eq!(
        json.get("data_plane")
            .and_then(|v| v.get("applied"))
            .and_then(|v| v.as_bool()),
        Some(false),
        "standalone admin test router has no worker data plane"
    );
}
