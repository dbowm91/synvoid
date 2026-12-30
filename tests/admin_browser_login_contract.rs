//! `POST /api/auth/login` must be reachable without a prior session when
//! `[admin.browser_auth] enabled = true`, and unreachable otherwise.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use tower::ServiceExt;

use synvoid::admin::create_admin_router_with_state;
use synvoid::config::admin::{AdminBrowserAuthConfig, AdminCorsConfig, AdminRateLimitConfig};
use synvoid::config::ConfigManager;
use synvoid_admin::auth::MAX_AUTH_ATTEMPTS;

const PRIMARY: &str = "test_admin_token_that_is_at_least_32_chars_long";
const USER: &str = "paneluser";
const PASS: &str = "super-secret-panel-password-32ch";

struct LoginTestRouter {
    _dir: tempfile::TempDir,
    router: Router,
}

async fn router_with_browser_auth(enabled: bool, seed_user: bool) -> LoginTestRouter {
    let dir = tempfile::tempdir().expect("temp dir");
    if seed_user && enabled {
        let auth = synvoid_auth::AuthManager::try_new(dir.path().to_path_buf(), 3600, 3, 300)
            .expect("auth manager");
        auth.create_user(
            USER.to_string(),
            PASS.to_string(),
            synvoid_auth::UserRole::Admin,
            vec![],
        )
            .await
            .expect("create user");
    }
    let mut manager = ConfigManager::new(dir.path().to_path_buf());
    manager.main.admin.browser_auth = AdminBrowserAuthConfig { enabled };
    let config = Arc::new(tokio::sync::RwLock::new(manager));
    let router = tokio::task::spawn_blocking(move || {
        let (router, _) = create_admin_router_with_state(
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
            None,
            #[cfg(feature = "mesh")]
            None,
            #[cfg(feature = "icmp-filter")]
            None,
        );
        router
    })
    .await
    .expect("router build");
    LoginTestRouter { _dir: dir, router }
}

#[tokio::test]
async fn password_login_without_cookie_issues_session_and_csrf() {
    let LoginTestRouter { router, .. } = router_with_browser_auth(true, true).await;
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"username": USER, "password": PASS}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("login");
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        set_cookie.contains("synvoid_session="),
        "expected session cookie, got: {set_cookie}"
    );
    assert!(
        response.headers().get("x-csrf-token").is_some(),
        "expected CSRF header"
    );
}

#[tokio::test]
async fn bad_password_returns_401_and_counts_toward_lockout() {
    let LoginTestRouter { router, .. } = router_with_browser_auth(true, true).await;
    for i in 0..MAX_AUTH_ATTEMPTS {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"username": USER, "password": "wrong-password-value"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .expect("login attempt");
        if i + 1 < MAX_AUTH_ATTEMPTS {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let _ = response.into_body().collect().await;
    }
    let locked = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"username": USER, "password": PASS}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("login after failures");
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn password_login_unavailable_when_browser_auth_disabled() {
    let LoginTestRouter { router, .. } = router_with_browser_auth(false, false).await;
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"username": USER, "password": PASS}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("login");
    assert!(
        response.status() == StatusCode::UNAUTHORIZED || response.status() == StatusCode::NOT_FOUND,
        "disabled login must not succeed; got {}",
        response.status()
    );
}