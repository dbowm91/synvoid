pub mod yara_rate_limit;

use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::{
    extract::Request,
    middleware::Next,
    response::{IntoResponse, Response},
};
use parking_lot::RwLock;
use std::net::IpAddr;
use std::sync::LazyLock;

use crate::admin::SESSION_COOKIE_NAME;
use synvoid_admin::auth::BearerTokenRole;

pub use synvoid_admin::rate_limit::ClientIp;

/// Exact match only: unauthenticated password login when browser auth is enabled.
fn browser_password_login_is_public(
    path: &str,
    method: &axum::http::Method,
    enabled: bool,
) -> bool {
    enabled && method == axum::http::Method::POST && path == "/api/auth/login"
}

async fn authenticate_agent_bearer(
    state: &super::state::AdminState,
    token: &str,
) -> Option<String> {
    let enabled = state.process.config.read().await.main.agent_deploy.enabled;
    if !enabled {
        return None;
    }
    state.agent_credentials.verify_token_async(token).await
}

static TRUSTED_PROXIES: LazyLock<RwLock<Vec<String>>> = LazyLock::new(|| RwLock::new(Vec::new()));

pub fn set_trusted_proxies(proxies: Vec<String>) {
    let mut guard = TRUSTED_PROXIES.write();
    *guard = proxies;
}

pub async fn extract_client_ip_middleware(mut request: Request, next: Next) -> Response {
    let trusted: Vec<String> = TRUSTED_PROXIES.read().clone();
    let client_ip = extract_client_ip(&request, &trusted);
    request.extensions_mut().insert(ClientIp(client_ip));
    next.run(request).await
}

pub fn extract_client_ip(request: &Request, trusted_proxies: &[String]) -> String {
    let direct_ip = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip().to_string());

    let direct_ip_str = match direct_ip {
        Some(ref ip) => ip.clone(),
        None => return "unknown".to_string(),
    };

    if trusted_proxies.is_empty() {
        return direct_ip_str;
    }

    let is_trusted = trusted_proxies.iter().any(|p| {
        if let (Ok(proxy), Ok(direct)) = (p.parse::<IpAddr>(), direct_ip_str.parse::<IpAddr>()) {
            proxy == direct
        } else {
            false
        }
    });

    if is_trusted {
        if let Some(header) = request.headers().get("x-forwarded-for") {
            if let Ok(s) = header.to_str() {
                let ips: Vec<&str> = s.split(',').collect();
                for ip_str in ips.iter().rev() {
                    let ip = ip_str.trim();
                    if ip.is_empty() {
                        continue;
                    }
                    if let Ok(parsed) = ip.parse::<IpAddr>() {
                        let is_proxy = trusted_proxies.iter().any(|p| {
                            if let Ok(tp) = p.parse::<IpAddr>() {
                                tp == parsed
                            } else {
                                false
                            }
                        });
                        if !is_proxy {
                            return ip.to_string();
                        }
                    }
                }
            }
        }
    }

    direct_ip_str
}

pub async fn auth_middleware_with_state(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<super::state::AdminState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();

    // Public surface is exact-matched on purpose: a broad `/api/ws/` prefix
    // bypass would silently expose any future route nested under that prefix.
    // Only the two canonical WebSocket upgrade paths skip blanket REST auth
    // (each WS handler still enforces per-connection bearer/session auth).
    if path == "/health" || super::ws::is_canonical_ws_path(path) {
        return next.run(request).await;
    }

    if path == "/api/openapi.json" || path.starts_with("/api/docs") {
        return next.run(request).await;
    }

    let client_ip = request
        .extensions()
        .get::<ClientIp>()
        .map(|ip| ip.0.as_str())
        .unwrap_or("unknown");

    if super::auth::AUTH_RATE_LIMITER.is_locked(client_ip) {
        super::metrics_events::record_auth_lockout();
        let retry_after = super::auth::AUTH_RATE_LIMITER
            .retry_after(client_ip)
            .unwrap_or(super::auth::AUTH_LOCKOUT_DURATION);
        tracing::warn!(
            "Auth middleware: client {} is locked out, retry after {:?}",
            client_ip,
            retry_after
        );
        let body = serde_json::json!({
            "error": "Too Many Requests",
            "message": "Too many failed authentication attempts. Please retry later."
        });
        let mut response = axum::Json(body).into_response();
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from(retry_after.as_secs()),
        );
        return (axum::http::StatusCode::TOO_MANY_REQUESTS, response).into_response();
    }

    if browser_password_login_is_public(
        path,
        request.method(),
        state.browser_password_login_enabled,
    ) {
        return next.run(request).await;
    }

    let bearer_token: Option<String> = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.to_string());

    if let Some(token) = bearer_token {
        match state.verify_admin_bearer_token(&token).await {
            super::auth::AdminTokenResult::Valid { role, token_name } => {
                super::auth::AUTH_RATE_LIMITER.record_success(client_ip);
                let user = match role {
                    BearerTokenRole::Admin => super::handlers::common::AuthenticatedUser::admin(),
                    BearerTokenRole::ReadOnly => {
                        super::handlers::common::AuthenticatedUser::read_only_named(token_name)
                    }
                };
                request.extensions_mut().insert(user);
                return next.run(request).await;
            }
            // Overload is a server condition: 503, and deliberately NOT counted
            // as a failed login — otherwise a burst of legitimate admin
            // requests saturating the bcrypt pool locks the operator's own IP
            // out for 5 minutes without any bad credential ever being tried.
            super::auth::AdminTokenResult::Busy => {
                tracing::warn!(
                    "Auth middleware: admin token crypto backend busy for {}",
                    client_ip
                );
                return (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    [(axum::http::header::RETRY_AFTER, "1")],
                    "Authentication backend busy",
                )
                    .into_response();
            }
            super::auth::AdminTokenResult::Invalid => {
                if let Some(agent_id) = authenticate_agent_bearer(&state, &token).await {
                    super::auth::AUTH_RATE_LIMITER.record_success(client_ip);
                    request
                        .extensions_mut()
                        .insert(super::handlers::common::AuthenticatedUser::agent(agent_id));
                    return next.run(request).await;
                }
                super::auth::AUTH_RATE_LIMITER.record_failure(client_ip);
            }
        }
    }

    if let Some(session_id) = get_session_cookie(&request) {
        if state.validate_session(&session_id) {
            super::auth::AUTH_RATE_LIMITER.record_success(client_ip);
            request
                .extensions_mut()
                .insert(super::handlers::common::AuthenticatedUser::admin());
            return next.run(request).await;
        }
    }

    // No failure is recorded here: reaching this point with no valid bearer
    // and no valid session means no credential-guessing happened (see above).
    // The failure metric is still emitted for observability.
    super::metrics_events::record_auth_failure();
    tracing::warn!("Auth middleware: authentication failed for {}", client_ip);
    StatusCode::UNAUTHORIZED.into_response()
}

/// Restrict agent bearer credentials to `/api/agent/*` only.
pub async fn agent_scope_middleware(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let is_agent = request
        .extensions()
        .get::<super::handlers::common::AuthenticatedUser>()
        .is_some_and(|user| user.role == super::handlers::common::RequiredRole::Agent);

    if is_agent && !path.starts_with("/api/agent/") {
        tracing::warn!(
            path = %path,
            "Agent credential attempted to reach a non-agent admin route"
        );
        return StatusCode::FORBIDDEN.into_response();
    }

    next.run(request).await
}

/// Restrict read-only bearer credentials to safe HTTP methods.
pub async fn bearer_scope_middleware(request: Request, next: Next) -> Response {
    let is_mutation = matches!(
        request.method().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    );
    if is_mutation {
        if let Some(user) = request
            .extensions()
            .get::<super::handlers::common::AuthenticatedUser>()
        {
            if user.role == super::handlers::common::RequiredRole::ReadOnly {
                tracing::warn!(
                    principal = %user.username,
                    path = %request.uri().path(),
                    "Read-only admin token attempted a mutating request"
                );
                return StatusCode::FORBIDDEN.into_response();
            }
        }
    }

    next.run(request).await
}

pub async fn csrf_middleware(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<super::state::AdminState>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let method = request.method();

    if browser_password_login_is_public(path, method, state.browser_password_login_enabled) {
        return next.run(request).await;
    }

    // CSRF applies to state-changing methods only. Exemptions are exact
    // `/api`-namespaced paths: the previous bare `/stats` and `/config/schema`
    // prefixes never matched real routes (`/api/stats/*`, `/api/config/schema`)
    // and are removed so the exemption list cannot hide a bypass.
    // WebSocket upgrades carry no CSRF header (per-connection auth instead).
    let requires_csrf = matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
        && !super::ws::is_canonical_ws_path(path)
        && !path.eq("/health")
        && !path.eq("/api/config/schema");

    if !requires_csrf {
        return next.run(request).await;
    }

    let bearer_token: Option<String> = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.to_string());

    if bearer_token.is_some() {
        return next.run(request).await;
    }

    let client_ip = request
        .extensions()
        .get::<ClientIp>()
        .map(|ip| ip.0.as_str())
        .unwrap_or("unknown");

    if super::auth::AUTH_RATE_LIMITER.is_locked(client_ip) {
        let retry_after = super::auth::AUTH_RATE_LIMITER
            .retry_after(client_ip)
            .unwrap_or(super::auth::AUTH_LOCKOUT_DURATION);
        tracing::warn!(
            "CSRF middleware: client {} is locked out, retry after {:?}",
            client_ip,
            retry_after
        );
        let mut response = StatusCode::TOO_MANY_REQUESTS.into_response();
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from(retry_after.as_secs()),
        );
        return response;
    }

    let session_id = get_session_cookie(&request);

    let session_id = match session_id {
        Some(id) => id,
        None => {
            tracing::warn!(
                "CSRF validation failed for {} {} - missing session cookie",
                method,
                path
            );
            // No credential presented: not credential-guessing, no lockout.
            super::metrics_events::record_csrf_failure();
            return StatusCode::FORBIDDEN.into_response();
        }
    };

    if !state.validate_session(&session_id) {
        tracing::warn!(
            "CSRF validation failed for {} {} - invalid session",
            method,
            path
        );
        // A stale session is expiry, not guessing: no lockout.
        super::metrics_events::record_csrf_failure();
        return StatusCode::FORBIDDEN.into_response();
    }

    let csrf_token = request
        .headers()
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let csrf_token = match csrf_token {
        Some(token) => token,
        None => {
            tracing::warn!(
                "CSRF validation failed for {} {} - missing CSRF token",
                method,
                path
            );
            // No mutation credential presented: not guessing, no lockout.
            super::metrics_events::record_csrf_failure();
            return StatusCode::FORBIDDEN.into_response();
        }
    };

    if state.validate_csrf(&csrf_token, &session_id) {
        super::auth::AUTH_RATE_LIMITER.record_success(client_ip);
        // Single-use tokens: validation consumed the presented token, so the
        // caller's stored token is dead regardless of what the handler
        // returns. Mint the replacement here — one place covering every
        // mutating endpoint — and publish it on the response. The UI adopts
        // it for the next mutation; without this, every second write in a
        // session 403s and the UI treats that as session expiry.
        let mut response = next.run(request).await;
        let fresh = state.generate_csrf_token(session_id);
        response.headers_mut().insert(
            "X-CSRF-Token",
            HeaderValue::from_str(&fresh).unwrap_or_else(|_| HeaderValue::from_static("")),
        );
        return response;
    }

    tracing::warn!("CSRF validation failed for {} {}", method, path);
    super::auth::AUTH_RATE_LIMITER.record_failure(client_ip);
    super::metrics_events::record_csrf_failure();
    StatusCode::FORBIDDEN.into_response()
}

fn get_session_cookie(request: &Request) -> Option<String> {
    request
        .headers()
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|cookie_str| {
            cookie_str.split(';').find_map(|c| {
                let c = c.trim();
                if c.starts_with(&format!("{}=", SESSION_COOKIE_NAME)) {
                    Some(c[SESSION_COOKIE_NAME.len() + 1..].to_string())
                } else {
                    None
                }
            })
        })
}

pub async fn security_headers_middleware(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;

    let headers = response.headers_mut();

    headers
        .entry("x-content-type-options")
        .or_insert_with(|| HeaderValue::from_static("nosniff"));

    headers
        .entry("referrer-policy")
        .or_insert_with(|| HeaderValue::from_static("strict-origin-when-cross-origin"));

    headers
        .entry("x-frame-options")
        .or_insert_with(|| HeaderValue::from_static("DENY"));

    headers.entry("content-security-policy").or_insert_with(|| {
        HeaderValue::from_static(
            // L-02: Removed 'unsafe-inline' for styles; admin UI now serves styles
            // via external sheets. If inline styles are required, use a nonce.
            // L-03: 'wasm-unsafe-eval' allows the Yew/WASM bundle to compile
            // (WebAssembly.instantiateStreaming falls under script-src) without
            // permitting eval()/JS codegen. The bootstrap is an external file
            // (admin-ui/dist/bootstrap.js); inline scripts stay refused.
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'"
        )
    });

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_client_ip_direct_connection() {
        let mut request = Request::builder().body(axum::body::Body::empty()).unwrap();

        let addr: std::net::SocketAddr = "192.168.1.100:8080".parse().unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));

        let ip = extract_client_ip(&request, &[]);
        assert_eq!(ip, "192.168.1.100");
    }

    #[test]
    fn test_extract_client_ip_untrusted_proxy_ignored() {
        let mut request = Request::builder().body(axum::body::Body::empty()).unwrap();

        let addr: std::net::SocketAddr = "192.168.1.1:8080".parse().unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));

        request.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 192.168.1.1"),
        );

        let ip = extract_client_ip(&request, &[]);
        assert_eq!(ip, "192.168.1.1");
    }

    #[test]
    fn test_extract_client_ip_trusted_proxy_forwards() {
        let mut request = Request::builder().body(axum::body::Body::empty()).unwrap();

        let addr: std::net::SocketAddr = "10.0.0.1:8080".parse().unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));

        request.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.50, 10.0.0.1"),
        );

        let ip = extract_client_ip(&request, &["10.0.0.1".to_string()]);
        assert_eq!(ip, "203.0.113.50");
    }

    #[test]
    fn test_extract_client_ip_trusted_proxy_invalid_header_falls_back() {
        let mut request = Request::builder().body(axum::body::Body::empty()).unwrap();

        let addr: std::net::SocketAddr = "10.0.0.1:8080".parse().unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));

        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));

        let ip = extract_client_ip(&request, &["10.0.0.1".to_string()]);
        assert_eq!(ip, "10.0.0.1");
    }

    #[test]
    fn test_extract_client_ip_no_connect_info() {
        let request = Request::builder().body(axum::body::Body::empty()).unwrap();

        let ip = extract_client_ip(&request, &[]);
        assert_eq!(ip, "unknown");
    }

    #[test]
    fn test_extract_client_ip_multiple_xff_uses_last_non_trusted() {
        let mut request = Request::builder().body(axum::body::Body::empty()).unwrap();

        let addr: std::net::SocketAddr = "10.0.0.1:8080".parse().unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));

        request.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.50, 70.41.3.18, 10.0.0.1"),
        );

        let ip = extract_client_ip(&request, &["10.0.0.1".to_string()]);
        assert_eq!(ip, "70.41.3.18");
    }

    #[test]
    fn test_extract_client_ip_multi_hop_right_to_left() {
        let mut request = Request::builder().body(axum::body::Body::empty()).unwrap();

        let addr: std::net::SocketAddr = "10.0.0.1:8080".parse().unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));

        request.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 10.0.0.2, 10.0.0.1"),
        );

        let ip = extract_client_ip(&request, &["10.0.0.1".to_string(), "10.0.0.2".to_string()]);
        assert_eq!(ip, "1.2.3.4");
    }

    #[test]
    fn test_extract_client_ip_all_trusted_falls_back_to_direct() {
        let mut request = Request::builder().body(axum::body::Body::empty()).unwrap();

        let addr: std::net::SocketAddr = "10.0.0.1:8080".parse().unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));

        request.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.2, 10.0.0.1"),
        );

        let ip = extract_client_ip(&request, &["10.0.0.1".to_string(), "10.0.0.2".to_string()]);
        assert_eq!(ip, "10.0.0.1");
    }

    #[tokio::test]
    async fn test_auth_rate_limiter_independent_ips() {
        let limiter = super::super::auth::AuthRateLimiter::new();
        let id_a = "192.168.1.10";
        let id_b = "192.168.1.20";

        for _ in 0..super::super::auth::MAX_AUTH_ATTEMPTS {
            limiter.record_failure(id_a);
        }

        assert!(limiter.is_locked(id_a));
        assert!(!limiter.is_locked(id_b));
    }

    #[tokio::test]
    async fn test_auth_rate_limiter_success_clears_only_that_ip() {
        let limiter = super::super::auth::AuthRateLimiter::new();
        let id_a = "10.0.0.1";
        let id_b = "10.0.0.2";

        for _ in 0..super::super::auth::MAX_AUTH_ATTEMPTS {
            limiter.record_failure(id_a);
            limiter.record_failure(id_b);
        }

        limiter.record_success(id_a);

        assert!(!limiter.is_locked(id_a));
        assert!(limiter.is_locked(id_b));
    }
}
