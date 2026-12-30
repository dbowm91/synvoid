pub mod broadcaster;

/// Canonical WebSocket paths (single source of truth for the admin control plane).
///
/// Both paths live under the `/api` namespace so browser clients use one
/// same-origin policy. `build_router_from_state`, the auth/CSRF middleware
/// exclusions, the frontend `use_websocket` hook, and the route-contract tests
/// must all reference these constants instead of duplicating string literals.
pub const WS_METRICS_PATH: &str = "/api/ws/metrics";
pub const WS_LOGS_PATH: &str = "/api/ws/logs";

/// Canonical WebSocket inventory for contract tests and middleware exact-matching.
pub const CANONICAL_WS_PATHS: [&str; 2] = [WS_METRICS_PATH, WS_LOGS_PATH];

/// Returns true only for the two canonical WebSocket upgrade paths.
/// Used by middleware so future `/api/ws/*` routes cannot accidentally inherit
/// the WebSocket auth bypass.
pub fn is_canonical_ws_path(path: &str) -> bool {
    path == WS_METRICS_PATH || path == WS_LOGS_PATH
}

use super::state::AdminState;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures::{SinkExt, StreamExt};
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;

fn get_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|cookie_str| {
            cookie_str.split(';').find_map(|c| {
                let c = c.trim();
                if c.starts_with(&format!("{}=", name)) {
                    Some(c[name.len() + 1..].to_string())
                } else {
                    None
                }
            })
        })
}

async fn validate_bearer_token(
    headers: &HeaderMap,
    state: &AdminState,
) -> Result<(), StatusCode> {
    let bearer_token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;

    match state.verify_admin_bearer_token(bearer_token).await {
        r if r.is_valid() => Ok(()),
        // Overload is a server condition, not a bad credential: 503, distinct
        // from 401 so a saturated bcrypt pool is not reported as an auth
        // failure.
        r if r.is_busy() => Err(StatusCode::SERVICE_UNAVAILABLE),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

fn validate_session_cookie(headers: &HeaderMap, state: &AdminState) -> bool {
    let Some(session_id) = get_cookie_value(headers, super::SESSION_COOKIE_NAME) else {
        return false;
    };
    state.validate_session(&session_id)
}

pub async fn ws_metrics_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Response {
    let has_valid_auth = validate_bearer_token(&headers, &state)
        .await
        .is_ok()
        || validate_session_cookie(&headers, &state);

    if !has_valid_auth {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let broadcaster = state.metrics.metrics_broadcaster.clone();

    if broadcaster.client_count() >= broadcaster.max_clients() {
        return (StatusCode::SERVICE_UNAVAILABLE, "Max clients reached").into_response();
    }

    ws.on_upgrade(move |socket| handle_metrics_socket(socket, broadcaster))
}

pub async fn ws_logs_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
) -> Response {
    let has_valid_auth = validate_bearer_token(&headers, &state)
        .await
        .is_ok()
        || validate_session_cookie(&headers, &state);

    if !has_valid_auth {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let broadcaster = state.metrics.logs_broadcaster.clone();

    if broadcaster.client_count() >= broadcaster.max_clients() {
        return (StatusCode::SERVICE_UNAVAILABLE, "Max clients reached").into_response();
    }

    ws.on_upgrade(move |socket| handle_logs_socket(socket, broadcaster))
}

async fn handle_metrics_socket(socket: WebSocket, broadcaster: Arc<broadcaster::Broadcaster>) {
    let (mut sender, mut receiver) = socket.split();
    let Some((client_id, mut rx)) = broadcaster.new_client() else {
        return;
    };

    super::metrics_events::ws_client_connected();
    tracing::debug!("WebSocket client {} connected to metrics", client_id);

    let client_id_clone = client_id.clone();
    let send_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    if sender.send(Message::Text(msg.into())).await.is_err() {
                        break;
                    }
                }
                Err(RecvError::Lagged(_)) => {
                    tracing::warn!(
                        "Metrics WebSocket client {} lagged, continuing",
                        client_id_clone
                    );
                    super::metrics_events::record_ws_lagged();
                    continue;
                }
                Err(RecvError::Closed) => {
                    break;
                }
            }
        }
    });

    while let Some(msg) = receiver.next().await {
        if msg.is_err() {
            break;
        }
    }

    broadcaster.remove_client(&client_id);
    super::metrics_events::ws_client_disconnected();
    send_task.abort();

    tracing::debug!("WebSocket client {} disconnected from metrics", client_id);
}

async fn handle_logs_socket(socket: WebSocket, broadcaster: Arc<broadcaster::Broadcaster>) {
    let (mut sender, mut receiver) = socket.split();
    let Some((client_id, mut rx)) = broadcaster.new_client() else {
        return;
    };

    super::metrics_events::ws_client_connected();
    tracing::debug!("WebSocket client {} connected to logs", client_id);

    let client_id_clone = client_id.clone();
    let send_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    if sender.send(Message::Text(msg.into())).await.is_err() {
                        break;
                    }
                }
                Err(RecvError::Lagged(_)) => {
                    tracing::warn!(
                        "Logs WebSocket client {} lagged, continuing",
                        client_id_clone
                    );
                    super::metrics_events::record_ws_lagged();
                    continue;
                }
                Err(RecvError::Closed) => {
                    break;
                }
            }
        }
    });

    while let Some(msg) = receiver.next().await {
        if msg.is_err() {
            break;
        }
    }

    broadcaster.remove_client(&client_id);
    super::metrics_events::ws_client_disconnected();
    send_task.abort();

    tracing::debug!("WebSocket client {} disconnected from logs", client_id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn ws_test_state(hashes: Arc<Vec<String>>) -> AdminState {
        let config_dir = std::env::temp_dir();
        let config = std::sync::Arc::new(tokio::sync::RwLock::new(
            crate::config::ConfigManager::new(config_dir),
        ));
        AdminState::new(config, hashes)
    }

    #[tokio::test]
    async fn test_validate_bearer_token_no_header() {
        let headers = axum::http::HeaderMap::new();
        let state = ws_test_state(Arc::new(vec![
            crate::admin::auth::hash_admin_token("x".repeat(32).as_str()).unwrap(),
        ]));
        let result = validate_bearer_token(&headers, &state).await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_validate_bearer_token_invalid_format() {
        use axum::http::header::AUTHORIZATION;

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(AUTHORIZATION, "Basic abc".parse().unwrap());

        let state = ws_test_state(Arc::new(vec![
            crate::admin::auth::hash_admin_token("x".repeat(32).as_str()).unwrap(),
        ]));
        let result = validate_bearer_token(&headers, &state).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_bearer_token_wrong_token() {
        use axum::http::header::AUTHORIZATION;

        let token = "correct_token_that_is_at_least_32_chars!!";
        let hash = crate::admin::auth::hash_admin_token(token).unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {}", hash).parse().unwrap());

        let state = ws_test_state(Arc::new(vec![hash]));
        let result = validate_bearer_token(&headers, &state).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_validate_bearer_token_correct() {
        use axum::http::header::AUTHORIZATION;

        let token = "my_admin_token_that_is_at_least_32_chars!!";
        let hash = crate::admin::auth::hash_admin_token(token).unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {}", token).parse().unwrap());

        let state = ws_test_state(Arc::new(vec![hash]));
        let result = validate_bearer_token(&headers, &state).await;
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_session_cookie_no_cookie() {
        let headers = axum::http::HeaderMap::new();
        let config_dir = std::env::temp_dir();
        let config = std::sync::Arc::new(tokio::sync::RwLock::new(
            crate::config::ConfigManager::new(config_dir),
        ));
        let state = ws_test_state(crate::admin::test_admin_token_hashes());
        assert!(!validate_session_cookie(&headers, &state));
    }

    #[test]
    fn test_validate_session_cookie_invalid_session() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "cookie",
            "synvoid_session=invalid_nonexistent_session"
                .parse()
                .unwrap(),
        );
        let config_dir = std::env::temp_dir();
        let config = std::sync::Arc::new(tokio::sync::RwLock::new(
            crate::config::ConfigManager::new(config_dir),
        ));
        let state = ws_test_state(crate::admin::test_admin_token_hashes());
        assert!(!validate_session_cookie(&headers, &state));
    }

    #[test]
    fn test_validate_session_cookie_valid_session() {
        let config_dir = std::env::temp_dir();
        let config = std::sync::Arc::new(tokio::sync::RwLock::new(
            crate::config::ConfigManager::new(config_dir),
        ));
        let state = ws_test_state(crate::admin::test_admin_token_hashes());
        let session_id = state.create_session();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "cookie",
            format!("synvoid_session={}", session_id).parse().unwrap(),
        );

        assert!(validate_session_cookie(&headers, &state));
    }

    #[test]
    fn test_no_synvoid_ws_token_cookie_accepted() {
        let config_dir = std::env::temp_dir();
        let config = std::sync::Arc::new(tokio::sync::RwLock::new(
            crate::config::ConfigManager::new(config_dir),
        ));
        let state = ws_test_state(crate::admin::test_admin_token_hashes());

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("cookie", "synvoid_ws_token=some_raw_token".parse().unwrap());

        assert!(!validate_session_cookie(&headers, &state));
    }
}
