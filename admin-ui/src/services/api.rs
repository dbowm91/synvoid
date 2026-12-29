use gloo::net::http::{Request, Response};
use serde::{de::DeserializeOwned, Serialize};
use serde_json;
use std::cell::RefCell;
use yew::Callback;

use crate::types::{MasterStatus, SystemInfo, WorkerStatus};

const MAX_ERROR_BODY: usize = 512;

/// Canonical WebSocket paths — must match backend `src/admin/ws/mod.rs`
/// (`WS_METRICS_PATH` / `WS_LOGS_PATH`). Import these instead of duplicating
/// string literals so the route-contract test catches drift mechanically.
pub const WS_METRICS_PATH: &str = "/api/ws/metrics";
pub const WS_LOGS_PATH: &str = "/api/ws/logs";

/// `ApiService::get/post/put` prepend `"/api"` to `path`, so callers must pass
/// `"/stats/..."`-style paths (never `"/api/stats/..."`). WebSocket hooks take
/// the full `"/api/ws/..."` path because they build a `ws(s)://` URL directly
/// instead of going through `ApiService`.
pub const POLL_STATS_SUMMARY_PATH: &str = "/stats/summary";

/// Percent-encode a single query-string value (RFC 3986 unreserved set left
/// intact). Used for user-controlled filter values so `&`, `=`, `?`, spaces,
/// and non-ASCII input cannot break the query structure.
pub fn encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Percent-encode a single URL path segment (same unreserved set as query
/// values; `/` is encoded so ids cannot escape their segment).
pub fn encode_path_segment(value: &str) -> String {
    encode_query_value(value)
}

/// Truncate a string to at most `max_bytes` bytes without splitting a UTF-8 code point.
/// Returns the original string unchanged if it fits.
fn truncate_utf8_safe(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.message)
    }
}

impl ApiError {
    fn from_response(status: u16, body: &str) -> Self {
        let message = if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
            json.get("error")
                .or_else(|| json.get("message"))
                .or_else(|| json.get("detail"))
                .and_then(|v| v.as_str())
                .unwrap_or("Request failed")
                .to_string()
        } else {
            let trimmed = body.trim();
            truncate_utf8_safe(trimmed, MAX_ERROR_BODY)
        };
        Self { status, message }
    }
}

impl From<ApiError> for String {
    fn from(e: ApiError) -> String {
        format!("HTTP {}: {}", e.status, e.message)
    }
}

thread_local! {
    static CSRF_TOKEN: RefCell<Option<String>> = const { RefCell::new(None) };
    static SESSION_EXPIRED_HANDLER: RefCell<Option<Callback<()>>> = const { RefCell::new(None) };
}

pub fn set_session_expired_handler(handler: Option<Callback<()>>) {
    SESSION_EXPIRED_HANDLER.with(|cell| *cell.borrow_mut() = handler);
}

fn notify_session_expired() {
    SESSION_EXPIRED_HANDLER.with(|cell| {
        if let Some(handler) = cell.borrow().as_ref() {
            handler.emit(());
        }
    });
}

pub fn set_csrf_token(token: Option<String>) {
    CSRF_TOKEN.with(|cell| *cell.borrow_mut() = token);
}

pub fn get_csrf_token() -> Option<String> {
    CSRF_TOKEN.with(|cell| cell.borrow().clone())
}

pub fn clear_auth_state() {
    set_csrf_token(None);
}

pub struct ApiService {
    base_url: String,
}

impl Default for ApiService {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiService {
    pub fn new() -> Self {
        Self {
            base_url: "/api".to_string(),
        }
    }

    /// Bootstrap a browser session using the bearer token.
    /// Sends the token only to /api/auth/session, then discards it.
    /// Returns the CSRF token on success.
    pub async fn login(bearer_token: &str) -> Result<String, String> {
        let url = "/api/auth/session";
        let request = Request::post(url)
            .header("Authorization", &format!("Bearer {}", bearer_token))
            .header("Content-Type", "application/json")
            .send()
            .await
            .map_err(|e| format!("Login request failed: {}", e))?;

        if !request.ok() {
            let body = match request.text().await {
                Ok(text) if !text.is_empty() => truncate_utf8_safe(&text, MAX_ERROR_BODY),
                _ => String::new(),
            };
            let err = ApiError::from_response(request.status(), &body);
            return Err(err.message);
        }

        let csrf_token = request.headers().get("X-CSRF-Token").unwrap_or_default();

        set_csrf_token(Some(csrf_token.clone()));

        Ok(csrf_token)
    }

    /// Attempt to restore an existing session via the CSRF endpoint.
    /// Used on page reload when the HttpOnly session cookie is still valid.
    pub async fn restore_session() -> Result<String, String> {
        let url = "/api/auth/csrf";
        let request = Request::get(url)
            .send()
            .await
            .map_err(|e| format!("Session restore request failed: {}", e))?;

        if !request.ok() {
            clear_auth_state();
            return Err("Session expired".to_string());
        }

        let body: serde_json::Value = request
            .json()
            .await
            .map_err(|e| format!("Failed to parse CSRF response: {}", e))?;

        let csrf_token = body
            .get("csrf_token")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        if csrf_token.is_empty() {
            clear_auth_state();
            return Err("Empty CSRF token".to_string());
        }

        set_csrf_token(Some(csrf_token.clone()));

        Ok(csrf_token)
    }

    /// Logout: invalidate the server session and clear client state.
    ///
    /// State transitions are atomic from the UI's perspective:
    /// - success → clear CSRF + caller treats as unauthenticated;
    /// - 401/403 (server confirms the session is already invalid) → clear CSRF
    ///   + caller treats as unauthenticated;
    /// - 5xx / network failure (session may still be valid) → retain CSRF and
    ///   auth state, report the error so the caller stays authenticated.
    ///
    /// Never clear the only mutation credential while telling the UI it
    /// remains authenticated.
    pub async fn logout() -> Result<(), ApiError> {
        let url = "/api/auth/session";
        let mut builder = Request::delete(url);

        if let Some(csrf) = get_csrf_token() {
            builder = builder.header("X-CSRF-Token", &csrf);
        }

        let request = builder
            .credentials(web_sys::RequestCredentials::Include)
            .send()
            .await
            .map_err(|e| ApiError {
                status: 0,
                message: format!("Logout request failed: {}", e),
            })?;

        if request.ok() {
            clear_auth_state();
            Ok(())
        } else if request.status() == 401 || request.status() == 403 {
            // Server confirms the session is invalid — converge locally.
            clear_auth_state();
            let body = Self::read_error_body(&request).await;
            Err(ApiError::from_response(request.status(), &body))
        } else {
            // Recoverable failure: retain CSRF/auth so a retry can still mutate.
            let body = Self::read_error_body(&request).await;
            Err(ApiError::from_response(request.status(), &body))
        }
    }

    /// Adopt a rotated CSRF token published on a mutating response. The
    /// server mints a fresh single-use token for every validated mutation
    /// (`csrf_middleware`); without adopting it here, the next write in this
    /// session 403s and the UI treats that as session expiry.
    fn adopt_rotated_token(response: &Response) {
        let rotated: String = response.headers().get("X-CSRF-Token").unwrap_or_default();
        if !rotated.is_empty() {
            set_csrf_token(Some(rotated));
        }
    }

    /// Fetch a fresh single-use CSRF token for the current session without
    /// disturbing auth state. Recovers from a 403 on a mutating request
    /// (token consumed elsewhere, e.g. a concurrent tab): returns true and
    /// stores the token on success, false otherwise — the caller then runs
    /// the normal 403 path.
    async fn refresh_csrf_token(&self) -> bool {
        let response = Request::get(&format!("{}{}", self.base_url, "/auth/csrf"))
            .credentials(web_sys::RequestCredentials::Include)
            .send()
            .await;
        let response = match response {
            Ok(r) if r.ok() => r,
            _ => return false,
        };
        let body: serde_json::Value = match response.json().await {
            Ok(b) => b,
            _ => return false,
        };
        match body.get("csrf_token").and_then(|v| v.as_str()) {
            Some(token) if !token.is_empty() => {
                set_csrf_token(Some(token.to_string()));
                true
            }
            _ => false,
        }
    }

    async fn send_request(&self, method: &str, path: &str) -> Result<Response, ApiError> {
        let url = format!("{}{}", self.base_url, path);

        let mut builder = match method {
            "GET" => Request::get(&url),
            "POST" => Request::post(&url),
            "PUT" => Request::put(&url),
            "DELETE" => Request::delete(&url),
            _ => {
                return Err(ApiError {
                    status: 0,
                    message: "Unsupported HTTP method".to_string(),
                })
            }
        };

        if let Some(csrf) = get_csrf_token() {
            builder = builder.header("X-CSRF-Token", &csrf);
        }

        builder
            .credentials(web_sys::RequestCredentials::Include)
            .send()
            .await
            .map_err(|e| ApiError {
                status: 0,
                message: format!("Request failed: {}", e),
            })
    }

    async fn request(&self, method: &str, path: &str) -> Result<Response, ApiError> {
        let mut response = self.send_request(method, path).await?;
        Self::adopt_rotated_token(&response);
        // A 403 on a mutating request usually means our single-use token was
        // consumed elsewhere — refresh once and retry before treating it as
        // session expiry. Exactly one retry: a second 403 runs the normal
        // logout path via the caller.
        if response.status() == 403
            && matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
            && self.refresh_csrf_token().await
        {
            response = self.send_request(method, path).await?;
            Self::adopt_rotated_token(&response);
        }
        Ok(response)
    }

    async fn send_with_body(
        &self,
        method: &str,
        url: &str,
        body: &str,
    ) -> Result<Response, ApiError> {
        let mut builder = match method {
            "POST" => Request::post(url),
            "PUT" => Request::put(url),
            _ => {
                return Err(ApiError {
                    status: 0,
                    message: "Unsupported HTTP method".to_string(),
                })
            }
        };

        if let Some(csrf) = get_csrf_token() {
            builder = builder.header("X-CSRF-Token", &csrf);
        }

        builder = builder
            .header("Content-Type", "application/json")
            .credentials(web_sys::RequestCredentials::Include);

        builder
            .body(body.to_string())
            .map_err(|e| ApiError {
                status: 0,
                message: format!("Request failed: {}", e),
            })?
            .send()
            .await
            .map_err(|e| ApiError {
                status: 0,
                message: format!("Request failed: {}", e),
            })
    }

    async fn request_with_body<B: Serialize>(
        &self,
        method: &str,
        path: &str,
        body: &B,
    ) -> Result<Response, ApiError> {
        let url = format!("{}{}", self.base_url, path);

        let body_str = serde_json::to_string(body).map_err(|e| ApiError {
            status: 0,
            message: format!("Serialization error: {}", e),
        })?;

        let mut response = self.send_with_body(method, &url, &body_str).await?;
        Self::adopt_rotated_token(&response);
        // Same single-use recovery as `request`: exactly one retry, then the
        // caller runs the normal 401/403 path.
        if response.status() == 403
            && matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
            && self.refresh_csrf_token().await
        {
            response = self.send_with_body(method, &url, &body_str).await?;
            Self::adopt_rotated_token(&response);
        }
        Ok(response)
    }

    fn handle_auth_error(status: u16) -> Result<(), ApiError> {
        if status == 401 || status == 403 {
            clear_auth_state();
            notify_session_expired();
            return Err(ApiError {
                status,
                message: "Session expired".to_string(),
            });
        }
        Ok(())
    }

    async fn read_error_body(response: &Response) -> String {
        match response.text().await {
            Ok(text) if !text.is_empty() => truncate_utf8_safe(&text, MAX_ERROR_BODY),
            _ => String::new(),
        }
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let response = self.request("GET", path).await?;

        Self::handle_auth_error(response.status())?;

        if !response.ok() {
            let body = Self::read_error_body(&response).await;
            return Err(ApiError::from_response(response.status(), &body));
        }

        response.json().await.map_err(|e| ApiError {
            status: response.status(),
            message: format!("JSON parse error: {}", e),
        })
    }

    pub async fn get_text(&self, path: &str) -> Result<String, ApiError> {
        let response = self.request("GET", path).await?;

        Self::handle_auth_error(response.status())?;

        if !response.ok() {
            let body = Self::read_error_body(&response).await;
            return Err(ApiError::from_response(response.status(), &body));
        }

        response.text().await.map_err(|e| ApiError {
            status: response.status(),
            message: format!("Text parse error: {}", e),
        })
    }

    #[allow(dead_code)]
    pub async fn health_check(&self) -> Result<bool, ApiError> {
        // Root `/health` is public and lives outside the `/api` namespace, so
        // it cannot go through `self.get` (which prepends `/api`).
        match Request::get("/health").send().await {
            Ok(resp) => Ok(resp.ok()),
            Err(_) => Ok(false),
        }
    }

    /// Root `/health` payload: liveness plus the runtime capability reports
    /// (`waf`, and feature-gated `dns`/`upload`/`honeypot` sections).
    ///
    /// `/health` sits outside the `/api` namespace that `self.get` prepends,
    /// so the request is built directly here for the same reason
    /// `health_check` does. The body is returned untouched because every
    /// section is optional: `waf` is absent until the worker built a WAF
    /// handle, so a caller must be able to tell "absent" from "failed".
    pub async fn health_json(&self) -> Result<serde_json::Value, ApiError> {
        let response = Request::get("/health").send().await.map_err(|e| ApiError {
            status: 0,
            message: format!("Request failed: {}", e),
        })?;

        if !response.ok() {
            let body = Self::read_error_body(&response).await;
            return Err(ApiError::from_response(response.status(), &body));
        }

        response.json().await.map_err(|e| ApiError {
            status: response.status(),
            message: format!("JSON parse error: {}", e),
        })
    }

    /// Capability report backing sidebar gating. Mirrors backend
    /// `CapabilitiesResponse` with `#[serde(default)]` tolerance so new backend
    /// flags do not break older UI builds.
    pub async fn get_capabilities(
        &self,
    ) -> Result<crate::components::layout::Capabilities, ApiError> {
        self.get("/system/capabilities").await
    }

    pub async fn get_stats_summary(&self) -> Result<crate::types::SystemStats, ApiError> {
        self.get("/stats/summary").await
    }

    pub async fn get_stats_sites(&self) -> Result<Vec<crate::types::SiteStats>, ApiError> {
        self.get("/stats/sites").await
    }

    pub async fn get_stats_history(
        &self,
        seconds: Option<u64>,
    ) -> Result<Vec<crate::types::RealtimeMetrics>, ApiError> {
        let path = match seconds {
            Some(s) => format!("/stats/history?seconds={}", s),
            None => "/stats/history".to_string(),
        };
        self.get(&path).await
    }

    pub async fn get_cache_stats(&self) -> Result<crate::types::CacheStats, ApiError> {
        self.get("/stats/cache").await
    }

    pub async fn get_bandwidth(&self) -> Result<crate::types::BandwidthPayload, ApiError> {
        self.get("/stats/bandwidth").await
    }

    pub async fn get_request_logs(
        &self,
        site_id: Option<&str>,
        method: Option<&str>,
        status: Option<&str>,
        search: Option<&str>,
        limit: Option<usize>,
        offset: Option<usize>,
    ) -> Result<crate::types::RequestLogsResponse, ApiError> {
        let mut params = Vec::new();

        if let Some(site_id) = site_id {
            params.push(format!("site_id={}", encode_query_value(site_id)));
        }
        if let Some(method) = method {
            params.push(format!("method={}", encode_query_value(method)));
        }
        if let Some(status) = status {
            params.push(format!("status={}", encode_query_value(status)));
        }
        if let Some(search) = search {
            params.push(format!("search={}", encode_query_value(search)));
        }
        if let Some(limit) = limit {
            params.push(format!("limit={}", limit));
        }
        if let Some(offset) = offset {
            params.push(format!("offset={}", offset));
        }

        let path = if params.is_empty() {
            "/stats/requests".to_string()
        } else {
            format!("/stats/requests?{}", params.join("&"))
        };

        self.get(&path).await
    }

    pub async fn get_system_info(&self) -> Result<SystemInfo, ApiError> {
        self.get("/system/info").await
    }

    /// Supervisor status (canonical `/system/supervisor`). The legacy
    /// `/system/master` path never existed on the backend and was removed from
    /// the client so the route-contract test fails on any reintroduction.
    pub async fn get_supervisor(&self) -> Result<MasterStatus, ApiError> {
        self.get("/system/supervisor").await
    }

    pub async fn get_workers(&self) -> Result<Vec<WorkerStatus>, ApiError> {
        self.get("/system/workers").await
    }

    pub async fn get_workers_status(&self) -> Result<Vec<WorkerStatus>, ApiError> {
        self.get_workers().await
    }

    pub async fn get_supervisor_status(&self) -> Result<MasterStatus, ApiError> {
        self.get_supervisor().await
    }

    pub async fn restart_worker(&self, worker_id: &str) -> Result<serde_json::Value, ApiError> {
        self.post(
            &format!("/system/workers/{}/restart", encode_path_segment(worker_id)),
            &serde_json::json!({}),
        )
        .await
    }

    pub async fn get_worker_count(&self) -> Result<crate::types::WorkerCountResponse, ApiError> {
        self.get("/system/workers/count").await
    }

    pub async fn scale_workers(
        &self,
        target_count: usize,
    ) -> Result<crate::types::ScaleWorkersResponse, ApiError> {
        self.post(
            "/system/workers/scale",
            &serde_json::json!({ "target_count": target_count }),
        )
        .await
    }

    pub async fn post<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ApiError> {
        let response = self.request_with_body("POST", path, body).await?;

        Self::handle_auth_error(response.status())?;

        if !response.ok() {
            let body = Self::read_error_body(&response).await;
            return Err(ApiError::from_response(response.status(), &body));
        }

        response.json().await.map_err(|e| ApiError {
            status: response.status(),
            message: format!("JSON parse error: {}", e),
        })
    }

    pub async fn get_theme(&self) -> Result<crate::types::ThemeResponse, ApiError> {
        self.get("/theme").await
    }

    pub async fn update_theme(
        &self,
        request: &crate::types::UpdateThemeRequest,
    ) -> Result<crate::types::ThemeResponse, ApiError> {
        let result: crate::types::AdminMutationResult = self.put("/theme", request).await?;
        if !result.applied() {
            let message = if result.message.is_empty() {
                "Theme update was not applied".to_string()
            } else {
                result.message
            };
            return Err(ApiError {
                status: 200,
                message,
            });
        }
        self.get("/theme").await
    }

    pub async fn put<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ApiError> {
        let response = self.request_with_body("PUT", path, body).await?;

        Self::handle_auth_error(response.status())?;

        if !response.ok() {
            let body = Self::read_error_body(&response).await;
            return Err(ApiError::from_response(response.status(), &body));
        }

        response.json().await.map_err(|e| ApiError {
            status: response.status(),
            message: format!("JSON parse error: {}", e),
        })
    }

    /// Typed DELETE. Exists because several admin endpoints answer DELETE with
    /// a typed `AdminMutationResult` rather than an empty 200 — notably
    /// `/tcp-udp/listeners/{id}`, which distinguishes `Applied` from
    /// `NoOpAlreadyAbsent` in an HTTP-200 body.
    pub async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let response = self.request("DELETE", path).await?;

        Self::handle_auth_error(response.status())?;

        if !response.ok() {
            let body = Self::read_error_body(&response).await;
            return Err(ApiError::from_response(response.status(), &body));
        }

        response.json().await.map_err(|e| ApiError {
            status: response.status(),
            message: format!("JSON parse error: {}", e),
        })
    }

    #[allow(dead_code)]
    pub async fn get_theme_css(&self) -> Result<String, ApiError> {
        self.get_text("/theme/css").await
    }

    pub async fn get_site_theme(
        &self,
        site_id: &str,
    ) -> Result<Option<crate::types::SiteThemeResponse>, ApiError> {
        self.get(&format!("/sites/{}/theme", encode_path_segment(site_id)))
            .await
    }

    pub async fn update_site_theme(
        &self,
        site_id: &str,
        request: &crate::types::UpdateThemeRequest,
    ) -> Result<crate::types::SiteThemeResponse, ApiError> {
        self.put(
            &format!("/sites/{}/theme", encode_path_segment(site_id)),
            request,
        )
        .await
    }

    pub async fn get_site_error_pages(
        &self,
        site_id: &str,
    ) -> Result<crate::types::SiteErrorPagesResponse, ApiError> {
        self.get(&format!(
            "/sites/{}/error-pages",
            encode_path_segment(site_id)
        ))
        .await
    }

    pub async fn update_site_error_pages(
        &self,
        site_id: &str,
        request: &crate::types::UpdateSiteErrorPagesRequest,
    ) -> Result<crate::types::SiteErrorPagesResponse, ApiError> {
        self.put(
            &format!("/sites/{}/error-pages", encode_path_segment(site_id)),
            request,
        )
        .await
    }

    pub async fn get_threat_level_status(
        &self,
    ) -> Result<crate::types::ThreatLevelStatus, ApiError> {
        self.get("/threat-level").await
    }

    pub async fn get_threat_level_history(
        &self,
    ) -> Result<crate::types::ThreatLevelHistory, ApiError> {
        self.get("/threat-level/history").await
    }

    pub async fn get_threat_level_baseline(
        &self,
    ) -> Result<crate::types::ThreatLevelBaseline, ApiError> {
        self.get("/threat-level/baseline").await
    }

    pub async fn reset_threat_level_baseline(&self) -> Result<serde_json::Value, ApiError> {
        self.post("/threat-level/reset", &serde_json::json!({}))
            .await
    }

    pub async fn set_threat_level(&self, level: u8) -> Result<serde_json::Value, ApiError> {
        self.post(
            &format!("/threat-level/set/{}", level),
            &serde_json::json!({}),
        )
        .await
    }

    pub async fn set_threat_level_auto(
        &self,
        enabled: bool,
    ) -> Result<serde_json::Value, ApiError> {
        self.post(
            "/threat-level/auto",
            &serde_json::json!({ "enabled": enabled }),
        )
        .await
    }

    pub async fn list_threat_level_backups(
        &self,
    ) -> Result<crate::types::BackupsListResponse, ApiError> {
        self.get("/threat-level/history/backups").await
    }

    pub async fn create_threat_level_backup(
        &self,
        _name: Option<&str>,
    ) -> Result<crate::types::BackupInfo, ApiError> {
        self.post("/threat-level/history/backup", &serde_json::json!({}))
            .await
    }

    pub async fn delete_threat_level_backup(&self, backup_id: &str) -> Result<bool, ApiError> {
        let url = format!(
            "/threat-level/history/backups?path={}",
            encode_query_value(backup_id)
        );
        let response = self.request("DELETE", &url).await?;
        if response.ok() {
            Ok(true)
        } else {
            let body = Self::read_error_body(&response).await;
            Err(ApiError::from_response(response.status(), &body))
        }
    }

    pub async fn list_sites(&self) -> Result<Vec<crate::types::SiteInfo>, ApiError> {
        self.get("/sites").await
    }

    pub async fn get_site(&self, site_id: &str) -> Result<serde_json::Value, ApiError> {
        self.get(&format!("/sites/{}", encode_path_segment(site_id)))
            .await
    }

    pub async fn update_site(
        &self,
        site_id: &str,
        request: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put(&format!("/sites/{}", encode_path_segment(site_id)), request)
            .await
    }

    pub async fn delete_site(&self, site_id: &str) -> Result<serde_json::Value, ApiError> {
        let url = format!("/sites/{}", encode_path_segment(site_id));
        let response = self.request("DELETE", &url).await?;
        if response.ok() {
            Ok(serde_json::json!({ "status": "ok" }))
        } else {
            let body = Self::read_error_body(&response).await;
            Err(ApiError::from_response(response.status(), &body))
        }
    }

    pub async fn trigger_health_check(&self, site_id: &str) -> Result<serde_json::Value, ApiError> {
        self.post(
            &format!("/upstreams/{}/check", encode_path_segment(site_id)),
            &serde_json::json!({}),
        )
        .await
    }

    pub async fn get_process_manager_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/process-manager").await
    }

    pub async fn update_process_manager_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/process-manager", config).await
    }

    pub async fn get_supervisor_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/supervisor").await
    }

    pub async fn update_supervisor_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/supervisor", config).await
    }

    pub async fn get_main_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/main").await
    }

    /// `PUT /config/main` writes `main.toml` and reloads this worker's
    /// in-memory config, but it does not reload other workers. The response is
    /// a typed `AdminMutationResult` whose `message` is the only place that
    /// says so and points at `synvoid --rehash`; callers must surface it.
    pub async fn update_main_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.put("/config/main", config).await
    }

    pub async fn get_http_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/http").await
    }

    pub async fn update_http_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/http", config).await
    }

    pub async fn get_logging_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/logging").await
    }

    pub async fn update_logging_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/logging", config).await
    }

    pub async fn get_security_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/security").await
    }

    pub async fn update_security_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/security", config).await
    }

    pub async fn get_tls_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/tls").await
    }

    pub async fn update_tls_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/tls", config).await
    }

    pub async fn get_acme_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/acme").await
    }

    pub async fn update_acme_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/acme", config).await
    }

    pub async fn get_http3_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/http3").await
    }

    pub async fn update_http3_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/http3", config).await
    }

    pub async fn get_tunnel_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/tunnel").await
    }

    pub async fn update_tunnel_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/tunnel", config).await
    }

    pub async fn get_plugins_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/plugins").await
    }

    pub async fn update_plugins_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/plugins", config).await
    }

    pub async fn get_traffic_shaping_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/traffic-shaping").await
    }

    pub async fn update_traffic_shaping_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/traffic-shaping", config).await
    }

    pub async fn get_ip_feeds_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/ip-feeds").await
    }

    pub async fn update_ip_feeds_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/ip-feeds", config).await
    }

    pub async fn get_rule_feed_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/rule-feed").await
    }

    pub async fn update_rule_feed_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.put("/config/rule-feed", config).await
    }

    pub async fn get_yara_feed_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/yara-feed").await
    }

    pub async fn update_yara_feed_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.put("/config/yara-feed", config).await
    }

    pub async fn get_rule_feed_status(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/rules/status").await
    }

    pub async fn check_rule_feed_updates(&self) -> Result<serde_json::Value, ApiError> {
        self.post("/rules/check", &serde_json::json!({})).await
    }

    pub async fn apply_rule_feed_pending(
        &self,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.post("/rules/apply", &serde_json::json!({})).await
    }

    pub async fn discard_rule_feed_pending(
        &self,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.post("/rules/discard", &serde_json::json!({})).await
    }

    pub async fn get_rate_limits_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/rate-limits").await
    }

    pub async fn update_rate_limits_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/rate-limits", config).await
    }

    pub async fn get_mime_types_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/mime-types").await
    }

    pub async fn update_mime_types_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/mime-types", config).await
    }

    pub async fn get_tcp_udp_defaults_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/tcp-udp-defaults").await
    }

    pub async fn update_tcp_udp_defaults_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/tcp-udp-defaults", config).await
    }

    pub async fn get_fallback_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/fallback").await
    }

    pub async fn update_fallback_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/fallback", config).await
    }

    pub async fn get_upgrade_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/upgrade").await
    }

    pub async fn update_upgrade_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/upgrade", config).await
    }

    pub async fn get_config_defaults(&self, slug: &str) -> Result<serde_json::Value, ApiError> {
        self.get(&format!("/config/defaults/{}", slug)).await
    }

    pub async fn update_config_defaults(
        &self,
        slug: &str,
        body: &serde_json::Value,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.put(&format!("/config/defaults/{}", slug), body).await
    }

    pub async fn list_config_versions(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/versions").await
    }

    pub async fn rollback_config_version(
        &self,
        id: &str,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.post(
            &format!("/config/rollback/{}", encode_path_segment(id)),
            &serde_json::json!({}),
        )
        .await
    }

    pub async fn get_metrics_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/metrics").await
    }

    pub async fn update_metrics_config(
        &self,
        body: &serde_json::Value,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.put("/config/metrics", body).await
    }

    pub async fn get_static_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/static").await
    }

    pub async fn update_static_config(
        &self,
        body: &serde_json::Value,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.put("/config/static", body).await
    }

    pub async fn get_tokio_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/tokio").await
    }

    pub async fn update_tokio_config(
        &self,
        body: &serde_json::Value,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.put("/config/tokio", body).await
    }

    pub async fn get_threat_level_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/threat-level").await
    }

    pub async fn update_threat_level_config(
        &self,
        body: &serde_json::Value,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.put("/config/threat-level", body).await
    }

    pub async fn get_bot_detection_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/bot-detection").await
    }

    pub async fn update_bot_detection_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/bot-detection", config).await
    }

    pub async fn get_css_challenge_defaults(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/defaults/css-challenge").await
    }

    pub async fn update_css_challenge_defaults(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/defaults/css-challenge", config).await
    }

    pub async fn get_pow_challenge_defaults(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/defaults/pow-challenge").await
    }

    pub async fn update_pow_challenge_defaults(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/defaults/pow-challenge", config).await
    }

    pub async fn get_challenge_defaults(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/defaults/challenge").await
    }

    pub async fn update_challenge_defaults(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/defaults/challenge", config).await
    }

    pub async fn get_mesh_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/mesh").await
    }

    pub async fn get_mesh_status(&self) -> Result<crate::types::MeshAdminStatus, ApiError> {
        self.get("/mesh/status").await
    }

    pub async fn get_mesh_topology(
        &self,
    ) -> Result<crate::types::MeshClusterTopology, ApiError> {
        self.get("/mesh/topology?include_connections=false").await
    }

    pub async fn get_mesh_dht_stats(&self) -> Result<crate::types::MeshDhtStats, ApiError> {
        self.get("/mesh/dht/stats").await
    }

    pub async fn get_mesh_raft_status(&self) -> Result<crate::types::MeshRaftStatus, ApiError> {
        self.get("/mesh/raft/status").await
    }

    pub async fn derive_signing_key(
        &self,
        genesis_key_base64: &str,
    ) -> Result<crate::types::DeriveSigningKeyResponse, ApiError> {
        self.post(
            "/mesh/derive-signing-key",
            &crate::types::DeriveSigningKeyRequest {
                genesis_key_base64: genesis_key_base64.to_string(),
            },
        )
        .await
    }

    pub async fn update_mesh_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/mesh", config).await
    }

    pub async fn get_dns_config(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/config/dns").await
    }

    pub async fn update_dns_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.put("/config/dns", config).await
    }

    /// Pre-flight validation for a `MainConfig` document.
    ///
    /// The body must be `{ "config": <MainConfig JSON> }`: the backend holds
    /// the whole document in a required `config` field and runs
    /// `serde_json::from_value::<MainConfig>` on it. Sending `{}` passed
    /// extraction (a missing field on a `serde_json::Value` payload is not a
    /// shape error at the extractor) but failed the `from_value` with a bare
    /// 400, so this check rejected every configuration including valid ones.
    ///
    /// Returns the raw `{ "valid": bool, "errors": [string] }` body —
    /// invalidity is a **200**, not an error status, so callers must inspect
    /// `valid` rather than relying on `Err`.
    pub async fn validate_config(
        &self,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.post("/config/validate", &serde_json::json!({ "config": config }))
            .await
    }

    /// Exports the live configuration.
    ///
    /// The backend returns `Result<String, StatusCode>` — a pretty-printed TOML
    /// document as `text/plain`, not JSON. This therefore must use `get_text`;
    /// going through `get` asked for JSON, failed to parse the TOML body, and
    /// turned every export into a "JSON parse error".
    ///
    /// `main.admin.token` is cleared server-side before serialization.
    pub async fn export_config(&self) -> Result<String, ApiError> {
        self.get_text("/config/export").await
    }

    /// Imports a full TOML document.
    ///
    /// The backend deserializes `ImportConfigRequest { config: String }` and
    /// runs `toml::from_str` on it, so the payload is TOML *wrapped in a JSON
    /// string field*. Posting a bare JSON document (the old behaviour) left
    /// `config` absent, so the request could never succeed.
    pub async fn import_config(&self, toml_config: &str) -> Result<serde_json::Value, ApiError> {
        self.post(
            "/config/import",
            &serde_json::json!({ "config": toml_config }),
        )
        .await
    }

    pub async fn get_honeypot_status(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/honeypot/status").await
    }

    pub async fn control_honeypot(&self, action: &str) -> Result<serde_json::Value, ApiError> {
        self.post(
            "/honeypot/control",
            &serde_json::json!({ "action": action }),
        )
        .await
    }

    pub async fn get_icmp_status(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/icmp/status").await
    }

    pub async fn enable_icmp(&self) -> Result<serde_json::Value, ApiError> {
        self.post("/icmp/enable", &serde_json::json!({})).await
    }

    pub async fn disable_icmp(&self) -> Result<serde_json::Value, ApiError> {
        self.post("/icmp/disable", &serde_json::json!({})).await
    }

    pub async fn get_icmp_backends(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/icmp/backends").await
    }

    pub async fn get_yara_status(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/yara/status").await
    }

    pub async fn get_serverless_health(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/serverless/health").await
    }

    pub async fn get_serverless_functions(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/serverless/functions").await
    }

    pub async fn list_tier_keys(&self) -> Result<serde_json::Value, ApiError> {
        self.get("/tier-keys").await
    }

    pub async fn issue_tier_key(
        &self,
        org_id: &str,
        tier: u32,
    ) -> Result<serde_json::Value, ApiError> {
        self.post(
            "/tier-keys/issue",
            &serde_json::json!({ "org_id": org_id, "tier": tier }),
        )
        .await
    }

    pub async fn revoke_tier_key(
        &self,
        org_id: &str,
        key_id: &str,
    ) -> Result<serde_json::Value, ApiError> {
        self.post(
            "/tier-keys/revoke",
            &serde_json::json!({ "org_id": org_id, "key_id": key_id }),
        )
        .await
    }

    pub async fn unbind_tier_key(
        &self,
        org_id: &str,
        key_id: &str,
    ) -> Result<serde_json::Value, ApiError> {
        self.post(
            "/tier-keys/unbind",
            &serde_json::json!({ "org_id": org_id, "key_id": key_id }),
        )
        .await
    }

    // ── TCP/UDP listeners (`src/admin/handlers/tcp_udp.rs`) ────────────
    // Read-only inventory of the listeners this process actually bound.
    // Listener definitions live in the global [tcp.protocols]/[udp.protocols]
    // maps and require a restart to change.

    pub async fn list_tcp_udp_listeners(
        &self,
    ) -> Result<crate::types::TcpUdpListenerList, ApiError> {
        self.get("/tcp-udp/listeners").await
    }

    pub async fn list_http_listeners(&self) -> Result<crate::types::HttpListenerList, ApiError> {
        self.get("/http/listeners").await
    }

    pub async fn list_tcp_udp_protocols(
        &self,
    ) -> Result<Vec<crate::types::TcpUdpProtocolInfo>, ApiError> {
        self.get("/tcp-udp/protocols").await
    }

    // ── Observability (`src/admin/handlers/observability.rs`) ──────────────
    // Always-registered, compile-time feature flags only — no runtime gate.

    pub async fn get_security_observability_summary(
        &self,
    ) -> Result<crate::types::SecurityObservabilitySummary, ApiError> {
        self.get("/observability/security-summary").await
    }

    pub async fn get_runtime_tasks_diagnostics(
        &self,
    ) -> Result<crate::types::RuntimeTasksDiagnostics, ApiError> {
        self.get("/observability/tasks").await
    }

    pub async fn get_blocklist_health(
        &self,
    ) -> Result<crate::types::BlocklistHealthDiagnostics, ApiError> {
        self.get("/observability/blocklist-health").await
    }

    pub async fn get_plugin_diagnostics(
        &self,
    ) -> Result<crate::types::PluginDiagnostics, ApiError> {
        self.get("/observability/plugins").await
    }

    pub async fn get_features_diagnostics(
        &self,
    ) -> Result<crate::types::FeaturesDiagnostics, ApiError> {
        self.get("/observability/features").await
    }

    pub async fn get_threat_intel_diagnostics(
        &self,
    ) -> Result<crate::types::ThreatIntelDiagnostics, ApiError> {
        self.get("/observability/threat-intel").await
    }

    // ── Audit log (`crates/synvoid-admin/src/handlers/logs.rs`) ───────────
    //
    // `username` (exact match) and `resource` (substring) are mutually
    // exclusive upstream: when both are sent, `resource` is silently ignored.
    // `total` is the unfiltered ring-buffer length and `offset` is dropped
    // outright whenever a filter is active, so the page paginates from the
    // returned slice length instead of trusting `has_more`.

    pub async fn get_audit_logs(
        &self,
        limit: Option<usize>,
        offset: Option<usize>,
        username: Option<&str>,
        resource: Option<&str>,
    ) -> Result<crate::types::AuditLogsResponse, ApiError> {
        let mut params = Vec::new();
        if let Some(limit) = limit {
            params.push(format!("limit={}", limit));
        }
        if let Some(offset) = offset {
            params.push(format!("offset={}", offset));
        }
        if let Some(username) = username {
            params.push(format!("username={}", encode_query_value(username)));
        }
        if let Some(resource) = resource {
            params.push(format!("resource={}", encode_query_value(resource)));
        }
        let path = if params.is_empty() {
            "/audit-logs".to_string()
        } else {
            format!("/audit-logs?{}", params.join("&"))
        };
        self.get(&path).await
    }

    // ── Error pages (`crates/synvoid-admin/src/handlers/logs.rs`) ─────────
    //
    // `list_error_pages` returns a BARE JSON array, not an envelope. Codes
    // outside the fixed 400/403/404/429/500/502/503 table 404.

    pub async fn list_error_pages(&self) -> Result<Vec<crate::types::ErrorPageResponse>, ApiError> {
        self.get("/error-pages").await
    }

    pub async fn get_error_page(
        &self,
        code: u16,
    ) -> Result<crate::types::ErrorPageResponse, ApiError> {
        self.get(&format!("/error-pages/{}", code)).await
    }

    /// Writes the custom HTML for a status code.
    ///
    /// Returns an `AdminMutationResult` whose `target` is the numeric code,
    /// and is audited as `update_error_page` on `error_page:{code}`.
    pub async fn update_error_page(
        &self,
        code: u16,
        content: &str,
        title: Option<&str>,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        let request = crate::types::UpdateErrorPageRequest {
            title: title.map(|t| t.to_string()),
            message: None,
            content: Some(content.to_string()),
        };
        self.put(&format!("/error-pages/{}", code), &request).await
    }

    // ── Config operations (`src/admin/handlers/config.rs`) ────────────────

    /// Applies the on-disk configuration to the running process.
    ///
    /// Returns 200 even when it deliberately declined: with the `mesh` feature
    /// enabled and `main.mesh.enabled == true` the handler short-circuits and
    /// reports "not supported" in `message` while still returning
    /// `status: "applied"`. Callers must surface `message`.
    pub async fn reload_config(&self) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.post("/config/reload", &serde_json::json!({})).await
    }

    /// Current log level.
    ///
    /// The backend returns `{ "status", "message" }` where the level is embedded
    /// **in the prose of `message`** ("Current log level: info") — there is no
    /// dedicated field to read.
    pub async fn get_log_level(&self) -> Result<crate::types::StatusResponse, ApiError> {
        self.get("/config/log-level").await
    }

    /// Sets the log level. Valid values are `trace`, `debug`, `info`, `warn`,
    /// `error` (matched case-insensitively); anything else is a 400.
    pub async fn set_log_level(
        &self,
        level: &str,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.put("/config/log-level", &serde_json::json!({ "level": level }))
            .await
    }

    // ── Probes (`crates/synvoid-admin/src/handlers/probes.rs`) ─────────────

    /// Blocks one or more probe source addresses.
    ///
    /// `duration` is free-form: the handler takes the leading digit run and
    /// applies an `s`/`m`/`h`/`d`/`w` suffix multiplier. **A string with no
    /// parseable digits yields `0` seconds — a permanent ban** — so the UI
    /// never sends an empty or unit-less value.
    pub async fn block_probes(
        &self,
        ips: &[String],
        duration: &str,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.post(
            "/probes/block",
            &serde_json::json!({ "ips": ips, "duration": duration }),
        )
        .await
    }

    pub async fn delete_probe(
        &self,
        ip: &str,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.delete(&format!("/probes/{}", encode_path_segment(ip)))
            .await
    }

    pub async fn delete_suspicious_word(
        &self,
        ip: &str,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.delete(&format!("/probes/words/{}", encode_path_segment(ip)))
            .await
    }

    pub async fn delete_upstream_error(
        &self,
        ip: &str,
    ) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.delete(&format!("/probes/upstream/{}", encode_path_segment(ip)))
            .await
    }

    /// Restarts every worker process at once.
    ///
    /// Returns an `AdminMutationResult` targeting `"worker_batch"`; `message`
    /// carries the per-worker outcome.
    pub async fn restart_all_workers(&self) -> Result<crate::types::AdminMutationResult, ApiError> {
        self.post("/system/workers/batch-restart", &serde_json::json!({}))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_short_ascii() {
        assert_eq!(truncate_utf8_safe("hello", 10), "hello");
    }

    #[test]
    fn truncate_utf8_exact_limit() {
        assert_eq!(truncate_utf8_safe("12345", 5), "12345");
    }

    #[test]
    fn truncate_utf8_long_ascii() {
        assert_eq!(
            truncate_utf8_safe("hello world this is long", 10),
            "hello worl..."
        );
    }

    #[test]
    fn truncate_utf8_multibyte_within_limit() {
        assert_eq!(truncate_utf8_safe("日本語テスト", 20), "日本語テスト");
    }

    #[test]
    fn truncate_utf8_multibyte_crossing_boundary() {
        let text = "abc日本語def";
        // "abc" = 3 bytes, "日" = 3 bytes, "本" = 3 bytes, "語" = 3 bytes, "def" = 3 bytes
        // Total = 18 bytes. Limit 7 means: "abc" (3) + "日" starts at 3, full "日" ends at 6, "本" starts at 6, would cross 7.
        // So we back up to char boundary at 6: "abc日" (but "日" ends at 6, so "abc日" = 6 bytes)
        let result = truncate_utf8_safe(text, 7);
        assert_eq!(result, "abc日...");
    }

    #[test]
    fn truncate_utf8_empty() {
        assert_eq!(truncate_utf8_safe("", 10), "");
    }

    #[test]
    fn truncate_utf8_multibyte_at_boundary() {
        let text = "abc日本語";
        // "abc" = 3, "日" = 3 (ends at 6), "本" = 3 (ends at 9)
        let result = truncate_utf8_safe(text, 6);
        assert_eq!(result, "abc日...");
    }

    #[test]
    fn encode_query_value_leaves_unreserved_intact() {
        assert_eq!(encode_query_value("abcXYZ019-_.~"), "abcXYZ019-_.~");
    }

    #[test]
    fn encode_query_value_escapes_reserved_and_space() {
        assert_eq!(encode_query_value("a&b=c?d e/f"), "a%26b%3Dc%3Fd%20e%2Ff");
    }

    #[test]
    fn encode_query_value_escapes_non_ascii() {
        // "é" = U+00E9 = UTF-8 C3 A9
        assert_eq!(encode_query_value("café"), "caf%C3%A9");
    }

    #[test]
    fn encode_path_segment_escapes_slash() {
        assert_eq!(encode_path_segment("a/b"), "a%2Fb");
    }

    #[test]
    fn ws_and_poll_path_constants_follow_namespacing_rules() {
        // WebSocket hooks take the full `/api/ws/...` path; ApiService poll
        // paths must NOT include the `/api` prefix (service prepends it).
        assert!(WS_METRICS_PATH.starts_with("/api/ws/"));
        assert!(WS_LOGS_PATH.starts_with("/api/ws/"));
        assert!(POLL_STATS_SUMMARY_PATH.starts_with("/stats/"));
        assert!(!POLL_STATS_SUMMARY_PATH.starts_with("/api/"));
    }
}
