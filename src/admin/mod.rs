//! Admin dashboard and API for SynVoid.
//!
//! Exposes an HTTP/HTTPS management interface built on Axum, providing
//! site configuration, user management, metrics, alerting, WebSocket
//! broadcasting, and OpenAPI documentation. Handles authentication,
//! rate limiting, CSRF protection, and CORS via middleware layers.

mod agent_mint;
pub mod alerting;
mod audit;
mod auth;
mod handlers;
pub mod metrics;
pub mod metrics_events;
pub(crate) mod middleware;
pub mod openapi;
mod prometheus_exporter;
pub use openapi::synvoidOpenApi;
mod rate_limit;
mod routes;
pub mod schema;
pub mod state;
#[allow(dead_code)]
mod ws;

pub use agent_mint::mint_agent_token;
pub use audit::{AuditLog, AuditState, ConfigVersion, ConfigVersionManager};
pub use auth::{
    hash_admin_token, hash_admin_token_with_cost, verify_admin_token,
    verify_admin_token_against_hashes_async, verify_admin_token_against_slots_async,
    verify_admin_token_async, verify_dummy_admin_token_async, AdminBearerSlot, AdminTokenResult,
    BearerTokenRole,
};
use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
pub use metrics::start_metrics_publisher;
pub use state::{
    get_cpu_memory_usage, get_current_connections, set_current_connections, AdminRateLimiter,
    AdminState, AggregatedMetrics, SystemResources, YaraRateLimiter, SESSION_COOKIE_NAME,
};
use tower_http::cors::CorsLayer;
#[allow(unused_imports)]
use utoipa::OpenApi;
#[cfg(feature = "swagger-ui")]
use utoipa_swagger_ui::SwaggerUi;

use crate::config::{AdminCorsConfig, ConfigManager};
use crate::waf::{
    ProbeTracker, RuleFeedManagerForWaf, SuspiciousWordTracker, ThreatLevelManager,
    UpstreamErrorTracker,
};

#[cfg(feature = "icmp-filter")]
use crate::icmp_filter::IcmpFilterManager;

fn create_cors_layer(cors_config: &AdminCorsConfig) -> CorsLayer {
    let mut cors = CorsLayer::new();

    if let Some(ref origin) = cors_config.allow_origin {
        if origin == "*" {
            if cfg!(debug_assertions) {
                tracing::warn!(
                    "CORS allow_origin='*' is insecure — only allowed in debug builds. \
                     Specify explicit origins for production."
                );
                cors = cors.allow_origin(axum::http::HeaderValue::from_static("*"));
            } else {
                tracing::error!(
                    "CORS allow_origin='*' is rejected in release builds for security. \
                     Set admin.cors.allow_origin to specific origins."
                );
            }
        } else {
            match origin.as_str().parse::<axum::http::HeaderValue>() {
                Ok(header_value) => {
                    cors = cors.allow_origin(header_value);
                }
                _ => {
                    tracing::warn!("Invalid CORS allow_origin: {}, using default", origin);
                }
            }
        }
    }

    if let Some(methods) = &cors_config.allow_methods {
        use axum::http::Method;
        let parsed_methods: Vec<Method> = methods.iter().filter_map(|m| m.parse().ok()).collect();
        if !parsed_methods.is_empty() {
            cors = cors.allow_methods(parsed_methods);
        }
    }

    if let Some(headers) = &cors_config.allow_headers {
        use axum::http::header;
        let parsed_headers: Vec<header::HeaderName> =
            headers.iter().filter_map(|h| h.parse().ok()).collect();
        if !parsed_headers.is_empty() {
            cors = cors.allow_headers(parsed_headers);
        }
    }

    cors
}

#[cfg(feature = "mesh")]
use crate::mesh::transport::MeshTransport;
use std::sync::Arc;
use tokio::sync::RwLock as TokioRwLock;

pub fn create_admin_router(
    config: Arc<TokioRwLock<ConfigManager>>,
    admin_token: String,
    admin_cors_config: AdminCorsConfig,
    admin_rate_limit_config: crate::config::admin::AdminRateLimitConfig,
    trusted_proxies: Vec<String>,
    probe_tracker: Option<Arc<ProbeTracker>>,
    suspicious_word_tracker: Option<Arc<SuspiciousWordTracker>>,
    upstream_error_tracker: Option<Arc<UpstreamErrorTracker>>,
    threat_level_manager: Option<Arc<ThreatLevelManager>>,
    rule_feed_manager: Option<Arc<RuleFeedManagerForWaf>>,
    #[cfg(feature = "mesh")] mesh_transport: Option<Arc<MeshTransport>>,
    #[cfg(feature = "icmp-filter")] icmp_filter: Option<Arc<TokioRwLock<IcmpFilterManager>>>,
) -> Router {
    let (router, _) = create_admin_router_with_state(
        config,
        admin_token,
        admin_cors_config,
        admin_rate_limit_config,
        trusted_proxies,
        probe_tracker,
        suspicious_word_tracker,
        upstream_error_tracker,
        threat_level_manager,
        rule_feed_manager,
        #[cfg(feature = "mesh")]
        mesh_transport,
        #[cfg(feature = "icmp-filter")]
        icmp_filter,
    );
    router
}

/// [`create_admin_router`] plus the shared [`AdminState`], for tests that
/// must drive the state directly (metrics publisher feed, request-log sink)
/// and then observe the effect through the API. Production composition uses
/// [`build_admin_state`] + [`build_router_from_state`] the same way.
pub fn create_admin_router_with_state(
    config: Arc<TokioRwLock<ConfigManager>>,
    admin_token: String,
    admin_cors_config: AdminCorsConfig,
    admin_rate_limit_config: crate::config::admin::AdminRateLimitConfig,
    trusted_proxies: Vec<String>,
    probe_tracker: Option<Arc<ProbeTracker>>,
    suspicious_word_tracker: Option<Arc<SuspiciousWordTracker>>,
    upstream_error_tracker: Option<Arc<UpstreamErrorTracker>>,
    threat_level_manager: Option<Arc<ThreatLevelManager>>,
    rule_feed_manager: Option<Arc<RuleFeedManagerForWaf>>,
    #[cfg(feature = "mesh")] mesh_transport: Option<Arc<MeshTransport>>,
    #[cfg(feature = "icmp-filter")] icmp_filter: Option<Arc<TokioRwLock<IcmpFilterManager>>>,
) -> (Router, Option<Arc<AdminState>>) {
    match build_admin_state(
        config,
        admin_token,
        probe_tracker,
        suspicious_word_tracker,
        upstream_error_tracker,
        threat_level_manager,
        rule_feed_manager,
        // Test/standalone routers have no worker: no live theme/WAF/reload handles.
        None,
        None,
        None,
        1,
        #[cfg(feature = "mesh")]
        mesh_transport,
        #[cfg(feature = "icmp-filter")]
        icmp_filter,
    ) {
        Some(state) => {
            let router = build_router_from_state(
                state.clone(),
                admin_cors_config,
                admin_rate_limit_config,
                trusted_proxies.clone(),
            );
            middleware::set_trusted_proxies(trusted_proxies);
            (router, Some(state))
        }
        None => (Router::new(), None),
    }
}

/// Build the shared `AdminState` without serving it. The worker data-plane
/// composition root calls this once and hands the same `Arc` to both the
/// axum router (`build_router_from_state`) and the metrics publisher, so the
/// panel observes the worker's own traffic and logs.
pub(crate) fn build_admin_state(
    config: Arc<TokioRwLock<ConfigManager>>,
    admin_token: String,
    probe_tracker: Option<Arc<ProbeTracker>>,
    suspicious_word_tracker: Option<Arc<SuspiciousWordTracker>>,
    upstream_error_tracker: Option<Arc<UpstreamErrorTracker>>,
    threat_level_manager: Option<Arc<ThreatLevelManager>>,
    rule_feed_manager: Option<Arc<RuleFeedManagerForWaf>>,
    error_page_theme: Option<Arc<arc_swap::ArcSwap<crate::theme::ThemeConfig>>>,
    waf_handle: Option<crate::waf::WafHandle>,
    policy_reload_shared: Option<crate::server::PolicyReloadShared>,
    worker_count: usize,
    #[cfg(feature = "mesh")] mesh_transport: Option<Arc<MeshTransport>>,
    #[cfg(feature = "icmp-filter")] icmp_filter: Option<Arc<TokioRwLock<IcmpFilterManager>>>,
) -> Option<Arc<AdminState>> {
    let (config_dir, admin_cfg, secure_cookie) = {
        let cfg = config.blocking_read();
        (
            cfg.config_dir.clone(),
            cfg.main.admin.clone(),
            cfg.main.admin.secure_cookie,
        )
    };

    use crate::config::admin::AdminApiTokenRole;
    use std::collections::HashSet;
    use synvoid_admin::auth::{AdminBearerSlot, BearerTokenRole};

    let browser_password_login_enabled = admin_cfg.browser_auth.enabled;

    let mut bearer_slots: Vec<AdminBearerSlot> = Vec::new();
    let mut seen_plain: HashSet<String> = HashSet::new();
    let mut push_slot = |plain: String, role: BearerTokenRole, name: String| -> Option<()> {
        if !seen_plain.insert(plain.clone()) {
            return Some(());
        }
        match hash_admin_token(&plain) {
            Ok(hash) => {
                bearer_slots.push(AdminBearerSlot { hash, role, name });
                Some(())
            }
            Err(e) => {
                tracing::error!("Failed to hash admin token: {}", e);
                None
            }
        }
    };

    if push_slot(
        admin_cfg.resolve_token(),
        BearerTokenRole::Admin,
        "primary".to_string(),
    )
    .is_none()
    {
        return None;
    }
    for (name, entry) in &admin_cfg.api_tokens {
        if let Some(plain) = entry.resolve() {
            let role = match entry.role {
                AdminApiTokenRole::Admin => BearerTokenRole::Admin,
                AdminApiTokenRole::ReadOnly => BearerTokenRole::ReadOnly,
            };
            if push_slot(plain, role, name.clone()).is_none() {
                return None;
            }
        }
    }
    if !admin_token.is_empty() {
        if push_slot(admin_token, BearerTokenRole::Admin, "runtime".to_string()).is_none() {
            return None;
        }
    }
    if bearer_slots.is_empty() {
        tracing::error!("No admin bearer tokens configured");
        return None;
    }
    let bearer_slots = Arc::new(bearer_slots);

    let config_versions = ConfigVersionManager::new(config_dir.clone());
    let agent_credentials = synvoid_admin::agent::SharedAgentCredentials::new(
        synvoid_admin::agent::AgentCredentialStore::load_from_dir(&config_dir),
    );
    let browser_auth = if admin_cfg.browser_auth.enabled {
        match synvoid_auth::AuthManager::try_new(config_dir.clone(), 3600, 3, 300) {
            Ok(manager) => Some(Arc::new(manager)),
            Err(e) => {
                tracing::error!("Admin browser_auth enabled but auth store failed to load: {e}");
                None
            }
        }
    } else {
        None
    };

    let state_builder = AdminState::new(config, bearer_slots)
        .with_config_versions(config_versions)
        .with_probe_tracker(probe_tracker)
        .with_suspicious_word_tracker(suspicious_word_tracker)
        .with_upstream_error_tracker(upstream_error_tracker)
        .with_threat_level_manager(threat_level_manager)
        .with_rule_feed_manager(rule_feed_manager)
        .with_error_page_theme(error_page_theme);
    let state_builder = state_builder.with_worker_count(worker_count);
    let state_builder = if let Some(waf_handle) = waf_handle {
        state_builder.with_waf_handle(waf_handle)
    } else {
        state_builder
    };
    let state_builder = if let Some(shared) = policy_reload_shared {
        state_builder.with_policy_reload_shared(shared)
    } else {
        state_builder
    };
    let state_builder = state_builder
        .with_secure_cookie(secure_cookie)
        .with_agent_credentials(agent_credentials)
        .with_browser_auth(browser_auth, browser_password_login_enabled)
        .with_audit_dir(config_dir.join("admin_audit"));

    #[cfg(feature = "mesh")]
    let state_builder = state_builder
        .with_mesh_transport(mesh_transport.clone())
        .with_org_key_manager(mesh_transport.as_ref().map(|m| m.get_org_key_manager()));

    #[cfg(feature = "icmp-filter")]
    let state_builder = state_builder.with_icmp_filter(icmp_filter);

    let state = Arc::new(state_builder);
    if let Err(e) = state.load_audit_logs() {
        tracing::warn!("Failed to load admin audit log from disk: {e}");
    }
    Some(state)
}

/// Resolve the admin UI asset directory deterministically, independent of process CWD.
///
/// Priority:
/// 1. `SYNVOID_ADMIN_UI_DIR` environment variable
/// 2. `{exe_dir}/admin-ui/dist` (installed binary layout)
/// 3. `{CARGO_MANIFEST_DIR}/admin-ui/dist` (development, compile-time)
/// 4. `./admin-ui/dist` (last-resort fallback)
fn resolve_admin_ui_assets() -> std::path::PathBuf {
    // 1. Explicit env var override
    if let Ok(dir) = std::env::var("SYNVOID_ADMIN_UI_DIR") {
        let path = std::path::PathBuf::from(dir);
        if path.exists() {
            tracing::info!(
                "Admin UI assets resolved from SYNVOID_ADMIN_UI_DIR: {}",
                path.display()
            );
            return path;
        }
        tracing::warn!(
            "SYNVOID_ADMIN_UI_DIR set to {} but directory does not exist",
            path.display()
        );
    }

    // 2. Relative to the running executable
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let path = exe_dir.join("admin-ui").join("dist");
            if path.exists() {
                tracing::info!(
                    "Admin UI assets resolved relative to executable: {}",
                    path.display()
                );
                return path;
            }
        }
    }

    // 3. Compile-time manifest directory (development builds)
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("admin-ui").join("dist");
    if path.exists() {
        tracing::info!(
            "Admin UI assets resolved from CARGO_MANIFEST_DIR: {}",
            path.display()
        );
        return path;
    }

    // 4. CWD-relative fallback
    let path = std::path::PathBuf::from("admin-ui").join("dist");
    tracing::warn!(
        "Admin UI assets not found at any standard location. \
         Checked: SYNVOID_ADMIN_UI_DIR, executable dir, CARGO_MANIFEST_DIR ({}), CWD. \
         SPA will not be served until assets are available at: {}",
        manifest_dir.display(),
        path.display()
    );
    path
}

/// SPA fallback: serves `index.html` for browser navigation to non-existent paths.
/// Static assets that don't exist return 404 (no MIME confusion).
/// `/api/*` misses are handled by the API router's catch-all, not here.
async fn spa_fallback_handler(
    req: axum::http::Request<axum::body::Body>,
) -> axum::response::Response {
    let asset_dir = resolve_admin_ui_assets();
    let uri_path = req.uri().path();

    // Try to serve the exact static file first
    let file_path = asset_dir.join(uri_path.trim_start_matches('/'));
    if file_path.is_file() {
        if let Ok(bytes) = tokio::fs::read(&file_path).await {
            let mime = mime_guess::from_path(&file_path)
                .first_or_octet_stream()
                .to_string();
            return axum::response::IntoResponse::into_response((
                [(axum::http::header::CONTENT_TYPE, mime)],
                bytes,
            ));
        }
    }

    // Not a static file — check if this is a browser navigation (Accept: text/html)
    let is_html_request = req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("text/html"))
        .unwrap_or(false);

    if is_html_request {
        let index_path = asset_dir.join("index.html");
        match tokio::fs::read_to_string(&index_path).await {
            Ok(content) => axum::response::IntoResponse::into_response((
                [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                content,
            )),
            Err(_) => {
                tracing::warn!(
                    "SPA fallback: index.html not found at {}",
                    index_path.display()
                );
                axum::http::StatusCode::NOT_FOUND.into_response()
            }
        }
    } else {
        axum::http::StatusCode::NOT_FOUND.into_response()
    }
}

pub(crate) fn build_router_from_state(
    state: Arc<AdminState>,
    admin_cors_config: AdminCorsConfig,
    rate_limit_config: crate::config::admin::AdminRateLimitConfig,
    trusted_proxies: Vec<String>,
) -> Router {
    // The extractor reads a process-global list; install the configured one
    // so a router built here (server or test) resolves `X-Forwarded-For`
    // the same way (audit finding S1).
    middleware::set_trusted_proxies(trusted_proxies);
    let asset_dir = resolve_admin_ui_assets();
    if !asset_dir.join("index.html").exists() {
        tracing::warn!(
            "Admin UI index.html not found at {}. SPA deep links will not work.",
            asset_dir.join("index.html").display()
        );
    }

    // ── Phase 04: family routers merged in one visible order ──────────
    // Always-available families first, then feature-gated families. Each
    // family lives in `routes.rs`; this function only merges, nests under
    // `/api`, and applies middleware. No per-family state/middleware copies.
    #[allow(unused_mut)]
    let mut api_routes = Router::new()
        .merge(routes::observability_routes())
        .merge(routes::stats_routes())
        .merge(routes::sites_upstreams_routes())
        .merge(routes::agent_routes())
        .merge(routes::config_routes())
        .merge(routes::infra_probes_threat_rules_routes())
        .merge(routes::system_process_routes())
        .merge(routes::honeypot_routes());

    // ── Feature-gated families (gate lives in `routes.rs`) ───────────
    #[cfg(feature = "dns")]
    {
        api_routes = api_routes.merge(routes::dns_routes());
    }
    #[cfg(feature = "mesh")]
    {
        api_routes = api_routes.merge(routes::mesh_config_routes());
        api_routes = api_routes.merge(routes::mesh_routes());
    }
    #[cfg(feature = "icmp-filter")]
    {
        api_routes = api_routes.merge(routes::icmp_routes());
    }

    let rate_limit_layer =
        rate_limit::AdminRateLimitLayer::from_config(rate_limit::AdminRateLimitConfig {
            requests_per_minute: rate_limit_config.requests_per_minute,
            requests_per_second: rate_limit_config.burst,
        });

    let yara_rate_limit_layer = axum::middleware::from_fn_with_state(
        state.clone(),
        middleware::yara_rate_limit::yara_rate_limit_middleware,
    );

    // ── Protected API router (auth + CSRF middleware) ──────────────────────
    #[allow(unused_mut)]
    let mut api_router = Router::new().nest("/api", api_routes);

    #[cfg(not(feature = "swagger-ui"))]
    {
        api_router = api_router.route("/api/openapi.json", get(openapi::get_openapi_json));
    }

    #[cfg(feature = "swagger-ui")]
    {
        api_router = api_router.merge(
            SwaggerUi::new("/api/docs")
                .url("/api/openapi.json", openapi::synvoidOpenApi::openapi()),
        );
    }

    // Scope middleware must sit inside auth (added before it): the last `.layer`
    // runs first on ingress, so auth wraps the handlers and the scope checks
    // read the `AuthenticatedUser` extension auth inserted.
    let protected_api = api_router
        .layer(axum::middleware::from_fn(
            middleware::agent_scope_middleware,
        ))
        .layer(axum::middleware::from_fn(
            middleware::bearer_scope_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::auth_middleware_with_state,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::csrf_middleware,
        ))
        // Rate limiting wraps the API (and WS below) only, outside the
        // auth/CSRF middleware so abusive traffic is shed before bcrypt.
        // Static assets, the SPA fallback and /health stay unlimited: the
        // shipped panel fires ~10 requests in its first second (bundle,
        // WASM, CSS, fonts, theme, capabilities, session restore), which the
        // default per-second budget would 429 — including the login POST
        // itself, starved by the page's own boot storm.
        .layer(rate_limit_layer.clone());

    // ── WebSocket routes (session-authenticated upgrade, no blanket middleware) ──
    // Canonical paths live in `ws::{WS_METRICS_PATH, WS_LOGS_PATH}` so the
    // router, middleware exclusions, frontend hooks, and contract tests share
    // one source of truth.
    let ws_routes = Router::new()
        .route(ws::WS_METRICS_PATH, get(ws::ws_metrics_handler))
        .route(ws::WS_LOGS_PATH, get(ws::ws_logs_handler))
        .layer(rate_limit_layer);

    // ── Root health (public, no auth) ─────────────────────────────────────
    let health_route = Router::new().route("/health", get(health_check));

    // ── Combine: protected API + public routes + SPA fallback ──────────────
    Router::new()
        .merge(health_route)
        .merge(protected_api)
        .merge(ws_routes)
        .fallback_service(axum::routing::any(spa_fallback_handler))
        .layer(create_cors_layer(&admin_cors_config))
        .layer(axum::middleware::from_fn(
            middleware::security_headers_middleware,
        ))
        // Audit finding S1: `.layer()` wraps the layers added before it, so
        // the limiter is added first and therefore runs *after*
        // `extract_client_ip_middleware`. That makes the limiter key on the
        // resolved client IP instead of the literal `"unknown"`.
        .layer(yara_rate_limit_layer)
        .layer(axum::middleware::from_fn(
            middleware::extract_client_ip_middleware,
        ))
        .with_state(state)
}

/// Liveness probe.
///
/// Reports `ok` plus, when the worker built a DNS server, the realized DNS
/// capability matrix. `dns.capabilities` separates `realized` from
/// `config_requested`, so a configured-but-unrealized feature is visible here
/// instead of having to be inferred.
async fn health_check(
    State(state): State<Arc<AdminState>>,
) -> (StatusCode, Json<serde_json::Value>) {
    // The state handle only carries a DNS checker when the `dns` feature built
    // one; without it the endpoint stays the bare liveness probe.
    #[cfg(not(feature = "dns"))]
    let _ = &state;

    let mut body = serde_json::json!({
        "status": "ok"
    });
    if let Some(handle) = state.waf_handle() {
        let applied_at = chrono::DateTime::<chrono::Utc>::from(
            std::time::SystemTime::UNIX_EPOCH
                + handle
                    .applied_at()
                    .duration_since(std::time::SystemTime::UNIX_EPOCH)
                    .unwrap_or_default(),
        );
        // One snapshot for every `waf` field: two `load()` calls could span a
        // reload and report generation N with generation N+1's ASN state.
        let core = handle.load();
        body["waf"] = serde_json::json!({
            "policy_generation": handle.generation(),
            "applied_at": applied_at.to_rfc3339(),
            "asn": core.asn_enforcement_state(),
            // The assembled challenge engine (`pow`, `css`, `mesh_pow` or
            // `off`). Per-site `challenge_type` selection is a request
            // decision, so this reports what the process can issue at all.
            "challenge": core.challenge_mode_state(),
            // Read from the installed policy snapshot, not the raw config file.
            "anomaly_mode": core.anomaly_mode_state(),
            "synvoid_waf_anomaly_mode": core.anomaly_mode_gauge_value(),
            // Where the ASN provider came from: the `[geoip]` database path
            // (with `(not loaded)` when the file is missing) or `list-only`.
            // `asn` alone cannot say why thresholds cannot fire.
            "asn_provider_database": core.asn_provider_database(),
        });
    }

    #[cfg(feature = "dns")]
    if let Some(checker) = state.dns_health() {
        body["dns"] = serde_json::json!({
            "capabilities": checker.capabilities(),
        });
    }

    // Upload scanning is always compiled; the handle exists once startup ran.
    if let Some(upload) = state.upload_health() {
        body["upload"] = serde_json::json!({
            "capabilities": upload.as_ref(),
        });
    }

    if let Some(honeypot) = state.honeypot_runtime() {
        body["honeypot"] = serde_json::json!({
            "capabilities": honeypot.capabilities(),
        });
    }

    // Audit finding S4: report the realized OCSP state, not the configured
    // wish. `active` means a staple file is on disk to load; a configured
    // path that is missing or unreadable is `configured_but_inactive` so a
    // silent unstapled handshake is visible from `/health`.
    {
        let config = state.process.config.read().await;
        let tls = &config.main.tls;
        let ocsp = if !tls.ocsp_stapling_enabled {
            "off"
        } else {
            match tls
                .ocsp_response_path
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
            {
                Some(path) if std::path::Path::new(path).exists() => "active",
                _ => "configured_but_inactive",
            }
        };
        body["tls"] = serde_json::json!({ "ocsp": ocsp });

        // M3 design D: the tenancy cost, visible before it bites. `server_configs`
        // is the deduplicated count of per-policy `ServerConfig` allocations, so a
        // reader can tell "40 sites" from "40 handshake configs".
        //
        // Corrective phase 04 (design E): `sites_with_own_log` is the registry's
        // length, not the number of `[logging] path` declarations. A sink exists
        // only once `reconcile` opened it, and `reconcile` now closes the sink of
        // a removed or re-pathed site, so this is the descriptor count the process
        // actually pays and it drops on the reload that removes the site.
        let sites_with_own_log = state.site_log_sink().len();
        // Corrective phase 02 (exit criteria): this counts requirements that are
        // actually enforced, not declarations. `enabled = true, require = false`
        // asks for a certificate without requiring one, so it is not a
        // protected site and must not be counted as one.
        let sites_with_client_auth = config
            .sites
            .values()
            .filter(|site| site.tls.client_auth.enabled && site.tls.client_auth.require)
            .count();
        body["tenancy"] = serde_json::json!({
            "sites_with_own_log": sites_with_own_log,
            "sites_with_client_auth": sites_with_client_auth,
            "server_configs": synvoid_tls::tenant::server_config_count(),
        });
    }

    (StatusCode::OK, Json(body))
}

#[cfg(test)]
pub(crate) fn test_admin_bearer_slots() -> Arc<Vec<AdminBearerSlot>> {
    Arc::new(vec![AdminBearerSlot {
        hash: hash_admin_token("test_admin_token_that_is_at_least_32_chars_long").expect("hash"),
        role: BearerTokenRole::Admin,
        name: "test".to_string(),
    }])
}

#[cfg(test)]
mod health_tests {
    use super::*;
    use synvoid_upload::{UploadHealthStage, UploadValidator};

    #[tokio::test]
    async fn health_reads_live_upload_health_not_the_startup_snapshot() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let config = Arc::new(tokio::sync::RwLock::new(crate::config::ConfigManager::new(
            dir.path().to_path_buf(),
        )));
        let state = Arc::new(AdminState::new(config, test_admin_bearer_slots()));

        // YARA disabled: the validator is built without an executor, but its
        // capability report still owns the live health handle.
        let validator = UploadValidator::new(synvoid_upload::UploadConfig {
            scan_with_yara: false,
            ..Default::default()
        })
        .expect("validator without YARA");
        let capabilities = Arc::new(validator.capabilities());
        state.set_upload_health(capabilities.clone());

        let (_, Json(before)) = health_check(State(state.clone())).await;
        assert!(
            before["upload"]["capabilities"]["last_error"].is_null(),
            "a clean startup must report no upload error: {before}"
        );

        // A later runtime failure is recorded after the snapshot was attached;
        // `/health` must render it, not the startup value.
        validator
            .health()
            .record_error(UploadHealthStage::Scan, "YARA scan failed");
        let (_, Json(after)) = health_check(State(state)).await;
        assert_eq!(
            after["upload"]["capabilities"]["last_error_stage"],
            serde_json::json!("scan")
        );
        assert_eq!(
            after["upload"]["capabilities"]["last_error"],
            serde_json::json!("scan: YARA scan failed")
        );
        assert!(after["upload"]["capabilities"]["last_error_at"]
            .as_u64()
            .is_some());
    }
}

#[cfg(test)]
mod router_layer_order_tests {
    use super::*;
    use crate::admin::middleware::yara_rate_limit::missing_client_ip_count;
    use crate::admin::state::YaraRateLimiter;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    use tower::ServiceExt;

    async fn submit_from(router: &Router, peer: &str) -> u16 {
        let addr: SocketAddr = peer.parse().expect("peer address");
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/yara/submit")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .expect("request");
        request.extensions_mut().insert(ConnectInfo(addr));
        router
            .clone()
            .oneshot(request)
            .await
            .expect("response")
            .status()
            .as_u16()
    }

    /// Audit finding S1: the YARA limiter must key on the client IP that
    /// `extract_client_ip_middleware` resolved, which only holds when the
    /// extractor is the outermost layer.
    #[tokio::test]
    async fn yara_limiter_keys_by_client_ip_after_layer_reorder() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let config = Arc::new(tokio::sync::RwLock::new(crate::config::ConfigManager::new(
            dir.path().to_path_buf(),
        )));
        let state = Arc::new(
            AdminState::new(config, test_admin_bearer_slots())
                .with_yara_rate_limiter(Some(Arc::new(YaraRateLimiter::new(1, 1, 1, 60)))),
        );

        let before = missing_client_ip_count();
        let router = build_router_from_state(
            state,
            crate::config::AdminCorsConfig::default(),
            crate::config::admin::AdminRateLimitConfig::default(),
            Vec::new(),
        );

        assert_ne!(
            submit_from(&router, "192.0.2.10:4000").await,
            429,
            "the first request from peer A is allowed"
        );
        assert_eq!(
            submit_from(&router, "192.0.2.10:4000").await,
            429,
            "peer A is exhausted after its one allowed submit"
        );

        // Distinct peer: it must have its own bucket. If the limiter ran
        // before the IP extractor, both peers would share the `unknown` key
        // and this request would be rejected too.
        assert_ne!(
            submit_from(&router, "192.0.2.11:4000").await,
            429,
            "peer B is unaffected by peer A's exhaustion"
        );

        assert_eq!(
            missing_client_ip_count(),
            before,
            "every request reached the limiter with a resolved client IP"
        );
    }
}

#[cfg(test)]
mod ocsp_health_tests {
    use super::*;

    /// Audit finding S4: `/health` distinguishes the three realized OCSP
    /// states instead of reporting the configured wish.
    #[tokio::test]
    async fn ocsp_state_is_reported_in_health() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let config = Arc::new(tokio::sync::RwLock::new(crate::config::ConfigManager::new(
            dir.path().to_path_buf(),
        )));
        let state = Arc::new(AdminState::new(config.clone(), test_admin_bearer_slots()));

        // Stapling is enabled by default but no staple is configured.
        let (_, Json(body)) = health_check(State(state.clone())).await;
        assert_eq!(
            body["tls"]["ocsp"],
            serde_json::json!("configured_but_inactive")
        );

        // Stapling off: no OCSP at all.
        {
            let mut guard = config.write().await;
            guard.main.tls.ocsp_stapling_enabled = false;
        }
        let (_, Json(body)) = health_check(State(state.clone())).await;
        assert_eq!(body["tls"]["ocsp"], serde_json::json!("off"));

        // Enabled with a staple file on disk.
        let staple = dir.path().join("ocsp.der");
        std::fs::write(&staple, b"staple").expect("write staple");
        {
            let mut guard = config.write().await;
            guard.main.tls.ocsp_stapling_enabled = true;
            guard.main.tls.ocsp_response_path = Some(staple.to_string_lossy().into_owned());
        }
        let (_, Json(body)) = health_check(State(state)).await;
        assert_eq!(body["tls"]["ocsp"], serde_json::json!("active"));
    }
}

#[cfg(test)]
mod tenancy_health_tests {
    use super::*;

    fn site_with_own_log(domain: &str, path: &str) -> crate::config::site::SiteConfig {
        crate::config::site::SiteConfig::from_toml_str(&format!(
            "[site]\ndomains = [\"{domain}\"]\n\n[site.upstream]\ndefault = \"http://localhost:3000\"\n\n[logging]\npath = \"{path}\"\n"
        ))
        .expect("valid site config")
    }

    /// Corrective phase 04, design E: `/health` reports the sinks the process
    /// opened, not the paths the file declares. The config below declares two
    /// paths while only one sink is reconciled, so a declaration count and a
    /// registry count disagree and the test can tell them apart.
    #[tokio::test]
    async fn sites_with_own_log_matches_the_registry() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let mut manager = crate::config::ConfigManager::new(dir.path().to_path_buf());
        manager.sites.insert(
            "declared-a".to_string(),
            site_with_own_log("declared-a", "/var/log/synvoid/declared-a.log"),
        );
        manager.sites.insert(
            "declared-b".to_string(),
            site_with_own_log("declared-b", "/var/log/synvoid/declared-b.log"),
        );
        let config = Arc::new(tokio::sync::RwLock::new(manager));
        let state = Arc::new(AdminState::new(config, test_admin_bearer_slots()));

        let sink_dir = tempfile::tempdir().expect("temp sink dir");
        let registry = state.site_log_sink();
        // The registry is process-wide; start and end from a known empty set.
        registry.reconcile(&std::collections::HashMap::new());
        let mut desired = std::collections::HashMap::new();
        desired.insert(
            "declared-a".to_string(),
            crate::log_controller::SiteLogSpec {
                path: sink_dir.path().join("declared-a.log"),
                rotation: crate::config::site::SiteLogRotation::None,
                max_size_bytes: 0,
                keep: 1,
                format: "combined".to_string(),
            },
        );
        let outcome = registry.reconcile(&desired);
        assert_eq!(outcome.opened, vec!["declared-a".to_string()]);

        let (_, Json(body)) = health_check(State(state.clone())).await;
        assert_eq!(
            body["tenancy"]["sites_with_own_log"].as_u64(),
            Some(registry.len() as u64),
            "/health must report the registry length: {body}"
        );
        assert_eq!(
            body["tenancy"]["sites_with_own_log"].as_u64(),
            Some(1),
            "the second site only declares a path; it has no sink: {body}"
        );

        registry.reconcile(&std::collections::HashMap::new());
    }
}
