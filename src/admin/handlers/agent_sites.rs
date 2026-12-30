//! Scoped agent site deploy API (`/api/agent/*`).

use super::super::state::AdminState;
use super::common::{config_path, AuthUser, AuthenticatedUser};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use synvoid_admin::agent::site_proxy_upstream;
use synvoid_core::admin_mutation::{
    AdminActor, AdminAuditEvent, AdminMutationAuthority, AdminMutationStatus, PropagationStatus,
};
use utoipa::ToSchema;

use super::sites::{SiteDetail, SiteInfo};

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SiteRoutingApplyOutcome {
    pub applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

impl From<crate::server::site_routing_apply::SiteRoutingApplyResult> for SiteRoutingApplyOutcome {
    fn from(value: crate::server::site_routing_apply::SiteRoutingApplyResult) -> Self {
        Self {
            applied: value.applied,
            router_epoch: value.router_epoch,
            skipped_reason: value.skipped_reason,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentSiteMutationResponse {
    #[serde(flatten)]
    pub site: SiteDetail,
    pub data_plane: SiteRoutingApplyOutcome,
}

async fn require_agent_deploy(state: &AdminState) -> Result<(), StatusCode> {
    let enabled = state.process.config.read().await.main.agent_deploy.enabled;
    if enabled {
        Ok(())
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

fn site_visible_to(user: &AuthenticatedUser, site: &synvoid_config::site::SiteConfig) -> bool {
    if user.role.is_admin() {
        return true;
    }
    match (&site.ownership.agent_id, user.agent_id.as_deref()) {
        (Some(owner), Some(agent)) => owner == agent,
        _ => false,
    }
}

async fn audit_site_mutation(
    state: &AdminState,
    user: &AuthenticatedUser,
    site_id: &str,
    action: &str,
    status: AdminMutationStatus,
    propagation_status: PropagationStatus,
) -> PropagationStatus {
    let authority = if user.role.is_admin() {
        AdminMutationAuthority::AdminManual
    } else {
        AdminMutationAuthority::AgentApi
    };
    let actor_id = user
        .agent_id
        .clone()
        .or_else(|| Some(user.username.clone()));
    let audit_id = uuid::Uuid::new_v4().to_string();
    let event = AdminAuditEvent {
        audit_id,
        timestamp: synvoid_utils::safe_unix_timestamp(),
        actor: AdminActor::with_id(authority, actor_id.unwrap_or_else(|| "unknown".into())),
        action: action.to_string(),
        target_kind: "site".to_string(),
        target_id: site_id.to_string(),
        prior_state: None,
        requested_state: None,
        resulting_state: None,
        mutation_status: status,
        propagation_status,
        event_id: None,
    };
    state.audit.log_audit_event(&event);
    propagation_status
}

#[cfg(feature = "mesh")]
async fn replicate_agent_site_if_enabled(
    state: &AdminState,
    site_id: &str,
    toml_content: &str,
    site_config: &crate::config::site::SiteConfig,
) -> PropagationStatus {
    use super::sites::maybe_replicate_site_config;

    let Some(deliveries) =
        maybe_replicate_site_config(state, site_id, toml_content, site_config).await
    else {
        return PropagationStatus::NotApplicable;
    };

    match deliveries {
        Ok(results) if results.is_empty() => PropagationStatus::AppliedLocalOnly,
        Ok(results) if results.iter().all(|d| d.result.is_ok()) => {
            PropagationStatus::QueuedBestEffort
        }
        Ok(_) => PropagationStatus::QueuedBestEffort,
        Err(error) => {
            tracing::warn!("Agent site mesh replication for {site_id} failed: {error}");
            PropagationStatus::FailedToQueue
        }
    }
}

#[cfg(feature = "mesh")]
async fn replicate_agent_site_delete_if_enabled(
    state: &AdminState,
    site_id: &str,
) -> PropagationStatus {
    use super::sites::maybe_replicate_site_delete;

    let Some(deliveries) = maybe_replicate_site_delete(state, site_id).await else {
        return PropagationStatus::NotApplicable;
    };

    match deliveries {
        Ok(results) if results.is_empty() => PropagationStatus::AppliedLocalOnly,
        Ok(results) if results.iter().all(|d| d.result.is_ok()) => {
            PropagationStatus::QueuedBestEffort
        }
        Ok(_) => PropagationStatus::QueuedBestEffort,
        Err(error) => {
            tracing::warn!("Agent site delete mesh replication for {site_id} failed: {error}");
            PropagationStatus::FailedToQueue
        }
    }
}

#[cfg(not(feature = "mesh"))]
async fn replicate_agent_site_if_enabled(
    _state: &AdminState,
    _site_id: &str,
    _toml_content: &str,
    _site_config: &crate::config::site::SiteConfig,
) -> PropagationStatus {
    PropagationStatus::NotApplicable
}

#[cfg(not(feature = "mesh"))]
async fn replicate_agent_site_delete_if_enabled(
    _state: &AdminState,
    _site_id: &str,
) -> PropagationStatus {
    PropagationStatus::NotApplicable
}

async fn apply_owned_sites_data_plane(
    state: &AdminState,
    touched_site_ids: &[String],
) -> SiteRoutingApplyOutcome {
    let (main, sites) = {
        let cfg = state.process.config.read().await;
        (cfg.main.clone(), cfg.sites.clone())
    };
    crate::server::site_routing_apply::apply_if_attached(
        &main,
        sites,
        state.policy_reload_shared.as_ref(),
        touched_site_ids,
    )
    .into()
}

pub async fn list_agent_sites(
    State(state): State<Arc<AdminState>>,
    AuthUser(user): AuthUser,
) -> Result<Json<Vec<SiteInfo>>, StatusCode> {
    require_agent_deploy(&state).await?;
    let config = state.process.config.read().await;
    let sites: Vec<SiteInfo> = config
        .sites
        .iter()
        .filter(|(_, site)| site_visible_to(&user, site))
        .map(|(id, site)| SiteInfo {
            id: id.clone(),
            domains: site.site.domains.clone(),
            listeners: site.site.listeners.clone(),
            default_upstream: site.site.upstream.default.clone(),
            routes: site.site.upstream.routes.clone(),
            mesh_service_id: match site.proxy.backend.as_ref() {
                Some(synvoid_config::site::BackendConfig::Mesh { upstream }) => {
                    Some(upstream.clone())
                }
                _ => None,
            },
            mesh_listener_backends: site.proxy.listener_backends.clone(),
        })
        .collect();
    Ok(Json(sites))
}

pub async fn get_agent_site(
    State(state): State<Arc<AdminState>>,
    AuthUser(user): AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<SiteDetail>, StatusCode> {
    require_agent_deploy(&state).await?;
    let config = state.process.config.read().await;
    let site = config.sites.get(&site_id).ok_or(StatusCode::NOT_FOUND)?;
    if !site_visible_to(&user, site) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(Json(SiteDetail {
        id: site_id,
        config: serde_json::to_value(site).unwrap_or(serde_json::Value::Null),
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AgentCreateSiteRequest {
    pub domains: Vec<String>,
    pub default_upstream: String,
}

pub async fn create_agent_site(
    State(state): State<Arc<AdminState>>,
    AuthUser(user): AuthUser,
    Json(req): Json<AgentCreateSiteRequest>,
) -> Result<Response, StatusCode> {
    require_agent_deploy(&state).await?;
    if req.domains.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let allowlist = state
        .process
        .config
        .read()
        .await
        .main
        .agent_deploy
        .upstream_allowlist
        .clone();

    if !synvoid_admin::agent::upstream_allowed(&req.default_upstream, &allowlist) {
        audit_site_mutation(
            &state,
            &user,
            req.domains.first().unwrap_or(&"new".into()),
            "agent_create_site",
            AdminMutationStatus::InvalidRejected,
            PropagationStatus::NotApplicable,
        )
        .await;
        return Err(StatusCode::BAD_REQUEST);
    }

    let site_id = req
        .domains
        .first()
        .cloned()
        .ok_or(StatusCode::BAD_REQUEST)?;

    let agent_id = if user.role.is_admin() {
        None
    } else {
        user.agent_id.clone()
    };

    let site_config = crate::config::site::SiteConfig {
        site: crate::config::site::SiteInfo {
            domains: req.domains,
            listen: (),
            listeners: Vec::new(),
            upstream: crate::config::site::UpstreamConfig {
                default: req.default_upstream,
                routes: std::collections::HashMap::new(),
                tunnel_mappings: std::collections::HashMap::new(),
            },
        },
        ownership: synvoid_config::site::SiteOwnershipConfig { agent_id },
        ..Default::default()
    };

    if !site_proxy_upstream(&site_config, &allowlist) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let config_path = {
        let cfg = state.process.config.read().await;
        config_path(&cfg.sites_dir, &site_id)
    };

    let toml_content =
        toml::to_string_pretty(&site_config).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let toml_for_replicate = toml_content.clone();

    let _guard = state.metrics.config_write_lock.write().await;
    super::common::write_config_file_secure(&config_path, toml_content)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    {
        let mut config = state.process.config.write().await;
        config
            .load_site(config_path.clone())
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }

    let propagation =
        replicate_agent_site_if_enabled(&state, &site_id, &toml_for_replicate, &site_config).await;
    audit_site_mutation(
        &state,
        &user,
        &site_id,
        "agent_create_site",
        AdminMutationStatus::Applied,
        propagation,
    )
    .await;

    let data_plane = apply_owned_sites_data_plane(&state, std::slice::from_ref(&site_id)).await;

    Ok(Json(AgentSiteMutationResponse {
        site: SiteDetail {
            id: site_id,
            config: serde_json::to_value(&site_config).unwrap_or(serde_json::Value::Null),
        },
        data_plane,
    })
    .into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AgentUpdateSiteRequest {
    pub config: serde_json::Value,
}

pub async fn update_agent_site(
    State(state): State<Arc<AdminState>>,
    AuthUser(user): AuthUser,
    Path(site_id): Path<String>,
    Json(req): Json<AgentUpdateSiteRequest>,
) -> Result<Json<AgentSiteMutationResponse>, StatusCode> {
    require_agent_deploy(&state).await?;
    let allowlist = state
        .process
        .config
        .read()
        .await
        .main
        .agent_deploy
        .upstream_allowlist
        .clone();

    let mut site_config: crate::config::site::SiteConfig =
        serde_json::from_value(req.config).map_err(|_| StatusCode::BAD_REQUEST)?;

    if site_config.site.domains.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    if !site_proxy_upstream(&site_config, &allowlist) {
        audit_site_mutation(
            &state,
            &user,
            &site_id,
            "agent_update_site",
            AdminMutationStatus::InvalidRejected,
            PropagationStatus::NotApplicable,
        )
        .await;
        return Err(StatusCode::BAD_REQUEST);
    }

    {
        let config = state.process.config.read().await;
        let existing = config.sites.get(&site_id).ok_or(StatusCode::NOT_FOUND)?;
        if !site_visible_to(&user, existing) {
            return Err(StatusCode::FORBIDDEN);
        }
        if !user.role.is_admin() {
            site_config.ownership.agent_id = existing.ownership.agent_id.clone();
        }
    }

    let config_path = {
        let cfg = state.process.config.read().await;
        config_path(&cfg.sites_dir, &site_id)
    };

    let toml_content =
        toml::to_string_pretty(&site_config).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let toml_for_replicate = toml_content.clone();

    let _guard = state.metrics.config_write_lock.write().await;
    super::common::write_config_file_secure(&config_path, toml_content)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    {
        let mut config = state.process.config.write().await;
        config
            .load_site(config_path)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }

    let propagation =
        replicate_agent_site_if_enabled(&state, &site_id, &toml_for_replicate, &site_config).await;
    audit_site_mutation(
        &state,
        &user,
        &site_id,
        "agent_update_site",
        AdminMutationStatus::Applied,
        propagation,
    )
    .await;

    let data_plane = apply_owned_sites_data_plane(&state, std::slice::from_ref(&site_id)).await;

    Ok(Json(AgentSiteMutationResponse {
        site: SiteDetail {
            id: site_id,
            config: serde_json::to_value(&site_config).unwrap_or(serde_json::Value::Null),
        },
        data_plane,
    }))
}

pub async fn delete_agent_site(
    State(state): State<Arc<AdminState>>,
    AuthUser(user): AuthUser,
    Path(site_id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    require_agent_deploy(&state).await?;

    {
        let config = state.process.config.read().await;
        let existing = config.sites.get(&site_id).ok_or(StatusCode::NOT_FOUND)?;
        if !site_visible_to(&user, existing) {
            return Err(StatusCode::FORBIDDEN);
        }
    }

    let config_path = {
        let cfg = state.process.config.read().await;
        config_path(&cfg.sites_dir, &site_id)
    };

    let _guard = state.metrics.config_write_lock.write().await;
    tokio::fs::remove_file(&config_path)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    {
        let mut config = state.process.config.write().await;
        config.sites.remove(&site_id);
    }

    let propagation = replicate_agent_site_delete_if_enabled(&state, &site_id).await;
    audit_site_mutation(
        &state,
        &user,
        &site_id,
        "agent_delete_site",
        AdminMutationStatus::Applied,
        propagation,
    )
    .await;

    let _data_plane = apply_owned_sites_data_plane(&state, std::slice::from_ref(&site_id)).await;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentApplyResponse {
    pub data_plane: SiteRoutingApplyOutcome,
}

/// Re-publish in-memory site configuration to the worker router without a full
/// `POST /api/config/reload` disk scan.
pub async fn apply_agent_data_plane(
    State(state): State<Arc<AdminState>>,
    AuthUser(user): AuthUser,
) -> Result<Json<AgentApplyResponse>, StatusCode> {
    require_agent_deploy(&state).await?;

    let touched: Vec<String> = {
        let cfg = state.process.config.read().await;
        cfg.sites
            .iter()
            .filter(|(_, site)| site_visible_to(&user, site))
            .map(|(id, _)| id.clone())
            .collect()
    };

    let data_plane = apply_owned_sites_data_plane(&state, &touched).await;
    Ok(Json(AgentApplyResponse { data_plane }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentUpstreamCheckResponse {
    pub site_id: String,
    pub status: String,
    pub message: String,
}

pub async fn check_agent_site_upstream(
    State(state): State<Arc<AdminState>>,
    AuthUser(user): AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<AgentUpstreamCheckResponse>, StatusCode> {
    require_agent_deploy(&state).await?;

    let upstream_url = {
        let config = state.process.config.read().await;
        let site = config.sites.get(&site_id).ok_or(StatusCode::NOT_FOUND)?;
        if !site_visible_to(&user, site) {
            return Err(StatusCode::FORBIDDEN);
        }
        site.site.upstream.default.clone()
    };

    let is_healthy = super::upstreams::check_upstream_tcp_public(&upstream_url).await;

    Ok(Json(AgentUpstreamCheckResponse {
        site_id,
        status: if is_healthy {
            "healthy".to_string()
        } else {
            "unhealthy".to_string()
        },
        message: if is_healthy {
            format!("Upstream {upstream_url} is healthy")
        } else {
            format!("Upstream {upstream_url} is unreachable")
        },
    }))
}

pub async fn get_agent_sites_stats(
    State(state): State<Arc<AdminState>>,
    AuthUser(user): AuthUser,
) -> Result<Json<Vec<synvoid_admin::handlers::stats::SiteStats>>, StatusCode> {
    require_agent_deploy(&state).await?;
    use synvoid_metrics::payloads::HealthStatus;

    let config_arc = state.process.config.clone();
    let config = config_arc.read().await;
    let site_metrics = state.metrics.site_metrics.read();
    let uptime = state.metrics.start_time.elapsed().as_secs().max(1);

    let site_stats: Vec<synvoid_admin::handlers::stats::SiteStats> = config
        .sites
        .iter()
        .filter(|(_, site)| site_visible_to(&user, site))
        .map(|(id, site)| {
            let site_metric = site_metrics.get(id);
            let site_rps = site_metric
                .map(|sm| sm.total_requests as f64 / uptime as f64)
                .unwrap_or(0.0);
            synvoid_admin::handlers::stats::SiteStats {
                site_id: id.clone(),
                domains: site.site.domains.clone(),
                requests_per_second: site_rps,
                active_connections: site_metric
                    .map(|m| m.current_concurrent as u32)
                    .unwrap_or(0),
                blocked_requests: site_metric.map(|m| m.blocked).unwrap_or(0),
                challenged_requests: site_metric.map(|m| m.challenged).unwrap_or(0),
                proxied_requests: site_metric.map(|m| m.proxied).unwrap_or(0),
                errors: site_metric.map(|m| m.errors).unwrap_or(0),
                avg_response_time_ms: site_metric.map(|m| m.avg_latency_ms).unwrap_or(0.0),
                p50_latency_ms: site_metric.map(|m| m.p50_latency_ms).unwrap_or(0.0),
                p95_latency_ms: site_metric.map(|m| m.p95_latency_ms).unwrap_or(0.0),
                p99_latency_ms: site_metric.map(|m| m.p99_latency_ms).unwrap_or(0.0),
                upstream_healthy: site_metric
                    .map(|m| m.upstream_healthy)
                    .unwrap_or(HealthStatus::Unknown),
                healthy_backends: site_metric.map(|m| m.healthy_backends).unwrap_or(0),
                unhealthy_backends: site_metric.map(|m| m.unhealthy_backends).unwrap_or(0),
                total_backends: site_metric.map(|m| m.total_backends).unwrap_or(0),
                bytes_received: site_metric.map(|m| m.bytes_received).unwrap_or(0),
                bytes_sent: site_metric.map(|m| m.bytes_sent).unwrap_or(0),
                proxied_bytes_sent: site_metric.map(|m| m.proxied_bytes_sent).unwrap_or(0),
                proxied_bytes_received: site_metric.map(|m| m.proxied_bytes_received).unwrap_or(0),
                mesh_bytes_sent: site_metric.map(|m| m.mesh_bytes_sent).unwrap_or(0),
                mesh_bytes_received: site_metric.map(|m| m.mesh_bytes_received).unwrap_or(0),
            }
        })
        .collect();

    Ok(Json(site_stats))
}
