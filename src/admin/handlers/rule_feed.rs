use super::super::state::AdminState;
use super::common::OptionalAuth;
use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use synvoid_core::admin_mutation::{
    AdminActor, AdminAuditEvent, AdminMutationAuthority, AdminMutationResult, AdminMutationStatus,
    PropagationStatus,
};
use utoipa::ToSchema;

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RuleFeedStatusResponse {
    pub enabled: bool,
    pub current_version: Option<String>,
    pub pending_version: Option<String>,
    pub last_update: u64,
    pub last_check: u64,
    pub last_error: Option<String>,
    pub has_pending_update: bool,
    pub auto_apply: bool,
    pub url: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RuleFeedCheckResponse {
    pub updated: bool,
    pub current_version: Option<String>,
    pub new_version: Option<String>,
    pub pending: bool,
    pub changelog: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RuleFeedApplyResponse {
    pub success: bool,
    pub version: String,
    pub message: String,
}

#[utoipa::path(
    get,
    path = "/rules/status",
    responses(
        (status = 200, description = "Rule feed status", body = RuleFeedStatusResponse),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Rule feed manager not found"),
        (status = 500, description = "Internal server error")
    ),
    tag = "rule_feed"
)]
pub async fn get_status(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<RuleFeedStatusResponse>, StatusCode> {
    let rule_feed_manager = state
        .waf_tracking
        .rule_feed_manager
        .as_ref()
        .ok_or(StatusCode::NOT_FOUND)?;

    let status = RuleFeedStatusResponse {
        enabled: rule_feed_manager.inner.config.enabled,
        current_version: rule_feed_manager.get_current_version(),
        pending_version: rule_feed_manager.get_pending_version(),
        last_update: rule_feed_manager.get_last_update(),
        last_check: rule_feed_manager.get_last_check(),
        last_error: rule_feed_manager.get_last_error(),
        has_pending_update: rule_feed_manager.has_pending_update(),
        auto_apply: rule_feed_manager.inner.config.auto_apply,
        url: rule_feed_manager.inner.config.url.clone(),
    };

    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/rules/check",
    responses(
        (status = 200, description = "Rule feed check result", body = RuleFeedCheckResponse),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Rule feed manager not found"),
        (status = 500, description = "Internal server error")
    ),
    tag = "rule_feed"
)]
pub async fn check_for_updates(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<RuleFeedCheckResponse>, StatusCode> {
    let rule_feed_manager = state
        .waf_tracking
        .rule_feed_manager
        .as_ref()
        .ok_or(StatusCode::NOT_FOUND)?;

    let result = rule_feed_manager.check_for_updates().await;

    match result {
        Ok(crate::waf::rule_feed::CheckOutcome::Fetched { version, applied }) => {
            let changelog = rule_feed_manager
                .get_changelog()
                .into_iter()
                .map(|c| serde_json::to_value(c).unwrap_or(serde_json::Value::Null))
                .collect();
            Ok(Json(RuleFeedCheckResponse {
                updated: true,
                current_version: rule_feed_manager.get_current_version(),
                new_version: Some(version),
                pending: !applied,
                changelog,
            }))
        }
        Ok(crate::waf::rule_feed::CheckOutcome::NoChange { current }) => {
            Ok(Json(RuleFeedCheckResponse {
                updated: false,
                current_version: current,
                new_version: None,
                pending: false,
                changelog: Vec::new(),
            }))
        }
        Err(e) => {
            tracing::error!("Failed to check for rule updates: {}", e);
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[utoipa::path(
    post,
    path = "/rules/apply",
    responses(
        (status = 200, description = "Apply pending rules"),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Rule feed manager not found"),
        (status = 500, description = "Internal server error")
    ),
    tag = "rule_feed"
)]
pub async fn apply_pending(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let rule_feed_manager = state
        .waf_tracking
        .rule_feed_manager
        .as_ref()
        .ok_or(StatusCode::NOT_FOUND)?;

    if !rule_feed_manager.has_pending_update() {
        return Ok(Json(AdminMutationResult {
            status: AdminMutationStatus::NoOpAlreadyAbsent,
            target: "rule_feed".to_string(),
            local_store_mutated: false,
            propagation: PropagationStatus::NotApplicable,
            event_id: None,
            audit_id: None,
            message: "No pending update to apply".to_string(),
        }));
    }

    match rule_feed_manager.apply_pending(None).await {
        Ok(generation) => {
            let version = generation.version;
            Ok(Json(AdminMutationResult {
                status: AdminMutationStatus::Applied,
                target: version.clone(),
                local_store_mutated: true,
                propagation: PropagationStatus::NotApplicable,
                event_id: None,
                audit_id: None,
                message: format!("Successfully applied rules version {}", version),
            }))
        }
        Err(e) => {
            tracing::error!("Failed to apply pending rules: {}", e);
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[utoipa::path(
    post,
    path = "/rules/discard",
    responses(
        (status = 200, description = "Discard pending rules", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Rule feed manager not found"),
        (status = 500, description = "Internal server error")
    ),
    tag = "rule_feed"
)]
pub async fn discard_pending(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let rule_feed_manager = state
        .waf_tracking
        .rule_feed_manager
        .as_ref()
        .ok_or(StatusCode::NOT_FOUND)?;

    let discarded_version = rule_feed_manager.discard_pending().await;

    let audit_id = uuid::Uuid::new_v4().to_string();
    let audit_event = AdminAuditEvent {
        audit_id: audit_id.clone(),
        timestamp: synvoid_utils::safe_unix_timestamp(),
        actor: AdminActor::new(AdminMutationAuthority::AdminManual),
        action: "rule_feed.discard".to_string(),
        target_kind: "rule_feed".to_string(),
        target_id: "rule_feed".to_string(),
        prior_state: None,
        requested_state: None,
        resulting_state: None,
        mutation_status: AdminMutationStatus::Applied,
        propagation_status: PropagationStatus::NotApplicable,
        event_id: None,
    };
    state.audit.log_audit_event(&audit_event);

    Ok(Json(AdminMutationResult {
        status: AdminMutationStatus::Applied,
        target: discarded_version
            .clone()
            .unwrap_or_else(|| "rule_feed".to_string()),
        local_store_mutated: discarded_version.is_some(),
        propagation: PropagationStatus::NotApplicable,
        event_id: None,
        audit_id: Some(audit_id),
        message: match discarded_version {
            Some(version) => format!("Pending rules version {version} discarded"),
            None => "No pending rules to discard".to_string(),
        },
    }))
}
