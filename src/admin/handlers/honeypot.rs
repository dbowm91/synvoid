use super::super::middleware::ClientIp;
use super::super::state::AdminState;
use super::common::OptionalAuth;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use synvoid_core::admin_mutation::{
    AdminActor, AdminAuditEvent, AdminMutationAuthority, AdminMutationResult, AdminMutationStatus,
    PropagationStatus,
};
use utoipa::ToSchema;

use crate::config::honeypot_port::HoneypotPortConfig;

#[derive(Debug, Serialize, ToSchema)]
pub struct HoneypotPortConfigResponse {
    pub config: HoneypotPortConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateHoneypotPortConfigRequest {
    pub config: HoneypotPortConfig,
}

async fn persist_main_config_and_notify(state: &Arc<AdminState>) -> Result<(), StatusCode> {
    let main_config_path = {
        let cfg = state.process.config.read().await;
        cfg.config_dir.join("main.toml")
    };

    let toml_content = {
        let cfg = state.process.config.read().await;
        toml::to_string_pretty(&cfg.main).map_err(|e| {
            tracing::error!("Failed to serialize config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?
    };

    {
        let _guard = state.metrics.config_write_lock.write().await;
        super::common::write_config_file_secure(&main_config_path, toml_content)
            .await
            .map_err(|e| {
                tracing::error!("Failed to write main config: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
    }

    if let Some(ref pm) = state.process.process_manager {
        let config_dir = state.process.config.read().await.config_dir.clone();
        pm.broadcast_config_reload(config_dir).await;
    }

    Ok(())
}

#[utoipa::path(
    get,
    path = "/honeypot/config",
    responses(
        (status = 200, description = "Honeypot port configuration", body = HoneypotPortConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "honeypot"
)]
pub async fn get_honeypot_port_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<HoneypotPortConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(HoneypotPortConfigResponse {
        config: config.main.honeypot_port.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/honeypot/config",
    request_body = UpdateHoneypotPortConfigRequest,
    responses(
        (status = 200, description = "Honeypot port config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "honeypot"
)]
pub async fn update_honeypot_port_config(
    State(state): State<Arc<AdminState>>,
    Extension(client_ip): Extension<ClientIp>,
    Json(req): Json<UpdateHoneypotPortConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    if let Err(error) = synvoid_config::validate_honeypot_port(&req.config) {
        tracing::warn!(error = %error, "Rejected honeypot config update");
        return Err(StatusCode::BAD_REQUEST);
    }

    let (config_dir, data_dir) = {
        let config = state.process.config.read().await;
        (
            config.config_dir.clone(),
            crate::honeypot_port::resolve_honeypot_data_dir(
                config.main.persistence.data_dir.as_deref(),
            ),
        )
    };
    let runtime_config =
        crate::honeypot_port::runtime_config_from_persisted(&req.config, &config_dir, &data_dir);

    if let Some(controller) = state.honeypot_controller() {
        if let Err(e) = controller.update_config(runtime_config).await {
            return Ok(Json(AdminMutationResult {
                status: AdminMutationStatus::Failed,
                target: "honeypot_port".to_string(),
                local_store_mutated: false,
                propagation: PropagationStatus::NotApplicable,
                event_id: None,
                audit_id: None,
                message: format!("Failed to update honeypot config: {}", e),
            }));
        }

        // Apply the enabled transition so the persisted value and the live
        // runtime do not diverge silently.
        let transition = if req.config.enabled && !controller.is_running() {
            controller.start().await
        } else if !req.config.enabled && controller.is_running() {
            controller.stop().await
        } else {
            Ok(())
        };
        if let Err(e) = transition {
            return Ok(Json(AdminMutationResult {
                status: AdminMutationStatus::Failed,
                target: "honeypot_port".to_string(),
                local_store_mutated: false,
                propagation: PropagationStatus::NotApplicable,
                event_id: None,
                audit_id: None,
                message: format!("Failed to apply honeypot enabled state: {}", e),
            }));
        }
    }

    let mut config = state.process.config.write().await;
    config.main.honeypot_port = req.config.clone();
    drop(config);

    let audit_id = uuid::Uuid::new_v4().to_string();
    let audit_event = AdminAuditEvent {
        audit_id: audit_id.clone(),
        timestamp: synvoid_utils::safe_unix_timestamp(),
        actor: AdminActor::new(AdminMutationAuthority::AdminManual)
            .with_source_ip(client_ip.0.clone()),
        action: "honeypot.config.update".to_string(),
        target_kind: "honeypot_port".to_string(),
        target_id: "honeypot_port".to_string(),
        prior_state: None,
        requested_state: Some(serde_json::to_value(&req.config).unwrap_or(serde_json::Value::Null)),
        resulting_state: Some(serde_json::to_value(&req.config).unwrap_or(serde_json::Value::Null)),
        mutation_status: AdminMutationStatus::Applied,
        propagation_status: PropagationStatus::NotApplicable,
        event_id: None,
    };
    state.audit.log_audit_event(&audit_event);

    persist_main_config_and_notify(&state).await?;
    Ok(Json(AdminMutationResult {
        status: AdminMutationStatus::Applied,
        target: "honeypot_port".to_string(),
        local_store_mutated: true,
        propagation: PropagationStatus::NotApplicable,
        event_id: None,
        audit_id: Some(audit_id),
        message: "Honeypot port config updated".to_string(),
    }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HoneypotStatusResponse {
    pub enabled: bool,
    pub paused: bool,
    pub pause_reason: Option<String>,
    pub active_ports: Vec<u16>,
    pub total_connections: u64,
    /// What the operator asked for (`[honeypot_port].enabled`).
    pub configured_enabled: bool,
    /// Whether a runner is actually serving.
    pub realized_running: bool,
    pub storage_path: Option<String>,
    pub last_error: Option<String>,
    /// Last applied control verb in operator vocabulary
    /// (`enable`/`disable`/`pause`/`resume`).
    pub last_control_command: Option<String>,
    /// Who requested the last control command: `admin` for the HTTP surface,
    /// `mesh:<node>` for a signed peer command.
    pub last_control_source: Option<String>,
    /// Unix seconds when the last control command was applied.
    pub last_control_time: Option<u64>,
}

/// Operator-facing verb for the controller's last-command record.
///
/// Local lifecycle calls record `start`/`stop`; a mesh-applied command records
/// the wire verb (`enable`/`disable`). The status reports one vocabulary so an
/// operator does not have to know which internal path ran.
fn operator_control_command(command: &str) -> String {
    match command {
        "start" => "enable".to_string(),
        "stop" => "disable".to_string(),
        other => other.to_string(),
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[allow(dead_code)]
pub struct HoneypotControlRequest {
    pub command: String,
    pub reason: Option<String>,
    pub duration_secs: Option<u32>,
}

#[utoipa::path(
    get,
    path = "/honeypot/status",
    responses(
        (status = 200, description = "Honeypot status", body = HoneypotStatusResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "honeypot"
)]
pub async fn get_honeypot_status(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<HoneypotStatusResponse>, StatusCode> {
    let (enabled, paused, pause_reason, active_ports, total_connections) =
        if let Some(controller) = state.honeypot_controller() {
            let total_conn = controller
                .get_runner()
                .and_then(|runner| runner.storage().get_connection_count().ok())
                .unwrap_or(0) as u64;
            (
                controller.is_running(),
                controller.is_paused(),
                controller.pause_reason(),
                controller.active_ports(),
                total_conn,
            )
        } else {
            (false, false, None, vec![], 0)
        };

    let runtime = state.honeypot_runtime();
    let configured_enabled = runtime
        .as_ref()
        .map(|runtime| runtime.configured.enabled)
        .unwrap_or(false);
    let storage_path = runtime
        .as_ref()
        .map(|runtime| runtime.config.storage.database_path.clone());
    let last_error = runtime
        .as_ref()
        .and_then(|runtime| runtime.init_error.clone())
        .or_else(|| {
            state
                .honeypot_controller()
                .and_then(|controller| controller.get_runner())
                .and_then(|runner| runner.last_error())
        });

    // Attribution: the controller records `admin` for this surface and
    // `mesh:<node>` for a signed peer command. Reading the record (not the
    // command path) is what keeps the two distinguishable.
    let last_control = state
        .honeypot_controller()
        .and_then(|controller| controller.last_control_command());
    let (last_control_command, last_control_source, last_control_time) = match last_control {
        Some(record) => (
            Some(operator_control_command(&record.command)),
            Some(record.source),
            Some(record.at),
        ),
        None => (None, None, None),
    };

    Ok(Json(HoneypotStatusResponse {
        enabled,
        paused,
        pause_reason,
        active_ports,
        total_connections,
        configured_enabled,
        realized_running: enabled,
        storage_path,
        last_error,
        last_control_command,
        last_control_source,
        last_control_time,
    }))
}

#[utoipa::path(
    post,
    path = "/honeypot/control",
    request_body = HoneypotControlRequest,
    responses(
        (status = 200, description = "Honeypot control result", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Honeypot controller not found"),
        (status = 400, description = "Invalid command"),
        (status = 500, description = "Internal server error")
    ),
    tag = "honeypot"
)]
pub async fn control_honeypot(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<HoneypotControlRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let controller = state.honeypot_controller().ok_or(StatusCode::NOT_FOUND)?;

    if let Some(duration) = req.duration_secs {
        if !(1..=86_400).contains(&duration) {
            return Ok(Json(AdminMutationResult {
                status: AdminMutationStatus::InvalidRejected,
                target: "honeypot".to_string(),
                local_store_mutated: false,
                propagation: PropagationStatus::NotApplicable,
                event_id: None,
                audit_id: None,
                message: "duration_secs must be between 1 and 86400".to_string(),
            }));
        }
    }

    let outcome = match req.command.as_str() {
        "disable" => controller.stop().await,
        "enable" => controller.start().await,
        "pause" => controller.pause(
            req.reason.as_deref().unwrap_or("operator"),
            req.duration_secs,
        ),
        "resume" => controller.resume(),
        _ => {
            return Ok(Json(AdminMutationResult {
                status: AdminMutationStatus::InvalidRejected,
                target: "honeypot".to_string(),
                local_store_mutated: false,
                propagation: PropagationStatus::NotApplicable,
                event_id: None,
                audit_id: None,
                message: format!("Unknown command: {}", req.command),
            }));
        }
    };

    if let Err(error) = outcome {
        return Ok(Json(AdminMutationResult {
            status: AdminMutationStatus::Failed,
            target: "honeypot".to_string(),
            local_store_mutated: false,
            propagation: PropagationStatus::NotApplicable,
            event_id: None,
            audit_id: None,
            message: format!("Honeypot command {} failed: {}", req.command, error),
        }));
    }

    let audit_id = uuid::Uuid::new_v4().to_string();
    let audit_event = AdminAuditEvent {
        audit_id: audit_id.clone(),
        timestamp: synvoid_utils::safe_unix_timestamp(),
        actor: AdminActor::new(AdminMutationAuthority::AdminManual),
        action: "honeypot.control".to_string(),
        target_kind: "honeypot".to_string(),
        target_id: "honeypot".to_string(),
        prior_state: None,
        requested_state: Some(serde_json::json!({"command": req.command})),
        resulting_state: None,
        mutation_status: AdminMutationStatus::Applied,
        propagation_status: PropagationStatus::NotApplicable,
        event_id: None,
    };
    state.audit.log_audit_event(&audit_event);

    Ok(Json(AdminMutationResult {
        status: AdminMutationStatus::Applied,
        target: "honeypot".to_string(),
        local_store_mutated: true,
        propagation: PropagationStatus::NotApplicable,
        event_id: None,
        audit_id: Some(audit_id),
        message: format!("Command {} executed successfully", req.command),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::Extension;
    use std::path::Path;
    use synvoid_honeypot::config::StorageConfig;
    use synvoid_honeypot::{PortHoneypotController, PortHoneypotRunner, StablePortConfig};

    fn free_port() -> u16 {
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("probe bind");
        let port = probe.local_addr().expect("probe addr").port();
        drop(probe);
        port
    }

    /// `AdminState` over a temp config dir so the config PUT can persist.
    fn test_state(config_dir: &Path) -> Arc<AdminState> {
        let config = Arc::new(tokio::sync::RwLock::new(crate::config::ConfigManager::new(
            config_dir.to_path_buf(),
        )));
        Arc::new(AdminState::new(
            config,
            crate::admin::test_admin_token_hashes(),
        ))
    }

    /// Loopback-only runtime config on an exact port with a temp database.
    fn runtime_config(port: u16, database: &Path) -> synvoid_honeypot::PortHoneypotConfig {
        synvoid_honeypot::PortHoneypotConfig {
            enabled: true,
            bind_address: "127.0.0.1".parse().expect("loopback"),
            min_port: port,
            max_port: port,
            min_rotation_interval_secs: 3600,
            max_rotation_interval_secs: 3600,
            rotation_interval_secs: 3600,
            num_honeypot_ports: 1,
            stable_ports: vec![StablePortConfig {
                port,
                service: "auto".to_string(),
                responder: "default".to_string(),
            }],
            storage: StorageConfig {
                database_path: database.to_string_lossy().into_owned(),
                writer: synvoid_honeypot::config::StorageWriterConfig {
                    flush_interval_ms: 20,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn attach_runtime(
        state: &AdminState,
        configured: HoneypotPortConfig,
        runtime_config: synvoid_honeypot::PortHoneypotConfig,
        runner: Option<Arc<PortHoneypotRunner>>,
        controller: Arc<PortHoneypotController>,
        init_error: Option<String>,
    ) {
        state.set_honeypot_runtime(Arc::new(crate::honeypot_port::HoneypotRuntime::new(
            configured,
            runtime_config,
            runner,
            controller,
            None,
            init_error,
        )));
    }

    fn control(
        command: &str,
        reason: Option<&str>,
        duration_secs: Option<u32>,
    ) -> HoneypotControlRequest {
        HoneypotControlRequest {
            command: command.to_string(),
            reason: reason.map(str::to_string),
            duration_secs,
        }
    }

    fn update(config: HoneypotPortConfig) -> UpdateHoneypotPortConfigRequest {
        UpdateHoneypotPortConfigRequest { config }
    }

    /// The status separates "the operator asked for it" from "a runner is
    /// serving": a configured-but-not-started honeypot must not report
    /// `enabled`/`realized_running`, and a disabled/absent one reports neither.
    #[tokio::test]
    async fn status_separates_configured_enabled_from_realized_running() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let state = test_state(dir.path());
        let port = free_port();
        let database = dir.path().join("honeypot.db");
        let controller = Arc::new(PortHoneypotController::new(runtime_config(port, &database)));
        attach_runtime(
            &state,
            HoneypotPortConfig {
                enabled: true,
                ports: vec![port],
                ..Default::default()
            },
            runtime_config(port, &database),
            None,
            controller.clone(),
            None,
        );

        let Json(asked) = get_honeypot_status(State(state.clone()), None)
            .await
            .expect("status");
        assert!(
            asked.configured_enabled,
            "the operator asked for the honeypot"
        );
        assert!(
            !asked.realized_running,
            "no runner was started, so nothing is realized"
        );
        assert!(!asked.enabled);
        assert!(asked.active_ports.is_empty());
        assert!(!asked.paused);
        // `storage_path` is the database source the runtime would use.
        assert_eq!(
            asked.storage_path.as_deref(),
            Some(database.to_string_lossy().as_ref())
        );
        assert!(asked.last_error.is_none());

        // Disabled: neither flag.
        let disabled_dir = tempfile::tempdir().expect("temp config dir");
        let disabled_state = test_state(disabled_dir.path());
        let disabled_db = disabled_dir.path().join("honeypot.db");
        let disabled_port = free_port();
        attach_runtime(
            &disabled_state,
            HoneypotPortConfig {
                enabled: false,
                ..Default::default()
            },
            runtime_config(disabled_port, &disabled_db),
            None,
            Arc::new(PortHoneypotController::new(runtime_config(
                disabled_port,
                &disabled_db,
            ))),
            None,
        );
        let Json(disabled) = get_honeypot_status(State(disabled_state), None)
            .await
            .expect("status");
        assert!(!disabled.configured_enabled);
        assert!(!disabled.realized_running);
        assert!(!disabled.enabled);

        // No runtime at all (composition never ran): still a truthful answer.
        let bare_dir = tempfile::tempdir().expect("temp config dir");
        let bare = test_state(bare_dir.path());
        let Json(absent) = get_honeypot_status(State(bare), None)
            .await
            .expect("status");
        assert!(!absent.configured_enabled);
        assert!(!absent.realized_running);
        assert!(absent.active_ports.is_empty());
        assert!(absent.storage_path.is_none());
        assert!(absent.last_error.is_none());
    }

    /// A running controller reports its realized ports; a failed initialization
    /// reports the error instead of pretending to be disabled.
    #[tokio::test]
    async fn status_reports_active_ports_and_last_error() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let state = test_state(dir.path());
        let port = free_port();
        let database = dir.path().join("honeypot.db");
        let controller = Arc::new(PortHoneypotController::new(runtime_config(port, &database)));
        attach_runtime(
            &state,
            HoneypotPortConfig {
                enabled: true,
                ports: vec![port],
                ..Default::default()
            },
            runtime_config(port, &database),
            None,
            controller.clone(),
            None,
        );

        controller.start().await.expect("start");
        let Json(running) = get_honeypot_status(State(state.clone()), None)
            .await
            .expect("status");
        assert!(running.configured_enabled);
        assert!(running.realized_running);
        assert!(running.enabled);
        assert_eq!(running.active_ports, vec![port]);
        assert_eq!(running.total_connections, 0);
        controller.stop().await.expect("stop");

        // Failed initialization: the operator asked, the process could not
        // realize, and the reason is reported.
        let failed_dir = tempfile::tempdir().expect("temp config dir");
        let failed_state = test_state(failed_dir.path());
        let failed_port = free_port();
        let failed_controller = Arc::new(
            PortHoneypotController::new(runtime_config(
                failed_port,
                &failed_dir.path().join("honeypot.db"),
            ))
            .with_init_error("honeypot has no supported TCP transport enabled".to_string()),
        );
        attach_runtime(
            &failed_state,
            HoneypotPortConfig {
                enabled: true,
                ports: vec![failed_port],
                ..Default::default()
            },
            runtime_config(failed_port, &failed_dir.path().join("honeypot.db")),
            None,
            failed_controller,
            Some("honeypot has no supported TCP transport enabled".to_string()),
        );
        let Json(failed) = get_honeypot_status(State(failed_state), None)
            .await
            .expect("status");
        assert!(failed.configured_enabled);
        assert!(!failed.realized_running);
        assert_eq!(
            failed.last_error.as_deref(),
            Some("honeypot has no supported TCP transport enabled")
        );
        assert!(failed.active_ports.is_empty());
    }

    /// `control` applies every supported command and rejects unknown commands
    /// and out-of-range durations without changing state.
    #[tokio::test]
    async fn control_applies_each_command_and_rejects_invalid_input() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let state = test_state(dir.path());
        let port = free_port();
        let database = dir.path().join("honeypot.db");
        let controller = Arc::new(PortHoneypotController::new(runtime_config(port, &database)));
        attach_runtime(
            &state,
            HoneypotPortConfig {
                enabled: true,
                ports: vec![port],
                ..Default::default()
            },
            runtime_config(port, &database),
            None,
            controller.clone(),
            None,
        );

        let Json(enabled) = control_honeypot(
            State(state.clone()),
            None,
            Json(control("enable", None, None)),
        )
        .await
        .expect("enable response");
        assert_eq!(enabled.status, AdminMutationStatus::Applied);
        assert!(enabled.local_store_mutated);
        assert!(enabled.audit_id.is_some());
        assert!(controller.is_running(), "enable must start the runner");
        assert_eq!(controller.active_ports(), vec![port]);

        let Json(paused) = control_honeypot(
            State(state.clone()),
            None,
            Json(control("pause", Some("operator"), Some(60))),
        )
        .await
        .expect("pause response");
        assert_eq!(paused.status, AdminMutationStatus::Applied);
        assert!(controller.is_paused());
        assert_eq!(controller.pause_reason().as_deref(), Some("operator"));

        let Json(resumed) = control_honeypot(
            State(state.clone()),
            None,
            Json(control("resume", None, None)),
        )
        .await
        .expect("resume response");
        assert_eq!(resumed.status, AdminMutationStatus::Applied);
        assert!(!controller.is_paused());
        assert!(controller.is_running());

        // Unknown command: rejected, and the running honeypot is untouched.
        let Json(unknown) = control_honeypot(
            State(state.clone()),
            None,
            Json(control("explode", None, None)),
        )
        .await
        .expect("unknown response");
        assert_eq!(unknown.status, AdminMutationStatus::InvalidRejected);
        assert!(!unknown.local_store_mutated);
        assert!(
            unknown.message.contains("explode"),
            "the rejection must name the command: {}",
            unknown.message
        );
        assert!(controller.is_running());
        assert!(!controller.is_paused());

        // Out-of-range duration: rejected before the pause is applied.
        for duration in [0u32, 86_401] {
            let Json(rejected) = control_honeypot(
                State(state.clone()),
                None,
                Json(control("pause", Some("operator"), Some(duration))),
            )
            .await
            .expect("duration response");
            assert_eq!(
                rejected.status,
                AdminMutationStatus::InvalidRejected,
                "duration {duration} must be rejected"
            );
            assert!(
                rejected.message.contains("duration_secs"),
                "the rejection must name the field: {}",
                rejected.message
            );
            assert!(
                !controller.is_paused(),
                "duration {duration} must not change state"
            );
        }

        let Json(disabled) = control_honeypot(
            State(state.clone()),
            None,
            Json(control("disable", None, None)),
        )
        .await
        .expect("disable response");
        assert_eq!(disabled.status, AdminMutationStatus::Applied);
        assert!(!controller.is_running());
        assert!(controller.active_ports().is_empty());
    }

    /// The status attributes the last control command: an admin command is
    /// `admin`, never a mesh peer, and the verb uses the operator vocabulary.
    #[tokio::test]
    async fn status_attributes_admin_control_commands() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let state = test_state(dir.path());
        let port = free_port();
        let database = dir.path().join("honeypot.db");
        let controller = Arc::new(PortHoneypotController::new(runtime_config(port, &database)));
        attach_runtime(
            &state,
            HoneypotPortConfig {
                enabled: true,
                ports: vec![port],
                ..Default::default()
            },
            runtime_config(port, &database),
            None,
            controller.clone(),
            None,
        );

        let Json(result) = control_honeypot(
            State(state.clone()),
            None,
            Json(control("enable", None, None)),
        )
        .await
        .expect("enable response");
        assert_eq!(result.status, AdminMutationStatus::Applied);

        let Json(status) = get_honeypot_status(State(state.clone()), None)
            .await
            .expect("status");
        assert_eq!(status.last_control_source.as_deref(), Some("admin"));
        assert_eq!(
            status.last_control_command.as_deref(),
            Some("enable"),
            "the local lifecycle verb is reported in the operator vocabulary"
        );
        assert!(status.last_control_time.is_some());

        controller.stop().await.expect("stop");
        let Json(stopped) = get_honeypot_status(State(state.clone()), None)
            .await
            .expect("status");
        assert_eq!(stopped.last_control_source.as_deref(), Some("admin"));
        assert_eq!(stopped.last_control_command.as_deref(), Some("disable"));
    }

    /// A command applied through the mesh sink must be attributed to its peer,
    /// and a mesh pause must report the mesh-provided reason (not the admin
    /// default) while it is active.
    #[cfg(feature = "mesh")]
    #[tokio::test]
    async fn status_attributes_mesh_control_commands_and_pause_reason() {
        use synvoid_mesh::{
            HoneypotControlCommand, HoneypotControlCommandWire, HoneypotControlSink,
        };

        let dir = tempfile::tempdir().expect("temp config dir");
        let state = test_state(dir.path());
        let port = free_port();
        let database = dir.path().join("honeypot.db");
        let mut mesh_enabled = runtime_config(port, &database);
        mesh_enabled.mesh_control_enabled = true;
        let controller = Arc::new(PortHoneypotController::new(mesh_enabled.clone()));
        attach_runtime(
            &state,
            HoneypotPortConfig {
                enabled: true,
                ports: vec![port],
                mesh_control_enabled: true,
                ..Default::default()
            },
            mesh_enabled,
            None,
            controller.clone(),
            None,
        );

        let slot = crate::honeypot_port::HoneypotControlSlot::new();
        slot.set(controller.clone());
        let sink = crate::honeypot_port::MeshHoneypotControlSink::new(slot);
        let wire = |command, reason: Option<&str>| HoneypotControlCommandWire {
            request_id: uuid::Uuid::new_v4().to_string(),
            command,
            reason: reason.map(str::to_string),
            duration_secs: None,
            source_node_id: "node-b".to_string(),
            timestamp: synvoid_utils::safe_unix_timestamp(),
        };

        sink.apply(wire(HoneypotControlCommand::Disable, None))
            .await
            .expect("mesh disable");
        let Json(disabled) = get_honeypot_status(State(state.clone()), None)
            .await
            .expect("status");
        assert_eq!(
            disabled.last_control_source.as_deref(),
            Some("mesh:node-b"),
            "a peer command must not be reported as an admin action"
        );
        assert_eq!(disabled.last_control_command.as_deref(), Some("disable"));
        assert!(!disabled.paused);

        controller.start().await.expect("start");
        sink.apply(wire(
            HoneypotControlCommand::Pause,
            Some("peer maintenance window"),
        ))
        .await
        .expect("mesh pause");
        let Json(paused) = get_honeypot_status(State(state.clone()), None)
            .await
            .expect("status");
        assert_eq!(paused.last_control_source.as_deref(), Some("mesh:node-b"));
        assert_eq!(paused.last_control_command.as_deref(), Some("pause"));
        assert!(paused.paused);
        assert_eq!(
            paused.pause_reason.as_deref(),
            Some("peer maintenance window"),
            "the mesh-provided reason is reported, not an admin-only default"
        );

        controller.stop().await.expect("stop");
    }

    /// An invalid config is rejected with 400 before anything is persisted or
    /// applied.
    #[tokio::test]
    async fn config_update_rejects_invalid_input_without_mutation() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let state = test_state(dir.path());
        let before = state.process.config.read().await.main.honeypot_port.clone();

        // Port 0 is rejected by validation.
        let zero_port = update(HoneypotPortConfig {
            enabled: true,
            ports: vec![0],
            ..Default::default()
        });
        let status = update_honeypot_port_config(
            State(state.clone()),
            Extension(ClientIp("127.0.0.1".to_string())),
            Json(zero_port),
        )
        .await
        .expect_err("port 0 must be rejected");
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Duplicate ports are rejected too.
        let port = free_port();
        let duplicate = update(HoneypotPortConfig {
            enabled: true,
            ports: vec![port, port],
            ..Default::default()
        });
        let status = update_honeypot_port_config(
            State(state.clone()),
            Extension(ClientIp("127.0.0.1".to_string())),
            Json(duplicate),
        )
        .await
        .expect_err("duplicate ports must be rejected");
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let after = state.process.config.read().await.main.honeypot_port.clone();
        assert_eq!(after.enabled, before.enabled);
        assert_eq!(after.ports, before.ports);
        assert_eq!(after.site_scope, before.site_scope);
        assert!(
            !dir.path().join("main.toml").exists(),
            "a rejected config must not be persisted"
        );
    }

    /// A valid config is applied to the live controller and persisted.
    #[tokio::test]
    async fn config_update_applies_valid_input_and_persists() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let state = test_state(dir.path());
        let old_port = free_port();
        let database = dir.path().join("honeypot.db");
        let controller = Arc::new(PortHoneypotController::new(runtime_config(
            old_port, &database,
        )));
        attach_runtime(
            &state,
            HoneypotPortConfig::default(),
            runtime_config(old_port, &database),
            None,
            controller.clone(),
            None,
        );

        let new_ports = [free_port(), free_port()];
        let requested = HoneypotPortConfig {
            enabled: false,
            ports: new_ports.to_vec(),
            protocols: vec!["tcp".to_string()],
            site_scope: "edge".to_string(),
            storage_path: Some("hp-edge.db".to_string()),
            bind_address: Some("127.0.0.1".to_string()),
            rotation_interval_secs: Some(600),
            mesh_control_enabled: true,
        };
        let Json(result) = update_honeypot_port_config(
            State(state.clone()),
            Extension(ClientIp("127.0.0.1".to_string())),
            Json(update(requested.clone())),
        )
        .await
        .expect("valid config applies");
        assert_eq!(result.status, AdminMutationStatus::Applied);
        assert!(result.local_store_mutated);
        assert!(result.audit_id.is_some());

        let persisted = state.process.config.read().await.main.honeypot_port.clone();
        assert_eq!(persisted.ports, requested.ports);
        assert_eq!(persisted.site_scope, "edge");
        assert_eq!(persisted.rotation_interval_secs, Some(600));
        assert!(persisted.mesh_control_enabled);

        let main_toml = std::fs::read_to_string(dir.path().join("main.toml"))
            .expect("the applied config is persisted");
        assert!(
            main_toml.contains("edge"),
            "site_scope persisted: {main_toml}"
        );
        for port in new_ports {
            assert!(
                main_toml.contains(&port.to_string()),
                "port {port} persisted: {main_toml}"
            );
        }

        // The live controller sees the same config (relative storage path
        // resolves against the config dir).
        let runtime = controller.get_config();
        assert_eq!(runtime.site_scope, "edge");
        assert!(runtime.mesh_control_enabled);
        assert_eq!(
            runtime
                .stable_ports
                .iter()
                .map(|port| port.port)
                .collect::<Vec<_>>(),
            new_ports
        );
        assert_eq!(runtime.bind_address, std::net::IpAddr::from([127, 0, 0, 1]));
        assert_eq!(
            runtime.storage.database_path,
            dir.path().join("hp-edge.db").to_string_lossy().into_owned()
        );
        assert!(
            !controller.is_running(),
            "enabled = false must not start it"
        );
    }

    /// A config that validates but cannot construct a runner reports `Failed`
    /// and leaves the old runner serving.
    #[tokio::test]
    async fn config_update_construction_failure_keeps_the_old_runner() {
        let dir = tempfile::tempdir().expect("temp config dir");
        let state = test_state(dir.path());
        let port = free_port();
        let database = dir.path().join("honeypot.db");
        let controller = Arc::new(PortHoneypotController::new(runtime_config(port, &database)));
        let before = state.process.config.read().await.main.honeypot_port.clone();
        attach_runtime(
            &state,
            HoneypotPortConfig {
                enabled: true,
                ports: vec![port],
                ..Default::default()
            },
            runtime_config(port, &database),
            None,
            controller.clone(),
            None,
        );
        controller.start().await.expect("start");
        assert!(controller.is_running());
        assert_eq!(controller.active_ports(), vec![port]);

        // Passes config validation (a storage path without a trailing slash)
        // but SQLite cannot open a directory as a database.
        let not_a_database = dir.path().join("not-a-database");
        std::fs::create_dir(&not_a_database).expect("mkdir");
        let failing = HoneypotPortConfig {
            enabled: true,
            ports: vec![port],
            storage_path: Some(not_a_database.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let Json(result) = update_honeypot_port_config(
            State(state.clone()),
            Extension(ClientIp("127.0.0.1".to_string())),
            Json(update(failing)),
        )
        .await
        .expect("the handler reports a mutation result");
        assert_eq!(result.status, AdminMutationStatus::Failed);
        assert!(
            !result.local_store_mutated,
            "a failed construction must not mutate the local store"
        );
        assert!(
            result.message.contains("Failed to update honeypot config"),
            "the failure must name the target: {}",
            result.message
        );

        // The old runner is still alive on its old port and old database.
        assert!(
            controller.is_running(),
            "the old runner must stay alive when the replacement cannot be built"
        );
        assert_eq!(controller.active_ports(), vec![port]);
        assert_eq!(
            controller.get_config().storage.database_path,
            database.to_string_lossy()
        );
        let persisted = state.process.config.read().await.main.honeypot_port.clone();
        assert!(
            !persisted.enabled,
            "a failed construction must not persist the requested config"
        );
        assert_eq!(persisted.ports, before.ports);
        controller.stop().await.expect("stop");
    }
}
