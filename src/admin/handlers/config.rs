use super::super::audit::ConfigVersion;
use super::super::state::AdminState;
use crate::log_controller;
use axum::{extract::State, http::StatusCode, Json};
use regex::Regex;
use schemars::schema_for;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Instant;
use synvoid_core::admin_mutation::{
    AdminActor, AdminAuditEvent, AdminMutationAuthority, AdminMutationResult, AdminMutationStatus,
    PropagationStatus,
};
use utoipa::ToSchema;

use super::common::{OptionalAuth, StatusResponse};

fn config_mutation(message: impl Into<String>) -> AdminMutationResult<String> {
    AdminMutationResult::applied("config".to_string(), message)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MainConfigResponse {
    pub config: serde_json::Value,
}

fn redact_admin_token(config: &mut serde_json::Value) {
    if let serde_json::Value::Object(ref mut map) = config {
        if let Some(serde_json::Value::Object(ref mut admin)) = map.get_mut("admin") {
            admin.remove("token");
            if let Some(serde_json::Value::Object(ref mut tokens)) = admin.get_mut("api_tokens") {
                for (_name, entry) in tokens.iter_mut() {
                    if let serde_json::Value::Object(ref mut fields) = entry {
                        fields.remove("token");
                    }
                }
            }
        }
    }
}

#[utoipa::path(
    get,
    path = "/config/main",
    responses(
        (status = 200, description = "Main configuration", body = MainConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_main_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<MainConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;

    let mut config_value =
        serde_json::to_value(&config.main).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    redact_admin_token(&mut config_value);

    // `/config/main` embeds the DNS section, so it must apply the same secret
    // redaction as `/config/dns`: a TSIG `secret_base64` or an HSM PIN must
    // not become readable by asking the parent endpoint.
    #[cfg(feature = "dns")]
    {
        let redacted =
            redacted_dns_config(&config.main.dns).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if let Some(dns) = config_value.get_mut("dns") {
            *dns = redacted;
        }
    }

    Ok(Json(MainConfigResponse {
        config: config_value,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateMainConfigRequest {
    pub config: serde_json::Value,
}

#[utoipa::path(
    put,
    path = "/config/main",
    request_body = UpdateMainConfigRequest,
    responses(
        (status = 200, description = "Configuration updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_main_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    axum::extract::Extension(client_ip): axum::extract::Extension<
        super::super::middleware::ClientIp,
    >,
    Json(req): Json<UpdateMainConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    // Save snapshot before making changes
    save_config_snapshot(&state, Some("Before update_main_config".to_string())).await?;

    let main_config: crate::config::main::MainConfig = serde_json::from_value(req.config.clone())
        .map_err(|e| {
        tracing::error!("Failed to parse config: {}", e);
        StatusCode::BAD_REQUEST
    })?;

    main_config.validate().map_err(|e| {
        tracing::error!("Config validation failed: {}", e);
        StatusCode::BAD_REQUEST
    })?;

    let toml_content = toml::to_string_pretty(&main_config).map_err(|e| {
        tracing::error!("Failed to serialize config: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let config_dir = {
        let cfg = state.process.config.read().await;
        cfg.config_dir.clone()
    };

    let main_config_path = config_dir.join("main.toml");

    {
        let _guard = state.metrics.config_write_lock.write().await;
        super::common::write_config_file_secure(&main_config_path, toml_content)
            .await
            .map_err(|e| {
                tracing::error!("Failed to write main config: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
    }

    {
        let mut cfg = state.process.config.write().await;
        if cfg.load_main(&main_config_path).is_ok() {
            cfg.discover_sites();
        }
    }

    let audit_id = uuid::Uuid::new_v4().to_string();
    let audit_event = AdminAuditEvent {
        audit_id: audit_id.clone(),
        timestamp: synvoid_utils::safe_unix_timestamp(),
        actor: AdminActor::new(AdminMutationAuthority::AdminManual)
            .with_source_ip(client_ip.0.clone()),
        action: "update_main_config".to_string(),
        target_kind: "config".to_string(),
        target_id: "config/main".to_string(),
        prior_state: None,
        requested_state: Some(req.config.clone()),
        resulting_state: None,
        mutation_status: AdminMutationStatus::Applied,
        propagation_status: PropagationStatus::NotApplicable,
        event_id: None,
    };
    state.audit.log_audit_event(&audit_event);

    Ok(Json(AdminMutationResult {
        status: AdminMutationStatus::Applied,
        target: "config".to_string(),
        local_store_mutated: true,
        propagation: PropagationStatus::NotApplicable,
        event_id: None,
        audit_id: Some(audit_id),
        message: "This worker's main.toml file and in-memory config manager were updated. Run `synvoid --rehash` to reload workers.".to_string(),
    }))
}

#[utoipa::path(
    get,
    path = "/config/schema",
    responses(
        (status = 200, description = "JSON Schema of configuration"),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_config_schema(_auth: OptionalAuth) -> Result<Json<serde_json::Value>, StatusCode> {
    let schema = schema_for!(crate::config::main::MainConfig);
    Ok(Json(
        serde_json::to_value(schema).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    ))
}

#[utoipa::path(
    post,
    path = "/config/reload",
    responses(
        (status = 200, description = "Configuration reloaded", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn reload_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let Some(waf) = state.waf_handle() else {
        // No worker-local WAF on this admin instance: it cannot rebuild
        // policy, so it must not report that it did.
        return Ok(Json(AdminMutationResult::noop(
            "config".to_string(),
            "Configuration reload requested, but this admin instance has no \
             worker-local WAF; no WAF policy was rebuilt. Listener definitions \
             remain startup state.",
        )));
    };

    let worker_count = state.process.worker_count;
    let policy_reload = state.policy_reload_shared.as_ref();
    let outcome =
        crate::server::reload_waf_policy(&waf, &state.process.config, worker_count, policy_reload)
            .await;

    if let Some(reason) = outcome.hot_reload_unsupported.as_deref() {
        // Refusal, not acceptance: nothing was applied.
        return Ok(Json(AdminMutationResult::noop(
            "config".to_string(),
            reason.to_string(),
        )));
    }

    if !outcome.waf_rebuilt {
        // `main.toml` was unreadable or invalid. The previous core is still
        // serving and the generation did not move, so the response must not
        // claim one was applied.
        let failure = outcome
            .failed
            .first()
            .map(|(path, message)| format!("{path}: {message}"))
            .unwrap_or_else(|| "configuration could not be read".to_string());
        return Ok(Json(AdminMutationResult::failed(
            "config".to_string(),
            format!(
                "Configuration reload failed; the previous WAF policy is still serving. {failure}"
            ),
        )));
    }

    Ok(Json(config_mutation(reload_success_message(
        &outcome,
        worker_count,
    ))))
}

/// Operator-facing message for a successful worker-local reload.
///
/// Names the generation actually stored, every restart-required key, failed
/// site files, MIME and detector outcomes, and — in a multi-worker deployment —
/// the fact that this reload did not reach the other workers. Extracted so the
/// wording is unit-testable without an `AdminState`.
fn reload_success_message(outcome: &crate::waf::ReloadOutcome, worker_count: usize) -> String {
    let mut details = Vec::new();
    if !outcome.restart_required.is_empty() {
        details.push(format!(
            "Restart required: {}.",
            outcome.restart_required.join("; ")
        ));
    }
    if !outcome.failed.is_empty() {
        let names: Vec<String> = outcome
            .failed
            .iter()
            .map(|(site, error)| format!("{site}: {error}"))
            .collect();
        details.push(format!("Failed sites: {}.", names.join("; ")));
    }
    if let Some(error) = outcome.mimes_error.as_deref() {
        details.push(format!("MIME reload failed: {error}."));
    } else if outcome.mimes_reloaded {
        details.push("MIME table reloaded.".to_string());
    }
    if let Some(error) = outcome.detector_error.as_deref() {
        details.push(format!("Attack detector rebuild failed: {error}."));
    }
    if worker_count > 1 {
        details.push(
            "This reload is worker-local; other workers keep their current policy. \
             Run `synvoid --rehash` to reload every worker."
                .to_string(),
        );
    }

    let suffix = if details.is_empty() {
        String::new()
    } else {
        format!(" {}", details.join(" "))
    };
    format!(
        "Configuration reloaded; WAF policy generation {} applied to this worker.{suffix}",
        outcome.policy_generation
    )
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetLogLevelRequest {
    pub level: String,
}

#[utoipa::path(
    put,
    path = "/config/log-level",
    request_body = SetLogLevelRequest,
    responses(
        (status = 200, description = "Log level set", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid log level"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn set_log_level(
    State(_state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<SetLogLevelRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    match log_controller::set_log_level(&req.level) {
        Ok(level) => Ok(Json(config_mutation(format!("Log level set to {}", level)))),
        Err(e) => {
            tracing::warn!("Invalid log level request: {}", e);
            Err(StatusCode::BAD_REQUEST)
        }
    }
}

#[utoipa::path(
    get,
    path = "/config/log-level",
    responses(
        (status = 200, description = "Current log level", body = StatusResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_log_level(
    State(_state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<StatusResponse>, StatusCode> {
    let level = log_controller::get_log_level();
    Ok(Json(StatusResponse {
        status: "success".to_string(),
        message: format!("Current log level: {}", level),
    }))
}

#[utoipa::path(
    get,
    path = "/config/export",
    responses(
        (status = 200, description = "Exported configuration as TOML"),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn export_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<String, StatusCode> {
    let config = state.process.config.read().await;
    let mut main = config.main.clone();
    main.admin.token.clear();
    let toml_content = toml::to_string_pretty(&main).map_err(|e| {
        tracing::error!("Failed to serialize config: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(toml_content)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ImportConfigRequest {
    pub config: String,
}

fn percent_decode(s: &str) -> String {
    let mut result = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_digit(bytes[i + 1]);
            let lo = hex_digit(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                result.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        result.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(result).unwrap_or_default()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_config_paths(content: &str) -> Result<(), String> {
    let parsed: toml::Value = toml::from_str(content)
        .map_err(|e| format!("Failed to parse TOML for path validation: {}", e))?;

    let sensitive_paths = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/ssh",
        "/root/.ssh",
        "/proc/",
        "/sys/",
        "/dev/",
    ];

    fn check_value(
        value: &toml::Value,
        key: &str,
        sensitive: &[&str],
        violations: &mut Vec<String>,
    ) {
        match value {
            toml::Value::String(s) => {
                let is_path_key = key.ends_with("_path")
                    || key.ends_with("_dir")
                    || key.ends_with("_file")
                    || s.contains('/')
                    || s.contains('\\');

                if is_path_key {
                    let decoded = percent_decode(s);

                    if decoded.contains('\0') {
                        violations.push(format!("Null byte detected in '{}': '{}'", key, s));
                    }

                    let check_str = decoded.to_lowercase();
                    let raw_lower = s.to_lowercase();

                    if check_str.contains("..") || raw_lower.contains("..") {
                        violations.push(format!("Path traversal detected in '{}': '{}'", key, s));
                    }
                    if check_str.contains("\\..\\")
                        || check_str.contains("/../")
                        || check_str.contains("..\\")
                    {
                        if !check_str.contains("..") {
                            violations
                                .push(format!("Path traversal detected in '{}': '{}'", key, s));
                        }
                    }

                    for sensitive_path in sensitive {
                        let sp = sensitive_path.to_lowercase();
                        if check_str.starts_with(&sp) || raw_lower.starts_with(&sp) {
                            violations
                                .push(format!("Sensitive path reference in '{}': '{}'", key, s));
                            break;
                        }
                    }
                }
            }
            toml::Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    check_value(item, &format!("{}[{}]", key, i), sensitive, violations);
                }
            }
            toml::Value::Table(table) => {
                for (k, v) in table {
                    check_value(v, &format!("{}.{}", key, k), sensitive, violations);
                }
            }
            _ => {}
        }
    }

    let mut violations = Vec::new();
    if let toml::Value::Table(table) = &parsed {
        for (k, v) in table {
            check_value(v, k, &sensitive_paths, &mut violations);
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations.join("; "))
    }
}

#[utoipa::path(
    post,
    path = "/config/import",
    request_body = ImportConfigRequest,
    responses(
        (status = 200, description = "Configuration imported", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn import_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<ImportConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    save_config_snapshot(&state, Some("Before import_config".to_string())).await?;

    validate_config_paths(&req.config).map_err(|e| {
        tracing::error!("Config path validation failed: {}", e);
        StatusCode::BAD_REQUEST
    })?;

    let parsed: crate::config::main::MainConfig = toml::from_str(&req.config).map_err(|e| {
        tracing::error!("Failed to parse config TOML: {}", e);
        StatusCode::BAD_REQUEST
    })?;

    parsed.validate().map_err(|e| {
        tracing::error!("Config validation failed: {}", e);
        StatusCode::BAD_REQUEST
    })?;

    let toml_content = toml::to_string_pretty(&parsed).map_err(|e| {
        tracing::error!("Failed to serialize config: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let main_config_path = {
        let cfg = state.process.config.read().await;
        cfg.config_dir.join("main.toml")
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

    let mut config = state.process.config.write().await;
    if let Err(e) = config.load_main(&main_config_path) {
        tracing::error!("Failed to reload imported config in memory: {}", e);
    }
    drop(config);

    if let Some(ref pm) = state.process.process_manager {
        let config_dir = state.process.config.read().await.config_dir.clone();
        pm.broadcast_config_reload(config_dir).await;
    }

    Ok(Json(config_mutation(
        "Configuration imported and reloaded.",
    )))
}

use crate::utils::check_regex_complexity;

#[derive(Debug, Serialize, ToSchema)]
pub struct RegexCheckResult {
    pub pattern: String,
    pub safe: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CheckRegexRequest {
    pub pattern: String,
}

#[utoipa::path(
    post,
    path = "/config/check-regex",
    request_body = CheckRegexRequest,
    responses(
        (status = 200, description = "Regex check result", body = RegexCheckResult),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn check_regex(
    State(_state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<CheckRegexRequest>,
) -> Result<Json<RegexCheckResult>, StatusCode> {
    let result = check_regex_complexity(&req.pattern);

    if result.safe {
        let start = Instant::now();
        match Regex::new(&req.pattern) {
            Ok(_) => {
                let elapsed = start.elapsed();
                if elapsed.as_millis() > 100 {
                    return Ok(Json(RegexCheckResult {
                        pattern: req.pattern,
                        safe: false,
                        reason: Some(format!(
                            "Regex compilation took {}ms (limit 100ms) - potential ReDoS",
                            elapsed.as_millis()
                        )),
                    }));
                }
            }
            Err(e) => {
                return Ok(Json(RegexCheckResult {
                    pattern: req.pattern,
                    safe: false,
                    reason: Some(format!("Invalid regex: {}", e)),
                }));
            }
        }
    }

    Ok(Json(RegexCheckResult {
        pattern: req.pattern,
        safe: result.safe,
        reason: result.reason,
    }))
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ProcessManagerConfigResponse {
    pub config: crate::config::ProcessManagerConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateProcessManagerConfigRequest {
    pub config: crate::config::ProcessManagerConfig,
}

#[utoipa::path(
    get,
    path = "/config/process-manager",
    responses(
        (status = 200, description = "Process manager configuration", body = ProcessManagerConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_process_manager_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<ProcessManagerConfigResponse>, StatusCode> {
    if let Some(ref pm) = state.process.process_manager {
        Ok(Json(ProcessManagerConfigResponse {
            config: pm.get_config(),
        }))
    } else {
        let config = state.process.config.read().await;
        Ok(Json(ProcessManagerConfigResponse {
            config: config.main.process_manager.clone(),
        }))
    }
}

#[utoipa::path(
    put,
    path = "/config/process-manager",
    request_body = UpdateProcessManagerConfigRequest,
    responses(
        (status = 200, description = "Process manager config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_process_manager_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateProcessManagerConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    save_config_snapshot(
        &state,
        Some("Before update_process_manager_config".to_string()),
    )
    .await?;

    // Phase 41: fail closed before any dynamic mutation or file write.
    // Validate the candidate section and the full config first so an
    // invalid process update cannot persist or partially apply.
    req.config.validate().map_err(|e| {
        tracing::error!("Process manager config validation failed: {}", e);
        StatusCode::BAD_REQUEST
    })?;
    {
        let config = state.process.config.read().await;
        let mut candidate = config.main.clone();
        candidate.process_manager = req.config.clone();
        candidate.validate().map_err(|e| {
            tracing::error!("Config validation failed: {}", e);
            StatusCode::BAD_REQUEST
        })?;
    }

    let needs_restart = if let Some(ref pm) = state.process.process_manager {
        match pm.update_config(req.config.clone()) {
            Ok(restart_needed) => {
                tracing::info!("Process manager config updated dynamically");
                restart_needed
            }
            Err(e) => {
                tracing::error!("Failed to update process manager config: {}", e);
                return Err(StatusCode::BAD_REQUEST);
            }
        }
    } else {
        true
    };

    let _guard = state.metrics.config_write_lock.write().await;

    let (main_config_path, toml_content) = {
        let mut config = state.process.config.write().await;
        config.main.process_manager = req.config;
        config.main.validate().map_err(|e| {
            tracing::error!("Config validation failed: {}", e);
            StatusCode::BAD_REQUEST
        })?;
        let path = config.config_dir.join("main.toml");
        let content = toml::to_string_pretty(&config.main).map_err(|e| {
            tracing::error!("Failed to serialize config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
        (path, content)
    };

    super::common::write_config_file_secure(&main_config_path, toml_content)
        .await
        .map_err(|e| {
            tracing::error!("Failed to write main config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if needs_restart {
        Ok(Json(config_mutation(
            "Process manager config updated. Restart required for changes to take effect.",
        )))
    } else {
        Ok(Json(config_mutation(
            "Process manager config updated and applied dynamically.",
        )))
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SupervisorConfigResponse {
    pub config: crate::config::SupervisorConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateSupervisorConfigRequest {
    pub config: crate::config::SupervisorConfig,
}

#[utoipa::path(
    get,
    path = "/config/supervisor",
    responses(
        (status = 200, description = "Supervisor configuration", body = SupervisorConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_supervisor_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<SupervisorConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(SupervisorConfigResponse {
        config: config.main.supervisor.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/supervisor",
    request_body = UpdateSupervisorConfigRequest,
    responses(
        (status = 200, description = "Supervisor config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_supervisor_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateSupervisorConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    save_config_snapshot(&state, Some("Before update_supervisor_config".to_string())).await?;

    let _guard = state.metrics.config_write_lock.write().await;

    // Do not touch the in-memory configuration until the file has been read,
    // validated and written: a rejected request must leave memory and disk
    // exactly as they were.
    let supervisor_config = req.config;

    let main_config_path = {
        let cfg = state.process.config.read().await;
        cfg.config_dir.join("main.toml")
    };

    let toml_content = tokio::fs::read_to_string(&main_config_path)
        .await
        .map_err(|e| {
            tracing::error!("Failed to read main config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let mut main_config: crate::config::MainConfig =
        toml::from_str(&toml_content).map_err(|e| {
            tracing::error!("Failed to parse main config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    main_config.supervisor = supervisor_config.clone();

    main_config.validate().map_err(|e| {
        tracing::error!("Config validation failed: {}", e);
        StatusCode::BAD_REQUEST
    })?;

    let toml_content = toml::to_string_pretty(&main_config).map_err(|e| {
        tracing::error!("Failed to serialize config: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    super::common::write_config_file_secure(&main_config_path, toml_content)
        .await
        .map_err(|e| {
            tracing::error!("Failed to write main config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    {
        // Only now, after a successful write, mirror the change in memory.
        let mut config = state.process.config.write().await;
        config.main.supervisor = supervisor_config;
    }

    tracing::info!("Supervisor config file updated; workers were not reloaded");

    Ok(Json(config_mutation(
        "Supervisor config file was written. Run `synvoid --rehash` to apply it to workers.",
    )))
}

// --- TLS config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct TlsConfigResponse {
    pub config: crate::config::tls::TlsConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTlsConfigRequest {
    pub config: crate::config::tls::TlsConfig,
}

#[utoipa::path(
    get,
    path = "/config/tls",
    responses(
        (status = 200, description = "TLS configuration", body = TlsConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_tls_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<TlsConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(TlsConfigResponse {
        config: config.main.tls.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/tls",
    request_body = UpdateTlsConfigRequest,
    responses(
        (status = 200, description = "TLS config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_tls_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateTlsConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.tls = req.config;
        config.main.tls.validate().map_err(|e| {
            tracing::error!("TLS config validation failed: {}", e);
            StatusCode::BAD_REQUEST
        })?;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("TLS config updated.")))
}

// --- HTTP config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct HttpConfigResponse {
    pub config: crate::config::http::HttpConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateHttpConfigRequest {
    pub config: crate::config::http::HttpConfig,
}

#[utoipa::path(
    get,
    path = "/config/http",
    responses(
        (status = 200, description = "HTTP configuration", body = HttpConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_http_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<HttpConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(HttpConfigResponse {
        config: config.main.http.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/http",
    request_body = UpdateHttpConfigRequest,
    responses(
        (status = 200, description = "HTTP config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_http_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateHttpConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.http = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("HTTP config updated.")))
}

// --- ACME config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct AcmeConfigResponse {
    pub config: crate::config::tls::AcmeConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateAcmeConfigRequest {
    pub config: crate::config::tls::AcmeConfig,
}

#[utoipa::path(
    get,
    path = "/config/acme",
    responses(
        (status = 200, description = "ACME configuration", body = AcmeConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_acme_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<AcmeConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(AcmeConfigResponse {
        config: config.main.tls.acme.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/acme",
    request_body = UpdateAcmeConfigRequest,
    responses(
        (status = 200, description = "ACME config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_acme_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateAcmeConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.tls.acme = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("ACME config updated.")))
}

// --- HTTP/3 config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct Http3ConfigResponse {
    pub config: crate::config::http::Http3Config,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateHttp3ConfigRequest {
    pub config: crate::config::http::Http3Config,
}

#[utoipa::path(
    get,
    path = "/config/http3",
    responses(
        (status = 200, description = "HTTP/3 configuration", body = Http3ConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_http3_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<Http3ConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(Http3ConfigResponse {
        config: config.main.http3.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/http3",
    request_body = UpdateHttp3ConfigRequest,
    responses(
        (status = 200, description = "HTTP/3 config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_http3_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateHttp3ConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.http3 = req.config;
        config.main.validate().map_err(|e| {
            tracing::error!("HTTP/3 config validation failed: {}", e);
            StatusCode::BAD_REQUEST
        })?;
    }
    persist_with_snapshot(&state, "HTTP/3 config updated").await?;
    Ok(Json(config_mutation("HTTP/3 config updated.")))
}

// --- Security config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityConfigResponse {
    pub config: crate::config::security::MainSecurityConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateSecurityConfigRequest {
    pub config: crate::config::security::MainSecurityConfig,
}

#[utoipa::path(
    get,
    path = "/config/security",
    responses(
        (status = 200, description = "Security configuration", body = SecurityConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_security_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<SecurityConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(SecurityConfigResponse {
        config: config.main.security.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/security",
    request_body = UpdateSecurityConfigRequest,
    responses(
        (status = 200, description = "Security config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_security_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateSecurityConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.security = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Security config updated.")))
}

// --- Static config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct StaticConfigResponse {
    pub config: crate::config::security::MainStaticConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateStaticConfigRequest {
    pub config: crate::config::security::MainStaticConfig,
}

#[utoipa::path(
    get,
    path = "/config/static",
    responses(
        (status = 200, description = "Static configuration", body = StaticConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_static_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<StaticConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(StaticConfigResponse {
        config: config.main.static_config.clone().unwrap_or_default(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/static",
    request_body = UpdateStaticConfigRequest,
    responses(
        (status = 200, description = "Static config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_static_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateStaticConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.static_config = Some(req.config);
    }
    persist_with_snapshot(&state, "Static config updated").await?;
    Ok(Json(config_mutation("Static config updated.")))
}

// --- Tunnel config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct TunnelConfigResponse {
    pub config: serde_json::Value,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTunnelConfigRequest {
    pub config: serde_json::Value,
}

#[utoipa::path(
    get,
    path = "/config/tunnel",
    responses(
        (status = 200, description = "Tunnel configuration", body = TunnelConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_tunnel_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<TunnelConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(TunnelConfigResponse {
        config: serde_json::to_value(&config.main.tunnel).map_err(|e| {
            tracing::error!("Failed to serialize tunnel config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?,
    }))
}

#[utoipa::path(
    put,
    path = "/config/tunnel",
    request_body = UpdateTunnelConfigRequest,
    responses(
        (status = 200, description = "Tunnel config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_tunnel_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateTunnelConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let tunnel_config: crate::config::tunnel::TunnelConfig = serde_json::from_value(req.config)
        .map_err(|e| {
            tracing::error!("Failed to parse tunnel config: {}", e);
            StatusCode::BAD_REQUEST
        })?;
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.tunnel = tunnel_config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Tunnel config updated.")))
}

// --- Plugins config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct PluginsConfigResponse {
    pub config: crate::config::plugins::PluginConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdatePluginsConfigRequest {
    pub config: crate::config::plugins::PluginConfig,
}

#[utoipa::path(
    get,
    path = "/config/plugins",
    responses(
        (status = 200, description = "Plugins configuration", body = PluginsConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_plugins_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<PluginsConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(PluginsConfigResponse {
        config: config.main.plugins.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/plugins",
    request_body = UpdatePluginsConfigRequest,
    responses(
        (status = 200, description = "Plugins config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_plugins_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdatePluginsConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.plugins = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Plugins config updated.")))
}

// --- Logging config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct LoggingConfigResponse {
    pub config: crate::config::logging::LoggingConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateLoggingConfigRequest {
    pub config: crate::config::logging::LoggingConfig,
}

#[utoipa::path(
    get,
    path = "/config/logging",
    responses(
        (status = 200, description = "Logging configuration", body = LoggingConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_logging_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<LoggingConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(LoggingConfigResponse {
        config: config.main.logging.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/logging",
    request_body = UpdateLoggingConfigRequest,
    responses(
        (status = 200, description = "Logging config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_logging_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateLoggingConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.logging = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Logging config updated.")))
}

// --- Metrics config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct MetricsConfigResponse {
    pub config: crate::config::admin::MetricsConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateMetricsConfigRequest {
    pub config: crate::config::admin::MetricsConfig,
}

#[utoipa::path(
    get,
    path = "/config/metrics",
    responses(
        (status = 200, description = "Metrics configuration", body = MetricsConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_metrics_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<MetricsConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(MetricsConfigResponse {
        config: config.main.metrics.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/metrics",
    request_body = UpdateMetricsConfigRequest,
    responses(
        (status = 200, description = "Metrics config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_metrics_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateMetricsConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.metrics = req.config;
    }
    persist_with_snapshot(&state, "Metrics config updated").await?;
    Ok(Json(config_mutation("Metrics config updated.")))
}

// --- Tokio config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct TokioConfigResponse {
    pub config: crate::config::http::TokioConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTokioConfigRequest {
    pub config: crate::config::http::TokioConfig,
}

#[utoipa::path(
    get,
    path = "/config/tokio",
    responses(
        (status = 200, description = "Tokio configuration", body = TokioConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_tokio_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<TokioConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(TokioConfigResponse {
        config: config.main.tokio.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/tokio",
    request_body = UpdateTokioConfigRequest,
    responses(
        (status = 200, description = "Tokio config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_tokio_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateTokioConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.tokio = req.config;
    }
    persist_with_snapshot(&state, "Tokio config updated").await?;
    Ok(Json(config_mutation("Tokio config updated.")))
}

// --- Traffic shaping config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct TrafficShapingConfigResponse {
    pub config: crate::config::traffic::TrafficShapingConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTrafficShapingConfigRequest {
    pub config: crate::config::traffic::TrafficShapingConfig,
}

#[utoipa::path(
    get,
    path = "/config/traffic-shaping",
    responses(
        (status = 200, description = "Traffic shaping configuration", body = TrafficShapingConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_traffic_shaping_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<TrafficShapingConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(TrafficShapingConfigResponse {
        config: config.main.traffic_shaping.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/traffic-shaping",
    request_body = UpdateTrafficShapingConfigRequest,
    responses(
        (status = 200, description = "Traffic shaping config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_traffic_shaping_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateTrafficShapingConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.traffic_shaping = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Traffic shaping config updated.")))
}

// --- Threat level config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct ThreatLevelConfigResponse {
    pub config: crate::config::protection::ThreatLevelConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateThreatLevelConfigRequest {
    pub config: crate::config::protection::ThreatLevelConfig,
}

#[utoipa::path(
    get,
    path = "/config/threat-level",
    responses(
        (status = 200, description = "Threat level configuration", body = ThreatLevelConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_threat_level_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<ThreatLevelConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(ThreatLevelConfigResponse {
        config: config.main.threat_level.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/threat-level",
    request_body = UpdateThreatLevelConfigRequest,
    responses(
        (status = 200, description = "Threat level config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_threat_level_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateThreatLevelConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.threat_level = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Threat level config updated.")))
}

// --- IP feeds config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct IpFeedsConfigResponse {
    pub config: crate::config::protection::IpFeedConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateIpFeedsConfigRequest {
    pub config: crate::config::protection::IpFeedConfig,
}

#[utoipa::path(
    get,
    path = "/config/ip-feeds",
    responses(
        (status = 200, description = "IP feeds configuration", body = IpFeedsConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_ip_feeds_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<IpFeedsConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(IpFeedsConfigResponse {
        config: config.main.ip_feeds.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/ip-feeds",
    request_body = UpdateIpFeedsConfigRequest,
    responses(
        (status = 200, description = "IP feeds config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_ip_feeds_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateIpFeedsConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.ip_feeds = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("IP feeds config updated.")))
}

// --- DNS config (feature-gated) ---

/// A TSIG key as `GET /config/dns` exposes it.
///
/// Deliberately not `TsigKeyConfig`: the response carries no secret bytes at
/// all, only whether one is stored. The write-only counterpart is
/// `TsigKeyWriteOnly`, accepted by `PUT /config/dns`.
#[cfg(feature = "dns")]
#[derive(Debug, Serialize, ToSchema)]
pub struct RedactedTsigKey {
    pub name: String,
    pub algorithm: crate::config::dns::TsigAlgorithm,
    pub secret_set: bool,
}

#[cfg(feature = "dns")]
#[derive(Debug, Serialize, ToSchema)]
pub struct DnsConfigResponse {
    /// The persisted DNS configuration with every TSIG secret removed.
    ///
    /// `dnssec.tsig_keys[]` carries `{ name, algorithm, secret_set }`; it never
    /// carries `secret_base64`.
    pub config: serde_json::Value,
}

/// Write-only request body for `PUT /config/dns`.
///
/// `config.dnssec.tsig_keys[].secret_base64` is accepted here and only here:
/// an omitted field keeps the stored secret, an explicit empty string clears
/// it. This is a distinct type from [`DnsConfigResponse`], which has no
/// secret field to send back.
#[cfg(feature = "dns")]
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateDnsConfigRequest {
    pub config: serde_json::Value,
}

/// The only piece of the request the redacted DTO cannot round-trip.
#[cfg(feature = "dns")]
#[derive(Debug, Default, Deserialize)]
struct DnsWriteOnlyPatch {
    #[serde(default)]
    dnssec: DnssecWriteOnlyPatch,
}

#[cfg(feature = "dns")]
#[derive(Debug, Default, Deserialize)]
struct DnssecWriteOnlyPatch {
    #[serde(default)]
    tsig_keys: Vec<TsigKeyWriteOnly>,
    #[serde(default)]
    hsm: HsmWriteOnlyPatch,
}

#[cfg(feature = "dns")]
#[derive(Debug, Default, Deserialize)]
struct HsmWriteOnlyPatch {
    /// `None` when the PIN is absent or `null` (keep); `Some("")` clears.
    #[serde(default)]
    pin: Option<String>,
}

#[cfg(feature = "dns")]
#[derive(Debug, Deserialize)]
struct TsigKeyWriteOnly {
    /// `None` when the key is absent or `null` (keep); `Some("")` clears.
    #[serde(default)]
    secret_base64: Option<String>,
}

/// Build the redacted response view of a DNS configuration.
#[cfg(feature = "dns")]
fn redacted_dns_config(
    config: &crate::config::dns::DnsConfig,
) -> Result<serde_json::Value, serde_json::Error> {
    let redacted_keys: Vec<RedactedTsigKey> = config
        .dnssec
        .tsig_keys
        .iter()
        .map(|key| RedactedTsigKey {
            name: key.name.clone(),
            algorithm: key.algorithm,
            secret_set: !key.secret_base64.is_empty(),
        })
        .collect();

    let mut value = serde_json::to_value(config)?;
    if let Some(dnssec) = value.get_mut("dnssec").and_then(|v| v.as_object_mut()) {
        // Replace the whole array, so no field of `TsigKeyConfig` (including
        // any added later) can leak by being copied through.
        dnssec.insert(
            "tsig_keys".to_string(),
            serde_json::to_value(redacted_keys)?,
        );
        // The HSM PIN is a credential. A read-only boolean says whether one is
        // stored; the value itself is write-only (see `HsmWriteOnlyPatch`).
        if let Some(hsm) = dnssec.get_mut("hsm").and_then(|v| v.as_object_mut()) {
            let pin_set = config
                .dnssec
                .hsm
                .pin
                .as_deref()
                .is_some_and(|pin| !pin.is_empty());
            hsm.remove("pin");
            hsm.insert("pin_set".to_string(), serde_json::Value::Bool(pin_set));
        }
    }
    Ok(value)
}

/// Apply the write-only secret semantics: omitted keeps, empty clears.
#[cfg(feature = "dns")]
fn apply_tsig_write_only(
    incoming: &mut [crate::config::dns::TsigKeyConfig],
    patch: &[TsigKeyWriteOnly],
    previous: &[crate::config::dns::TsigKeyConfig],
) {
    for (index, key) in incoming.iter_mut().enumerate() {
        match patch
            .get(index)
            .and_then(|entry| entry.secret_base64.as_deref())
        {
            Some(secret) => key.secret_base64 = secret.to_string(),
            None => {
                // Omitted: keep the stored secret for the same key name. A new
                // key with no secret stays empty (it cannot authenticate, and
                // the runtime conversion says so explicitly).
                if let Some(previous_key) =
                    previous.iter().find(|existing| existing.name == key.name)
                {
                    key.secret_base64 = previous_key.secret_base64.clone();
                }
            }
        }
    }
}

#[cfg(feature = "dns")]
#[utoipa::path(
    get,
    path = "/config/dns",
    responses(
        (status = 200, description = "DNS configuration (secrets redacted)", body = DnsConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_dns_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<DnsConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(DnsConfigResponse {
        config: redacted_dns_config(&config.main.dns).map_err(|e| {
            tracing::error!("Failed to serialize DNS config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?,
    }))
}

#[cfg(feature = "dns")]
#[utoipa::path(
    put,
    path = "/config/dns",
    request_body = UpdateDnsConfigRequest,
    responses(
        (status = 200, description = "DNS config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_dns_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateDnsConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    // Read the write-only secret before the DTO strips it.
    let write_only_patch: DnsWriteOnlyPatch =
        serde_json::from_value(req.config.clone()).map_err(|e| {
            tracing::error!("Failed to parse DNS config write-only fields: {}", e);
            StatusCode::BAD_REQUEST
        })?;

    let mut dns_config: crate::config::dns::DnsConfig = serde_json::from_value(req.config)
        .map_err(|e| {
            tracing::error!("Failed to parse DNS config: {}", e);
            StatusCode::BAD_REQUEST
        })?;
    // Phase 45 fail-closed contract: reject deferred/unsupported activation
    // (RPZ, prefetch, transfers, dynamic update, ...) with 400 before
    // persisting, so the admin surface cannot store a config the runtime
    // would silently ignore.
    if let Err(e) = dns_config.validate() {
        tracing::warn!("Rejected invalid DNS config via admin API: {}", e);
        return Err(StatusCode::BAD_REQUEST);
    }
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        let previous_keys = config.main.dns.dnssec.tsig_keys.clone();
        let previous_pin = config.main.dns.dnssec.hsm.pin.clone();
        apply_tsig_write_only(
            &mut dns_config.dnssec.tsig_keys,
            &write_only_patch.dnssec.tsig_keys,
            &previous_keys,
        );
        // The HSM PIN is write-only for the same reason as a TSIG secret: a
        // GET must not return it, and a read-modify-write PUT must not clear
        // it by omitting the redacted field.
        dns_config.dnssec.hsm.pin = match write_only_patch.dnssec.hsm.pin.as_deref() {
            Some("") => None,
            Some(pin) => Some(pin.to_string()),
            None => previous_pin,
        };
        config.main.dns = dns_config;
    }
    persist_with_snapshot(&state, "DNS config updated").await?;
    Ok(Json(
        AdminMutationResult::applied_persisted_restart_required(
            "config".to_string(),
            "DNS configuration saved to main.toml. The running DNS server does not hot-reload; \
             run `synvoid --rehash` or restart the worker to apply.",
        ),
    ))
}

// --- Rate limits config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct RateLimitsConfigResponse {
    pub rate_limit_memory: crate::config::limits::RateLimitMemoryConfig,
    pub proxy_limits: crate::config::limits::ProxyLimitsConfig,
    pub blocklist_limits: crate::config::limits::BlocklistLimitsConfig,
    pub defaults: crate::config::defaults::RateLimitDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateRateLimitsConfigRequest {
    pub rate_limit_memory: Option<crate::config::limits::RateLimitMemoryConfig>,
    pub proxy_limits: Option<crate::config::limits::ProxyLimitsConfig>,
    pub blocklist_limits: Option<crate::config::limits::BlocklistLimitsConfig>,
    pub defaults: Option<crate::config::defaults::RateLimitDefaults>,
}

#[utoipa::path(
    get,
    path = "/config/rate-limits",
    responses(
        (status = 200, description = "Rate limits configuration", body = RateLimitsConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_rate_limits_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<RateLimitsConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(RateLimitsConfigResponse {
        rate_limit_memory: config.main.rate_limit_memory.clone(),
        proxy_limits: config.main.proxy_limits.clone(),
        blocklist_limits: config.main.blocklist_limits.clone(),
        defaults: config.main.defaults.ratelimit.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/rate-limits",
    request_body = UpdateRateLimitsConfigRequest,
    responses(
        (status = 200, description = "Rate limits config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_rate_limits_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateRateLimitsConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;

    {
        let mut config = state.process.config.write().await;
        if let Some(mut v) = req.rate_limit_memory {
            // Older clients (including the settings form) omit startup-only
            // per-site state. Omission must not erase an existing cap.
            v.max_ip_entries_per_site = v
                .max_ip_entries_per_site
                .or(config.main.rate_limit_memory.max_ip_entries_per_site);
            if v.max_ip_entries_per_site
                .is_some_and(|cap| cap == 0 || cap >= v.max_ip_entries)
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            config.main.rate_limit_memory = v;
        }
        if let Some(v) = req.proxy_limits {
            config.main.proxy_limits = v;
        }
        if let Some(v) = req.blocklist_limits {
            config.main.blocklist_limits = v;
        }
        if let Some(v) = req.defaults {
            config.main.defaults.ratelimit = v;
        }
    }

    persist_with_snapshot(&state, "Rate limits config updated").await?;
    Ok(Json(config_mutation("Rate limits config updated.")))
}

// --- Bot detection config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct BotDetectionConfigResponse {
    pub config: crate::config::defaults::BotDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateBotDetectionConfigRequest {
    pub config: crate::config::defaults::BotDefaults,
}

#[utoipa::path(
    get,
    path = "/config/bot-detection",
    responses(
        (status = 200, description = "Bot detection configuration", body = BotDetectionConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_bot_detection_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<BotDetectionConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(BotDetectionConfigResponse {
        config: config.main.defaults.bot.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/bot-detection",
    request_body = UpdateBotDetectionConfigRequest,
    responses(
        (status = 200, description = "Bot detection config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_bot_detection_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateBotDetectionConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;

    {
        let mut config = state.process.config.write().await;
        config.main.defaults.bot = req.config;
    }

    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Bot detection config updated.")))
}

// --- Mesh config ---

#[allow(dead_code)]
#[derive(Debug, Serialize, ToSchema)]
pub struct MeshConfigResponse {
    pub config: serde_json::Value,
}

#[allow(dead_code)]
#[cfg(feature = "mesh")]
pub async fn get_mesh_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<MeshConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    let mesh_value =
        serde_json::to_value(&config.main.mesh).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(MeshConfigResponse { config: mesh_value }))
}

#[cfg(not(feature = "mesh"))]
pub async fn get_mesh_config(
    _: State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<MeshConfigResponse>, StatusCode> {
    Err(StatusCode::NOT_FOUND)
}

#[cfg(not(feature = "mesh"))]
pub async fn update_mesh_config(
    _: State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(_req): Json<UpdateMeshConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    Err(StatusCode::NOT_FOUND)
}

#[allow(dead_code)]
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateMeshConfigRequest {
    pub config: serde_json::Value,
}

#[allow(dead_code)]
#[cfg(feature = "mesh")]
pub async fn update_mesh_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateMeshConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;

    let mesh_config: crate::config::mesh::MeshConfig =
        serde_json::from_value(req.config).map_err(|_| StatusCode::BAD_REQUEST)?;

    {
        let mut config = state.process.config.write().await;
        config.main.mesh = Some(mesh_config);
    }

    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Mesh config updated.")))
}

// --- Mime types config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct MimeTypesConfigResponse {
    pub config: crate::config::protection::MimesConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateMimeTypesConfigRequest {
    pub config: crate::config::protection::MimesConfig,
}

#[utoipa::path(
    get,
    path = "/config/mime-types",
    responses(
        (status = 200, description = "MIME types configuration", body = MimeTypesConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_mime_types_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<MimeTypesConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(MimeTypesConfigResponse {
        config: config.main.mimes.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/mime-types",
    request_body = UpdateMimeTypesConfigRequest,
    responses(
        (status = 200, description = "MIME types config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_mime_types_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateMimeTypesConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.mimes = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("MIME types config updated.")))
}

// --- TCP/UDP Defaults config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct TcpUdpDefaultsConfigResponse {
    pub tcp: crate::config::network::TcpDefaults,
    pub udp: crate::config::network::UdpDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTcpUdpDefaultsConfigRequest {
    pub tcp: Option<crate::config::network::TcpDefaults>,
    pub udp: Option<crate::config::network::UdpDefaults>,
}

#[utoipa::path(
    get,
    path = "/config/tcp-udp-defaults",
    responses(
        (status = 200, description = "TCP/UDP defaults configuration", body = TcpUdpDefaultsConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_tcp_udp_defaults_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<TcpUdpDefaultsConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(TcpUdpDefaultsConfigResponse {
        tcp: config.main.tcp.clone(),
        udp: config.main.udp.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/tcp-udp-defaults",
    request_body = UpdateTcpUdpDefaultsConfigRequest,
    responses(
        (status = 200, description = "TCP/UDP defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_tcp_udp_defaults_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateTcpUdpDefaultsConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        if let Some(tcp) = req.tcp {
            config.main.tcp = tcp;
        }
        if let Some(udp) = req.udp {
            config.main.udp = udp;
        }
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("TCP/UDP defaults config updated.")))
}

// --- Fallback config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct FallbackConfigResponse {
    pub config: crate::config::server::FallbackConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateFallbackConfigRequest {
    pub config: crate::config::server::FallbackConfig,
}

#[utoipa::path(
    get,
    path = "/config/fallback",
    responses(
        (status = 200, description = "Fallback configuration", body = FallbackConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_fallback_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<FallbackConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(FallbackConfigResponse {
        config: config.main.fallback.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/fallback",
    request_body = UpdateFallbackConfigRequest,
    responses(
        (status = 200, description = "Fallback config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_fallback_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateFallbackConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.fallback = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Fallback config updated.")))
}

// --- Upgrade config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct UpgradeConfigResponse {
    pub config: Option<crate::config::upgrade::UpgradeConfig>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateUpgradeConfigRequest {
    pub config: Option<crate::config::upgrade::UpgradeConfig>,
}

#[utoipa::path(
    get,
    path = "/config/upgrade",
    responses(
        (status = 200, description = "Upgrade configuration", body = UpgradeConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_upgrade_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<UpgradeConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(UpgradeConfigResponse {
        config: config.main.upgrade.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/upgrade",
    request_body = UpdateUpgradeConfigRequest,
    responses(
        (status = 200, description = "Upgrade config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_upgrade_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateUpgradeConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.upgrade = req.config;
    }
    persist_with_snapshot(&state, "TLS config updated").await?;
    Ok(Json(config_mutation("Upgrade config updated.")))
}

// --- Rule Feed config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct RuleFeedConfigResponse {
    pub enabled: bool,
    pub url: String,
    pub update_interval_hours: u32,
    pub auto_apply: bool,
    pub allow_downgrade: bool,
    pub public_key_prefix: Option<String>,
    pub public_key_configured: bool,
    pub storage_dir: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateRuleFeedConfigRequest {
    pub config: crate::config::RuleFeedConfig,
}

#[utoipa::path(
    get,
    path = "/config/rule-feed",
    responses(
        (status = 200, description = "Rule feed configuration", body = RuleFeedConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_rule_feed_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<RuleFeedConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    let rule_feed = &config.main.rule_feed;
    let public_key_prefix = rule_feed.public_key.as_ref().map(|k| {
        if k.len() > 8 {
            format!("{}...", &k[..8])
        } else {
            k.clone()
        }
    });
    let storage_dir = rule_feed.storage_dir.as_ref().map(|d| {
        std::path::Path::new(d)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| d.clone())
    });
    Ok(Json(RuleFeedConfigResponse {
        enabled: rule_feed.enabled,
        url: rule_feed.url.clone(),
        update_interval_hours: rule_feed.update_interval_hours,
        auto_apply: rule_feed.auto_apply,
        allow_downgrade: rule_feed.allow_downgrade,
        public_key_prefix,
        public_key_configured: rule_feed.public_key.is_some(),
        storage_dir,
    }))
}

#[utoipa::path(
    put,
    path = "/config/rule-feed",
    request_body = UpdateRuleFeedConfigRequest,
    responses(
        (status = 200, description = "Rule feed config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_rule_feed_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateRuleFeedConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        let mut next = req.config;
        // GET never returns the full verifier key; keep the on-disk value when
        // the operator did not supply a replacement.
        if next.public_key.is_none() {
            next.public_key = config.main.rule_feed.public_key.clone();
        }
        config.main.rule_feed = next;
    }
    persist_with_snapshot(&state, "Rule feed config updated").await?;
    Ok(Json(config_mutation("Rule feed config updated.")))
}

// --- YARA Feed config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct YaraFeedConfigResponse {
    pub enabled: bool,
    pub url: String,
    pub update_interval_hours: u32,
    pub elevated_interval_hours: u32,
    pub auto_apply: bool,
    pub allow_downgrade: bool,
    pub signer_public_key_prefix: Option<String>,
    pub signer_public_key_configured: bool,
    pub max_rules_size_kb: u32,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateYaraFeedConfigRequest {
    pub config: crate::config::YaraRuleFeedConfig,
}

#[utoipa::path(
    get,
    path = "/config/yara-feed",
    responses(
        (status = 200, description = "YARA feed configuration", body = YaraFeedConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_yara_feed_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<YaraFeedConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    let yara_feed = &config.main.yara_feed;
    let signer_public_key_prefix = if !yara_feed.signer_public_key.is_empty() {
        Some(if yara_feed.signer_public_key.len() > 8 {
            format!("{}...", &yara_feed.signer_public_key[..8])
        } else {
            yara_feed.signer_public_key.clone()
        })
    } else {
        None
    };
    Ok(Json(YaraFeedConfigResponse {
        enabled: yara_feed.enabled,
        url: yara_feed.url.clone(),
        update_interval_hours: yara_feed.update_interval_hours,
        elevated_interval_hours: yara_feed.elevated_interval_hours,
        auto_apply: yara_feed.auto_apply,
        allow_downgrade: yara_feed.allow_downgrade,
        signer_public_key_prefix,
        signer_public_key_configured: !yara_feed.signer_public_key.is_empty(),
        max_rules_size_kb: yara_feed.max_rules_size_kb,
    }))
}

#[utoipa::path(
    put,
    path = "/config/yara-feed",
    request_body = UpdateYaraFeedConfigRequest,
    responses(
        (status = 200, description = "YARA feed config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_yara_feed_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateYaraFeedConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        let mut next = req.config;
        if next.signer_public_key.trim().is_empty() {
            next.signer_public_key = config.main.yara_feed.signer_public_key.clone();
        }
        config.main.yara_feed = next;
    }
    persist_with_snapshot(&state, "YARA feed config updated").await?;
    Ok(Json(config_mutation("YARA feed config updated.")))
}

// --- Validate config ---

#[derive(Debug, Deserialize, ToSchema)]
pub struct ValidateConfigRequest {
    pub config: serde_json::Value,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ValidateConfigResponse {
    pub valid: bool,
    pub errors: Vec<String>,
}

#[utoipa::path(
    post,
    path = "/config/validate",
    request_body = ValidateConfigRequest,
    responses(
        (status = 200, description = "Configuration validation result", body = ValidateConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn validate_config(
    State(_state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<ValidateConfigRequest>,
) -> Result<Json<ValidateConfigResponse>, StatusCode> {
    let main_config: crate::config::main::MainConfig =
        serde_json::from_value(req.config).map_err(|_| StatusCode::BAD_REQUEST)?;
    match main_config.validate() {
        Ok(()) => Ok(Json(ValidateConfigResponse {
            valid: true,
            errors: vec![],
        })),
        Err(e) => Ok(Json(ValidateConfigResponse {
            valid: false,
            errors: vec![format!("{}: {}", e.field, e.message)],
        })),
    }
}

// --- Bulk Config Bundle ---

#[derive(Debug, Serialize, ToSchema)]
pub struct ConfigBundleResponse {
    pub config: serde_json::Value,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateConfigBundleRequest {
    pub config: serde_json::Value,
}

#[utoipa::path(
    get,
    path = "/config/bundle",
    responses(
        (status = 200, description = "Full configuration bundle", body = ConfigBundleResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_config_bundle(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<ConfigBundleResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(ConfigBundleResponse {
        config: serde_json::to_value(config.main.clone()).map_err(|e| {
            tracing::error!("Failed to serialize config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?,
    }))
}

#[utoipa::path(
    put,
    path = "/config/bundle",
    request_body = UpdateConfigBundleRequest,
    responses(
        (status = 200, description = "Configuration bundle updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_config_bundle(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    axum::extract::Extension(client_ip): axum::extract::Extension<
        super::super::middleware::ClientIp,
    >,
    Json(req): Json<UpdateConfigBundleRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    save_config_snapshot(&state, Some("Before update_config_bundle".to_string())).await?;

    let main_config: crate::config::main::MainConfig = serde_json::from_value(req.config.clone())
        .map_err(|e| {
        tracing::error!("Failed to parse config: {}", e);
        StatusCode::BAD_REQUEST
    })?;

    main_config.validate().map_err(|e| {
        tracing::error!("Config validation failed: {}", e);
        StatusCode::BAD_REQUEST
    })?;

    let toml_content = toml::to_string_pretty(&main_config).map_err(|e| {
        tracing::error!("Failed to serialize config: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let config_dir = {
        let cfg = state.process.config.read().await;
        cfg.config_dir.clone()
    };

    let main_config_path = config_dir.join("main.toml");

    {
        let _guard = state.metrics.config_write_lock.write().await;
        super::common::write_config_file_secure(&main_config_path, toml_content)
            .await
            .map_err(|e| {
                tracing::error!("Failed to write main config: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
    }

    {
        let mut cfg = state.process.config.write().await;
        if cfg.load_main(&main_config_path).is_ok() {
            cfg.discover_sites();
        }
    }

    if let Some(ref pm) = state.process.process_manager {
        pm.broadcast_config_reload(config_dir).await;
    }

    let audit_id = uuid::Uuid::new_v4().to_string();
    let audit_event = AdminAuditEvent {
        audit_id: audit_id.clone(),
        timestamp: synvoid_utils::safe_unix_timestamp(),
        actor: AdminActor::new(AdminMutationAuthority::AdminManual)
            .with_source_ip(client_ip.0.clone()),
        action: "update_config_bundle".to_string(),
        target_kind: "config".to_string(),
        target_id: "config/bundle".to_string(),
        prior_state: None,
        requested_state: Some(req.config.clone()),
        resulting_state: None,
        mutation_status: AdminMutationStatus::Applied,
        propagation_status: PropagationStatus::NotApplicable,
        event_id: None,
    };
    state.audit.log_audit_event(&audit_event);

    Ok(Json(AdminMutationResult {
        status: AdminMutationStatus::Applied,
        target: "config".to_string(),
        local_store_mutated: true,
        propagation: PropagationStatus::NotApplicable,
        event_id: None,
        audit_id: Some(audit_id),
        message: "Configuration bundle updated and reloaded to workers.".to_string(),
    }))
}

// --- Helper: persist MainConfig to TOML file ---

async fn persist_main_config_and_notify(state: &Arc<AdminState>) -> Result<(), StatusCode> {
    let (main_config_path, toml_content, config_dir) = {
        let config = state.process.config.read().await;
        config.main.validate().map_err(|e| {
            tracing::error!("Config validation failed: {}", e);
            StatusCode::BAD_REQUEST
        })?;
        let path = config.config_dir.join("main.toml");
        let content = toml::to_string_pretty(&config.main).map_err(|e| {
            tracing::error!("Failed to serialize config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
        (path, content, config.config_dir.clone())
    };

    super::common::write_config_file_secure(&main_config_path, toml_content)
        .await
        .map_err(|e| {
            tracing::error!("Failed to write main config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    // Broadcast config reload to workers
    if let Some(ref pm) = state.process.process_manager {
        pm.broadcast_config_reload(config_dir).await;
    }

    Ok(())
}

async fn save_config_snapshot(
    state: &Arc<AdminState>,
    description: Option<String>,
) -> Result<ConfigVersion, StatusCode> {
    let toml_content = {
        let config = state.process.config.read().await;
        let content = toml::to_string_pretty(&config.main).map_err(|e| {
            tracing::error!("Failed to serialize config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
        content
    };

    state
        .config_versions
        .save_version(&toml_content, description)
        .map_err(|e| {
            tracing::error!("Failed to save config version: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })
}

async fn persist_with_snapshot(
    state: &Arc<AdminState>,
    description: &str,
) -> Result<(), StatusCode> {
    save_config_snapshot(state, Some(description.to_string())).await?;
    persist_main_config_and_notify(state).await
}

// --- Config Versions ---

#[derive(Debug, Serialize, ToSchema)]
pub struct ConfigVersionsResponse {
    pub versions: Vec<ConfigVersion>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConfigVersionContentResponse {
    pub version: ConfigVersion,
    pub content: String,
}

#[utoipa::path(
    get,
    path = "/config/versions",
    responses(
        (status = 200, description = "List of config versions", body = ConfigVersionsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn list_config_versions(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<ConfigVersionsResponse>, StatusCode> {
    let versions = state.config_versions.list_versions();
    Ok(Json(ConfigVersionsResponse { versions }))
}

#[utoipa::path(
    get,
    path = "/config/versions/{id}",
    responses(
        (status = 200, description = "Config version content", body = ConfigVersionContentResponse),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Version not found")
    ),
    tag = "config"
)]
pub async fn get_config_version(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Json<ConfigVersionContentResponse>, StatusCode> {
    let version = state
        .config_versions
        .get_version(&id)
        .ok_or(StatusCode::NOT_FOUND)?;

    let content = state
        .config_versions
        .get_version_content(&id)
        .ok_or(StatusCode::NOT_FOUND)?;

    Ok(Json(ConfigVersionContentResponse { version, content }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RollbackRequest {
    #[allow(dead_code)]
    pub description: Option<String>,
}

#[utoipa::path(
    post,
    path = "/config/rollback/{id}",
    responses(
        (status = 200, description = "Config rolled back", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Version not found"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn rollback_config(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    axum::extract::Extension(client_ip): axum::extract::Extension<
        super::super::middleware::ClientIp,
    >,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(_req): Json<RollbackRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    // Save current config as a version before rolling back
    let current_content = {
        let config = state.process.config.read().await;
        toml::to_string_pretty(&config.main).map_err(|e| {
            tracing::error!("Failed to serialize config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?
    };

    let _ = state
        .config_versions
        .save_version(&current_content, Some(format!("Before rollback to {}", id)));

    let main_config_path = {
        let config = state.process.config.read().await;
        config.config_dir.join("main.toml")
    };

    state
        .config_versions
        .rollback(&id, &main_config_path)
        .map_err(|e| {
            tracing::error!("Failed to rollback config: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    // Reload config in memory
    {
        let mut cfg = state.process.config.write().await;
        if cfg.load_main(&main_config_path).is_ok() {
            cfg.discover_sites();
        }
    }

    // Broadcast to workers
    if let Some(ref pm) = state.process.process_manager {
        let config_dir = state.process.config.read().await.config_dir.clone();
        pm.broadcast_config_reload(config_dir).await;
    }

    let audit_id = uuid::Uuid::new_v4().to_string();
    let audit_event = AdminAuditEvent {
        audit_id: audit_id.clone(),
        timestamp: synvoid_utils::safe_unix_timestamp(),
        actor: AdminActor::new(AdminMutationAuthority::AdminManual)
            .with_source_ip(client_ip.0.clone()),
        action: "rollback_config".to_string(),
        target_kind: "config".to_string(),
        target_id: id.clone(),
        prior_state: None,
        requested_state: Some(serde_json::Value::String(id.clone())),
        resulting_state: None,
        mutation_status: AdminMutationStatus::Applied,
        propagation_status: PropagationStatus::NotApplicable,
        event_id: None,
    };
    state.audit.log_audit_event(&audit_event);

    Ok(Json(AdminMutationResult {
        status: AdminMutationStatus::Applied,
        target: "config".to_string(),
        local_store_mutated: true,
        propagation: PropagationStatus::NotApplicable,
        event_id: None,
        audit_id: Some(audit_id),
        message: format!("Configuration rolled back to version {}.", id),
    }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConfigDiffResponse {
    pub from_id: String,
    pub to_id: String,
    pub additions: usize,
    pub deletions: usize,
    pub diff: String,
}

#[derive(Debug, Deserialize)]
pub struct DiffQueryParams {
    pub from: String,
    pub to: String,
}

fn compute_line_diff(old_content: &str, new_content: &str) -> String {
    let old_lines: Vec<&str> = old_content.lines().collect();
    let new_lines: Vec<&str> = new_content.lines().collect();

    let mut diff = String::new();
    let mut i = 0;
    let mut j = 0;
    let mut additions = 0;
    let mut deletions = 0;

    while i < old_lines.len() || j < new_lines.len() {
        if i < old_lines.len() && j < new_lines.len() && old_lines[i] == new_lines[j] {
            diff.push_str(&format!("  {}\n", old_lines[i]));
            i += 1;
            j += 1;
        } else if j < new_lines.len()
            && (i >= old_lines.len() || !new_lines[j..].contains(&old_lines[i]))
        {
            diff.push_str(&format!("+ {}\n", new_lines[j]));
            additions += 1;
            j += 1;
        } else if i < old_lines.len() {
            diff.push_str(&format!("- {}\n", old_lines[i]));
            deletions += 1;
            i += 1;
        }
    }

    format!("+{} -{}\n\n{}", additions, deletions, diff)
}

#[utoipa::path(
    get,
    path = "/config/diff",
    params(
        ("from" = String, Query, description = "Source version ID"),
        ("to" = String, Query, description = "Target version ID")
    ),
    responses(
        (status = 200, description = "Config diff result", body = ConfigDiffResponse),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Version not found"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn diff_config_versions(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    axum::extract::Query(params): axum::extract::Query<DiffQueryParams>,
) -> Result<Json<ConfigDiffResponse>, StatusCode> {
    let from_content = state
        .config_versions
        .get_version_content(&params.from)
        .ok_or(StatusCode::NOT_FOUND)?;

    let to_content = state
        .config_versions
        .get_version_content(&params.to)
        .ok_or(StatusCode::NOT_FOUND)?;

    let diff = compute_line_diff(&from_content, &to_content);

    let additions = diff.matches("+ ").count();
    let deletions = diff.matches("- ").count();

    Ok(Json(ConfigDiffResponse {
        from_id: params.from,
        to_id: params.to,
        additions,
        deletions,
        diff,
    }))
}

// ============================================================================
// DefaultsConfig sub-config handlers
// ============================================================================

// --- Honeypot config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct HoneypotDefaultsResponse {
    pub config: crate::config::defaults::HoneypotDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateHoneypotDefaultsRequest {
    pub config: crate::config::defaults::HoneypotDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/honeypot",
    responses(
        (status = 200, description = "Honeypot defaults configuration", body = HoneypotDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_honeypot_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<HoneypotDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(HoneypotDefaultsResponse {
        config: config.main.defaults.honeypot.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/honeypot",
    request_body = UpdateHoneypotDefaultsRequest,
    responses(
        (status = 200, description = "Honeypot defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_honeypot_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateHoneypotDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.honeypot = req.config;
    }
    persist_with_snapshot(&state, "Honeypot defaults updated").await?;
    Ok(Json(config_mutation("Honeypot defaults updated.")))
}

// --- Honeypot Probe config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct HoneypotProbingDefaultsResponse {
    pub config: crate::config::defaults::HoneypotProbingDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateHoneypotProbingDefaultsRequest {
    pub config: crate::config::defaults::HoneypotProbingDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/honeypot-probe",
    responses(
        (status = 200, description = "Honeypot probing defaults configuration", body = HoneypotProbingDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_honeypot_probing_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<HoneypotProbingDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(HoneypotProbingDefaultsResponse {
        config: config.main.defaults.honeypot_probe.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/honeypot-probe",
    request_body = UpdateHoneypotProbingDefaultsRequest,
    responses(
        (status = 200, description = "Honeypot probing defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_honeypot_probing_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateHoneypotProbingDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.honeypot_probe = req.config;
    }
    persist_with_snapshot(&state, "Honeypot probe defaults updated").await?;
    Ok(Json(config_mutation("Honeypot probing defaults updated.")))
}

// --- Blocked defaults config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct BlockedDefaultsResponse {
    pub config: crate::config::defaults::BlockedDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateBlockedDefaultsRequest {
    pub config: crate::config::defaults::BlockedDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/blocked",
    responses(
        (status = 200, description = "Blocked defaults configuration", body = BlockedDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_blocked_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<BlockedDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(BlockedDefaultsResponse {
        config: config.main.defaults.blocked.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/blocked",
    request_body = UpdateBlockedDefaultsRequest,
    responses(
        (status = 200, description = "Blocked defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_blocked_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateBlockedDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.blocked = req.config;
    }
    persist_with_snapshot(&state, "Blocked defaults updated").await?;
    Ok(Json(config_mutation("Blocked defaults updated.")))
}

// --- Suspicious words config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct SuspiciousWordsConfigResponse {
    pub config: crate::config::defaults::SuspiciousWordsConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateSuspiciousWordsConfigRequest {
    pub config: crate::config::defaults::SuspiciousWordsConfig,
}

#[utoipa::path(
    get,
    path = "/config/defaults/suspicious-words",
    responses(
        (status = 200, description = "Suspicious words configuration", body = SuspiciousWordsConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_suspicious_words_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<SuspiciousWordsConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(SuspiciousWordsConfigResponse {
        config: config.main.defaults.suspicious_words.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/suspicious-words",
    request_body = UpdateSuspiciousWordsConfigRequest,
    responses(
        (status = 200, description = "Suspicious words config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_suspicious_words_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateSuspiciousWordsConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.suspicious_words = req.config;
    }
    persist_with_snapshot(&state, "Suspicious words defaults updated").await?;
    Ok(Json(config_mutation("Suspicious words defaults updated.")))
}

// --- Upstream errors config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct UpstreamErrorsConfigResponse {
    pub config: crate::config::defaults::UpstreamErrorsConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateUpstreamErrorsConfigRequest {
    pub config: crate::config::defaults::UpstreamErrorsConfig,
}

#[utoipa::path(
    get,
    path = "/config/defaults/upstream-errors",
    responses(
        (status = 200, description = "Upstream errors configuration", body = UpstreamErrorsConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_upstream_errors_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<UpstreamErrorsConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(UpstreamErrorsConfigResponse {
        config: config.main.defaults.upstream_errors.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/upstream-errors",
    request_body = UpdateUpstreamErrorsConfigRequest,
    responses(
        (status = 200, description = "Upstream errors config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_upstream_errors_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateUpstreamErrorsConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.upstream_errors = req.config;
    }
    persist_with_snapshot(&state, "Upstream errors defaults updated").await?;
    Ok(Json(config_mutation("Upstream errors defaults updated.")))
}

// --- Error pages config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorPagesDefaultsResponse {
    pub config: crate::config::defaults::ErrorPagesDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateErrorPagesDefaultsRequest {
    pub config: crate::config::defaults::ErrorPagesDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/error-pages",
    responses(
        (status = 200, description = "Error pages defaults configuration", body = ErrorPagesDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_error_pages_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<ErrorPagesDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(ErrorPagesDefaultsResponse {
        config: config.main.defaults.error_pages.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/error-pages",
    request_body = UpdateErrorPagesDefaultsRequest,
    responses(
        (status = 200, description = "Error pages defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_error_pages_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateErrorPagesDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.error_pages = req.config;
    }
    persist_with_snapshot(&state, "Error pages defaults updated").await?;
    Ok(Json(config_mutation("Error pages defaults updated.")))
}

// --- CSS challenge config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct CssChallengeDefaultsResponse {
    pub config: crate::config::defaults::CssChallengeDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateCssChallengeDefaultsRequest {
    pub config: crate::config::defaults::CssChallengeDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/css-challenge",
    responses(
        (status = 200, description = "CSS challenge defaults configuration", body = CssChallengeDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_css_challenge_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<CssChallengeDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(CssChallengeDefaultsResponse {
        config: config.main.defaults.css_challenge.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/css-challenge",
    request_body = UpdateCssChallengeDefaultsRequest,
    responses(
        (status = 200, description = "CSS challenge defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_css_challenge_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateCssChallengeDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.css_challenge = req.config;
    }
    persist_with_snapshot(&state, "CSS challenge defaults updated").await?;
    Ok(Json(config_mutation("CSS challenge defaults updated.")))
}

// --- POW challenge config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct PowChallengeDefaultsResponse {
    pub config: crate::config::defaults::PowChallengeDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdatePowChallengeDefaultsRequest {
    pub config: crate::config::defaults::PowChallengeDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/pow-challenge",
    responses(
        (status = 200, description = "POW challenge defaults configuration", body = PowChallengeDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_pow_challenge_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<PowChallengeDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(PowChallengeDefaultsResponse {
        config: config.main.defaults.pow_challenge.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/pow-challenge",
    request_body = UpdatePowChallengeDefaultsRequest,
    responses(
        (status = 200, description = "POW challenge defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_pow_challenge_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdatePowChallengeDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.pow_challenge = req.config;
    }
    persist_with_snapshot(&state, "POW challenge defaults updated").await?;
    Ok(Json(config_mutation("POW challenge defaults updated.")))
}

// --- Challenge priority config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct ChallengeDefaultsResponse {
    pub config: crate::config::defaults::ChallengeDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateChallengeDefaultsRequest {
    pub config: crate::config::defaults::ChallengeDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/challenge",
    responses(
        (status = 200, description = "Challenge defaults configuration", body = ChallengeDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_challenge_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<ChallengeDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(ChallengeDefaultsResponse {
        config: config.main.defaults.challenge.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/challenge",
    request_body = UpdateChallengeDefaultsRequest,
    responses(
        (status = 200, description = "Challenge defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_challenge_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateChallengeDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.challenge = req.config;
    }
    persist_with_snapshot(&state, "Challenge defaults updated").await?;
    Ok(Json(config_mutation("Challenge defaults updated.")))
}

// --- Auth defaults config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthDefaultsResponse {
    pub config: crate::config::defaults::AuthDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateAuthDefaultsRequest {
    pub config: crate::config::defaults::AuthDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/auth",
    responses(
        (status = 200, description = "Auth defaults configuration", body = AuthDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_auth_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<AuthDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(AuthDefaultsResponse {
        config: config.main.defaults.auth.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/auth",
    request_body = UpdateAuthDefaultsRequest,
    responses(
        (status = 200, description = "Auth defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_auth_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateAuthDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.auth = req.config;
    }
    persist_with_snapshot(&state, "Auth defaults updated").await?;
    Ok(Json(config_mutation("Auth defaults updated.")))
}

// --- Worker pool defaults config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct WorkerPoolDefaultsResponse {
    pub config: crate::config::defaults::WorkerPoolDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateWorkerPoolDefaultsRequest {
    pub config: crate::config::defaults::WorkerPoolDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/worker-pool",
    responses(
        (status = 200, description = "Worker pool defaults configuration", body = WorkerPoolDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_worker_pool_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<WorkerPoolDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(WorkerPoolDefaultsResponse {
        config: config.main.defaults.worker_pool.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/worker-pool",
    request_body = UpdateWorkerPoolDefaultsRequest,
    responses(
        (status = 200, description = "Worker pool defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_worker_pool_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateWorkerPoolDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.worker_pool = req.config;
    }
    persist_with_snapshot(&state, "Worker pool defaults updated").await?;
    Ok(Json(config_mutation("Worker pool defaults updated.")))
}

// --- Persistence config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct PersistenceConfigResponse {
    pub config: crate::config::defaults::PersistenceConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdatePersistenceConfigRequest {
    pub config: crate::config::defaults::PersistenceConfig,
}

#[utoipa::path(
    get,
    path = "/config/defaults/persistence",
    responses(
        (status = 200, description = "Persistence configuration", body = PersistenceConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_persistence_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<PersistenceConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(PersistenceConfigResponse {
        config: config.main.defaults.persistence.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/persistence",
    request_body = UpdatePersistenceConfigRequest,
    responses(
        (status = 200, description = "Persistence config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_persistence_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdatePersistenceConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.persistence = req.config;
    }
    persist_with_snapshot(&state, "Persistence defaults updated").await?;
    Ok(Json(config_mutation("Persistence defaults updated.")))
}

// --- Tarpit defaults config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct TarpitDefaultsResponse {
    pub config: crate::config::network::TarpitDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTarpitDefaultsRequest {
    pub config: crate::config::network::TarpitDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/tarpit",
    responses(
        (status = 200, description = "Tarpit defaults configuration", body = TarpitDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_tarpit_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<TarpitDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(TarpitDefaultsResponse {
        config: config.main.defaults.tarpit.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/tarpit",
    request_body = UpdateTarpitDefaultsRequest,
    responses(
        (status = 200, description = "Tarpit defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_tarpit_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateTarpitDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.tarpit = req.config;
    }
    persist_with_snapshot(&state, "Tarpit defaults updated").await?;
    Ok(Json(config_mutation("Tarpit defaults updated.")))
}

// --- Upload defaults config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct UploadDefaultsResponse {
    pub config: crate::config::upload::UploadDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateUploadDefaultsRequest {
    pub config: crate::config::upload::UploadDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/upload",
    responses(
        (status = 200, description = "Upload defaults configuration", body = UploadDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_upload_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<UploadDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(UploadDefaultsResponse {
        config: config.main.defaults.upload.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/upload",
    request_body = UpdateUploadDefaultsRequest,
    responses(
        (status = 200, description = "Upload defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_upload_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateUploadDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.upload = req.config;
    }
    persist_with_snapshot(&state, "Upload defaults updated").await?;
    Ok(Json(config_mutation("Upload defaults updated.")))
}

// --- Traffic shaping defaults config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct TrafficShapingDefaultsResponse {
    pub config: crate::config::traffic::TrafficShapingDefaults,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTrafficShapingDefaultsRequest {
    pub config: crate::config::traffic::TrafficShapingDefaults,
}

#[utoipa::path(
    get,
    path = "/config/defaults/traffic-shaping",
    responses(
        (status = 200, description = "Traffic shaping defaults configuration", body = TrafficShapingDefaultsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_traffic_shaping_sub_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<TrafficShapingDefaultsResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(TrafficShapingDefaultsResponse {
        config: config.main.defaults.traffic_shaping.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/traffic-shaping",
    request_body = UpdateTrafficShapingDefaultsRequest,
    responses(
        (status = 200, description = "Traffic shaping defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_traffic_shaping_sub_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateTrafficShapingDefaultsRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.traffic_shaping = req.config;
    }
    persist_with_snapshot(&state, "Traffic shaping defaults updated").await?;
    Ok(Json(config_mutation("Traffic shaping defaults updated.")))
}

// --- ASN scraping defaults config ---

#[derive(Debug, Serialize, ToSchema)]
pub struct AsnScrapingConfigResponse {
    pub config: crate::config::defaults::AsnScrapingConfig,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateAsnScrapingConfigRequest {
    pub config: crate::config::defaults::AsnScrapingConfig,
}

#[utoipa::path(
    get,
    path = "/config/defaults/asn-scraping",
    responses(
        (status = 200, description = "ASN scraping defaults configuration", body = AsnScrapingConfigResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn get_asn_scraping_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
) -> Result<Json<AsnScrapingConfigResponse>, StatusCode> {
    let config = state.process.config.read().await;
    Ok(Json(AsnScrapingConfigResponse {
        config: config.main.defaults.asn_scraping.clone(),
    }))
}

#[utoipa::path(
    put,
    path = "/config/defaults/asn-scraping",
    request_body = UpdateAsnScrapingConfigRequest,
    responses(
        (status = 200, description = "ASN scraping defaults config updated", body = AdminMutationResult<String>),
        (status = 401, description = "Unauthorized"),
        (status = 400, description = "Invalid configuration"),
        (status = 500, description = "Internal server error")
    ),
    tag = "config"
)]
pub async fn update_asn_scraping_defaults(
    State(state): State<Arc<AdminState>>,
    _auth: OptionalAuth,
    Json(req): Json<UpdateAsnScrapingConfigRequest>,
) -> Result<Json<AdminMutationResult<String>>, StatusCode> {
    let _guard = state.metrics.config_write_lock.write().await;
    {
        let mut config = state.process.config.write().await;
        config.main.defaults.asn_scraping = req.config;
    }
    persist_with_snapshot(&state, "ASN scraping defaults updated").await?;
    Ok(Json(config_mutation("ASN scraping defaults updated.")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reload_outcome(generation: u64) -> crate::waf::ReloadOutcome {
        crate::waf::ReloadOutcome {
            waf_rebuilt: true,
            policy_generation: generation,
            restart_required: Vec::new(),
            failed: Vec::new(),
            main_reloaded: true,
            mimes_reloaded: false,
            mimes_error: None,
            detector_error: None,
            hot_reload_unsupported: None,
        }
    }

    /// Phase 03's promised handler test: the local reload names the generation
    /// it stored, and only a multi-worker deployment is told about `--rehash`.
    #[test]
    fn local_admin_reload_message_names_the_worker_and_direction() {
        let outcome = reload_outcome(7);

        let single = reload_success_message(&outcome, 1);
        assert!(single.contains("generation 7"), "{single}");
        assert!(
            single.contains("this worker"),
            "the message must say the reload is worker-local: {single}"
        );
        assert!(
            !single.contains("--rehash"),
            "a single-worker deployment has no other worker to reload: {single}"
        );

        let multi = reload_success_message(&outcome, 4);
        assert!(multi.contains("generation 7"), "{multi}");
        assert!(multi.contains("--rehash"), "{multi}");
        assert!(multi.contains("worker-local"), "{multi}");
    }

    #[test]
    fn local_admin_reload_message_reports_partial_and_detector_failures() {
        let mut outcome = reload_outcome(3);
        outcome.restart_required = vec!["[tcp] flood and socket settings changed"];
        outcome
            .failed
            .push(("broken.example".to_string(), "invalid domain".to_string()));
        outcome.detector_error = Some("rule feed pattern \"\" is empty".to_string());

        let message = reload_success_message(&outcome, 1);
        assert!(message.contains("Restart required: [tcp]"), "{message}");
        assert!(
            message.contains("broken.example: invalid domain"),
            "{message}"
        );
        assert!(
            message.contains("Attack detector rebuild failed"),
            "{message}"
        );
    }

    #[test]
    fn test_percent_decode_basic() {
        assert_eq!(percent_decode("hello"), "hello");
        assert_eq!(percent_decode("hello%20world"), "hello world");
        assert_eq!(percent_decode("%2Fetc%2Fpasswd"), "/etc/passwd");
        assert_eq!(percent_decode("no%2e%2e%2f"), "no../");
    }

    #[test]
    fn test_validate_config_rejects_url_encoded_traversal() {
        let config = r#"
[server]
log_file = "/var/log/%2e%2e/etc/passwd"
"#;
        assert!(validate_config_paths(config).is_err());
    }

    #[test]
    fn test_validate_config_rejects_null_bytes() {
        let config = r#"
[server]
log_file = "/var/log/test\x00/etc/passwd"
"#;
        let result = validate_config_paths(config);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_config_rejects_literal_dotdot() {
        let config = r#"
[server]
log_file = "/var/log/../etc/passwd"
"#;
        assert!(validate_config_paths(config).is_err());
    }

    #[test]
    fn test_validate_config_rejects_sensitive_proc() {
        let config = r#"
[server]
log_file = "/proc/self/environ"
"#;
        assert!(validate_config_paths(config).is_err());
    }

    #[test]
    fn test_validate_config_allows_safe_paths() {
        let config = r#"
[server]
log_file = "/var/log/synvoid/access.log"
"#;
        assert!(validate_config_paths(config).is_ok());
    }

    #[test]
    fn test_validate_config_rejects_raw_dotdot_in_non_path() {
        let config = r#"
[server]
description = "test..path"
"#;
        assert!(validate_config_paths(config).is_ok());
    }
}
