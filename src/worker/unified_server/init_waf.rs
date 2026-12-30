// Submodule: WAF background tasks, UploadValidator initialization, and
// port-honeypot setup.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::honeypot_port::PortHoneypotRunner;
use crate::server::UnifiedServer;
use synvoid_config::ConfigManager;
use synvoid_upload::{
    compute_sha256, UploadConfig, UploadValidator, YaraDirectoryConfig, YaraExecutionMode,
    YaraExecutor, YaraRuleSourceType, YaraRulesSource, YaraScanLimits, YaraScanner,
    DEFAULT_RULES_ID,
};
use tokio::sync::RwLock;

/// Start background tasks for WAF components (ASN cleanup, etc.).
pub fn start_waf_background_tasks(unified_server: &Arc<UnifiedServer>) {
    unified_server.get_waf().start_background_tasks();
}

/// Attach the worker `BlockStore` to WAF HTTP admission (read-only).
pub fn wire_worker_admission_block_store(unified_server: &Arc<UnifiedServer>) {
    let Some(block_store) = unified_server.get_block_store() else {
        return;
    };
    let adapter = crate::waf::adapters::BlockStoreAdapter::new(block_store);
    unified_server
        .get_waf()
        .install_block_list_store(synvoid_waf::traits::ErasedBlockStore::new(adapter));
}

/// Build the [`UploadValidator`] from main config defaults and register it
/// as the WAF's upload validator.
///
/// Phase 02/03: this fails worker startup (returned to the caller) when
/// scanning is requested but the validator or the selected execution backend
/// cannot be built or cannot load its initial rules. There is no silent
/// in-process fallback — `yara_execution` selects the lane explicitly.
pub async fn init_upload_validator(
    config: &Arc<RwLock<ConfigManager>>,
) -> Result<Arc<synvoid_upload::UploadCapabilities>, String> {
    let (upload_config, execution, config_dir) = {
        let config = config.read().await;
        let defaults = &config.main.defaults.upload;
        let config_dir = config.config_dir.clone();
        let upload_config = synvoid_upload::UploadConfig {
            enabled: defaults.enabled,
            max_size: defaults.max_size.clone(),
            memory_threshold: defaults.memory_threshold.clone(),
            scan_with_yara: defaults.scan_with_yara,
            yara_execution: defaults.yara_execution.clone(),
            sandbox_enabled: defaults.sandbox_enabled,
            sandbox_dir: defaults.sandbox_dir.clone(),
            quarantine_dir: defaults.quarantine_dir.clone(),
            // Resolved against the config directory at executor-build time
            // (Y5): never CWD-relative.
            yara_rules_dir: defaults
                .resolved_rules_dir(&config_dir)
                .map(|dir| dir.to_string_lossy().to_string()),
            yara_timeout_ms: defaults.yara_timeout_ms,
            verify_signature: true,
            signature_strict_mode: false,
            rate_limit_enabled: true,
            max_uploads_per_minute: 30,
            max_uploads_per_hour: 200,
            max_bytes_per_minute: "100MB".to_string(),
            burst_allowance: 5,
            allowed_types: synvoid_upload::AllowedTypesConfig {
                mode: synvoid_upload::AllowedTypesMode::Allowlist,
                mime_types: defaults.allowed_types.mime_types.clone(),
            },
            paths: Vec::new(),
            reject_mime_mismatch: false,
            yara_failure_policy: match defaults.yara_failure_policy.as_str() {
                "fail_closed" => synvoid_upload::UploadScanFailurePolicy::FailClosed,
                "fail_open" => synvoid_upload::UploadScanFailurePolicy::FailOpen,
                _ => synvoid_upload::UploadScanFailurePolicy::QuarantineOnError,
            },
            yara_large_file_scan_mode: match defaults.yara_large_file_scan_mode.as_str() {
                "strict_full" => synvoid_upload::YaraLargeFileScanMode::StrictFull,
                "windowed" => synvoid_upload::YaraLargeFileScanMode::Windowed,
                "header_only" => synvoid_upload::YaraLargeFileScanMode::HeaderOnly,
                _ => synvoid_upload::YaraLargeFileScanMode::Full,
            },
            yara_window_size_bytes: defaults.yara_window_size_bytes,
            yara_max_window_count: defaults.yara_max_window_count,
            yara_magic_scan_limit_bytes: defaults.yara_magic_scan_limit_bytes,
            yara_max_concurrent_scans: defaults.yara_max_concurrent_scans,
            yara_max_queued_scans: defaults.yara_max_queued_scans,
            yara_queue_timeout_ms: defaults.yara_queue_timeout_ms,
            yara_max_rule_files: defaults.yara_max_rule_files,
            yara_max_rule_source_bytes: defaults.yara_max_rule_source_bytes,
            yara_allow_rule_symlinks: defaults.yara_allow_rule_symlinks,
            archive_inspection_enabled: defaults.archive_inspection_enabled,
            archive_max_depth: defaults.archive_max_depth,
            archive_max_entries: defaults.archive_max_entries,
            archive_max_total_uncompressed_bytes: defaults.archive_max_total_uncompressed_bytes,
            archive_max_entry_uncompressed_bytes: defaults.archive_max_entry_uncompressed_bytes,
            archive_max_compression_ratio: defaults.archive_max_compression_ratio,
            archive_max_nested_archives: defaults.archive_max_nested_archives,
        };
        (upload_config, defaults.yara_execution.clone(), config_dir)
    };

    let mode = YaraExecutionMode::parse(&execution).ok_or_else(|| {
        format!(
            "invalid defaults.upload.yara_execution '{execution}'; expected one of: {}",
            synvoid_config::YARA_EXECUTION_MODES.join(", ")
        )
    })?;

    let provider = mesh_provider();
    let (executor, rules_source) =
        build_upload_yara_executor(&upload_config, mode, &config_dir, provider.as_deref()).await?;

    let mut validator = UploadValidator::new_with_executor(upload_config, executor, provider)
        .map_err(|e| format!("failed to initialize UploadValidator: {e}"))?;
    if let Some(label) = rules_source {
        validator = validator.with_rules_source(label);
    }

    // The capability report carries the validator's live `UploadHealth`
    // handle: `/health` reads `last_error` at render time instead of showing
    // this startup snapshot forever.
    let capabilities = Arc::new(validator.capabilities());
    let lane_max_scan_input_bytes = validator.lane_max_scan_input_bytes();
    let validator = Arc::new(validator);
    crate::waf::set_upload_validator(validator);
    tracing::info!(
        mode = mode.as_str(),
        rules_source = capabilities
            .realized
            .rules_source
            .as_deref()
            .unwrap_or("none"),
        lane_max_scan_input_bytes = ?lane_max_scan_input_bytes,
        "UploadValidator initialized"
    );
    Ok(capabilities)
}

/// Mesh-owned approved rules, when this process holds a supervisor-delivered
/// generation.
///
/// The worker owns no mesh manager: `waf::get_yara_rules()` returns the
/// worker-local snapshot (`Message::MasterYaraRulesUpdate`). `None` means no
/// generation has arrived, so the configured/bundled source stays the
/// baseline; a standalone worker is in exactly that state for its whole life.
#[cfg(feature = "mesh")]
fn mesh_provider() -> Option<Arc<dyn synvoid_upload::YaraRuleSnapshotProvider>> {
    crate::waf::get_yara_rules()
}

#[cfg(not(feature = "mesh"))]
fn mesh_provider() -> Option<Arc<dyn synvoid_upload::YaraRuleSnapshotProvider>> {
    None
}

/// Build the selected YARA executor and load the initial rule source.
///
/// Every mode gets the same source text (resolved against the config
/// directory) and the same digest binding, so the match metadata and policy
/// outcome are mode-independent. A backend that cannot spawn or cannot compile
/// the initial rules returns an error, which fails worker startup.
async fn build_upload_yara_executor(
    config: &UploadConfig,
    mode: YaraExecutionMode,
    config_dir: &Path,
    provider: Option<&dyn synvoid_upload::YaraRuleSnapshotProvider>,
) -> Result<(Option<Arc<dyn YaraExecutor>>, Option<String>), String> {
    if !config.scan_with_yara {
        return Ok((None, None));
    }

    let executor: Arc<dyn YaraExecutor> = match mode {
        YaraExecutionMode::InProcess => Arc::new(
            synvoid_upload::InProcessYaraExecutor::with_limits(YaraScanLimits {
                timeout_ms: config.yara_timeout_ms,
                max_concurrent_scans: config.yara_max_concurrent_scans,
                max_queued_scans: config.yara_max_queued_scans,
                queue_timeout_ms: config.yara_queue_timeout_ms,
            }),
        ),
        YaraExecutionMode::Jail => {
            let executor = crate::sandbox::JailYaraExecutor::spawn(Duration::from_millis(
                config.yara_timeout_ms,
            ))
            .map_err(|e| format!("failed to spawn the YARA jail for yara_execution = jail: {e}"))?;
            Arc::new(executor)
        }
        YaraExecutionMode::CpuOffload => {
            let socket_path: PathBuf = synvoid_ipc::get_cpu_worker_socket_path();
            Arc::new(crate::sandbox::CpuYaraExecutor::with_default_limits(
                socket_path,
                config.yara_timeout_ms,
            ))
        }
    };

    let (rules_text, source_type) = load_upload_rules_source(config, config_dir, provider)?;
    let digest = compute_sha256(rules_text.as_bytes());
    executor
        .load(DEFAULT_RULES_ID, &digest, &rules_text, None)
        .map_err(|e| {
            format!(
                "failed to load initial YARA rules into the {} executor: {e}",
                mode.as_str()
            )
        })?;

    Ok((Some(executor), Some(source_type.to_string())))
}

/// Resolve and read the configured rule source text.
///
/// The directory is already absolute (`UploadDefaults::resolved_rules_dir`).
/// A configured directory is loaded strictly — an unreadable or invalid
/// directory is a startup error naming the resolved path, never a silent
/// fallback to the bundled defaults.
fn load_upload_rules_source(
    config: &UploadConfig,
    config_dir: &Path,
    provider: Option<&dyn synvoid_upload::YaraRuleSnapshotProvider>,
) -> Result<(String, YaraRuleSourceType), String> {
    // A generation delivered before the validator was built is the initial
    // source: it was digest-verified on receipt and is the authority the
    // supervisor approved. The configured directory/bundled source is only the
    // baseline when no generation exists.
    if let Some(provider) = provider {
        if let (Some(version), Some(source)) =
            (provider.current_version(), provider.current_source())
        {
            // The IPC boundary already rejected an over-bound generation; this
            // is the third gate before the compiler. A snapshot that violates
            // the bound must not become the startup source.
            if source.len() > synvoid_ipc::ipc::MAX_YARA_RULES_TEXT_BYTES {
                tracing::error!(
                    version = %version,
                    bytes = source.len(),
                    bound = synvoid_ipc::ipc::MAX_YARA_RULES_TEXT_BYTES,
                    "supervisor-delivered YARA generation is over the rule bound; keeping the configured baseline"
                );
            } else {
                tracing::info!(
                    version = %version,
                    bytes = source.len(),
                    "using the supervisor-delivered mesh YARA generation as the initial rule source"
                );
                return Ok((source, YaraRuleSourceType::Mesh));
            }
        }
    }

    let resolved = config.yara_rules_dir.as_ref().map(PathBuf::from);
    let source = match &resolved {
        Some(dir) => {
            tracing::info!(rules_dir = %dir.display(), "loading YARA rules from configured directory");
            YaraRulesSource::Directory(dir.clone())
        }
        None => YaraRulesSource::Bundled,
    };
    let dir_config = YaraDirectoryConfig {
        max_rule_files: config.yara_max_rule_files,
        max_source_bytes: config.yara_max_rule_source_bytes,
        allow_symlinks: config.yara_allow_rule_symlinks,
    };
    let (text, source_type) = YaraScanner::load_source_text(&source, &dir_config).map_err(|e| {
        let fallback = config_dir.display().to_string();
        match &resolved {
            Some(dir) => format!("failed to load YARA rules from {}: {e}", dir.display()),
            None => format!("failed to load bundled YARA rules (config dir {fallback}): {e}"),
        }
    })?;
    Ok((text, source_type))
}

/// Build the honeypot runtime handle.
///
/// Always returns a handle: disabled, failed, and running are distinct states
/// that `/health` must be able to report. A construction failure is an error
/// log plus a metric, not a silent `None`.
pub async fn build_port_honeypot(
    config: &Arc<RwLock<ConfigManager>>,
) -> Arc<crate::honeypot_port::HoneypotRuntime> {
    let (honeypot_port_config, config_dir, persistence_data_dir) = {
        let config = config.read().await;
        (
            config.main.honeypot_port.clone(),
            config.config_dir.clone(),
            config.main.persistence.data_dir.clone(),
        )
    };

    let data_dir = crate::honeypot_port::resolve_honeypot_data_dir(persistence_data_dir.as_deref());
    let port_honeypot_config = crate::honeypot_port::runtime_config_from_persisted(
        &honeypot_port_config,
        &config_dir,
        &data_dir,
    );

    if !honeypot_port_config.enabled {
        tracing::info!("Port honeypot is disabled");
        let controller = Arc::new(crate::honeypot_port::PortHoneypotController::new(
            port_honeypot_config.clone(),
        ));
        return Arc::new(crate::honeypot_port::HoneypotRuntime::new(
            honeypot_port_config,
            port_honeypot_config,
            None,
            controller,
            None,
            None,
        ));
    }

    if !port_honeypot_config
        .transport_protocols
        .iter()
        .any(|protocol| protocol.eq_ignore_ascii_case("tcp"))
    {
        let error = "honeypot has no supported TCP transport enabled".to_string();
        tracing::warn!("{error}");
        metrics::counter!("honeypot_init_failures_total").increment(1);
        let controller = Arc::new(
            crate::honeypot_port::PortHoneypotController::new(port_honeypot_config.clone())
                .with_init_error(error.clone()),
        );
        return Arc::new(crate::honeypot_port::HoneypotRuntime::new(
            honeypot_port_config,
            port_honeypot_config,
            None,
            controller,
            None,
            Some(error),
        ));
    }

    match PortHoneypotRunner::new(port_honeypot_config.clone()) {
        Ok(runner) => {
            tracing::info!("Port honeypot runner initialized");
            let controller = Arc::new(crate::honeypot_port::PortHoneypotController::from_runner(
                runner.clone(),
            ));
            let mesh_controller = Arc::new(crate::honeypot_port::HoneypotMeshController::new(
                runner.port_manager().clone(),
            ));
            Arc::new(crate::honeypot_port::HoneypotRuntime::new(
                honeypot_port_config,
                port_honeypot_config,
                Some(runner),
                controller,
                Some(mesh_controller),
                None,
            ))
        }
        Err(e) => {
            let error = format!("failed to initialize port honeypot runner: {e}");
            tracing::error!("{error}");
            metrics::counter!("honeypot_init_failures_total").increment(1);
            let controller = Arc::new(
                crate::honeypot_port::PortHoneypotController::new(port_honeypot_config.clone())
                    .with_init_error(error.clone()),
            );
            Arc::new(crate::honeypot_port::HoneypotRuntime::new(
                honeypot_port_config,
                port_honeypot_config,
                None,
                controller,
                None,
                Some(error),
            ))
        }
    }
}

/// Build the ICMP filter manager for admin control and optional host enforcement.
#[cfg(feature = "icmp-filter")]
pub async fn build_icmp_filter(
    shared_config: &Arc<RwLock<ConfigManager>>,
) -> Option<Arc<tokio::sync::RwLock<crate::icmp_filter::IcmpFilterManager>>> {
    let (icmp_config, desired_enabled) = {
        let cfg = shared_config.read().await;
        (cfg.main.icmp_filter.clone(), cfg.main.icmp_filter.enabled)
    };

    match crate::icmp_filter::compose::build_manager_from_app_config(&icmp_config) {
        Ok(mut manager) => {
            crate::icmp_filter::compose::apply_startup_desired_state(&mut manager, desired_enabled);
            tracing::info!(
                desired_enabled,
                "ICMP filter manager initialized for admin control plane"
            );
            Some(Arc::new(tokio::sync::RwLock::new(manager)))
        }
        Err(error) => {
            tracing::error!(
                error = %error,
                "ICMP filter manager failed to initialize; admin ICMP routes will report not_configured"
            );
            None
        }
    }
}

/// Spawn the port-honeypot background task.
pub fn spawn_port_honeypot(
    port_honeypot_runner: Option<Arc<PortHoneypotRunner>>,
) -> Option<tokio::task::JoinHandle<()>> {
    port_honeypot_runner.map(|runner| {
        let runner_clone = runner.clone();
        tokio::spawn(async move {
            runner_clone.run().await;
        })
    })
}

/// Build the rule-feed manager for admin `/rules/*` on this worker.
pub async fn init_rule_feed_for_admin(
    config: &Arc<RwLock<ConfigManager>>,
    unified_server: &UnifiedServer,
) {
    let rule_feed_config = {
        let cfg = config.read().await;
        cfg.main.rule_feed.clone()
    };
    if !rule_feed_config.enabled {
        return;
    }

    match crate::waf::RuleFeedManagerForWaf::new(rule_feed_config) {
        Ok(manager) => {
            // Under the supervisor the fetch loop runs in the parent process;
            // workers still keep a manager so admin status reflects config and
            // any locally applied generation.
            let supervised = std::env::var("SYNVOID_IPC_KEY_FILE").is_ok()
                || std::env::var("SYNVOID_IPC_KEY").is_ok();
            if !supervised {
                manager.start_background_fetching();
            }
            unified_server.set_rule_feed_manager(Some(manager));
        }
        Err(e) => {
            tracing::error!("Rule feed initialization failed: {}", e);
        }
    }
}

#[cfg(all(test, feature = "mesh"))]
mod yara_source_tests {
    use super::*;

    struct FakeProvider {
        version: Option<String>,
        source: Option<String>,
    }

    impl synvoid_upload::YaraRuleSnapshotProvider for FakeProvider {
        fn current_version(&self) -> Option<String> {
            self.version.clone()
        }

        fn current_source(&self) -> Option<String> {
            self.source.clone()
        }
    }

    fn upload_config() -> UploadConfig {
        UploadConfig {
            scan_with_yara: true,
            ..UploadConfig::default()
        }
    }

    #[test]
    fn a_delivered_generation_is_the_initial_source() {
        const MESH_RULES: &str = "rule mesh_initial_source { condition: true }";
        let provider = FakeProvider {
            version: Some("mesh-startup-v1".to_string()),
            source: Some(MESH_RULES.to_string()),
        };

        let (text, source_type) =
            load_upload_rules_source(&upload_config(), Path::new("/nonexistent"), Some(&provider))
                .expect("provider source is used without touching the filesystem");

        assert_eq!(text, MESH_RULES);
        assert_eq!(source_type, YaraRuleSourceType::Mesh);
    }

    #[test]
    fn a_version_without_source_keeps_the_configured_baseline() {
        // A digest-verified generation always carries source text; a provider
        // that reports a version but no source must not blank the rule set.
        let provider = FakeProvider {
            version: Some("mesh-startup-v1".to_string()),
            source: None,
        };

        let (text, source_type) =
            load_upload_rules_source(&upload_config(), Path::new("/nonexistent"), Some(&provider))
                .expect("bundled fallback");

        assert!(!text.is_empty(), "the bundled source is the fallback");
        assert_eq!(source_type, YaraRuleSourceType::Bundled);
    }

    #[test]
    fn no_provider_keeps_the_bundled_baseline() {
        let (text, source_type) =
            load_upload_rules_source(&upload_config(), Path::new("/nonexistent"), None)
                .expect("bundled fallback");

        assert!(!text.is_empty());
        assert_eq!(source_type, YaraRuleSourceType::Bundled);
    }
}
