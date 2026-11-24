use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sysinfo::System;

use crate::{DrainFlag, RunningFlag};
use synvoid_config::ConfigManager;
use synvoid_ipc::{
    connect_to_supervisor, current_timestamp, IpcStream, Message, RequestLogPayload, WorkerId,
    WorkerMetricsPayload,
};

pub use crate::common::setup_panic_handler;

pub fn collect_current_process_usage() -> (u64, f64) {
    let mut system = System::new_all();
    system.refresh_all();

    let Some(pid) = sysinfo::get_current_pid().ok() else {
        return (0, 0.0);
    };

    let Some(process) = system.process(pid) else {
        return (0, 0.0);
    };

    (process.memory(), process.cpu_usage() as f64)
}

pub struct IpcConnection {
    stream: Arc<Mutex<IpcStream>>,
}

impl IpcConnection {
    /// Connect to the supervisor IPC endpoint.
    ///
    /// **WARNING:** This creates an unsigned connection. The caller must ensure
    /// this is not used for privileged operations. Prefer the async transport
    /// with `connect_to_supervisor_async_signed` for new code.
    pub fn connect(socket_path: &Path) -> Result<Self, std::io::Error> {
        let stream = connect_to_supervisor(socket_path)?;
        Ok(Self {
            stream: Arc::new(Mutex::new(stream)),
        })
    }

    pub fn send(&self, msg: &Message) -> Result<(), std::io::Error> {
        let mut stream = self.stream.lock();
        stream.send(msg)
    }

    pub fn try_recv(&self) -> Result<Option<Message>, std::io::Error> {
        let mut stream = self.stream.lock();
        stream.try_recv()
    }

    pub fn stream(&self) -> Arc<Mutex<IpcStream>> {
        self.stream.clone()
    }
}

pub struct WorkerLifecycle {
    worker_id: WorkerId,
    ipc: Arc<Mutex<IpcStream>>,
    running: RunningFlag,
    start_time: Instant,
}

impl WorkerLifecycle {
    pub fn new(worker_id: WorkerId, ipc: Arc<Mutex<IpcStream>>, running: RunningFlag) -> Self {
        Self {
            worker_id,
            ipc,
            running,
            start_time: Instant::now(),
        }
    }

    pub fn with_running_flag(worker_id: WorkerId, ipc: Arc<Mutex<IpcStream>>) -> Self {
        Self {
            worker_id,
            ipc,
            running: RunningFlag::new(),
            start_time: Instant::now(),
        }
    }

    pub fn send_started(&self, pid: u32, port: Option<u16>) -> Result<(), std::io::Error> {
        let mut ipc = self.ipc.lock();
        ipc.send(&Message::WorkerStarted {
            id: self.worker_id,
            pid,
            port: port.unwrap_or(0),
            timestamp: current_timestamp(),
        })
    }

    pub fn send_ready(&self) -> Result<(), std::io::Error> {
        let mut ipc = self.ipc.lock();
        ipc.send(&Message::WorkerReady { id: self.worker_id })
    }

    pub fn send_heartbeat(&self, metrics: &WorkerMetricsPayload) -> Result<(), std::io::Error> {
        let mut ipc = self.ipc.lock();
        ipc.send(&Message::WorkerHeartbeat {
            id: self.worker_id,
            timestamp: current_timestamp(),
            metrics: metrics.clone(),
        })
    }

    pub fn send_request_log(&self, log: RequestLogPayload) -> Result<(), std::io::Error> {
        let mut ipc = self.ipc.lock();
        ipc.send(&Message::WorkerRequestLog {
            id: self.worker_id,
            log,
        })
    }

    pub fn send_shutdown_complete(&self) -> Result<(), std::io::Error> {
        let mut ipc = self.ipc.lock();
        ipc.send(&Message::WorkerShutdownComplete { id: self.worker_id })
    }

    pub fn uptime_secs(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }

    pub fn is_running(&self) -> bool {
        self.running.is_running()
    }

    pub fn stop(&self) {
        self.running.stop();
    }

    pub fn running_flag(&self) -> &RunningFlag {
        &self.running
    }

    pub fn try_recv_message(&self) -> Result<Option<Message>, std::io::Error> {
        let mut ipc = self.ipc.lock();
        ipc.try_recv()
    }
}

pub fn spawn_heartbeat_loop(
    lifecycle: WorkerLifecycle,
    metrics: Arc<super::metrics::WorkerMetrics>,
    interval_secs: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let heartbeat_interval = Duration::from_secs(interval_secs);
        let mut interval = tokio::time::interval(heartbeat_interval);
        let mut next_heartbeat_at = Instant::now() + heartbeat_interval;

        loop {
            interval.tick().await;

            if !lifecycle.is_running() {
                break;
            }

            let lag_ms = Instant::now()
                .saturating_duration_since(next_heartbeat_at)
                .as_millis() as u64;
            metrics.record_event_loop_lag_ms(lag_ms);
            let (memory_bytes, cpu_percent) = collect_current_process_usage();
            metrics.record_process_usage(memory_bytes, cpu_percent);
            next_heartbeat_at += heartbeat_interval;

            let uptime = lifecycle.uptime_secs();
            let payload = metrics.to_payload(uptime);

            if let Err(e) = lifecycle.send_heartbeat(&payload) {
                tracing::warn!("Failed to send heartbeat: {}", e);
            }
        }
    })
}

pub fn handle_shutdown_message(
    message: &Message,
    lifecycle: &WorkerLifecycle,
    on_shutdown: Option<&dyn Fn()>,
) -> bool {
    match message {
        Message::MasterShutdown {
            graceful,
            timeout_secs,
        } => {
            tracing::info!(
                "Worker {} received shutdown signal (graceful: {}, timeout: {}s)",
                lifecycle.worker_id,
                graceful,
                timeout_secs
            );

            if let Some(callback) = on_shutdown {
                callback();
            }

            lifecycle.stop();

            if let Err(e) = lifecycle.send_shutdown_complete() {
                tracing::warn!(
                    "Worker {} failed to send shutdown complete: {}",
                    lifecycle.worker_id,
                    e
                );
            }
            true
        }
        Message::MasterHealthCheck { timestamp } => {
            let now = current_timestamp();
            const MAX_AGE_SECS: u64 = 30;
            const MAX_FUTURE_SECS: u64 = 5;
            if *timestamp > now.saturating_sub(MAX_AGE_SECS) && *timestamp <= now + MAX_FUTURE_SECS
            {
                if let Err(e) = lifecycle.ipc.lock().send(&Message::HealthCheckAck {
                    timestamp: *timestamp,
                }) {
                    tracing::warn!(
                        "Worker {} failed to send health check ack: {}",
                        lifecycle.worker_id,
                        e
                    );
                }
            } else {
                tracing::warn!(
                    "Worker {} rejected health check with invalid timestamp: {} (now: {})",
                    lifecycle.worker_id,
                    timestamp,
                    now
                );
            }
            false
        }
        Message::MasterConfigReload { config_path } => {
            tracing::info!(
                "Worker {} received config reload: {} (restart required for this worker type)",
                lifecycle.worker_id,
                config_path
            );
            false
        }
        Message::MasterYaraRulesUpdate {
            version,
            rules_text,
            digest_sha256,
        } => {
            if let Err(error) = apply_mesh_yara_rules_update(version, rules_text, digest_sha256) {
                tracing::warn!(
                    worker_id = lifecycle.worker_id.0,
                    version = %version,
                    error = %error,
                    "Worker rejected the supervisor YARA rule generation; previous generation retained"
                );
            }
            false
        }
        _ => false,
    }
}

/// Short, log-safe digest prefix (never the rule text).
#[cfg(feature = "mesh")]
fn digest_prefix(digest_sha256: &str) -> &str {
    let end = digest_sha256
        .char_indices()
        .nth(12)
        .map(|(idx, _)| idx)
        .unwrap_or(digest_sha256.len());
    &digest_sha256[..end]
}

/// Apply a supervisor-pushed mesh YARA rule generation.
///
/// Order matters and is deliberately fail-closed:
///
/// 1. the input is bounded again at the consumer (the IPC decode bound is the
///    first gate, this is the second);
/// 2. `sha256(rules_text)` must equal the supervisor's digest;
/// 3. the selected executor compiles the source text locally. Success stores
///    the generation in the worker-local snapshot; a compile failure records
///    the error and leaves both the snapshot and the active executor
///    generation untouched, so the worker never ends up without rules.
///
/// A worker that has not built its upload validator yet (startup ordering)
/// stores the verified generation instead; `init_waf` then uses it as the
/// initial source. No compiled bytes are involved at any point.
#[cfg(feature = "mesh")]
pub fn apply_mesh_yara_rules_update(
    version: &str,
    rules_text: &str,
    digest_sha256: &str,
) -> Result<(), String> {
    let snapshot = crate::waf::yara_rule_snapshot();
    let validator = crate::waf::get_upload_validator();
    apply_mesh_yara_rules_update_to(
        snapshot.as_ref(),
        validator.as_deref(),
        version,
        rules_text,
        digest_sha256,
    )
}

/// Testable core of [`apply_mesh_yara_rules_update`].
///
/// Takes the snapshot and validator explicitly so unit tests never touch the
/// process-wide `OnceLock`s (and therefore cannot interfere with each other).
#[cfg(feature = "mesh")]
fn apply_mesh_yara_rules_update_to(
    snapshot: &crate::waf::yara_snapshot::WorkerYaraRuleSnapshot,
    validator: Option<&synvoid_upload::UploadValidator>,
    version: &str,
    rules_text: &str,
    digest_sha256: &str,
) -> Result<(), String> {
    use synvoid_ipc::ipc::{MAX_YARA_RULES_TEXT_BYTES, MAX_YARA_RULES_VERSION_LEN};

    if version.is_empty() || version.len() > MAX_YARA_RULES_VERSION_LEN {
        let message = format!(
            "invalid YARA rule version length {} (expected 1..={MAX_YARA_RULES_VERSION_LEN})",
            version.len()
        );
        snapshot.record_error(message.clone());
        return Err(message);
    }
    if rules_text.len() > MAX_YARA_RULES_TEXT_BYTES {
        let message = format!(
            "YARA rule text {} bytes exceeds the {} byte bound",
            rules_text.len(),
            MAX_YARA_RULES_TEXT_BYTES
        );
        snapshot.record_error(message.clone());
        return Err(message);
    }

    let computed = synvoid_upload::compute_sha256(rules_text.as_bytes());
    if computed != digest_sha256 {
        let message = format!(
            "YARA rule digest mismatch for version {version}: supervisor {} / computed {}",
            digest_prefix(digest_sha256),
            digest_prefix(&computed)
        );
        snapshot.record_error(message.clone());
        synvoid_upload::metrics::increment_yara_reload_failure();
        tracing::warn!(
            version = %version,
            supervisor_digest = %digest_prefix(digest_sha256),
            computed_digest = %digest_prefix(&computed),
            "Rejected supervisor YARA rule generation with a mismatched digest; previous generation retained"
        );
        return Err(message);
    }

    let generation = crate::waf::yara_snapshot::WorkerYaraRuleGeneration {
        version: version.to_string(),
        source: rules_text.to_string(),
        digest_sha256: computed.clone(),
    };

    let Some(validator) = validator else {
        // Startup ordering: the IPC loop can observe an update before the
        // upload validator exists. Store it; `init_waf` compiles it.
        snapshot.store(generation);
        tracing::info!(
            version = %version,
            digest_prefix = %digest_prefix(&computed),
            bytes = rules_text.len(),
            "Stored supervisor YARA rule generation for the initial upload validator load"
        );
        return Ok(());
    };

    match validator.apply_yara_rules_source(version, rules_text) {
        Ok(()) => {
            snapshot.store(generation);
            tracing::info!(
                version = %version,
                digest_prefix = %digest_prefix(&computed),
                bytes = rules_text.len(),
                mode = validator.capabilities().realized.mode,
                "Applied supervisor YARA rule generation"
            );
            Ok(())
        }
        Err(error) => {
            let message = format!(
                "failed to compile YARA rule version {version} in the selected executor: {error}"
            );
            snapshot.record_error(message.clone());
            tracing::warn!(
                version = %version,
                digest_prefix = %digest_prefix(&computed),
                error = %error,
                "Supervisor YARA rule generation failed to compile; previous generation retained"
            );
            Err(message)
        }
    }
}

/// Non-mesh builds have no supervisor YARA rule authority; ignore the message
/// without panicking (a standalone deployment never receives one).
#[cfg(not(feature = "mesh"))]
pub fn apply_mesh_yara_rules_update(
    _version: &str,
    _rules_text: &str,
    _digest_sha256: &str,
) -> Result<(), String> {
    tracing::warn!("Ignoring a supervisor YARA rule update in a build without mesh support");
    Ok(())
}

use synvoid_ipc::ipc_transport::IpcStream as AsyncIpcStream;
use tokio::sync::Mutex as TokioMutex;

#[derive(Clone)]
pub struct AsyncWorkerState {
    pub worker_id: WorkerId,
    pub ipc: Arc<TokioMutex<AsyncIpcStream>>,
    pub running: RunningFlag,
    pub draining: DrainFlag,
    pub start_time: Instant,
}

impl AsyncWorkerState {
    pub fn new(worker_id: WorkerId, ipc: Arc<TokioMutex<AsyncIpcStream>>) -> Self {
        Self {
            worker_id,
            ipc,
            running: RunningFlag::new(),
            draining: DrainFlag::new(),
            start_time: Instant::now(),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }
}

pub fn load_config(config_path: &std::path::Path) -> ConfigManager {
    let mut config_manager = ConfigManager::new(config_path.to_path_buf());
    let main_config_path = config_path.join("main.toml");

    if let Err(e) = config_manager.load_main(&main_config_path) {
        tracing::warn!("Failed to load main config: {}, using defaults", e);
    }

    config_manager.discover_sites();
    config_manager
}

#[cfg(all(test, feature = "mesh"))]
mod yara_delivery_tests {
    use super::*;
    use crate::waf::yara_snapshot::WorkerYaraRuleSnapshot;
    use synvoid_upload::YaraRuleSnapshotProvider;

    const RULE_V1: &str = "rule mesh_gen_one { condition: true }";
    const RULE_V2: &str = "rule mesh_gen_two { condition: true }";

    fn digest(text: &str) -> String {
        synvoid_upload::compute_sha256(text.as_bytes())
    }

    fn apply(
        snapshot: &WorkerYaraRuleSnapshot,
        version: &str,
        rules_text: &str,
        digest_sha256: &str,
    ) -> Result<(), String> {
        // `None` validator stands in for the pre-validator startup window: the
        // generation is stored and compiled by `init_waf`.
        apply_mesh_yara_rules_update_to(snapshot, None, version, rules_text, digest_sha256)
    }

    #[test]
    fn verified_generation_is_stored_for_the_initial_validator_load() {
        let snapshot = WorkerYaraRuleSnapshot::shared();
        apply(&snapshot, "mesh-v1", RULE_V1, &digest(RULE_V1)).unwrap();

        assert_eq!(snapshot.current_version().as_deref(), Some("mesh-v1"));
        assert_eq!(snapshot.current_source().as_deref(), Some(RULE_V1));
        assert_eq!(snapshot.last_error(), None);
    }

    #[test]
    fn digest_mismatch_retains_the_previous_generation() {
        let snapshot = WorkerYaraRuleSnapshot::shared();
        apply(&snapshot, "mesh-v1", RULE_V1, &digest(RULE_V1)).unwrap();

        let error = apply(&snapshot, "mesh-v2", RULE_V2, &digest(RULE_V1)).unwrap_err();

        assert!(error.contains("digest mismatch"), "{error}");
        assert_eq!(
            snapshot.current_version().as_deref(),
            Some("mesh-v1"),
            "a rejected generation must not replace the active one"
        );
        assert_eq!(snapshot.current_source().as_deref(), Some(RULE_V1));
        assert!(snapshot
            .last_error()
            .as_deref()
            .unwrap_or_default()
            .contains("digest mismatch"));
    }

    #[test]
    fn oversized_rule_text_is_rejected_before_it_is_stored() {
        let snapshot = WorkerYaraRuleSnapshot::shared();
        let oversized = "a".repeat(synvoid_ipc::ipc::MAX_YARA_RULES_TEXT_BYTES + 1);
        let error = apply(&snapshot, "mesh-v1", &oversized, &digest(&oversized)).unwrap_err();

        assert!(error.contains("exceeds"), "{error}");
        assert!(!snapshot.has_generation());
        assert!(snapshot.last_error().is_some());
    }

    #[test]
    fn invalid_versions_are_rejected() {
        let snapshot = WorkerYaraRuleSnapshot::shared();
        assert!(apply(&snapshot, "", RULE_V1, &digest(RULE_V1)).is_err());

        let too_long = "v".repeat(synvoid_ipc::ipc::MAX_YARA_RULES_VERSION_LEN + 1);
        let error = apply(&snapshot, &too_long, RULE_V1, &digest(RULE_V1)).unwrap_err();
        assert!(error.contains("version length"), "{error}");
        assert!(!snapshot.has_generation());
    }

    #[test]
    fn a_second_verified_generation_replaces_the_first() {
        let snapshot = WorkerYaraRuleSnapshot::shared();
        apply(&snapshot, "mesh-v1", RULE_V1, &digest(RULE_V1)).unwrap();
        apply(&snapshot, "mesh-v2", RULE_V2, &digest(RULE_V2)).unwrap();

        assert_eq!(snapshot.current_version().as_deref(), Some("mesh-v2"));
        assert_eq!(snapshot.current_source().as_deref(), Some(RULE_V2));
        assert_eq!(snapshot.last_error(), None);
    }

    #[test]
    fn digest_prefix_never_exposes_the_full_digest() {
        assert_eq!(digest_prefix("0123456789abcdef0123"), "0123456789ab");
        assert_eq!(digest_prefix("short"), "short");
    }
}
