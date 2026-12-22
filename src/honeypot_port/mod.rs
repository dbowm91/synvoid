//! Compatibility facade for `synvoid_honeypot`.
//!
//! New code should import `synvoid_honeypot` directly. This module remains so older
//! root-crate paths continue to compile during the modularization transition.

use std::path::{Path, PathBuf};

pub use synvoid_honeypot::*;

/// Bridges port-honeypot hits into the WAF threat-level scorer (`record_attack`).
pub struct ThreatLevelPortTelemetry {
    inner: std::sync::Arc<crate::waf::ThreatLevelManager>,
}

impl ThreatLevelPortTelemetry {
    pub fn new(inner: std::sync::Arc<crate::waf::ThreatLevelManager>) -> Self {
        Self { inner }
    }
}

impl synvoid_honeypot::HoneypotTelemetrySink for ThreatLevelPortTelemetry {
    fn on_port_hit(&self, summary: &synvoid_honeypot::PortHoneypotHitSummary) {
        if summary.counts_as_attack {
            self.inner.record_attack();
        }
    }
}

/// Applies scored honeypot intel: threat-level telemetry, local blocks, and mesh announce.
pub struct PortHoneypotIntelBridge {
    #[cfg(feature = "mesh")]
    threat_intel: Option<std::sync::Arc<synvoid_mesh::ThreatIntelligenceManager>>,
    block_store: Option<std::sync::Arc<crate::block_store::BlockStore>>,
    threat_level: Option<std::sync::Arc<crate::waf::ThreatLevelManager>>,
    announced: parking_lot::Mutex<std::collections::HashSet<String>>,
}

impl PortHoneypotIntelBridge {
    pub fn new(
        block_store: Option<std::sync::Arc<crate::block_store::BlockStore>>,
        threat_level: Option<std::sync::Arc<crate::waf::ThreatLevelManager>>,
        #[cfg(feature = "mesh")] threat_intel: Option<
            std::sync::Arc<synvoid_mesh::ThreatIntelligenceManager>,
        >,
    ) -> Self {
        Self {
            #[cfg(feature = "mesh")]
            threat_intel,
            block_store,
            threat_level,
            announced: parking_lot::Mutex::new(std::collections::HashSet::new()),
        }
    }

    #[cfg(feature = "mesh")]
    fn publish_mesh_observation(&self, observation: synvoid_honeypot::HoneypotMeshObservation) {
        let Some(manager) = self.threat_intel.as_ref() else {
            return;
        };
        let threat_type = match observation.indicator_type {
            synvoid_honeypot::IndicatorType::SourceIp => {
                synvoid_mesh::protocol::ThreatType::IpBlock
            }
            _ => synvoid_mesh::protocol::ThreatType::SuspiciousActivity,
        };
        let severity = match observation.severity {
            synvoid_honeypot::SeverityLevel::Critical => {
                synvoid_mesh::protocol::ThreatSeverity::Critical
            }
            synvoid_honeypot::SeverityLevel::High => synvoid_mesh::protocol::ThreatSeverity::High,
            synvoid_honeypot::SeverityLevel::Medium => {
                synvoid_mesh::protocol::ThreatSeverity::Medium
            }
            synvoid_honeypot::SeverityLevel::Low => synvoid_mesh::protocol::ThreatSeverity::Low,
        };
        manager.announce_honeypot_indicator(
            observation.ip,
            threat_type,
            severity,
            observation.to_mesh_reason_json(),
            observation.ttl_seconds,
            &observation.site_scope,
        );
    }

    fn block_locally(&self, outcome: &synvoid_honeypot::PortHoneypotIntelOutcome) {
        let Some(observation) = outcome.mesh_observation.as_ref() else {
            return;
        };
        let Some(store) = self.block_store.as_ref() else {
            return;
        };
        let ttl = observation.ttl_seconds.unwrap_or(3600);
        let reason = observation.to_mesh_reason_json();
        store.block_ip_with_provenance(
            observation.ip,
            &reason,
            ttl,
            &observation.site_scope,
            synvoid_core::block_store::BlockProvenance {
                kind: synvoid_core::block_store::BlockProvenanceKind::LocalHoneypot,
                source: Some(format!("port_honeypot:{}", observation.ip)),
            },
        );
    }
}

impl synvoid_honeypot::HoneypotIntelSink for PortHoneypotIntelBridge {
    fn on_intel_outcome(&self, outcome: &synvoid_honeypot::PortHoneypotIntelOutcome) {
        if outcome.telemetry.counts_as_attack {
            if let Some(level) = self.threat_level.as_ref() {
                level.record_attack();
            }
        }

        if outcome.enforce_local_rate_limit {
            #[cfg(feature = "mesh")]
            if let Some(manager) = self.threat_intel.as_ref() {
                let site_scope = outcome
                    .mesh_observation
                    .as_ref()
                    .map(|o| o.site_scope.as_str())
                    .unwrap_or("global");
                manager.announce_local_rate_limit(
                    outcome.remote_ip,
                    20,
                    60,
                    site_scope.to_string(),
                );
            }
        }

        if outcome.publish_mesh {
            if let Some(key) = &outcome.dedupe_key {
                let mut announced = self.announced.lock();
                if !announced.insert(key.clone()) {
                    return;
                }
            }
            if let Some(observation) = outcome.mesh_observation.clone() {
                #[cfg(feature = "mesh")]
                self.publish_mesh_observation(observation);
            }
        } else if outcome.enforce_local_block {
            let severity_high_or_critical = outcome.mesh_observation.as_ref().is_some_and(|obs| {
                matches!(
                    obs.severity,
                    synvoid_honeypot::SeverityLevel::High
                        | synvoid_honeypot::SeverityLevel::Critical
                )
            });
            #[cfg(feature = "mesh")]
            if severity_high_or_critical {
                if let Some(observation) = outcome.mesh_observation.clone() {
                    self.publish_mesh_observation(observation);
                }
            } else {
                self.block_locally(outcome);
            }
            #[cfg(not(feature = "mesh"))]
            {
                let _ = severity_high_or_critical;
                self.block_locally(outcome);
            }
        }
    }
}

/// Wire per-hit intel creation and enforcement for the port honeypot runner.
pub fn wire_port_honeypot_intel_enforcement(
    runner: Option<&std::sync::Arc<synvoid_honeypot::PortHoneypotRunner>>,
    block_store: Option<std::sync::Arc<crate::block_store::BlockStore>>,
    threat_level: Option<std::sync::Arc<crate::waf::ThreatLevelManager>>,
    origin_node_id: Option<String>,
    mesh_publication_enabled: bool,
    #[cfg(feature = "mesh")] threat_intel: Option<
        std::sync::Arc<synvoid_mesh::ThreatIntelligenceManager>,
    >,
) {
    let Some(runner) = runner else {
        return;
    };
    let bridge = std::sync::Arc::new(PortHoneypotIntelBridge::new(
        block_store,
        threat_level,
        #[cfg(feature = "mesh")]
        threat_intel,
    ));
    runner.set_intel_sink(bridge);
    runner.set_origin_node_id(origin_node_id);
    runner.set_mesh_publication_enabled(mesh_publication_enabled);
}

/// Translate the persisted admin/config DTO into runtime settings while
/// retaining runtime defaults for settings the persisted DTO does not expose.
///
/// Storage resolution order:
/// 1. `storage_path` absolute → used as-is;
/// 2. `storage_path` relative → resolved against the config directory;
/// 3. absent → `<data_dir>/honeypot.db`.
///
/// The data dir is supplied by [`resolve_honeypot_data_dir`]; this function
/// does not read the environment, so the mapping is deterministic and testable.
pub fn runtime_config_from_persisted(
    persisted: &synvoid_config::honeypot_port::HoneypotPortConfig,
    config_dir: &Path,
    data_dir: &Path,
) -> synvoid_honeypot::PortHoneypotConfig {
    let mut runtime = synvoid_honeypot::PortHoneypotConfig::default();
    runtime.enabled = persisted.enabled;
    runtime.site_scope = persisted.site_scope.clone();
    runtime.mesh_control_enabled = persisted.mesh_control_enabled;

    if !persisted.ports.is_empty() {
        runtime.min_port = *persisted.ports.iter().min().unwrap();
        runtime.max_port = *persisted.ports.iter().max().unwrap();
        runtime.num_honeypot_ports = persisted.ports.len();
    }

    runtime.transport_protocols = if persisted.protocols.is_empty() {
        vec!["tcp".to_string()]
    } else {
        persisted.protocols.clone()
    };

    // Exact ports become PortManager's stable mode: simultaneous, no
    // rotation, no random substitution. The protocol detector still chooses
    // the per-connection banner, so the service label is only a responder
    // hint.
    runtime.stable_ports = persisted
        .ports
        .iter()
        .map(|port| synvoid_honeypot::StablePortConfig {
            port: *port,
            service: "auto".to_string(),
            responder: "default".to_string(),
        })
        .collect();

    let storage = match persisted.storage_path.as_deref() {
        Some(path) => {
            let path = Path::new(path);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                config_dir.join(path)
            }
        }
        None => data_dir.join("honeypot.db"),
    };
    runtime.storage.database_path = storage.to_string_lossy().into_owned();

    if let Some(bind) = persisted.bind_address.as_deref() {
        if let Ok(address) = bind.parse() {
            runtime.bind_address = address;
        }
    }

    if let Some(secs) = persisted.rotation_interval_secs {
        runtime.rotation_interval_secs = secs;
        runtime.min_rotation_interval_secs = secs;
        runtime.max_rotation_interval_secs = secs;
    }

    if persisted.enabled {
        apply_edge_deception_profile(&mut runtime);
    }

    runtime
}

/// Map known edge honeypot ports to deterministic mock responders.
pub fn edge_responder_for_port(port: u16) -> (&'static str, &'static str) {
    match port {
        10022 => ("ssh", "mock_ssh"),
        10080 => ("http", "mock_http"),
        13306 => ("mysql", "mock_mysql"),
        16379 => ("redis", "mock_redis"),
        _ => ("auto", "static"),
    }
}

/// Operator defaults from honeypot-mesh-targets: loopback bind, hash-only retention,
/// responder mode with mock protocol servers, AI off.
pub fn apply_edge_deception_profile(runtime: &mut synvoid_honeypot::PortHoneypotConfig) {
    use synvoid_honeypot::{PayloadRetentionMode, ResponseModeConfig, StablePortConfig};

    if runtime.bind_address.is_unspecified() {
        runtime.bind_address = "127.0.0.1".parse().expect("loopback");
    }
    runtime.response_mode.mode = ResponseModeConfig::MODE_RESPONDER.to_string();
    runtime.storage.writer.payload_retention_mode = PayloadRetentionMode::HashOnly;
    runtime.ai_config = None;
    runtime.stable_ports = runtime
        .stable_ports
        .iter()
        .map(|entry| {
            let (service, responder) = edge_responder_for_port(entry.port);
            StablePortConfig {
                port: entry.port,
                service: if entry.service == "auto" {
                    service.to_string()
                } else {
                    entry.service.clone()
                },
                responder: if entry.responder == "default" {
                    responder.to_string()
                } else {
                    entry.responder.clone()
                },
            }
        })
        .collect();
}

/// Late-bound handle to the worker's honeypot controller.
///
/// The composition root creates the slot before the honeypot runtime and
/// fills it once the runtime exists; the mesh transport resolves it at message
/// time. An empty slot is a truthful `Unavailable`, never a panic and never a
/// command applied to a disabled or failed honeypot.
#[cfg(feature = "mesh")]
#[derive(Clone, Default)]
pub struct HoneypotControlSlot {
    inner: std::sync::Arc<
        parking_lot::RwLock<Option<std::sync::Arc<synvoid_honeypot::PortHoneypotController>>>,
    >,
}

#[cfg(feature = "mesh")]
impl HoneypotControlSlot {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, controller: std::sync::Arc<synvoid_honeypot::PortHoneypotController>) {
        *self.inner.write() = Some(controller);
    }

    pub fn clear(&self) {
        *self.inner.write() = None;
    }

    pub fn get(&self) -> Option<std::sync::Arc<synvoid_honeypot::PortHoneypotController>> {
        self.inner.read().clone()
    }

    pub fn is_bound(&self) -> bool {
        self.inner.read().is_some()
    }
}

/// Root implementation of the mesh crate's narrow control seam.
///
/// One instance per worker. It maps the wire command onto this worker's
/// controller, so the admin and mesh paths share one `PortManager` and one
/// truthful status. Worker-local semantics: no IPC fan-out.
#[cfg(feature = "mesh")]
pub struct MeshHoneypotControlSink {
    slot: HoneypotControlSlot,
}

#[cfg(feature = "mesh")]
impl MeshHoneypotControlSink {
    pub fn new(slot: HoneypotControlSlot) -> Self {
        Self { slot }
    }
}

#[cfg(feature = "mesh")]
#[async_trait::async_trait]
impl synvoid_mesh::HoneypotControlSink for MeshHoneypotControlSink {
    async fn apply(
        &self,
        command: synvoid_mesh::HoneypotControlCommandWire,
    ) -> Result<(), synvoid_mesh::HoneypotControlSinkError> {
        use synvoid_mesh::{
            validate_honeypot_control_command, HoneypotControlCommand, HoneypotControlSinkError,
        };

        let controller = self
            .slot
            .get()
            .ok_or(HoneypotControlSinkError::Unavailable)?;

        // `enabled` is the operator's master switch: a mesh command may pause,
        // resume, or cycle a honeypot the operator asked for, but it must not
        // start one the operator disabled.
        let config = controller.get_config();
        if !config.enabled {
            return Err(HoneypotControlSinkError::Unavailable);
        }
        if !config.mesh_control_enabled {
            return Err(HoneypotControlSinkError::Disabled);
        }

        validate_honeypot_control_command(
            command.command,
            command.reason.as_deref(),
            command.duration_secs,
        )
        .map_err(HoneypotControlSinkError::Rejected)?;

        let source = format!("mesh:{}", command.source_node_id);
        let reason = command.reason.clone();
        let duration = command.duration_secs;

        match command.command {
            HoneypotControlCommand::Enable => {
                controller.start().await.map_err(|error| {
                    HoneypotControlSinkError::Failed(format!("enable: {error}"))
                })?;
            }
            HoneypotControlCommand::Disable => {
                controller.stop().await.map_err(|error| {
                    HoneypotControlSinkError::Failed(format!("disable: {error}"))
                })?;
            }
            HoneypotControlCommand::Pause => {
                controller
                    .pause(reason.as_deref().unwrap_or("mesh_control"), duration)
                    .map_err(|error| HoneypotControlSinkError::Failed(format!("pause: {error}")))?;
            }
            HoneypotControlCommand::Resume => {
                controller.resume().map_err(|error| {
                    HoneypotControlSinkError::Failed(format!("resume: {error}"))
                })?;
            }
        }

        // The command's wire label and the peer that issued it are the
        // truthful last-command record; the internal start/stop verb would
        // hide that a peer acted.
        controller.record_control_command(command.command.label(), &source, reason, duration);
        Ok(())
    }
}

/// Resolve the default data directory for the honeypot database.
///
/// This deliberately does **not** use `PlatformPaths::data_dir()`: that helper
/// treats `XDG_DATA_DIRS` (a colon-separated search path) as one directory, so
/// on a host where it is set the result would be a colon-joined, unusable path.
/// Precedence: configured persistence dir, `XDG_DATA_HOME`, a non-root user's
/// `~/.local/share/synvoid`, then `/var/lib/synvoid`.
pub fn resolve_honeypot_data_dir(persistence_data_dir: Option<&str>) -> PathBuf {
    if let Some(dir) = persistence_data_dir.filter(|dir| !dir.trim().is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(dir).join("synvoid");
    }

    #[cfg(unix)]
    let is_root = {
        // SAFETY: geteuid has no preconditions and does not dereference memory.
        unsafe { libc::geteuid() == 0 }
    };
    #[cfg(not(unix))]
    let is_root = false;

    if !is_root {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".local/share/synvoid");
        }
    }

    PathBuf::from("/var/lib/synvoid")
}

/// What the operator asked for, reported by `/health`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HoneypotRequested {
    pub enabled: bool,
    pub ports: Vec<u16>,
    pub protocols: Vec<String>,
    pub bind_address: String,
    /// Basename only — full path stays local to the node.
    pub storage_basename: String,
    pub rotation_interval_secs: u64,
    pub site_scope: String,
}

/// What the process realized, reported by `/health`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HoneypotRealized {
    pub running: bool,
    pub paused: bool,
    pub pause_reason: Option<String>,
    pub active_ports: Vec<u16>,
    pub listener_count: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct HoneypotCapabilities {
    pub config_requested: HoneypotRequested,
    pub realized: HoneypotRealized,
    pub last_error: Option<String>,
}

/// Composition handle for the honeypot.
///
/// Unlike the old `Option<Arc<Runner>>`, this exists in every state (disabled,
/// failed, running), so `/health` can always distinguish "off" from "asked for
/// but not realized".
pub struct HoneypotRuntime {
    pub configured: synvoid_config::honeypot_port::HoneypotPortConfig,
    pub config: synvoid_honeypot::PortHoneypotConfig,
    pub runner: Option<std::sync::Arc<synvoid_honeypot::PortHoneypotRunner>>,
    pub controller: std::sync::Arc<synvoid_honeypot::PortHoneypotController>,
    /// Mesh-facing control facade over the same `PortManager` as the admin
    /// controller. Present when a runner exists; `None` when disabled/failed.
    pub mesh_controller: Option<std::sync::Arc<synvoid_honeypot::HoneypotMeshController>>,
    pub init_error: Option<String>,
}

impl HoneypotRuntime {
    pub fn new(
        configured: synvoid_config::honeypot_port::HoneypotPortConfig,
        config: synvoid_honeypot::PortHoneypotConfig,
        runner: Option<std::sync::Arc<synvoid_honeypot::PortHoneypotRunner>>,
        controller: std::sync::Arc<synvoid_honeypot::PortHoneypotController>,
        mesh_controller: Option<std::sync::Arc<synvoid_honeypot::HoneypotMeshController>>,
        init_error: Option<String>,
    ) -> Self {
        Self {
            configured,
            config,
            runner,
            controller,
            mesh_controller,
            init_error,
        }
    }

    pub fn is_running(&self) -> bool {
        // The controller is the source of truth: enable/disable can replace
        // the runner instance, leaving the startup `runner` field stale.
        self.controller.is_running()
    }

    pub fn active_ports(&self) -> Vec<u16> {
        self.controller.active_ports()
    }

    /// Spawn this runtime's startup runner and hand the task to the controller.
    ///
    /// `build_port_honeypot` must construct the runner before a controller can
    /// exist, so the composition root starts it here, exactly once. The
    /// controller then owns the only task: `PortHoneypotController::stop`
    /// awaits the runner teardown and the writer drain, and worker shutdown
    /// stops the honeypot through the controller instead of aborting a
    /// `legacy_handles` entry (which could drop a queued connection row).
    ///
    /// Returns `false` when there is no runner (disabled or failed startup) or
    /// when a runner task is already owned, so a second call cannot start a
    /// second runner. Must be called from inside the worker runtime; outside
    /// one it logs an error and returns `false` rather than panicking.
    pub fn spawn_owned_runner(&self) -> bool {
        let Some(runner) = self.runner.clone() else {
            return false;
        };
        if self.controller.is_running() || self.controller.has_task() {
            tracing::warn!("Port honeypot runner is already owned; not starting a second task");
            return false;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::error!("Port honeypot startup requires a Tokio runtime; runner not started");
            return false;
        };

        // owner: `PortHoneypotController` — it awaits this task in `stop()`
        // (worker shutdown, admin disable/enable) so the writer drains.
        let task = handle.spawn(async move {
            runner.run().await;
        });
        self.controller.attach_task(task);
        true
    }

    pub fn capabilities(&self) -> HoneypotCapabilities {
        let active_ports = self.active_ports();
        let storage_basename = std::path::Path::new(&self.config.storage.database_path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "honeypot.db".to_string());
        HoneypotCapabilities {
            config_requested: HoneypotRequested {
                enabled: self.configured.enabled,
                ports: self.configured.ports.clone(),
                protocols: self.configured.protocols.clone(),
                bind_address: self.config.bind_address.to_string(),
                storage_basename,
                rotation_interval_secs: self.config.rotation_interval_secs,
                site_scope: self.configured.site_scope.clone(),
            },
            realized: HoneypotRealized {
                running: self.is_running(),
                paused: self.controller.is_paused(),
                pause_reason: self.controller.pause_reason(),
                listener_count: active_ports.len(),
                active_ports,
            },
            last_error: self.init_error.clone().or_else(|| {
                self.controller
                    .get_runner()
                    .and_then(|runner| runner.last_error())
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_honeypot_data_dir, runtime_config_from_persisted, HoneypotRuntime};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;
    use synvoid_config::honeypot_port::HoneypotPortConfig;

    #[cfg(feature = "mesh")]
    use super::{HoneypotControlSlot, MeshHoneypotControlSink};
    use synvoid_honeypot::config::StorageConfig;
    use synvoid_honeypot::{
        PortHoneypotConfig as RuntimeHoneypotConfig, PortHoneypotController, PortHoneypotRunner,
        StablePortConfig,
    };
    #[cfg(feature = "mesh")]
    use synvoid_mesh::{
        HoneypotControlCommand as MeshHoneypotControlCommand, HoneypotControlCommandWire,
        HoneypotControlSink, HoneypotControlSinkError,
    };

    /// Loopback-only runtime config on a probed ephemeral port.
    ///
    /// The runner publishes the *requested* port, so `0` must not be used: it
    /// would be reported as-is and could not be connected to.
    fn loopback_runtime_config() -> (RuntimeHoneypotConfig, u16) {
        let probe =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("probe bind");
        let port = probe.local_addr().expect("probe addr").port();
        drop(probe);

        let config = RuntimeHoneypotConfig {
            enabled: true,
            bind_address: std::net::IpAddr::from([127, 0, 0, 1]),
            min_port: port,
            max_port: port,
            min_rotation_interval_secs: 3600,
            max_rotation_interval_secs: 3600,
            stable_ports: vec![StablePortConfig {
                port,
                service: "auto".to_string(),
                responder: "default".to_string(),
            }],
            storage: StorageConfig {
                database_path: ":memory:".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        (config, port)
    }

    /// Wait (bounded) for the runtime's runner to bind and report running.
    async fn wait_until_realized(runtime: &HoneypotRuntime) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !(runtime.is_running() && !runtime.active_ports().is_empty()) {
            assert!(
                std::time::Instant::now() < deadline,
                "the honeypot runner did not bind: running={} ports={:?}",
                runtime.is_running(),
                runtime.active_ports()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The startup runner is started once and its task belongs to the
    /// controller, so worker shutdown (and admin disable) can await the drain.
    #[tokio::test]
    async fn startup_runner_is_owned_by_the_controller_exactly_once() {
        let (config, port) = loopback_runtime_config();
        let runner = PortHoneypotRunner::new(config.clone()).expect("runner");
        let controller = Arc::new(PortHoneypotController::from_runner(runner.clone()));
        let runtime = HoneypotRuntime::new(
            HoneypotPortConfig::default(),
            config,
            Some(runner.clone()),
            controller.clone(),
            None,
            None,
        );

        assert!(
            !controller.has_task(),
            "building the runtime must not spawn an unowned task"
        );

        assert!(
            runtime.spawn_owned_runner(),
            "the composition root starts the startup runner"
        );
        assert!(
            controller.has_task(),
            "the controller must own the startup runner's task"
        );
        assert!(
            !runtime.spawn_owned_runner(),
            "a second start must be refused, not spawn a second runner"
        );

        wait_until_realized(&runtime).await;
        assert!(runtime.is_running());
        assert_eq!(runtime.active_ports(), vec![port]);
        assert_eq!(runtime.capabilities().realized.listener_count, 1);

        controller.stop().await.expect("stop awaits the owned task");
        assert!(!controller.has_task(), "stop takes and awaits the task");
        assert!(!runtime.is_running());
        assert!(runtime.active_ports().is_empty());

        // Admin disable -> enable: the new runner starts after the old task
        // exited, so the writers never overlap.
        controller.start().await.expect("restart after stop");
        assert!(controller.has_task());
        wait_until_realized(&runtime).await;
        controller.stop().await.expect("final stop drains");
    }

    /// A disabled or failed runtime has no runner and never spawns a task.
    #[tokio::test]
    async fn disabled_runtime_does_not_spawn_a_runner() {
        let (config, _port) = loopback_runtime_config();
        let controller = Arc::new(PortHoneypotController::new(config.clone()));
        let runtime = HoneypotRuntime::new(
            HoneypotPortConfig::default(),
            config,
            None,
            controller.clone(),
            None,
            Some("disabled for the test".to_string()),
        );

        assert!(!runtime.spawn_owned_runner());
        assert!(!controller.has_task());
        assert!(!runtime.is_running());
        assert!(runtime.active_ports().is_empty());
    }

    /// Loopback-only controller with an ephemeral port and in-memory storage.
    #[cfg(feature = "mesh")]
    fn test_controller(mesh_control_enabled: bool) -> Arc<PortHoneypotController> {
        let config = RuntimeHoneypotConfig {
            enabled: true,
            bind_address: std::net::IpAddr::from([127, 0, 0, 1]),
            min_port: 0,
            max_port: 0,
            min_rotation_interval_secs: 3600,
            max_rotation_interval_secs: 3600,
            storage: StorageConfig {
                database_path: ":memory:".to_string(),
                ..Default::default()
            },
            mesh_control_enabled,
            ..Default::default()
        };
        Arc::new(PortHoneypotController::new(config))
    }

    #[cfg(feature = "mesh")]
    fn wire(
        command: MeshHoneypotControlCommand,
        reason: Option<&str>,
        duration_secs: Option<u32>,
        source_node_id: &str,
    ) -> HoneypotControlCommandWire {
        HoneypotControlCommandWire {
            request_id: "req-mesh-1".to_string(),
            command,
            reason: reason.map(|value| value.to_string()),
            duration_secs,
            source_node_id: source_node_id.to_string(),
            timestamp: 1_700_000_000,
        }
    }

    #[cfg(feature = "mesh")]
    #[tokio::test]
    async fn mesh_sink_with_an_empty_slot_is_unavailable() {
        let sink = MeshHoneypotControlSink::new(HoneypotControlSlot::new());
        assert_eq!(
            sink.apply(wire(
                MeshHoneypotControlCommand::Resume,
                None,
                None,
                "node-g"
            ))
            .await,
            Err(HoneypotControlSinkError::Unavailable)
        );
    }

    #[cfg(feature = "mesh")]
    #[tokio::test]
    async fn mesh_sink_rejects_without_the_config_gate() {
        let controller = test_controller(false);
        controller.start().await.expect("test honeypot binds");
        let slot = HoneypotControlSlot::new();
        slot.set(controller.clone());
        let sink = MeshHoneypotControlSink::new(slot);

        assert_eq!(
            sink.apply(wire(
                MeshHoneypotControlCommand::Pause,
                Some("incident"),
                Some(30),
                "node-g"
            ))
            .await,
            Err(HoneypotControlSinkError::Disabled)
        );
        assert!(!controller.is_paused(), "a gated command must not apply");
        controller.stop().await.expect("stop");
    }

    #[cfg(feature = "mesh")]
    #[tokio::test]
    async fn mesh_sink_pause_and_resume_apply_and_report_the_mesh_source() {
        let controller = test_controller(true);
        controller.start().await.expect("test honeypot binds");
        let slot = HoneypotControlSlot::new();
        slot.set(controller.clone());
        let sink = MeshHoneypotControlSink::new(slot);

        sink.apply(wire(
            MeshHoneypotControlCommand::Pause,
            Some("mesh maintenance"),
            Some(60),
            "node-global-a",
        ))
        .await
        .expect("pause applies");

        let status = controller.status();
        assert!(status.paused);
        assert_eq!(status.pause_reason.as_deref(), Some("mesh maintenance"));
        assert_eq!(
            status.last_control_source.as_deref(),
            Some("mesh:node-global-a"),
            "status must name the peer that acted"
        );
        assert!(matches!(
            status.last_control_command,
            Some(synvoid_honeypot::HoneypotControlCommand::Pause { .. })
        ));

        sink.apply(wire(
            MeshHoneypotControlCommand::Resume,
            None,
            None,
            "node-global-a",
        ))
        .await
        .expect("resume applies");
        let status = controller.status();
        assert!(!status.paused);
        assert_eq!(
            status.last_control_source.as_deref(),
            Some("mesh:node-global-a")
        );
        assert!(matches!(
            status.last_control_command,
            Some(synvoid_honeypot::HoneypotControlCommand::Resume)
        ));

        controller.stop().await.expect("stop");
    }

    #[cfg(feature = "mesh")]
    #[tokio::test]
    async fn mesh_sink_disable_and_enable_share_the_controller() {
        let controller = test_controller(true);
        controller.start().await.expect("test honeypot binds");
        let slot = HoneypotControlSlot::new();
        slot.set(controller.clone());
        let sink = MeshHoneypotControlSink::new(slot);

        sink.apply(wire(
            MeshHoneypotControlCommand::Disable,
            None,
            None,
            "node-global-a",
        ))
        .await
        .expect("disable applies");
        assert!(!controller.is_running());
        assert!(controller.active_ports().is_empty());

        sink.apply(wire(
            MeshHoneypotControlCommand::Enable,
            None,
            None,
            "node-global-a",
        ))
        .await
        .expect("enable applies");
        assert!(controller.is_running());
        assert!(!controller.active_ports().is_empty());

        controller.stop().await.expect("stop");
    }

    #[cfg(feature = "mesh")]
    #[tokio::test]
    async fn mesh_sink_rejects_out_of_bounds_commands_without_changing_state() {
        let controller = test_controller(true);
        controller.start().await.expect("test honeypot binds");
        let slot = HoneypotControlSlot::new();
        slot.set(controller.clone());
        let sink = MeshHoneypotControlSink::new(slot);

        let error = sink
            .apply(wire(
                MeshHoneypotControlCommand::Pause,
                Some("too long"),
                Some(0),
                "node-g",
            ))
            .await
            .expect_err("duration 0 must be rejected");
        assert!(matches!(error, HoneypotControlSinkError::Rejected(_)));
        assert!(!controller.is_paused());

        let error = sink
            .apply(wire(
                MeshHoneypotControlCommand::Pause,
                Some(&"x".repeat(257)),
                None,
                "node-g",
            ))
            .await
            .expect_err("oversized reason must be rejected");
        assert!(matches!(error, HoneypotControlSinkError::Rejected(_)));
        assert!(!controller.is_paused());

        let error = sink
            .apply(wire(
                MeshHoneypotControlCommand::Resume,
                Some("not valid here"),
                None,
                "node-g",
            ))
            .await
            .expect_err("resume must not carry a reason");
        assert!(matches!(error, HoneypotControlSinkError::Rejected(_)));

        controller.stop().await.expect("stop");
    }

    #[test]
    fn persisted_defaults_map_to_a_disabled_runtime_and_data_dir_db() {
        let defaults = HoneypotPortConfig::default();
        let runtime = runtime_config_from_persisted(
            &defaults,
            Path::new("/etc/synvoid"),
            Path::new("/var/lib/synvoid"),
        );
        assert!(!runtime.enabled);
        assert_eq!(runtime.site_scope, "global");
        assert_eq!(runtime.min_port, 10022);
        assert_eq!(runtime.max_port, 16379);
        assert_eq!(runtime.num_honeypot_ports, 4);
        assert_eq!(
            runtime.storage.database_path,
            "/var/lib/synvoid/honeypot.db"
        );
    }

    #[test]
    fn explicit_values_resolve_relative_storage_and_rotation() {
        let persisted = HoneypotPortConfig {
            enabled: true,
            ports: vec![2200, 3306],
            protocols: vec!["tcp".into()],
            site_scope: "edge-a".into(),
            storage_path: Some("state/honeypot.db".into()),
            bind_address: Some("127.0.0.1".into()),
            rotation_interval_secs: Some(900),
            mesh_control_enabled: true,
        };
        let runtime = runtime_config_from_persisted(
            &persisted,
            Path::new("/etc/synvoid"),
            Path::new("/var/lib/synvoid"),
        );
        assert!(runtime.enabled);
        assert_eq!(runtime.site_scope, "edge-a");
        assert_eq!((runtime.min_port, runtime.max_port), (2200, 3306));
        assert_eq!(runtime.num_honeypot_ports, 2);
        assert_eq!(runtime.transport_protocols, ["tcp"]);
        assert_eq!(
            runtime.storage.database_path,
            "/etc/synvoid/state/honeypot.db"
        );
        assert_eq!(runtime.bind_address.to_string(), "127.0.0.1");
        assert_eq!(runtime.rotation_interval_secs, 900);
        assert_eq!(runtime.min_rotation_interval_secs, 900);
        assert_eq!(runtime.max_rotation_interval_secs, 900);
        assert!(runtime.mesh_control_enabled);
    }

    #[test]
    fn enabled_runtime_applies_edge_mock_responders() {
        let persisted = HoneypotPortConfig {
            enabled: true,
            ports: vec![10022, 16379],
            ..Default::default()
        };
        let runtime = runtime_config_from_persisted(
            &persisted,
            Path::new("/etc/synvoid"),
            Path::new("/var/lib/synvoid"),
        );
        use synvoid_honeypot::{PayloadRetentionMode, ResponseModeConfig};
        assert_eq!(
            runtime.response_mode.mode,
            ResponseModeConfig::MODE_RESPONDER
        );
        assert_eq!(
            runtime.storage.writer.payload_retention_mode,
            PayloadRetentionMode::HashOnly
        );
        assert_eq!(runtime.bind_address.to_string(), "127.0.0.1");
        let ssh = runtime
            .stable_ports
            .iter()
            .find(|entry| entry.port == 10022)
            .expect("ssh port");
        assert_eq!(ssh.responder, "mock_ssh");
        let redis = runtime
            .stable_ports
            .iter()
            .find(|entry| entry.port == 16379)
            .expect("redis port");
        assert_eq!(redis.responder, "mock_redis");
    }

    #[test]
    fn mesh_control_is_opt_in_by_default() {
        let runtime = runtime_config_from_persisted(
            &HoneypotPortConfig::default(),
            Path::new("/etc/synvoid"),
            Path::new("/var/lib/synvoid"),
        );
        assert!(
            !runtime.mesh_control_enabled,
            "peer control must default to disabled"
        );
    }

    #[test]
    fn absolute_storage_path_is_not_rebased() {
        let mut persisted = HoneypotPortConfig::default();
        persisted.storage_path = Some("/srv/honeypot/db.sqlite".into());
        let runtime = runtime_config_from_persisted(
            &persisted,
            Path::new("/etc/synvoid"),
            Path::new("/var/lib/synvoid"),
        );
        assert_eq!(runtime.storage.database_path, "/srv/honeypot/db.sqlite");
    }

    #[test]
    fn persistence_data_dir_wins_over_the_environment_default() {
        let resolved = resolve_honeypot_data_dir(Some("/srv/synvoid-data"));
        assert_eq!(resolved, Path::new("/srv/synvoid-data"));
    }
}
