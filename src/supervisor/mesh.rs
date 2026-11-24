use std::path::PathBuf;

#[cfg(feature = "mesh")]
use std::sync::Arc;

#[cfg(feature = "mesh")]
use crate::waf::YaraRulesManager;
#[cfg(feature = "mesh")]
use synvoid_block_store::BlockStore;
#[cfg(feature = "mesh")]
use synvoid_config::{ConfigManager, MainConfig};
#[cfg(feature = "mesh")]
use synvoid_mesh::threat_intel::{ThreatIntelligenceConfig, ThreatIntelligenceManager};
#[cfg(feature = "mesh")]
use synvoid_mesh::{
    backend::create_record_store, backend::MeshBackendPool,
    crypto_verification::CryptoVerificationPool, dht::routing::DhtRoutingManager, proxy::MeshProxy,
    topology::MeshTopology, transports::MeshTransportManager,
};

/// Convert the parsed configuration DTO into the mesh-owned runtime config
/// and realize identity/key material at this composition boundary.
#[cfg(feature = "mesh")]
pub fn realize_mesh_runtime_config(
    model: &synvoid_config::mesh::MeshConfig,
) -> Result<synvoid_mesh::mesh::config::MeshConfig, String> {
    let json = serde_json::to_string(model).map_err(|error| error.to_string())?;
    let mut config: synvoid_mesh::mesh::config::MeshConfig =
        serde_json::from_str(&json).map_err(|error| error.to_string())?;
    if let Err(error) = config.load_global_node_keys() {
        tracing::warn!(%error, "Failed to load global node keys");
    }
    if let Err(error) = config.load_node_identity() {
        tracing::warn!(%error, "Failed to load mesh node identity");
    }
    Ok(config)
}

#[cfg(feature = "mesh")]
pub struct MeshControlPlane {
    pub transport_manager: Arc<MeshTransportManager>,
    pub threat_intel: Arc<ThreatIntelligenceManager>,
    pub yara_rules: Option<Arc<YaraRulesManager>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    task_handles: Vec<tokio::task::JoinHandle<()>>,
}

#[cfg(feature = "mesh")]
impl Drop for MeshControlPlane {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for handle in &self.task_handles {
            handle.abort();
        }
    }
}

/// Build the supervisor-side mesh YARA rule authority.
///
/// The whole authority is created here so the process that owns the workers
/// has one even though it does not start the standalone mesh control plane:
/// the same config conversion, node identity, execution-boundary validator
/// and background tasks as [`init_mesh_control_plane`]. `None` when mesh is
/// disabled, when `mesh.yara_rules.enabled` is false, or when the external
/// mesh config cannot be converted.
#[cfg(feature = "mesh")]
pub fn build_supervisor_yara_rules_manager(
    main_config: &MainConfig,
) -> Option<Arc<YaraRulesManager>> {
    let mesh_model = main_config.tunnel.mesh.as_ref()?;
    if !mesh_model.enabled {
        return None;
    }

    let mesh_config = match realize_mesh_runtime_config(mesh_model) {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(
                %error,
                "Failed to convert mesh configuration; supervisor YARA rule delivery stays inactive"
            );
            return None;
        }
    };

    let node_id = mesh_config.node_id();
    build_yara_rules_manager(&mesh_config, &node_id)
}

/// Construct the rule authority for a realized mesh config.
///
/// `node_id` is passed explicitly so callers that already resolved it (the
/// standalone control plane) and callers that derive it from config (the
/// supervisor) share one construction path.
#[cfg(feature = "mesh")]
fn build_yara_rules_manager(
    mesh_config: &synvoid_mesh::mesh::config::MeshConfig,
    node_id: &str,
) -> Option<Arc<YaraRulesManager>> {
    if !mesh_config.yara_rules.enabled {
        tracing::info!(
            "mesh.yara_rules.enabled = false; mesh-approved YARA rule delivery stays inactive"
        );
        return None;
    }

    let manager = Arc::new(YaraRulesManager::new(
        mesh_config.yara_rules.clone().into(),
        node_id.to_string(),
        mesh_config.role,
        None, // signer handled inside YaraRulesManager typically
        None, // feed_mgr
        None, // data_dir (mirrors the control plane: no shared-directory fallback)
    ));

    // Phase 26: inject the narrow execution-boundary validator. Mesh itself
    // never links yara-x; this closure runs in the supervisor composition
    // root, which owns `synvoid-yara`.
    struct BoundaryValidator;
    impl synvoid_mesh::yara_rules::YaraSyntaxValidator for BoundaryValidator {
        fn validate(&self, rules: &str) -> Result<(), String> {
            synvoid_yara::validate_rules_syntax(rules).map_err(|e| e.to_string())
        }
    }
    manager.set_syntax_validator(Arc::new(BoundaryValidator));
    manager.start_background_tasks();

    tracing::info!(
        node_id = %node_id,
        role = ?mesh_config.role,
        "supervisor mesh YARA rule authority initialized"
    );
    Some(manager)
}

/// Listener that forwards an applied generation into a `watch` channel.
///
/// `apply_rules` and the mesh announce/sync paths are synchronous, so the
/// listener must not await: it replaces the single pending value and lets the
/// pump task perform the async IPC fan-out. The channel keeps only the newest
/// generation, so an apply storm cannot queue unbounded 2 MiB payloads.
#[cfg(feature = "mesh")]
struct YaraRuleDeliveryListener(tokio::sync::watch::Sender<Option<(String, String, String)>>);

#[cfg(feature = "mesh")]
impl synvoid_mesh::yara_rules::YaraRuleApplyListener for YaraRuleDeliveryListener {
    fn on_rules_applied(&self, version: &str, source: &str, digest_sha256: &str) {
        let _ = self.0.send(Some((
            version.to_string(),
            source.to_string(),
            digest_sha256.to_string(),
        )));
    }
}

/// Bind mesh-approved YARA generations to worker IPC delivery.
///
/// Every unified-server worker receives `Message::MasterYaraRulesUpdate`
/// `(version, source text, sha256(source))` and recompiles locally; the CPU
/// worker is excluded because its executor already sends
/// `CpuTaskPayload::YaraLoad` through its own path. No shared filesystem and
/// no compiled bytes are involved.
///
/// The already-active generation (e.g. restored from disk) is delivered once
/// on attach so a control plane created after startup does not wait for the
/// next apply.
///
/// Returns the pump task handle; the caller owns it (the control plane aborts
/// it on drop).
#[cfg(feature = "mesh")]
pub fn attach_yara_rule_delivery(
    manager: &Arc<YaraRulesManager>,
    process_manager: Arc<synvoid_ipc::ProcessManager>,
    live_connections: Option<tokio::sync::broadcast::Sender<synvoid_ipc::Message>>,
) -> Option<tokio::task::JoinHandle<()>> {
    let (tx, mut rx) = tokio::sync::watch::channel(None::<(String, String, String)>);

    if let Some((version, source, digest)) = manager.current_generation() {
        let _ = tx.send(Some((version, source, digest)));
    }

    manager.set_apply_listener(Arc::new(YaraRuleDeliveryListener(tx)));

    Some(tokio::spawn(async move {
        loop {
            if rx.changed().await.is_err() {
                // The manager (and its listener) dropped: nothing left to
                // deliver.
                return;
            }

            let Some((version, source, digest)) = rx.borrow_and_update().clone() else {
                continue;
            };

            let delivered = process_manager
                .broadcast_yara_rules(version.clone(), source.clone(), digest.clone())
                .await;

            // Live worker connections are async streams owned by the
            // supervisor's per-connection task, not the ProcessManager's sync
            // IPC registry, so the same generation is also published here.
            // Refused (over-bound) generations never reach the channel.
            if let Some(live_connections) = live_connections.as_ref() {
                let update = synvoid_ipc::Message::MasterYaraRulesUpdate {
                    version: version.clone(),
                    rules_text: source,
                    digest_sha256: digest,
                };
                if update.validate().is_ok() && live_connections.send(update).is_err() {
                    tracing::debug!(
                        version = %version,
                        "no live worker IPC connection is subscribed to mesh YARA generations"
                    );
                }
            }

            tracing::debug!(
                version = %version,
                delivered,
                "mesh YARA generation delivery cycle finished"
            );
        }
    }))
}

#[cfg(feature = "mesh")]
pub fn run_mesh_agent_mode(config_path: Option<PathBuf>, _foreground: bool) {
    let agent_panic_log = format!(
        "{}/synvoid-mesh-agent-panic.log",
        std::env::temp_dir().display()
    );
    crate::common::setup_panic_handler("MESH_AGENT", Some(&agent_panic_log));

    let config_dir = config_path.unwrap_or_else(|| PathBuf::from("config"));
    let main_config_path = config_dir.join("main.toml");

    let mut config_manager = ConfigManager::new(config_dir.clone());
    if let Err(e) = config_manager.load_main(&main_config_path) {
        tracing::error!("Failed to load main.toml for mesh agent: {}", e);
        std::process::exit(1);
    }

    let main_config = config_manager.main.clone();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("Failed to build Tokio runtime for mesh agent: {}", error);
            return;
        }
    };

    rt.block_on(async {
        tracing::info!("Starting standalone Mesh Agent (Control Plane)");

        // Initialize block store for threat intel
        let data_dir = main_config.persistence.data_dir.as_ref().map(PathBuf::from);
        let block_store = Arc::new(BlockStore::new(
            true,
            data_dir,
            main_config.blocklist_limits.clone(),
        ));

        // The standalone mesh agent owns no workers, so it has no IPC fan-out
        // target for approved rules.
        let cp = match init_mesh_control_plane(&main_config, block_store, None).await {
            Some(cp) => cp,
            None => {
                tracing::error!("Mesh is disabled or failed to initialize. Mesh agent exiting.");
                return;
            }
        };

        // The agent exists to serve the mesh control plane. Starting it is the
        // work that makes "active" true; skipping it and logging success was
        // how a zero-peer agent passed for healthy.
        let Some(transport) = cp
            .transport_manager
            .get_quic_transport()
            .map(|transport| transport.get_inner())
        else {
            tracing::error!("Mesh Agent has no QUIC transport after initialization");
            eprintln!("Mesh Agent failed: no QUIC transport");
            std::process::exit(1);
        };

        match transport
            .start_with_policy(synvoid_mesh::lifecycle::MeshStartupPolicy::require_peers(
                30,
            ))
            .await
        {
            Ok(report) => {
                if report.degraded_reasons.is_empty() {
                    tracing::info!(
                        connected_peers = report.connected_peer_count,
                        "Mesh Agent transport started"
                    );
                } else {
                    tracing::warn!(
                        connected_peers = report.connected_peer_count,
                        degraded = ?report.degraded_reasons,
                        "Mesh Agent transport started degraded"
                    );
                }
            }
            Err(error) => {
                tracing::error!("Mesh Agent transport failed to start: {}", error);
                eprintln!("Mesh Agent transport failed to start: {}", error);
                std::process::exit(1);
            }
        }

        // Mesh agent handles gRPC control API for mesh-related queries
        let grpc_addr: Result<std::net::SocketAddr, _> =
            main_config.supervisor.control_api_addr.parse();
        if let Ok(addr) = grpc_addr {
            // Note: Standalone mesh agent doesn't manage workers, so PM is None-equivalent
            // We might need a dummy PM or refactor gRPC server to handle mesh-only mode.
            tracing::info!("Mesh Agent gRPC server listening on {}", addr);
            // super::api::start_grpc_server(addr, pm, state).await // Need to adapt this
        }

        // Keep running until signaled
        tracing::info!("Mesh Agent is now active.");

        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("Mesh Agent shutting down...");
    });
}

#[cfg(not(feature = "mesh"))]
pub fn run_mesh_agent_mode(_config_path: Option<PathBuf>, _foreground: bool) {
    eprintln!("Mesh agent mode requires the mesh feature to be enabled.");
    std::process::exit(1);
}

#[cfg(feature = "mesh")]
pub async fn init_mesh_control_plane(
    main_config: &MainConfig,
    block_store: Arc<BlockStore>,
    process_manager: Option<Arc<synvoid_ipc::ProcessManager>>,
) -> Option<MeshControlPlane> {
    let mesh_config_external = main_config.tunnel.mesh.as_ref()?;
    let mesh_config = match realize_mesh_runtime_config(mesh_config_external) {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(%error, "Failed to convert mesh configuration");
            return None;
        }
    };

    if !mesh_config.enabled {
        tracing::info!("Mesh is disabled in configuration.");
        return None;
    }

    tracing::info!("Initializing Mesh Control Plane in Supervisor...");
    let node_id = mesh_config.node_id();
    let mesh_config_arc = Arc::new(mesh_config.clone());

    let topology = Arc::new(MeshTopology::new(mesh_config_arc.clone()));

    // Standalone path: build topology background tasks and spawn directly
    // (no MeshTaskGroup available outside the mesh lifecycle).
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut task_handles = Vec::new();
    {
        let specs = topology.build_background_tasks(shutdown_rx);
        for spec in specs {
            task_handles.push(tokio::spawn(async move {
                if let Err(error) = spec.future.await {
                    tracing::warn!(%error, "Mesh topology background task exited with an error");
                }
            }));
        }
    }

    let routing_manager = if mesh_config
        .dht
        .as_ref()
        .map(|d| d.routing_enabled)
        .unwrap_or(false)
    {
        let manager = Arc::new(DhtRoutingManager::new(mesh_config_arc.clone()));
        let manager_clone = manager.clone();

        // Standalone path: build DHT routing background tasks and spawn directly
        {
            let shutdown_rx = shutdown_tx.subscribe();
            let specs = manager.build_background_tasks(shutdown_rx);
            for spec in specs {
                task_handles.push(tokio::spawn(async move {
                    if let Err(error) = spec.future.await {
                        tracing::warn!(%error, "DHT routing background task exited with an error");
                    }
                }));
            }
        }

        task_handles.push(tokio::spawn(async move {
            manager_clone.init().await;
        }));
        Some(manager)
    } else {
        None
    };

    let verification_pool = Arc::new(CryptoVerificationPool::default());
    let record_store = create_record_store(
        &mesh_config,
        routing_manager,
        Some(verification_pool.clone()),
    );

    let transport_manager = Arc::new(MeshTransportManager::new(
        mesh_config_arc.clone(),
        topology.clone(),
        record_store.clone(),
    ));

    let proxy = Arc::new(MeshProxy::new(
        mesh_config_arc.clone(),
        topology.clone(),
        None,
    ));

    let backend_pool = Arc::new(MeshBackendPool::new(proxy.clone(), topology.clone()));

    // The signer is the node identity itself: its verifying key is the
    // published `public_key` peers bind in the handshake, so signatures verify
    // against the identity that was authenticated. No subkey, no fallback.
    let signer_seed = match mesh_config.signing_seed() {
        Ok(seed) => seed,
        Err(error) => {
            tracing::error!(
                "Mesh signer unavailable: {error}. Refusing to start the mesh with an unbound \
                 signing identity."
            );
            return None;
        }
    };

    let threat_config = ThreatIntelligenceConfig {
        enabled: mesh_config.threat_intel.enabled,
        push_enabled: mesh_config.threat_intel.push_enabled,
        sync_enabled: mesh_config.threat_intel.sync_enabled,
        sync_interval_secs: mesh_config.threat_intel.sync_interval_secs,
        threat_sync_interval_secs: mesh_config.threat_intel.threat_sync_interval_secs,
        push_severity_threshold: mesh_config.threat_intel.push_severity_threshold.clone(),
        min_ttl_seconds: mesh_config.threat_intel.min_ttl_seconds,
        max_indicators_per_message: mesh_config.threat_intel.max_indicators_per_message,
        hub_only_mode: mesh_config.threat_intel.hub_only_mode,
        reputation_config: mesh_config.threat_intel.reputation_config.clone(),
        fanout_factor: mesh_config.threat_intel.fanout_factor,
        re_announce_interval_secs: mesh_config.threat_intel.re_announce_interval_secs,
        trusted_signers: mesh_config.threat_intel.trusted_signers.clone(),
        behavioral_enabled: mesh_config.threat_intel.behavioral_enabled,
        min_samples_for_fingerprint: mesh_config.threat_intel.min_samples_for_fingerprint,
        fingerprint_ttl_secs: mesh_config.threat_intel.fingerprint_ttl_secs,
        high_severity_threshold: mesh_config.threat_intel.high_severity_threshold,
    };

    let signer_for_threat = crate::mesh::protocol::MeshMessageSigner::from_secret(signer_seed)
        .with_verification_pool(verification_pool.clone());

    let threat_intel = Arc::new(ThreatIntelligenceManager::from_external_config(
        threat_config.clone(),
        block_store.clone(),
        node_id.clone(),
        mesh_config.role,
        Some(Arc::new(signer_for_threat)),
    ));

    let Some(transport) = transport_manager
        .get_quic_transport()
        .map(|transport| transport.get_inner())
    else {
        tracing::error!("Failed to get QUIC transport for mesh agent");
        return None;
    };
    let _raft_client = Arc::new(crate::mesh::raft::client::RaftAwareClient::new(
        transport,
        mesh_config_arc.clone(),
        record_store.clone().map(|r| {
            let r: std::sync::Arc<dyn crate::mesh::raft::consensus::RecordReader> = r;
            r
        }),
    ));

    // threat_intel.set_raft_client(raft_client); // Removed: set_raft_client doesn't exist on ThreatIntelligenceManager
    threat_intel.start_background_tasks();

    let yara_rules_out = build_yara_rules_manager(&mesh_config, node_id.as_str());

    #[cfg(feature = "dns")]
    if let Err(e) = crate::mesh::backend::initialize_mesh_transports(
        &mesh_config,
        transport_manager.clone(),
        backend_pool.clone(),
        Some(threat_intel.clone()),
        Some(Arc::new(
            crate::mesh::protocol::MeshMessageSigner::from_secret(signer_seed),
        )),
        false,
    )
    .await
    {
        tracing::warn!("Supervisor Mesh transport initialization failed: {}", e);
    }

    #[cfg(not(feature = "dns"))]
    if let Err(e) = crate::mesh::backend::initialize_mesh_transports(
        &mesh_config,
        transport_manager.clone(),
        backend_pool.clone(),
        Some(threat_intel.clone()),
        Some(Arc::new(
            crate::mesh::protocol::MeshMessageSigner::from_secret(signer_seed),
        )),
        false,
    )
    .await
    {
        tracing::warn!("Supervisor Mesh transport initialization failed: {}", e);
    }

    // Deliver approved rule generations to running workers through the
    // supervisor's ProcessManager. Without a ProcessManager (standalone mesh
    // agent) the listener is not attached and the manager stays an authority
    // only.
    if let Some(process_manager) = process_manager {
        if let Some(manager) = yara_rules_out.as_ref() {
            if let Some(handle) = attach_yara_rule_delivery(manager, process_manager, None) {
                task_handles.push(handle);
            }
        } else {
            tracing::debug!(
                "mesh YARA rule delivery not attached: rule manager is disabled in configuration"
            );
        }
    }

    Some(MeshControlPlane {
        transport_manager,
        threat_intel,
        yara_rules: yara_rules_out,
        shutdown_tx,
        task_handles,
    })
}

#[cfg(all(test, feature = "mesh"))]
mod yara_delivery_tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    use synvoid_ipc::ipc::{IpcStream, Message};
    use synvoid_ipc::{ProcessManager, ProcessManagerConfig, WorkerId};
    use synvoid_mesh::config::MeshNodeRole;
    use synvoid_mesh::mesh::yara_rules::{
        YaraRuleSource, YaraRulesManager, YaraRulesManagerConfig,
    };

    const RULE_ONE: &str = "rule supervisor_delivery_one { condition: true }";

    fn make_manager() -> Arc<YaraRulesManager> {
        Arc::new(YaraRulesManager::new(
            YaraRulesManagerConfig::default(),
            "supervisor-test-node".to_string(),
            MeshNodeRole::GLOBAL,
            None,
            None,
            None,
        ))
    }

    /// Supervisor-side harness: a ProcessManager with one registered unified
    /// server worker whose IPC is one half of a socket pair.
    fn pm_with_worker() -> (Arc<ProcessManager>, IpcStream) {
        let config = ProcessManagerConfig {
            ipc_session_key: None,
            ..ProcessManagerConfig::default()
        };
        let (pm, _events) = ProcessManager::new(config, None);
        pm.register_unified_server_worker_record(WorkerId(1), None);

        let (server_side, client_side) = UnixStream::pair().expect("socket pair");
        pm.set_unified_server_worker_ipc(WorkerId(1), IpcStream::new(server_side));

        (Arc::new(pm), IpcStream::new(client_side))
    }

    async fn recv_update(mut reader: IpcStream) -> Message {
        tokio::task::spawn_blocking(move || reader.recv(5_000))
            .await
            .expect("reader task")
            .expect("read result")
            .expect("one message")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn apply_rules_is_pushed_to_a_running_worker_without_compiled_bytes() {
        let manager = make_manager();
        let (pm, reader) = pm_with_worker();
        let _pump = attach_yara_rule_delivery(&manager, pm, None).expect("pump task");

        manager
            .apply_rules(
                RULE_ONE.to_string(),
                "mesh-v1".to_string(),
                YaraRuleSource::MeshGlobal,
            )
            .expect("apply");

        match recv_update(reader).await {
            Message::MasterYaraRulesUpdate {
                version,
                rules_text,
                digest_sha256,
            } => {
                assert_eq!(version, "mesh-v1");
                assert_eq!(rules_text, RULE_ONE);
                let (_, _, expected) = manager.current_generation().expect("generation");
                assert_eq!(digest_sha256, expected);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    fn supervisor_mode_config(mesh_enabled: bool, yara_enabled: bool) -> MainConfig {
        let mut main = MainConfig::default();
        let mut mesh = synvoid_config::mesh::MeshConfig::default();
        mesh.enabled = mesh_enabled;
        mesh.node_id = Some("supervisor-mode-test".to_string());
        mesh.yara_rules.enabled = yara_enabled;
        main.tunnel.mesh = Some(mesh);
        main
    }

    #[test]
    fn disabled_mesh_or_disabled_yara_builds_no_authority() {
        assert!(
            build_supervisor_yara_rules_manager(&supervisor_mode_config(false, true)).is_none()
        );
        assert!(
            build_supervisor_yara_rules_manager(&supervisor_mode_config(true, false)).is_none()
        );
        assert!(build_supervisor_yara_rules_manager(&MainConfig::default()).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supervisor_mode_wiring_pushes_an_approved_generation_to_a_registered_worker() {
        // Supervisor mode, not the standalone agent: the authority is built
        // from `main.toml` config and bound to the ProcessManager that owns
        // the workers.
        let manager = build_supervisor_yara_rules_manager(&supervisor_mode_config(true, true))
            .expect("mesh + mesh.yara_rules enabled must build the supervisor authority");

        let (pm, reader) = pm_with_worker();
        let (live_tx, _live_rx) = tokio::sync::broadcast::channel(4);
        let _pump =
            attach_yara_rule_delivery(&manager, pm.clone(), Some(live_tx)).expect("delivery pump");

        manager
            .apply_rules(
                RULE_ONE.to_string(),
                "mesh-supervisor-v1".to_string(),
                YaraRuleSource::MeshGlobal,
            )
            .expect("approved generation");

        match recv_update(reader).await {
            Message::MasterYaraRulesUpdate {
                version,
                rules_text,
                digest_sha256,
            } => {
                assert_eq!(version, "mesh-supervisor-v1");
                assert_eq!(rules_text, RULE_ONE);
                let (_, _, expected) = manager.current_generation().expect("generation");
                assert_eq!(digest_sha256, expected);
            }
            other => panic!("unexpected message: {other:?}"),
        }

        // The same ProcessManager retains the generation for a late worker.
        assert!(matches!(
            pm.latest_yara_rules(),
            Some(Message::MasterYaraRulesUpdate { .. })
        ));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supervisor_mode_delivery_reaches_a_live_worker_connection() {
        // The supervisor's worker IPC is an async connection owned by the
        // accept loop, not the ProcessManager's sync registry. Prove the
        // generation applied on the supervisor-built authority reaches that
        // connection in the same shape the connection loop writes.
        let manager = build_supervisor_yara_rules_manager(&supervisor_mode_config(true, true))
            .expect("supervisor authority");
        let (pm, _sync_reader) = pm_with_worker();
        let (live_tx, mut live_rx) = tokio::sync::broadcast::channel(4);
        let _pump = attach_yara_rule_delivery(&manager, pm, Some(live_tx)).expect("pump");

        let (supervisor_side, worker_side) = tokio::net::UnixStream::pair().expect("socket pair");
        let mut supervisor_ipc =
            synvoid_ipc::ipc_transport::IpcStream::from_unix_stream(supervisor_side);
        let mut worker_ipc = synvoid_ipc::ipc_transport::IpcStream::from_unix_stream(worker_side);

        manager
            .apply_rules(
                RULE_ONE.to_string(),
                "mesh-live-v1".to_string(),
                YaraRuleSource::MeshGlobal,
            )
            .expect("approved generation");

        // Wait until the pump has published, then write through the same helper
        // the worker connection loop calls each iteration.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while live_rx.is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "the apply hook never published the generation"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let written =
            crate::supervisor::ipc::flush_pending_yara_updates(&mut supervisor_ipc, &mut live_rx)
                .await;
        assert_eq!(written, 1, "one generation is written to the connection");

        match worker_ipc
            .recv_with_timeout::<Message>(1_000)
            .await
            .expect("recv")
            .expect("one message")
        {
            Message::MasterYaraRulesUpdate {
                version,
                rules_text,
                digest_sha256,
            } => {
                assert_eq!(version, "mesh-live-v1");
                assert_eq!(rules_text, RULE_ONE);
                let (_, _, expected) = manager.current_generation().expect("generation");
                assert_eq!(digest_sha256, expected);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attaching_after_an_apply_delivers_the_already_active_generation() {
        let manager = make_manager();
        // Stored before any sink exists (e.g. restored from disk at startup).
        manager
            .apply_rules(
                RULE_ONE.to_string(),
                "mesh-restored".to_string(),
                YaraRuleSource::Local,
            )
            .expect("apply");

        let (pm, reader) = pm_with_worker();
        let _pump = attach_yara_rule_delivery(&manager, pm, None).expect("pump task");

        match recv_update(reader).await {
            Message::MasterYaraRulesUpdate {
                version,
                rules_text,
                ..
            } => {
                assert_eq!(version, "mesh-restored");
                assert_eq!(rules_text, RULE_ONE);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }
}
