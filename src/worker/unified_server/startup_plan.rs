// Worker startup plan.
//
// Owns phases from worker identity through data-plane/service readiness
// preparation and mesh supervision pipeline setup. Extracted from
// run_unified_server_worker() in Iteration 93.
//
// This module MUST NOT contain `shutdown_and_join` or
// `begin_coordinated_shutdown` — those belong to shutdown_executor.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::Mutex as TokioMutex;
use tokio::sync::RwLock;

use super::passthrough_validation;
use super::services::DataPlaneServicesBuilder;
use super::state::{self, UnifiedServerWorkerArgs, UnifiedServerWorkerState};
#[cfg(feature = "mesh")]
use super::MeshGenerationSupport;
use crate::server::UnifiedServer;
use crate::worker::drain_state::WorkerDrainState;
use crate::worker::metrics::WorkerMetrics;
use crate::{DrainFlag, RunningFlag};
use synvoid_config::ConfigManager;
use synvoid_ipc::WorkerId;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type SharedConfig = Arc<RwLock<ConfigManager>>;
type SharedUnifiedServer = Arc<UnifiedServer>;

/// Readiness plan for the worker.
///
/// Encodes worker ready signaling rules without changing behavior.
/// This type is documentation plus control-flow clarity.
pub enum WorkerReadinessPlan {
    /// Ready immediately after baseline startup (disabled/optional mesh).
    SendImmediately,
    /// Ready only after mesh transport startup and support-task registration
    /// succeed (required mesh).
    DeferUntilRequiredMeshReady,
    /// Ready was already sent (required mesh startup succeeded).
    AlreadySent,
}

/// Mesh-specific startup state produced by the startup plan.
#[cfg(feature = "mesh")]
pub struct MeshStartupState {
    /// Mesh supervision policy (required/optional).
    pub policy: crate::worker::mesh_supervision::MeshSupervisionPolicy,
    /// Mesh supervision decision receiver (created during pipeline setup).
    pub decision_rx:
        tokio::sync::mpsc::Receiver<crate::worker::mesh_supervision::MeshSupervisorDecision>,
    /// Mesh failure from startup, converted to WorkerShutdownCause
    /// (if required mesh failed during startup).
    pub startup_failure: Option<crate::worker::task_registry::WorkerShutdownCause>,
    /// Active mesh support bundle (populated after mesh startup succeeds).
    pub active_mesh_support: Option<MeshGenerationSupport>,
}

/// All artifacts produced by the worker startup plan.
///
/// Contains everything needed by the supervision loop and shutdown executor.
pub struct WorkerStartupArtifacts {
    pub worker_id: WorkerId,
    pub args: UnifiedServerWorkerArgs,
    pub shared_config: SharedConfig,
    pub ipc: Arc<TokioMutex<synvoid_ipc::AsyncIpcStream>>,
    pub unified_server: SharedUnifiedServer,
    pub state: UnifiedServerWorkerState,
    pub readiness: WorkerReadinessPlan,
    pub lifecycle_rx: tokio::sync::mpsc::Receiver<super::lifecycle::LifecycleRequest>,
    pub exit_rx: tokio::sync::broadcast::Receiver<crate::worker::task_registry::NamedTaskExit>,
    #[cfg(feature = "mesh")]
    pub mesh_startup: Option<MeshStartupState>,
    pub legacy_handles: Vec<tokio::task::JoinHandle<()>>,
}

/// Build the worker startup artifacts.
///
/// Executes phases 0 through 14.5 (identity through mesh supervision
/// pipeline setup). Returns all artifacts needed for supervision and
/// shutdown.
pub async fn build_worker_startup(
    args: UnifiedServerWorkerArgs,
) -> Result<WorkerStartupArtifacts, BoxError> {
    // ---- Phase 0: identity ----
    let worker_id_raw = args.worker_id;
    crate::process::set_current_worker_id(worker_id_raw);
    let worker_id = WorkerId(worker_id_raw);
    crate::worker::fleet_scale::set_unified_worker_fleet_size(args.total_workers);
    let mut legacy_handles = Vec::new();

    // ---- Phase 1: runtime ----
    state::apply_cpu_affinity(args.cpu_affinity, worker_id);

    if let Some(ref level) = args.log_level {
        crate::log_controller::init_logging_with_dynamic_level(level);
    }

    crate::metrics::health::SystemHealthMonitor::start();

    tracing::info!(
        "Unified Server Worker {} starting, config: {:?}, supervisor socket: {:?}",
        worker_id,
        args.config_path,
        args.supervisor_socket
    );

    let ipc = state::setup_worker_ipc(&args.supervisor_socket, &worker_id).await?;
    let shared_config = state::setup_config(&args.config_path).await;

    // ---- Phase 2: pre-bind port check ----
    state::validate_ports_or_skip_for_shared_port(&args, &shared_config).await?;

    // ---- Phase 3: TLS passthrough validation ----
    passthrough_validation::validate_tls_passthrough_waf_policy(&shared_config)
        .await
        .map_err(|e| -> BoxError { e.into() })?;

    crate::worker::shared_tables::attach_worker_shared_tables()
        .map_err(|e| -> BoxError { e.to_string().into() })?;

    // ---- Phase 4: bandwidth config ----
    let (
        bandwidth_data_dir,
        bandwidth_retention_days,
        bandwidth_mesh_excluded,
        bandwidth_reset_config,
    ) = state::extract_bandwidth_config(&shared_config)
        .await
        .map_err(|e| -> BoxError { e.into() })?;
    crate::metrics::bandwidth::init_global_bandwidth_tracker(
        bandwidth_retention_days,
        bandwidth_mesh_excluded,
    );
    crate::metrics::bandwidth::configure_global_bandwidth_tracker(
        bandwidth_data_dir.as_deref(),
        bandwidth_reset_config,
    );

    // ---- Phase 5: serverless + unified server ----
    let drain_state = Arc::new(WorkerDrainState::new());
    let metrics =
        WorkerMetrics::shared_with_bandwidth(bandwidth_retention_days, bandwidth_mesh_excluded);
    let ipc_for_server = ipc.clone();
    let worker_id_for_server = worker_id;

    let app_servers = Arc::new(RwLock::new(HashMap::new()));
    let serverless_manager = super::init_apps::init_serverless_manager(&shared_config)
        .await
        .unwrap_or_else(super::init_apps::build_default_serverless_manager);

    // ---- Phase 4.5: worker-local block store ----
    // `UnifiedServer::with_block_store` had no caller, so `get_block_store()`
    // was always `None`. Mesh init then returned an empty `MeshInit` after
    // logging "BlockStore not initialized, skipping threat intelligence
    // setup", and `validate_mesh_runtime_inputs` refused to run the worker
    // ("mesh supervision policy present but no transport") — so enabling mesh
    // could never start. Blocklist IPC requests were dropped for the same
    // reason.
    //
    // The worker keeps its own in-memory store: the Supervisor persists the
    // authoritative copy and broadcasts events over IPC, and two processes
    // opening the same `blocks.json` concurrently is exactly the hazard we do
    // not want to introduce here.
    let blocklist_limits = {
        let config = shared_config.read().await;
        config.main.blocklist_limits.clone()
    };
    let block_store = Arc::new(crate::block_store::BlockStore::new(
        true,
        None,
        blocklist_limits,
    ));

    let unified_server = UnifiedServer::new(
        shared_config.clone(),
        None,
        app_servers.clone(),
        args.total_workers,
    )
    .await?
    .with_drain_state(drain_state.clone())
    .with_metrics(metrics.clone())
    .with_ipc(ipc_for_server, worker_id_for_server)
    .with_block_store(block_store)
    .with_serverless_manager(serverless_manager.clone());
    let unified_server: SharedUnifiedServer = Arc::new(unified_server);

    // ---- Phase 6: ACME + Granian ----
    super::init_apps::setup_acme(&unified_server, worker_id);
    legacy_handles.push(super::init_apps::spawn_granian_supervisors(
        worker_id,
        shared_config.clone(),
        app_servers.clone(),
    ));
    super::init_apps::wait_after_granian_spawn().await;

    // ---- Phase 7: WAF ----
    super::init_waf::wire_worker_admission_block_store(&unified_server);
    super::init_waf::start_waf_background_tasks(&unified_server);
    super::init_waf::init_rule_feed_for_admin(&shared_config, &unified_server).await;
    let upload_health = super::init_waf::init_upload_validator(&shared_config).await?;
    unified_server.set_upload_health(Some(upload_health.clone()));
    let honeypot_runtime = super::init_waf::build_port_honeypot(&shared_config).await;
    unified_server.set_honeypot_runtime(Some(honeypot_runtime.clone()));
    // The honeypot runner is started once here and its task is handed to the
    // controller, not to `legacy_handles`. Shutdown aborts legacy handles,
    // which would kill the runner before its writer drained; instead
    // `shutdown_executor` stops the honeypot through the controller, which
    // awaits the same task (see `HoneypotRuntime::spawn_owned_runner`).
    if honeypot_runtime.spawn_owned_runner() {
        tracing::info!("Port honeypot runner task is owned by the controller");
    }
    #[cfg(feature = "icmp-filter")]
    {
        let icmp_filter = super::init_waf::build_icmp_filter(&shared_config).await;
        unified_server.set_icmp_filter(icmp_filter);
    }
    // ---- Phase 8: mesh + threat intel ----
    let mesh_init = super::init_mesh::init_mesh_and_threat_intel(
        &shared_config,
        &args.config_path,
        &unified_server,
    )
    .await;

    // ---- Phase 8.1: install the mesh egress handle ----
    // `BackendType::Mesh` sites forward through this worker-local proxy. The
    // worker exists before the mesh transport, so mesh init returns the handle
    // and the server reads it from shared state for every listener.
    #[cfg(feature = "mesh")]
    if let Some(proxy) = mesh_init.mesh_proxy.clone() {
        unified_server.set_mesh_proxy(proxy);
    }
    #[cfg(feature = "mesh")]
    unified_server.set_mesh_transport_manager(mesh_init.transport_manager.clone());

    // ---- Phase 8.5: validate support components against enabled state ----
    #[cfg(all(feature = "mesh", feature = "dns"))]
    {
        let config_guard = shared_config.read().await;
        let mesh_enabled = config_guard
            .main
            .tunnel
            .mesh
            .as_ref()
            .map(|m| m.enabled)
            .unwrap_or(false);
        if !mesh_enabled {
            debug_assert!(
                mesh_init.dns_verification_registries.is_empty(),
                "disabled mesh must have empty dns_verification_registries"
            );
            debug_assert!(
                mesh_init.yara_broadcast.is_none(),
                "disabled mesh must have no yara_broadcast"
            );
            debug_assert!(
                mesh_init.transport_manager.is_none(),
                "disabled mesh must have no transport_manager"
            );
        }
    }

    // ---- Phase 8.7: validate mesh runtime inputs before consumption ----
    #[cfg(feature = "mesh")]
    let mesh_policy = {
        let config_guard = shared_config.read().await;
        let mesh_enabled = config_guard
            .main
            .tunnel
            .mesh
            .as_ref()
            .map(|m| m.enabled)
            .unwrap_or(false);
        let supervision_config = config_guard
            .main
            .tunnel
            .mesh
            .as_ref()
            .map(|m| m.supervision.clone())
            .unwrap_or_default();
        let policy = crate::worker::mesh_supervision::build_mesh_supervision_policy(
            mesh_enabled,
            &supervision_config,
        )
        .map_err(|e| -> BoxError { e.into() })?;
        super::init_mesh::validate_mesh_runtime_inputs(&mesh_init, policy.as_ref())
            .map_err(|e| -> BoxError { e.to_string().into() })?;
        policy
    };

    // ---- Phase 9: cross-wire serverless + port-honeypot to mesh ----
    // Now handled by DataPlaneServicesBuilder below.

    // ---- Phase 10: request blocklist from supervisor ----
    super::lifecycle::request_initial_blocklist(&ipc, worker_id, &unified_server).await;

    // ---- Phase 11: build DataPlaneServices + Ready ----
    // NOTE: `metrics` deliberately stays the Phase 5 instance. A process must
    // hold exactly one `WorkerMetrics`: the request path records through the
    // instance handed to the server above, and the heartbeat serializes
    // `state.metrics`. Rebinding a second instance here (a leftover of the
    // Iteration 93 decomposition) made every request-derived field of the
    // `synvoid.eggbench-telemetry.v2` payload — total_requests, blocked,
    // proxied, body_buffering_bytes_total, offload_* — permanently zero,
    // because the heartbeat read an instance no request had ever touched.
    let _running = RunningFlag::new();
    if let Some(handle) = state::start_shared_connection_heartbeat(worker_id_raw, _running.clone())
    {
        legacy_handles.push(handle);
    }
    let draining = DrainFlag::new();
    let drain_id = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let stopped_accepting = DrainFlag::new();
    let stop_accepting_sender = unified_server.get_stop_accepting_sender();
    let stop_accepting_tx = Arc::new(TokioMutex::new(Some(stop_accepting_sender)));

    #[cfg(feature = "mesh")]
    let mut builder = DataPlaneServicesBuilder::new(serverless_manager)
        .with_port_honeypot(honeypot_runtime.runner.clone())
        .with_honeypot_runtime(Some(honeypot_runtime))
        .with_upload_health(Some(upload_health));
    #[cfg(not(feature = "mesh"))]
    let builder = DataPlaneServicesBuilder::new(serverless_manager)
        .with_port_honeypot(honeypot_runtime.runner.clone())
        .with_honeypot_runtime(Some(honeypot_runtime))
        .with_upload_health(Some(upload_health));

    #[cfg(feature = "mesh")]
    {
        use synvoid_mesh::dht::advisory_source::{AdvisoryRecordSource, RecordStoreAdvisorySource};
        let record_store = mesh_init
            .transport_manager
            .as_ref()
            .and_then(|tm| tm.get_record_store());
        let advisory_source = record_store.as_ref().map(|store| {
            Arc::new(RecordStoreAdvisorySource::new(store.clone())) as Arc<dyn AdvisoryRecordSource>
        });

        let canonical_reader: Option<Arc<dyn synvoid_mesh::canonical::CanonicalTrustReader>> =
            mesh_init.canonical_snapshot.map(|snapshot| {
                tracing::info!(
                    "Constructing canonical trust reader from Supervisor snapshot (generated_at={}, {} global nodes, {} org keys, {} revoked, {} intel)",
                    snapshot.generated_at_unix,
                    snapshot.authorized_global_nodes.len(),
                    snapshot.org_key_entries.len(),
                    snapshot.revoked_node_ids.len(),
                    snapshot.threat_intel_ids.len(),
                );
                Arc::new(snapshot) as Arc<dyn synvoid_mesh::canonical::CanonicalTrustReader>
            });
        builder = builder
            .with_mesh_transport(mesh_init.transport_manager)
            .with_threat_intel(mesh_init.threat_intel)
            // The worker's mesh YARA authority is the upload validator's
            // snapshot provider (`waf::get_yara_rules()` into `init_waf`), not
            // a mesh `YaraRulesManager`: a worker never owns one, so this
            // legacy request-services slot stays empty instead of being handed
            // an unrelated type.
            .with_yara_rules(None)
            .with_record_store(record_store)
            .with_threat_intel_policy(DataPlaneServicesBuilder::build_threat_intel_policy_context(
                canonical_reader,
                advisory_source,
            ));
    }
    #[cfg(not(feature = "mesh"))]
    {
        let _ = mesh_init;
    }

    // ---- Phase 11.5: extract mesh support tasks ----
    #[cfg(feature = "mesh")]
    let support_tasks = super::MeshSupportTasks {
        #[cfg(all(feature = "mesh", feature = "dns"))]
        dns_verification_registries: mesh_init.dns_verification_registries,
        #[cfg(all(feature = "mesh", feature = "dns"))]
        yara_broadcast: mesh_init.yara_broadcast,
    };
    #[cfg(feature = "mesh")]
    let support_tasks = Some(support_tasks);

    let data_plane = builder.build_and_cross_wire(&unified_server);

    // Phase 19: `WafCore::set_request_services` is a deprecated no-op.
    // Request services are threaded through dispatch call sites instead of
    // being installed on the WAF handle, so there is nothing to install here.

    let data_plane = std::sync::Arc::new(data_plane);

    let state = UnifiedServerWorkerState {
        worker_id,
        metrics: metrics.clone(),
        start_time: std::time::Instant::now(),
        ipc: ipc.clone(),
        running: _running.clone(),
        master_dead: RunningFlag::new(),
        app_servers: app_servers.clone(),
        draining: draining.clone(),
        drain_id: drain_id.clone(),
        stopped_accepting: stopped_accepting.clone(),
        drain_state: drain_state.clone(),
        stop_accepting_tx: stop_accepting_tx.clone(),
        unified_server: unified_server.clone(),
        task_handles: Arc::new(TokioMutex::new(Vec::new())),
        request_services: data_plane.request_services.clone(),
        data_plane,
        #[cfg(feature = "mesh")]
        canonical_snapshot: std::sync::Arc::new(tokio::sync::RwLock::new(None)),
        #[cfg(feature = "mesh")]
        mesh_status: std::sync::Arc::new(tokio::sync::RwLock::new(
            crate::worker::mesh_supervision::WorkerMeshStatus::default(),
        )),
        #[cfg(feature = "mesh")]
        mesh_policy,
        task_registry: Arc::new(TokioMutex::new(
            crate::worker::task_registry::WorkerTaskRegistry::new(),
        )),
    };

    // ---- Phase 11.5: send ready message ----
    #[cfg(feature = "mesh")]
    let ready_deferred = state.mesh_policy.as_ref().is_some_and(|p| p.required)
        && state.data_plane.mesh_transport_manager.is_some();
    #[cfg(not(feature = "mesh"))]
    let ready_deferred = false;

    let readiness = if ready_deferred {
        tracing::info!(
            "Unified Server Worker {} deferring ready until mesh startup completes",
            worker_id
        );
        WorkerReadinessPlan::DeferUntilRequiredMeshReady
    } else {
        let mut ipc_guard = ipc.lock().await;
        ipc_guard
            .send(&crate::process::Message::UnifiedServerWorkerReady { id: worker_id })
            .await?;
        tracing::info!("Unified Server Worker {} ready", worker_id);
        WorkerReadinessPlan::SendImmediately
    };

    // ---- Phase 12: subscribe to exit notifications BEFORE spawning tasks ----
    let exit_rx = {
        let registry = state.task_registry.lock().await;
        registry.subscribe_exits()
    };

    // ---- Phase 13: spawn lifecycle tasks via registry ----
    let lifecycle_rx = {
        let mut registry = state.task_registry.lock().await;
        #[cfg(feature = "mesh")]
        if let Some(record_store) = state.data_plane.record_store.clone() {
            super::mesh_observability::register_mesh_cache_purge_apply_loop(
                &mut registry,
                record_store,
            );
        }
        super::lifecycle::spawn_heartbeat_task(state.clone(), &mut registry);
        super::lifecycle::spawn_bandwidth_persist_task(&mut registry);
        let (_ipc_id, lifecycle_rx) = super::lifecycle::spawn_ipc_loop(
            state.clone(),
            shared_config.clone(),
            unified_server.get_waf_handle(),
            &mut registry,
        );
        lifecycle_rx
    };

    // ---- Phase 14: register server run task under registry ownership ----
    {
        let mut registry = state.task_registry.lock().await;
        let server_clone = unified_server.clone();
        registry.spawn_critical_result("server_run", async move {
            server_clone.run().await.map_err(|e| {
                tracing::error!("Unified server error: {}", e);
                e.to_string()
            })
        });
    }

    // ---- Phase 14.5: mesh supervision pipeline (delegated) ----
    #[cfg(feature = "mesh")]
    let mesh_startup = {
        let mesh_transport = state
            .data_plane
            .mesh_transport_manager
            .as_ref()
            .and_then(|tm| tm.get_quic_transport())
            .map(|t| t.get_inner());

        let has_mesh_transport = mesh_transport.is_some();

        super::mesh_attachment::attach_mesh(super::mesh_attachment::WorkerMeshAttachmentInput {
            worker_id,
            state: &state,
            shared_config: shared_config.clone(),
            has_mesh_transport,
            mesh_transport,
            support_tasks,
            readiness: &readiness,
        })
        .await?
    };
    Ok(WorkerStartupArtifacts {
        worker_id,
        args,
        shared_config,
        ipc,
        unified_server,
        state,
        readiness,
        lifecycle_rx,
        exit_rx,
        #[cfg(feature = "mesh")]
        mesh_startup,
        legacy_handles,
    })
}
