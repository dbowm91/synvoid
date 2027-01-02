use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use metrics_exporter_prometheus::ExporterFuture;
use tokio::sync::{mpsc, RwLock};

use crate::supervisor::drain_manager::{DrainManager, DrainProtocol};
use crate::supervisor::shutdown::{SupervisorDrainReport, SupervisorShutdownCause};
use crate::supervisor::task_registry::{
    SupervisorTaskClass, SupervisorTaskOutcome, SupervisorTaskRegistry,
};
use crate::waf::RuleFeedManagerForWaf;
use crate::RunningFlag;
use synvoid_block_store::BlockStore;
use synvoid_config::ConfigManager;
use synvoid_ipc::{
    IpcEndpoint, IpcListener, Message, PidFileManager, ProcessEvent, ProcessManager,
    ProcessManagerConfig, WorkerId,
};
use synvoid_platform::fs::PlatformPaths;

use super::state::{SupervisorState, SupervisorStateTrackers};

const DRAIN_POLL_INTERVAL_MS: u64 = 100;
#[allow(dead_code)]
const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 30;

/// Supervisor process for managing worker lifecycle.
///
/// # Drain Coordination
///
/// The Supervisor uses [`DrainManager`] for drain-aware worker shutdown, providing
/// per-worker connection tracking during drain (active/idle connections, drain states, etc.).
/// Uses the shared drain manager for drain-aware worker shutdown.
///
/// # Task Lifecycle
///
/// Long-lived supervisor tasks (IPC accept loop, gRPC control server) are registered
/// in [`SupervisorTaskRegistry`] for structured lifecycle management. Critical task
/// failures map to [`SupervisorShutdownCause::TaskFailed`] and trigger supervisor shutdown.
pub struct SupervisorProcess {
    state: SupervisorState,
    process_manager: Arc<ProcessManager>,
    drain_manager: Arc<DrainManager>,
    drain_protocol: Arc<DrainProtocol>,
    event_rx: mpsc::Receiver<ProcessEvent>,
    running: RunningFlag,
    ipc_listener: Option<IpcListener>,
    supervisor_tasks: SupervisorTaskRegistry,
    /// Keeps the mesh-approved YARA apply -> worker delivery pump alive for the
    /// supervisor's lifetime. `None` without mesh or with mesh YARA rules
    /// disabled; dropping the process detaches the task.
    _yara_delivery: Option<tokio::task::JoinHandle<()>>,
}

impl SupervisorProcess {
    pub async fn new(
        state: SupervisorState,
        pm_config: ProcessManagerConfig,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        // Only the mesh YARA wiring mutates the supervisor state; without mesh
        // the binding stays immutable so the parameter needs no `mut`.
        #[cfg(feature = "mesh")]
        let mut state = state;
        let (process_manager, event_rx) =
            ProcessManager::new(pm_config, Some(state.block_store.clone()));
        let process_manager = Arc::new(process_manager);

        // The supervisor owns the workers, so the mesh YARA rule authority is
        // built here (when mesh is enabled) instead of only in the standalone
        // mesh agent. Its apply hook is bound to this ProcessManager: a
        // mesh-approved generation is pushed to every running worker, and a
        // worker that registers later receives the retained generation from
        // `ProcessManager::latest_yara_rules`.
        //
        // The manager starts background tasks, so it must be constructed inside
        // the runtime (`SupervisorProcess::new` is async).
        #[cfg(feature = "mesh")]
        {
            let manager = {
                let config_guard = state.config.read().await;
                super::mesh::build_supervisor_yara_rules_manager(&config_guard.main)
            };
            state.yara_rules = manager;
        }
        #[cfg(feature = "mesh")]
        let _yara_delivery = state.yara_rules.as_ref().and_then(|manager| {
            super::mesh::attach_yara_rule_delivery(
                manager,
                process_manager.clone(),
                Some(state.yara_rule_updates.clone()),
            )
        });
        #[cfg(not(feature = "mesh"))]
        let _yara_delivery = None;

        let drain_manager = Arc::new(DrainManager::new(DRAIN_POLL_INTERVAL_MS));
        let drain_protocol = Arc::new(DrainProtocol::new(drain_manager.clone()));

        // Initialize IPC listener for worker messages and admin commands.
        let endpoint = IpcEndpoint::supervisor();
        let ipc_listener = endpoint.bind().await?;

        Ok(Self {
            state,
            process_manager,
            drain_manager,
            drain_protocol,
            event_rx,
            running: RunningFlag::new(),
            ipc_listener: Some(ipc_listener),
            supervisor_tasks: SupervisorTaskRegistry::new(),
            _yara_delivery,
        })
    }

    pub async fn run(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tracing::info!("Supervisor process started");

        let paths = PlatformPaths::new();
        let _ = paths.ensure_all();

        // Initialize Shared Connection Table for distributed load balancing
        let config = self.process_manager.get_config();
        let shm_path = paths.connections_shm_path();

        // Max workers + some headroom, and 2048 possible backend slots.
        // Phase 41: checked derivation — config validation caps
        // `unified_server_workers`, but this constructor must still fail
        // closed when called outside TOML parsing.
        let max_workers_opt = config.unified_server_workers.checked_add(10);
        let max_backends = 2048;
        match max_workers_opt {
            Some(max_workers) => {
                if let Err(e) = crate::upstream::shared_state::SharedConnectionTable::init_global(
                    shm_path,
                    max_workers,
                    max_backends,
                ) {
                    tracing::warn!("Failed to initialize shared connection table: {}", e);
                }
            }
            None => {
                tracing::error!(
                    "Refusing to initialize shared connection table: unified_server_workers {} overflows derived capacity",
                    config.unified_server_workers
                );
            }
        }

        // Initialize Shared Rate Limit Table
        let ratelimit_shm_path = paths.ratelimit_shm_path();
        match crate::upstream::shared_state::SharedRateLimitTable::init_global(
            ratelimit_shm_path,
            crate::waf::ratelimit::core::IP_RATE_LIMIT_SLOTS,
        ) {
            Ok(()) => {}
            Err(e) if config.unified_server_workers > 1 => {
                return Err(format!(
                    "multi-worker data plane requires shared IP rate-limit table: {e}"
                )
                .into());
            }
            Err(e) => {
                tracing::warn!("Failed to initialize shared rate limit table: {}", e);
            }
        }

        // Spawn initial unified workers (data plane)
        tracing::info!(
            "Spawning {} unified server workers",
            config.unified_server_workers
        );
        if config.unified_server_workers > 1 {
            tracing::warn!(
                "unified_server_workers = {}: the canonical data plane is a single \
                 UnifiedServerWorker (one Tokio runtime; scale with worker threads, \
                 see architecture/worker_architecture.md). Additional workers only \
                 isolate faults — they do not share sessions, CSRF tokens, or the \
                 admin rate-limit budget, and the admin panel observes one worker \
                 at a time.",
                config.unified_server_workers
            );
        }
        if let Err(e) = self
            .process_manager
            .spawn_unified_server_workers(config.unified_server_workers)
        {
            tracing::error!("Failed to spawn unified server workers: {}", e);
        }

        // Register IPC accept loop as a managed task
        if let Some(listener) = self.ipc_listener.take() {
            let pm = self.process_manager.clone();
            let state = self.state.clone();
            let handle = tokio::spawn(run_supervisor_ipc_accept_loop(listener, pm, state));
            self.supervisor_tasks.register(
                "supervisor_ipc_accept",
                SupervisorTaskClass::CriticalControlPlane,
                handle,
            );
            tracing::info!("Registered IPC accept loop as critical control-plane task");
        }

        // Eggbench M003 telemetry: install the supervisor-side exporter
        // when the `[metrics]` config requests it. The exporter task is
        // a `BestEffortMaintenance` supervisor task so a failure is
        // logged and the supervisor continues serving data plane
        // traffic (qualification work does not weaken data-plane
        // guarantees).
        let metrics_cfg = self.state.config.read().await.main.metrics.clone();
        if metrics_cfg.enabled {
            let bind_addr_result = format!("{}:{}", metrics_cfg.bind_address, metrics_cfg.port)
                .parse::<std::net::SocketAddr>();
            let bind_addr = match bind_addr_result {
                Ok(addr) if addr.ip().is_loopback() => Some(addr),
                Ok(addr) => {
                    tracing::error!(
                        "Refusing to bind Prometheus exporter on non-loopback address {}",
                        addr
                    );
                    None
                }
                Err(e) => {
                    tracing::error!(
                        "Invalid metrics bind address {}:{}: {}",
                        metrics_cfg.bind_address,
                        metrics_cfg.port,
                        e
                    );
                    None
                }
            };
            if let Some(bind_addr) = bind_addr {
                match crate::supervisor::telemetry_bridge::start_telemetry_bridge(
                    bind_addr,
                    self.process_manager.clone(),
                ) {
                    Ok(parts) => {
                        // Register the exporter listener as a critical
                        // control-plane task so its JoinHandle is owned
                        // by the supervisor's task registry and the
                        // shutdown contract drains it within the
                        // bounded timeout. The exporter future accepts
                        // until its socket is dropped, which the
                        // supervisor's shutdown coordinator causes.
                        let exporter_shutdown_rx = self.state.subscribe_shutdown();
                        let exporter_handle =
                            tokio::spawn(run_supervisor_eggbench_telemetry_exporter(
                                parts.exporter_future,
                                exporter_shutdown_rx,
                            ));
                        self.supervisor_tasks.register(
                            "supervisor_eggbench_telemetry_exporter",
                            SupervisorTaskClass::BestEffortMaintenance,
                            exporter_handle,
                        );
                        // The bridge aggregation loop is a long-lived
                        // maintenance task. Spawn it under the same
                        // shutdown receiver and register it.
                        let bridge_shutdown_rx = self.state.subscribe_shutdown();
                        let bridge_handle = tokio::spawn(run_supervisor_eggbench_telemetry_bridge(
                            parts.bridge_loop,
                            bridge_shutdown_rx,
                        ));
                        self.supervisor_tasks.register(
                            "supervisor_eggbench_telemetry_bridge",
                            SupervisorTaskClass::BestEffortMaintenance,
                            bridge_handle,
                        );
                        tracing::info!(
                            "Registered synvoid.eggbench-telemetry.v2 exporter on {}",
                            bind_addr
                        );
                    }
                    Err(e) => {
                        tracing::error!(
                            "Failed to start synvoid.eggbench-telemetry.v2 exporter: {:?}",
                            e
                        );
                    }
                }
            }
        }

        // Register gRPC control server as a managed task (mesh feature only)
        #[cfg(feature = "mesh")]
        {
            let grpc_addr = self
                .state
                .config
                .read()
                .await
                .main
                .supervisor
                .control_api_addr
                .parse();
            let control_api_tls = self
                .state
                .config
                .read()
                .await
                .main
                .supervisor
                .control_api_tls
                .clone()
                .map(crate::tls::config::InternalTlsConfig::from);
            if let Ok(addr) = grpc_addr {
                let pm = self.process_manager.clone();
                let state = self.state.clone();
                let handle = tokio::spawn(run_supervisor_control_api_task(
                    addr,
                    pm,
                    state,
                    control_api_tls,
                ));
                self.supervisor_tasks.register(
                    "supervisor_grpc_control_api",
                    SupervisorTaskClass::CriticalControlPlane,
                    handle,
                );
                tracing::info!("Registered gRPC control API as critical control-plane task");
            } else {
                tracing::error!("Invalid gRPC control API address configured");
            }
        }

        let mut shutdown_rx = self.state.subscribe_shutdown();
        let mut shutdown_cause = SupervisorShutdownCause::Requested;

        // Main event loop
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    if !self.running.is_running() {
                        shutdown_cause = SupervisorShutdownCause::Requested;
                        break;
                    }
                    self.process_manager.reap_zombies().await;
                    self.process_manager.check_workers_health().await;

                    // Check for finished supervisor tasks
                    let finished = self.supervisor_tasks.join_finished().await;
                    for (_task_id, task_name, outcome) in finished {
                        match outcome {
                            SupervisorTaskOutcome::Failed(reason) => {
                                tracing::error!(
                                    "Supervisor task failed: {:?} — triggering shutdown",
                                    reason
                                );
                                shutdown_cause = SupervisorShutdownCause::TaskFailed {
                                    task: task_name,
                                    reason,
                                };
                                break;
                            }
                            SupervisorTaskOutcome::Cancelled => {
                                tracing::warn!("Supervisor task was cancelled");
                            }
                            SupervisorTaskOutcome::Completed => {
                                tracing::debug!("Supervisor task completed normally");
                            }
                        }
                    }
                    if matches!(shutdown_cause, SupervisorShutdownCause::TaskFailed { .. }) {
                        break;
                    }
                }
                event = self.event_rx.recv() => {
                    if let Some(evt) = event {
                        self.handle_process_event(evt).await;
                    } else {
                        shutdown_cause = SupervisorShutdownCause::ProcessManagerFailed(
                            "event channel closed".to_string(),
                        );
                        break;
                    }
                }
                _ = shutdown_rx.recv() => {
                    tracing::info!("Supervisor received shutdown signal");
                    shutdown_cause = SupervisorShutdownCause::Requested;
                    break;
                }
            }
        }

        tracing::info!("Supervisor shutting down (cause: {})", shutdown_cause);

        // Shutdown order: stop control-plane tasks first, then drain workers
        let task_report = self
            .supervisor_tasks
            .shutdown_and_join(Duration::from_secs(10))
            .await;
        tracing::info!(
            "Supervisor task shutdown report: completed={}, failed={}, aborted={}, timed_out={}",
            task_report.completed,
            task_report.failed,
            task_report.aborted,
            task_report.timed_out
        );

        let drain_report = self.drain_aware_shutdown().await;
        tracing::info!(
            "Drain report: id={}, workers={}, drained={}, timed_out={}, errored={}, forced={}",
            drain_report.drain_id,
            drain_report.worker_count,
            drain_report.drained,
            drain_report.timed_out,
            drain_report.errored,
            drain_report.forced_shutdown
        );

        if shutdown_cause.is_fatal() {
            tracing::error!("Supervisor exiting with fatal cause: {}", shutdown_cause);
        }

        Ok(())
    }

    async fn drain_aware_shutdown(&self) -> SupervisorDrainReport {
        tracing::info!("Starting drain-aware shutdown");

        let timeout_secs = self
            .process_manager
            .get_config()
            .graceful_shutdown_timeout_secs;
        let drain_id = self.drain_manager.start_drain(timeout_secs);

        let worker_ids: Vec<WorkerId> = self.process_manager.get_all_unified_server_worker_ids();

        for worker_id in &worker_ids {
            self.drain_manager.register_worker(*worker_id, 0, 0);
        }

        tracing::info!(
            "Initiating drain {} for {} unified server workers",
            drain_id,
            worker_ids.len()
        );

        let mut drained = 0usize;
        let mut timed_out = 0usize;
        let mut errored = 0usize;

        for worker_id in &worker_ids {
            if let Some(ipc) = self
                .process_manager
                .get_unified_server_worker_ipc(*worker_id)
            {
                let mut ipc = ipc.lock().await;
                match self
                    .drain_protocol
                    .drain_worker_with_confirmation(
                        &mut ipc,
                        worker_id,
                        timeout_secs,
                        DRAIN_POLL_INTERVAL_MS,
                    )
                    .await
                {
                    Ok(true) => {
                        tracing::info!("Worker {} drained successfully", worker_id);
                        drained += 1;
                    }
                    Ok(false) => {
                        tracing::warn!("Worker {} drain timeout, forcing shutdown", worker_id);
                        timed_out += 1;
                    }
                    Err(e) => {
                        tracing::error!("Worker {} drain error: {}", worker_id, e);
                        errored += 1;
                    }
                }
            }
        }

        let drain_complete = self.drain_manager.wait_for_drain(timeout_secs).await;

        if drain_complete {
            tracing::info!("All workers drained successfully, proceeding with shutdown");
        } else {
            tracing::warn!("Drain timeout reached, proceeding with shutdown anyway");
        }

        let status = self.drain_manager.get_drain_status();
        tracing::info!(
            "Drain status: id={}, active={}, idle={}, complete={}",
            status.drain_id,
            status.active_connections,
            status.idle_connections,
            status.drain_complete
        );

        self.process_manager.shutdown_workers().await;
        self.drain_manager.clear();

        tracing::info!("Drain-aware shutdown complete");

        SupervisorDrainReport {
            drain_id,
            worker_count: worker_ids.len(),
            drained,
            timed_out,
            errored,
            forced_shutdown: !drain_complete,
        }
    }

    async fn handle_connection(
        mut ipc: crate::process::ipc_transport::IpcStream,
        pm: Arc<ProcessManager>,
        state: SupervisorState,
    ) {
        // The supervisor socket handles both Worker Messages and Admin Commands.
        // On Unix, we try to deserialize as Message first, then as supervisor command.

        // Use a small timeout for the initial message to distinguish between
        // a slow worker and a CLI command.
        match ipc.recv_with_timeout::<Message>(1000).await {
            Ok(Some(msg)) => {
                crate::supervisor::commands::handle_worker_connection_single(ipc, pm, state, msg)
                    .await;
            }
            _ => {
                // If not a worker message, try as a supervisor command.
                // We need a separate handler for this since handle_worker_connection
                // is specialized for Message.
                Self::handle_admin_command(ipc, pm, state).await;
            }
        }
    }

    async fn handle_admin_command(
        mut ipc: crate::process::ipc_transport::IpcStream,
        pm: Arc<ProcessManager>,
        state: SupervisorState,
    ) {
        // Delegate to supervisor command handler.
        if let Err(e) =
            crate::supervisor::commands::handle_supervisor_command(&mut ipc, pm, state).await
        {
            tracing::debug!("Admin command error: {}", e);
        }
    }

    async fn handle_process_event(&mut self, event: ProcessEvent) {
        let requires_immediate_reaction = matches!(
            &event,
            ProcessEvent::WorkerFailed(_, _) | ProcessEvent::UnifiedServerWorkerFailed(_, _)
        );
        tracing::debug!("Supervisor received event: {:?}", event);
        if requires_immediate_reaction {
            self.process_manager.reap_zombies().await;
            self.process_manager.check_workers_health().await;
        }
    }
}

/// Long-lived IPC accept loop for supervisor connections.
///
/// Registered as a critical control-plane task in `SupervisorTaskRegistry`.
/// Per-connection spawns are short-lived and do not require registry ownership.
async fn run_supervisor_ipc_accept_loop(
    listener: IpcListener,
    pm: Arc<ProcessManager>,
    state: SupervisorState,
) -> SupervisorTaskOutcome {
    loop {
        match listener.accept().await {
            Ok(ipc) => {
                // Attach the session signer so workers that connect signed
                // interop correctly; unsigned clients still negotiate plain
                // framing. See IpcStream::with_signer_negotiated.
                let ipc = match pm.get_ipc_session_key() {
                    Some(key) => ipc.with_signer_negotiated(Arc::new(
                        crate::process::ipc_signed::IpcSigner::new(&key),
                    )),
                    None => ipc,
                };
                let pm_clone = pm.clone();
                let state_clone = state.clone();
                // reason: Per-connection IPC handler — short-lived, not a background task
                tokio::spawn(async move {
                    SupervisorProcess::handle_connection(ipc, pm_clone, state_clone).await;
                });
            }
            Err(e) => {
                tracing::debug!("Supervisor IPC accept error: {}", e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Long-lived gRPC control API server task.
#[cfg(feature = "mesh")]
///
/// Registered as a critical control-plane task in `SupervisorTaskRegistry`.
async fn run_supervisor_control_api_task(
    addr: std::net::SocketAddr,
    pm: Arc<ProcessManager>,
    state: SupervisorState,
    tls: Option<crate::tls::config::InternalTlsConfig>,
) -> SupervisorTaskOutcome {
    match super::api::start_grpc_server(addr, pm, state, tls).await {
        Ok(()) => SupervisorTaskOutcome::Completed,
        Err(e) => SupervisorTaskOutcome::Failed(e.to_string()),
    }
}

/// Long-lived supervisor task that owns the Eggbench M003 telemetry
/// exporter's loopback HTTP listener. Registered as a
/// `BestEffortMaintenance` task in `SupervisorTaskRegistry`. Exits
/// cleanly on the supervisor shutdown signal.
async fn run_supervisor_eggbench_telemetry_exporter(
    mut exporter: ExporterFuture,
    mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
) -> SupervisorTaskOutcome {
    let result = tokio::select! {
        res = &mut exporter => res,
        _ = shutdown_rx.recv() => {
            drop(exporter);
            Ok(())
        }
    };
    match result {
        Ok(()) => SupervisorTaskOutcome::Completed,
        Err(e) => SupervisorTaskOutcome::Failed(format!("prometheus exporter failed: {e:?}")),
    }
}

/// Long-lived supervisor task that drives the Eggbench M003 telemetry
/// bridge aggregation loop. Registered as a `BestEffortMaintenance`
/// task in `SupervisorTaskRegistry`. Exits cleanly on the supervisor
/// shutdown signal.
async fn run_supervisor_eggbench_telemetry_bridge(
    bridge_loop: crate::supervisor::telemetry_bridge::BridgeLoopFactory,
    shutdown_rx: tokio::sync::broadcast::Receiver<()>,
) -> SupervisorTaskOutcome {
    let fut = bridge_loop(shutdown_rx);
    fut.await;
    SupervisorTaskOutcome::Completed
}

fn build_supervisor_state(
    config_manager: ConfigManager,
    main_config: &synvoid_config::MainConfig,
) -> SupervisorState {
    let data_dir = if main_config.persistence.enabled {
        main_config.persistence.data_dir.as_ref().map(PathBuf::from)
    } else {
        None
    };
    // Disabling persistence must not disable the active block list.
    let block_store = Arc::new(BlockStore::new(
        true,
        data_dir,
        main_config.blocklist_limits.clone(),
    ));

    let rule_feed_config = main_config.rule_feed.clone();
    let rule_feed_manager = if rule_feed_config.enabled {
        match RuleFeedManagerForWaf::new(rule_feed_config) {
            Ok(manager) => {
                manager.start_background_fetching();
                Some(manager)
            }
            Err(e) => {
                tracing::error!("Rule feed initialization failed: {}", e);
                None
            }
        }
    } else {
        None
    };

    let trackers = SupervisorStateTrackers {
        rule_feed_manager,
        ..SupervisorStateTrackers::default()
    };
    SupervisorState::new(Arc::new(RwLock::new(config_manager)), trackers, block_store)
}

pub fn run_supervisor_mode(
    config_path: Option<PathBuf>,
    foreground: bool,
    test_mode: Option<&[String]>,
    pid_manager: &PidFileManager,
) {
    let supervisor_panic_log = format!(
        "{}/synvoid-supervisor-panic.log",
        std::env::temp_dir().display()
    );
    crate::common::setup_panic_handler("SUPERVISOR", Some(&supervisor_panic_log));

    let config_dir = config_path.unwrap_or_else(|| PathBuf::from("config"));
    let main_config_path = config_dir.join("main.toml");

    let mut config_manager = ConfigManager::new(config_dir.clone());
    if let Err(e) = config_manager.load_main(&main_config_path) {
        tracing::warn!("Failed to load main.toml: {}, using defaults", e);
    }

    let main_config = config_manager.main.clone();

    // Phase 04 defense in depth: validation rejects this combination, but the
    // supervisor must not start a multi-worker fleet just because a caller
    // bypassed `MainConfig::validate`. The warning below remains for the
    // acknowledged opt-in path.
    if main_config.defaults.worker_pool.workers > 1
        && !main_config.defaults.worker_pool.allow_multi_worker
    {
        tracing::error!(
            workers = main_config.defaults.worker_pool.workers,
            "refusing to start: [defaults.worker_pool].workers > 1 requires \
             allow_multi_worker = true (sessions, CSRF tokens, the admin rate-limit \
             budget, metrics and request logs are worker-local)"
        );
        std::process::exit(1);
    }

    // Determine runtime directory for status file
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/run"))
        .join("synvoid");

    if let Err(e) = std::fs::create_dir_all(&runtime_dir) {
        tracing::warn!(
            "Failed to create runtime directory {}: {}",
            runtime_dir.display(),
            e
        );
    }

    let should_daemonize = !foreground && test_mode.is_none();
    if should_daemonize {
        crate::startup::daemon::daemonize(pid_manager);
    }

    // Daemonization forks on Unix; construct the runtime and spawn tasks only in
    // the final supervisor process.
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!("Failed to build Tokio runtime: {}", e);
            return;
        }
    };

    tracing::info!("Starting synvoid Supervisor Process");

    let pm_config = ProcessManagerConfig {
        config_path: config_dir.clone(),
        unified_server_workers: main_config.defaults.worker_pool.workers.max(1),
        worker_threads: main_config.process_manager.worker_threads,
        supervisor_socket_path: pid_manager.socket_file_path(),
        control_api_addr: main_config.supervisor.control_api_addr.clone(),
        control_api_tls: main_config
            .supervisor
            .control_api_tls
            .clone()
            .map(Into::into),
        ..ProcessManagerConfig::default()
    };

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(async {
            let state = build_supervisor_state(config_manager, &main_config);
            match SupervisorProcess::new(state, pm_config).await {
                Ok(mut supervisor) => supervisor.run().await,
                Err(e) => Err(e),
            }
        })
    }));

    match result {
        Ok(Ok(())) => tracing::info!("synvoid supervisor process exited cleanly"),
        Ok(Err(e)) => {
            tracing::error!("synvoid supervisor process error: {}", e);
            std::process::exit(1);
        }
        Err(panic_info) => {
            tracing::error!("synvoid supervisor process panicked: {:?}", panic_info);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[tokio::test]
    async fn configured_rule_feed_starts_on_supervisor_runtime() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let directory = tempfile::tempdir().unwrap();
        let cfg = ConfigManager::new(directory.path().to_path_buf());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut main = synvoid_config::MainConfig::default_config();
        main.rule_feed.enabled = true;
        main.rule_feed.url = format!("http://{}/rules", listener.local_addr().unwrap());
        main.rule_feed.public_key = Some("11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".into());
        let state = build_supervisor_state(cfg, &main);
        assert!(state.rule_feed_manager.is_some());
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 512];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let size = stream.read(&mut buffer).await.unwrap();
                assert!(size > 0 && request.len() < 8192);
                request.extend_from_slice(&buffer[..size]);
            }
            assert!(request.starts_with(b"GET /rules HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        })
        .await
        .expect("configured feed starts within its supervisor runtime");
    }

    #[tokio::test]
    async fn persistence_toggle_retains_supervisor_blocking() {
        for enabled in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let cfg = ConfigManager::new(directory.path().to_path_buf());
            let mut main = synvoid_config::MainConfig::default_config();
            main.persistence.enabled = enabled;
            main.persistence.data_dir = Some(directory.path().to_string_lossy().into_owned());
            main.blocklist_limits.persist_interval_secs = 0;
            let state = build_supervisor_state(cfg, &main);
            let ip = "192.0.2.1".parse().unwrap();
            assert!(state.block_store.block_ip(ip, "fixture", 30, "global"));
            assert!(state.block_store.is_blocked(&ip, "global").is_some());
            assert_eq!(state.block_store.has_cursor_persistence(), enabled);
            state.block_store.shutdown().await;
            assert_eq!(directory.path().join("blocks.json").exists(), enabled);
        }
    }
}
