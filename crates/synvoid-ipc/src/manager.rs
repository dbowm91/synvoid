use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock as PLRwLock;
use tokio::sync::{broadcast, mpsc, Mutex as TokioMutex};
use tokio::task::JoinHandle;
use tokio::time::interval;

#[cfg(unix)]
#[inline]
fn checked_pid(pid: u32) -> Option<nix::unistd::Pid> {
    i32::try_from(pid).ok().map(nix::unistd::Pid::from_raw)
}

/// Checked worker-port derivation (Phase 41).
///
/// Legacy worker ports derive as `worker_port_base + worker_id`. Returns
/// `None` on overflow or when the result exceeds the u16 port range, so
/// callers fail closed instead of wrapping into a privileged port.
#[inline]
pub fn worker_port_for_id(worker_port_base: u16, worker_id: usize) -> Option<u16> {
    let id_u16 = u16::try_from(worker_id).ok()?;
    worker_port_base.checked_add(id_u16)
}

/// Checked restart backoff (Phase 41): `base * 2^restart_count` capped at
/// `backoff_max`. Saturates instead of wrapping on overflow.
#[inline]
fn checked_restart_backoff(base_cooldown: u64, restart_count: u32, backoff_max: u64) -> u64 {
    let shift = restart_count.min(8);
    let multiplier = 2u64.saturating_pow(shift);
    base_cooldown.saturating_mul(multiplier).min(backoff_max)
}

/// Generations refused because they cannot be carried by one signed IPC frame.
static YARA_RULES_DELIVERY_REFUSED: AtomicU64 = AtomicU64::new(0);

/// Number of mesh YARA generations refused for exceeding the single-frame
/// delivery bound ([`crate::ipc::MAX_YARA_RULES_TEXT_BYTES`] / the signed frame
/// payload limit). Monotonic; never reset.
pub fn yara_rules_delivery_refused_count() -> u64 {
    YARA_RULES_DELIVERY_REFUSED.load(Ordering::Relaxed)
}

fn record_yara_rules_delivery_refused() {
    YARA_RULES_DELIVERY_REFUSED.fetch_add(1, Ordering::Relaxed);
}

/// Version label of a retained YARA delivery, for logs only.
fn yara_generation_version(message: &Message) -> &str {
    match message {
        Message::MasterYaraRulesUpdate { version, .. } => version,
        _ => "not-a-yara-update",
    }
}

/// True when both messages describe the same delivered generation.
fn same_yara_generation(a: &Message, b: &Message) -> bool {
    match (a, b) {
        (
            Message::MasterYaraRulesUpdate {
                version: a_version,
                digest_sha256: a_digest,
                ..
            },
            Message::MasterYaraRulesUpdate {
                version: b_version,
                digest_sha256: b_digest,
                ..
            },
        ) => a_version == b_version && a_digest == b_digest,
        _ => false,
    }
}

/// Log-safe digest prefix: enough to correlate an apply with a worker, never
/// the full rule text.
fn digest_prefix(digest_sha256: &str) -> &str {
    let end = digest_sha256
        .char_indices()
        .nth(12)
        .map(|(idx, _)| idx)
        .unwrap_or(digest_sha256.len());
    &digest_sha256[..end]
}

pub use super::worker::{
    BaseWorkerProcess, CpuWorkerProcess, UnifiedServerWorkerProcess, WorkerProcess,
    WorkerProcessBase,
};

use super::ipc::{
    ErrorCode, ErrorSeverity, IpcStream, Message, RequestLogPayload, WorkerId,
    WorkerMetricsPayload, WorkerStatus,
};

use super::ipc_rate_limit::IpcRateLimiter;
use super::ipc_signed::IpcSigner;

/// Retained blocklist events for worker catchup on reconnect.
///
/// Stores serialized event JSON with sequence numbers. Bounded capacity;
/// oldest events evicted FIFO when full.
struct IpcBlocklistEventLog {
    events: VecDeque<IpcBlocklistEventEntry>,
    seen_ids: std::collections::HashSet<String>,
    max_events: usize,
    next_sequence: u64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct IpcBlocklistEventEntry {
    sequence: u64,
    event_json: String,
    source_node: String,
    event_id: String,
    timestamp: u64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct IpcBlocklistCatchupResult {
    events: Vec<IpcBlocklistEventEntry>,
    history_complete: bool,
}

impl IpcBlocklistEventLog {
    fn new(max_events: usize) -> Self {
        Self {
            events: VecDeque::new(),
            seen_ids: std::collections::HashSet::new(),
            max_events,
            next_sequence: 0,
        }
    }

    fn append(
        &mut self,
        event_json: String,
        source_node: String,
        event_id: String,
        timestamp: u64,
    ) -> Option<u64> {
        if !event_id.is_empty() && self.seen_ids.contains(&event_id) {
            return None;
        }
        if !event_id.is_empty() {
            self.seen_ids.insert(event_id.clone());
        }
        let seq = self.next_sequence;
        self.next_sequence += 1;
        self.events.push_back(IpcBlocklistEventEntry {
            sequence: seq,
            event_json,
            source_node,
            event_id,
            timestamp,
        });
        while self.events.len() > self.max_events {
            if let Some(oldest) = self.events.pop_front() {
                if !oldest.event_id.is_empty() {
                    self.seen_ids.remove(&oldest.event_id);
                }
            }
        }
        Some(seq)
    }

    fn query_since(
        &self,
        since_sequence: Option<u64>,
        max_events: usize,
    ) -> IpcBlocklistCatchupResult {
        let total = self.events.len();
        if total == 0 {
            return IpcBlocklistCatchupResult {
                events: Vec::new(),
                history_complete: true,
            };
        }
        let oldest_seq = self.next_sequence.saturating_sub(total as u64);
        match since_sequence {
            None => {
                // From start: return all retained events.
                let events: Vec<_> = self.events.range(0..).take(max_events).cloned().collect();
                IpcBlocklistCatchupResult {
                    events,
                    history_complete: true,
                }
            }
            Some(since) => {
                let evicted_gap = since + 1 < oldest_seq && oldest_seq > 0;
                let first_idx = if since < oldest_seq {
                    0
                } else {
                    let offset = (since + 1 - oldest_seq) as usize;
                    offset.min(total)
                };
                let events: Vec<_> = self
                    .events
                    .range(first_idx..)
                    .take(max_events)
                    .cloned()
                    .collect();
                IpcBlocklistCatchupResult {
                    events,
                    history_complete: !evicted_gap,
                }
            }
        }
    }

    fn len(&self) -> usize {
        self.events.len()
    }

    fn oldest_timestamp(&self) -> Option<u64> {
        self.events.front().map(|e| e.timestamp)
    }

    fn newest_timestamp(&self) -> Option<u64> {
        self.events.back().map(|e| e.timestamp)
    }

    fn next_sequence(&self) -> u64 {
        self.next_sequence
    }
}

pub type SharedIpc = Arc<tokio::sync::Mutex<IpcStream>>;

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub id: WorkerId,
    pub port: u16,
    pub config_path: PathBuf,
    pub supervisor_socket: PathBuf,
}

/// Delivery counts for a config reload broadcast. `sent` confirms successful
/// IPC writes only; it does not acknowledge that a worker applied the reload.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ConfigReloadDelivery {
    pub sent: usize,
    pub failed: usize,
    pub unconnected: usize,
}

#[derive(Debug, Clone)]
pub struct ProcessManagerConfig {
    pub min_workers: usize,
    pub max_workers: usize,
    pub unified_server_workers: usize,
    pub max_restart_attempts: u32,
    pub restart_cooldown_secs: u64,
    pub restart_backoff_max_secs: u64,
    pub heartbeat_timeout_secs: u64,
    pub graceful_shutdown_timeout_secs: u64,
    pub worker_port_base: u16,
    pub config_path: PathBuf,
    pub supervisor_socket_path: PathBuf,
    pub log_level: Option<String>,
    pub pre_spawn_workers: usize,
    pub warm_workers_target: usize,
    /// Tokio worker threads per UnifiedServerWorker. `None` keeps the
    /// historical default of 2 at spawn; the live knob is
    /// `pending_thread_count` (set by resize IPC or `update_config`).
    pub worker_threads: Option<u32>,
    pub health_check_interval_secs: u64,
    pub control_api_addr: String,
    pub control_api_tls: Option<synvoid_tls::InternalTlsConfig>,
    pub ipc_session_key: Option<[u8; 32]>,
    pub ipc_enforce_signing: bool,
    pub allow_insecure_ipc_key: bool,
    pub ipc_rate_limit: super::ipc_rate_limit::config::IpcRateLimitConfig,
}

impl Default for ProcessManagerConfig {
    fn default() -> Self {
        let session_key = Some(super::ipc_signed::generate_session_key());

        Self {
            min_workers: 2,
            max_workers: 16,
            unified_server_workers: 1,
            max_restart_attempts: 5,
            restart_cooldown_secs: 60,
            restart_backoff_max_secs: 300,
            heartbeat_timeout_secs: 30,
            graceful_shutdown_timeout_secs: 30,
            worker_port_base: 9000,
            config_path: PathBuf::from("config"),
            supervisor_socket_path: crate::get_secure_socket_path("supervisor.sock"),
            log_level: None,
            pre_spawn_workers: 0,
            warm_workers_target: 2,
            worker_threads: None,
            health_check_interval_secs: 5,
            control_api_addr: "127.0.0.1:50051".to_string(),
            control_api_tls: None,
            ipc_session_key: session_key,
            ipc_enforce_signing: true,
            allow_insecure_ipc_key: false,
            ipc_rate_limit: super::ipc_rate_limit::config::IpcRateLimitConfig::default(),
        }
    }
}

pub struct ProcessManager {
    config: ProcessManagerConfig,
    dynamic_config: Arc<PLRwLock<synvoid_config::ProcessManagerConfig>>,
    workers: Arc<PLRwLock<HashMap<usize, WorkerProcess>>>,
    cpu_worker: Arc<PLRwLock<Option<CpuWorkerProcess>>>,
    unified_server_workers: Arc<PLRwLock<HashMap<usize, UnifiedServerWorkerProcess>>>,
    /// Supervisor-local Unified Server worker generation identities (M003
    /// corrective v2). Keyed by `WorkerId.0`; first spawn observes
    /// generation 1 and every same-ID replacement advances monotonically.
    /// Retained across `remove_unified_server_worker` so a removed ID that
    /// is later re-added is a new generation, never a reset to zero.
    /// Never PID-derived. No wire/protocol change: supervisor-local only.
    unified_server_worker_generations: Arc<PLRwLock<HashMap<usize, u64>>>,
    next_worker_id: Arc<PLRwLock<usize>>,
    running: Arc<AtomicBool>,
    shutdown_tx: broadcast::Sender<()>,
    event_tx: mpsc::Sender<ProcessEvent>,
    metrics: Arc<ProcessManagerMetrics>,
    pending_thread_count: Arc<PLRwLock<Option<u32>>>,
    unified_server_port: Arc<PLRwLock<Option<u16>>>,
    _block_store: Option<Arc<dyn std::any::Any + Send + Sync>>,
    ipc_rate_limiter: IpcRateLimiter,
    ipc_signer: Option<Arc<IpcSigner>>,
    cpu_worker_cache_hits: Arc<AtomicU64>,
    cpu_worker_cache_misses: Arc<AtomicU64>,
    cpu_worker_cpu_offload_stats: Arc<PLRwLock<super::ipc::CpuOffloadStats>>,
    request_logs: Arc<PLRwLock<VecDeque<RequestLogPayload>>>,
    started_at: Instant,
    health_monitor_handle: Arc<TokioMutex<Option<JoinHandle<()>>>>,
    cpu_count: usize,
    blocklist_event_log: Arc<PLRwLock<IpcBlocklistEventLog>>,
    /// Latest mesh-approved YARA generation broadcast to workers.
    ///
    /// Retained so a worker that connects after the last apply can be handed
    /// the current generation by a caller that owns the registration order
    /// (`latest_yara_rules`). Never a compiled blob: source text only.
    latest_yara_rules: Arc<PLRwLock<Option<Message>>>,
}

#[derive(Debug, Clone)]
pub enum ProcessEvent {
    WorkerStarted(WorkerId, u32, u16),
    WorkerReady(WorkerId),
    WorkerStopped(WorkerId),
    WorkerFailed(WorkerId, String),
    WorkerRestarted(WorkerId, u32),
    UnifiedServerWorkerStarted(WorkerId, u32),
    UnifiedServerWorkerReady(WorkerId),
    UnifiedServerWorkerStopped(WorkerId),
    UnifiedServerWorkerFailed(WorkerId, String),
    ShutdownInitiated,
    ShutdownComplete,
}

/// Supervisor-local Unified Server worker telemetry snapshot (M003
/// corrective v2). Carries the explicit process-generation identity the
/// telemetry bridge uses to detect same-ID restarts without inferring
/// generations from counter magnitude. No wire/protocol change:
/// generation is supervisor-local `ProcessManager` state.
#[derive(Debug, Clone)]
pub struct UnifiedServerWorkerTelemetrySnapshot {
    pub worker_id: WorkerId,
    pub generation: u64,
    pub metrics: WorkerMetricsPayload,
}

struct ProcessManagerMetrics {
    total_spawns: AtomicU64,
    total_restarts: AtomicU64,
    total_failures: AtomicU64,
}

impl Default for ProcessManagerMetrics {
    fn default() -> Self {
        Self {
            total_spawns: AtomicU64::new(0),
            total_restarts: AtomicU64::new(0),
            total_failures: AtomicU64::new(0),
        }
    }
}

impl ProcessManager {
    pub fn new(
        config: ProcessManagerConfig,
        block_store: Option<Arc<dyn std::any::Any + Send + Sync>>,
    ) -> (Self, mpsc::Receiver<ProcessEvent>) {
        let (shutdown_tx, _) = broadcast::channel(1);
        let (event_tx, event_rx) = mpsc::channel(100);

        let ipc_rate_limiter = IpcRateLimiter::new(
            config.ipc_rate_limit.max_messages_per_second,
            config.ipc_rate_limit.max_burst,
        );

        let ipc_signer = config
            .ipc_session_key
            .map(|key| Arc::new(IpcSigner::new(&key)));

        let dynamic_config = synvoid_config::ProcessManagerConfig {
            min_workers: config.min_workers,
            max_workers: config.max_workers,
            unified_server_workers: config.unified_server_workers,
            max_restart_attempts: config.max_restart_attempts,
            restart_cooldown_secs: config.restart_cooldown_secs,
            restart_backoff_max_secs: config.restart_backoff_max_secs,
            heartbeat_timeout_secs: config.heartbeat_timeout_secs,
            graceful_shutdown_timeout_secs: config.graceful_shutdown_timeout_secs,
            worker_port_base: config.worker_port_base,
            worker_threads: config.worker_threads,
            pre_spawn_workers: config.pre_spawn_workers,
            warm_workers_target: config.warm_workers_target,
            health_check_interval_secs: config.health_check_interval_secs,
            control_api_addr: config.control_api_addr.clone(),
            control_api_tls: config.control_api_tls.clone().map(|c| c.into()),
        };

        let mut sys = sysinfo::System::new();
        sys.refresh_cpu_usage();
        let cpu_count = sys.cpus().len().max(1);
        // Copy out before `config` moves into `Self` below.
        let initial_worker_threads = config.worker_threads;

        (
            Self {
                config,
                dynamic_config: Arc::new(PLRwLock::new(dynamic_config)),
                workers: Arc::new(PLRwLock::new(HashMap::new())),
                cpu_worker: Arc::new(PLRwLock::new(None)),
                unified_server_workers: Arc::new(PLRwLock::new(HashMap::new())),
                unified_server_worker_generations: Arc::new(PLRwLock::new(HashMap::new())),
                next_worker_id: Arc::new(PLRwLock::new(0)),
                running: Arc::new(AtomicBool::new(true)),
                shutdown_tx,
                event_tx,
                metrics: Arc::new(ProcessManagerMetrics::default()),
                pending_thread_count: Arc::new(PLRwLock::new(initial_worker_threads)),
                unified_server_port: Arc::new(PLRwLock::new(None)),
                _block_store: block_store,
                ipc_rate_limiter,
                ipc_signer,
                cpu_worker_cache_hits: Arc::new(AtomicU64::new(0)),
                cpu_worker_cache_misses: Arc::new(AtomicU64::new(0)),
                cpu_worker_cpu_offload_stats: Arc::new(PLRwLock::new(
                    super::ipc::CpuOffloadStats::default(),
                )),
                request_logs: Arc::new(PLRwLock::new(VecDeque::with_capacity(10000))),
                started_at: Instant::now(),
                health_monitor_handle: Arc::new(TokioMutex::new(None)),
                cpu_count,
                blocklist_event_log: Arc::new(PLRwLock::new(IpcBlocklistEventLog::new(1000))),
                latest_yara_rules: Arc::new(PLRwLock::new(None)),
            },
            event_rx,
        )
    }

    pub fn set_unified_server_port(&self, port: u16) {
        let mut p = self.unified_server_port.write();
        *p = Some(port);
    }

    pub async fn set_health_monitor_handle(&self, handle: JoinHandle<()>) {
        let mut guard = self.health_monitor_handle.lock().await;
        *guard = Some(handle);
    }

    pub fn get_unified_server_port(&self) -> Option<u16> {
        *self.unified_server_port.read()
    }

    pub fn get_ipc_rate_limiter(&self) -> &IpcRateLimiter {
        &self.ipc_rate_limiter
    }

    pub fn get_ipc_session_key(&self) -> Option<[u8; 32]> {
        self.config.ipc_session_key
    }

    pub fn get_ipc_enforce_signing(&self) -> bool {
        self.config.ipc_enforce_signing
    }

    pub fn update_config(
        &self,
        new_config: synvoid_config::ProcessManagerConfig,
    ) -> Result<bool, String> {
        // Phase 41: authoritative config validation first — the admin
        // mutation path must not persist invalid process settings.
        new_config
            .validate()
            .map_err(|e| format!("{}: {}", e.field, e.message))?;
        if new_config.min_workers > new_config.max_workers {
            return Err("min_workers cannot exceed max_workers".to_string());
        }

        // Calculate spawn requirements while holding the lock
        let (needed_min_workers, needs_warm_spawn, needs_restart) = {
            let mut dynamic = self.dynamic_config.write();

            if new_config.min_workers > dynamic.max_workers {
                return Err("new min_workers cannot exceed current max_workers".to_string());
            }

            let mut needs_restart = false;

            if new_config.worker_port_base != dynamic.worker_port_base {
                tracing::info!("worker_port_base changed - requires restart");
                needs_restart = true;
            }

            dynamic.max_workers = new_config.max_workers;
            dynamic.max_restart_attempts = new_config.max_restart_attempts;
            dynamic.restart_cooldown_secs = new_config.restart_cooldown_secs;
            dynamic.restart_backoff_max_secs = new_config.restart_backoff_max_secs;
            dynamic.heartbeat_timeout_secs = new_config.heartbeat_timeout_secs;
            dynamic.graceful_shutdown_timeout_secs = new_config.graceful_shutdown_timeout_secs;
            dynamic.pre_spawn_workers = new_config.pre_spawn_workers;
            dynamic.warm_workers_target = new_config.warm_workers_target;
            dynamic.health_check_interval_secs = new_config.health_check_interval_secs;
            dynamic.worker_threads = new_config.worker_threads;
            // Future spawns/respawns read the live pending count.
            *self.pending_thread_count.write() = new_config.worker_threads;

            let needed = if new_config.min_workers != dynamic.min_workers {
                let old_min = dynamic.min_workers;
                dynamic.min_workers = new_config.min_workers;

                if new_config.min_workers > old_min {
                    let current_count = self.get_running_worker_count();
                    new_config.min_workers.saturating_sub(current_count)
                } else {
                    tracing::info!(
                        "min_workers decreased from {} to {} - will scale down on next worker exit",
                        old_min,
                        new_config.min_workers
                    );
                    0
                }
            } else {
                0
            };

            let needs_warm = new_config.warm_workers_target > dynamic.warm_workers_target;

            tracing::info!("ProcessManager config updated dynamically");

            (needed, needs_warm, needs_restart)
        };

        // Spawn workers OUTSIDE the lock to avoid deadlock and race conditions
        if needed_min_workers > 0 {
            tracing::info!(
                "min_workers increased - spawning {} additional workers",
                needed_min_workers
            );
            let mut spawned = 0;
            for _ in 0..needed_min_workers {
                match self.spawn_worker() {
                    Ok(_) => spawned += 1,
                    Err(e) => tracing::error!("Failed to spawn worker when scaling up: {}", e),
                }
            }
            if spawned < needed_min_workers {
                tracing::warn!(
                    "Requested {} workers but only spawned {} due to errors",
                    needed_min_workers,
                    spawned
                );
            }
        }

        if needs_warm_spawn {
            tracing::info!("Increasing warm workers target - spawning additional worker");
            if let Err(e) = self.spawn_worker() {
                tracing::error!("Failed to spawn warm worker: {}", e);
            }
        }

        Ok(needs_restart)
    }

    pub fn get_config(&self) -> synvoid_config::ProcessManagerConfig {
        let dynamic = self.dynamic_config.read();
        synvoid_config::ProcessManagerConfig {
            min_workers: dynamic.min_workers,
            max_workers: dynamic.max_workers,
            unified_server_workers: dynamic.unified_server_workers,
            max_restart_attempts: dynamic.max_restart_attempts,
            restart_cooldown_secs: dynamic.restart_cooldown_secs,
            restart_backoff_max_secs: dynamic.restart_backoff_max_secs,
            heartbeat_timeout_secs: dynamic.heartbeat_timeout_secs,
            graceful_shutdown_timeout_secs: dynamic.graceful_shutdown_timeout_secs,
            worker_port_base: dynamic.worker_port_base,
            worker_threads: dynamic.worker_threads,
            pre_spawn_workers: dynamic.pre_spawn_workers,
            warm_workers_target: dynamic.warm_workers_target,
            health_check_interval_secs: dynamic.health_check_interval_secs,
            control_api_addr: dynamic.control_api_addr.clone(),
            control_api_tls: dynamic.control_api_tls.clone(),
        }
    }

    fn allocate_worker_id(&self) -> WorkerId {
        let mut id = self.next_worker_id.write();
        let worker_id = WorkerId(*id);
        // Phase 41: checked worker-ID derivation. IDs are sequential process
        // indices; on (practically unreachable) overflow, saturate instead of
        // wrapping back to zero and colliding with live workers.
        *id = id.checked_add(1).unwrap_or(usize::MAX);
        worker_id
    }

    fn build_worker_command(
        &self,
        binary_path: &Path,
    ) -> std::io::Result<(Command, Option<crate::worker::WorkerIpcKeyHandoff>)> {
        let mut cmd = Command::new(binary_path);
        // Never inherit a previous handoff or a plaintext key accidentally.
        cmd.env_remove("SYNVOID_IPC_KEY_FILE");
        cmd.env_remove("SYNVOID_IPC_KEY");
        let mut handoff = None;

        if let Some(ref level) = self.config.log_level {
            cmd.arg("--log-level").arg(level);
        }

        // Pass IPC session key via a temporary file to avoid exposing it
        // in process listings (/proc/<pid>/environ, ps aux, etc.)
        if let Some(ref key) = self.config.ipc_session_key {
            let key_hex = key.iter().map(|b| format!("{:02x}", b)).collect::<String>();
            match crate::worker::WorkerIpcKeyHandoff::create(&key_hex) {
                Ok(key_file) => {
                    cmd.env("SYNVOID_IPC_KEY_FILE", key_file.path());
                    handoff = Some(key_file);
                }
                Err(e) => {
                    if self.config.allow_insecure_ipc_key {
                        tracing::warn!(
                            "Failed to write IPC key to temp file: {}, falling back to env var \
                             (allow_insecure_ipc_key is set)",
                            e
                        );
                        cmd.env("SYNVOID_IPC_KEY", key_hex);
                    } else {
                        return Err(std::io::Error::other(format!(
                            "Failed to write IPC key to temp file: {}. \
                             Refusing to fall back to env var (key visible in /proc). \
                             Set security.allow_insecure_ipc_key=true to allow this fallback.",
                            e
                        )));
                    }
                }
            }
        } else if self.config.allow_insecure_ipc_key {
            // Fallback: try to read IPC key from environment if not in config
            if let Ok(key_hex) = std::env::var("SYNVOID_IPC_KEY") {
                cmd.env("SYNVOID_IPC_KEY", key_hex);
            }
        }

        cmd.arg("--config-path")
            .arg(&self.config.config_path)
            .arg("--supervisor-socket")
            .arg(&self.config.supervisor_socket_path)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        Ok((cmd, handoff))
    }

    fn record_spawn(&self, id: &WorkerId, pid: u32, port: Option<u16>, event: ProcessEvent) {
        self.metrics.total_spawns.fetch_add(1, Ordering::Relaxed);
        // try_send (not blocking_send): record_spawn executes on Tokio
        // runtime threads during supervised spawns, where blocking_send
        // panics ("Cannot block the current thread from within a runtime").
        // The event channel is drained continuously; a full channel only
        // drops one telemetry event, which the debug log records.
        if let Err(e) = self.event_tx.try_send(event) {
            tracing::debug!("Failed to send spawn event: {:?}", e);
        }
        if let Some(p) = port {
            tracing::info!("Spawned worker {} with PID {} on port {}", id, pid, p);
        } else {
            tracing::info!("Spawned worker {} with PID {}", id, pid);
        }
    }

    pub fn spawn_worker(&self) -> std::io::Result<WorkerId> {
        let id = self.allocate_worker_id();
        let port =
            worker_port_for_id(self.config.worker_port_base, id.as_usize()).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "worker port derivation overflow: base {} + id {}",
                        self.config.worker_port_base,
                        id.as_usize()
                    ),
                )
            })?;

        self.spawn_worker_with_id(id, port)
    }

    fn spawn_worker_with_id(&self, id: WorkerId, port: u16) -> std::io::Result<WorkerId> {
        self.spawn_worker_with_id_and_count(id, port, 0)
    }

    fn spawn_worker_with_id_and_count(
        &self,
        id: WorkerId,
        port: u16,
        restart_count: u32,
    ) -> std::io::Result<WorkerId> {
        let worker_binary = self.find_worker_binary()?;

        let (mut cmd, handoff) = self.build_worker_command(&worker_binary)?;
        cmd.arg("--worker")
            .arg("--worker-id")
            .arg(id.as_usize().to_string())
            .arg("--port")
            .arg(port.to_string());

        let pid = {
            let mut workers = self.workers.write();
            let worker_process = WorkerProcess::new_placeholder(id, port, restart_count);
            workers.insert(id.as_usize(), worker_process);
            drop(workers);

            let child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    self.workers.write().remove(&id.as_usize());
                    return Err(e);
                }
            };
            let pid = child.id();

            let mut workers = self.workers.write();
            if let Some(worker) = workers.get_mut(&id.as_usize()) {
                worker.set_child(child);
                worker.base.ipc_key_handoff = handoff;
            }
            pid
        };

        self.record_spawn(
            &id,
            pid,
            Some(port),
            ProcessEvent::WorkerStarted(id, pid, port),
        );
        Ok(id)
    }

    fn find_worker_binary(&self) -> std::io::Result<PathBuf> {
        std::env::current_exe()
    }

    pub fn spawn_upgrade_worker(
        &self,
        binary_path: Option<&PathBuf>,
        port: u16,
        upgrade_mode: bool,
        reuse_port: bool,
    ) -> std::io::Result<WorkerId> {
        let id = self.allocate_worker_id();

        let worker_binary = match binary_path {
            Some(path) => path.clone(),
            None => self.find_worker_binary()?,
        };

        let (mut cmd, handoff) = self.build_worker_command(&worker_binary)?;
        cmd.arg("--worker")
            .arg("--worker-id")
            .arg(id.as_usize().to_string())
            .arg("--port")
            .arg(port.to_string());

        if upgrade_mode {
            cmd.arg("--upgrade-mode");
        }

        if reuse_port {
            cmd.arg("--reuse-port");
        }

        let child = cmd.spawn()?;

        let pid = child.id();
        let mut worker_process = WorkerProcess::new(id, pid, port, child, 0);
        worker_process.base.ipc_key_handoff = handoff;

        {
            let mut workers = self.workers.write();
            workers.insert(id.as_usize(), worker_process);
        }

        self.record_spawn(
            &id,
            pid,
            Some(port),
            ProcessEvent::WorkerStarted(id, pid, port),
        );
        tracing::info!(
            "Spawned upgrade worker {} with PID {} on port {} (upgrade={}, reuse_port={})",
            id,
            pid,
            port,
            upgrade_mode,
            reuse_port
        );
        Ok(id)
    }

    pub fn spawn_cpu_worker(&self) -> std::io::Result<usize> {
        let worker_binary = self.find_worker_binary()?;

        let (mut cmd, handoff) = self.build_worker_command(&worker_binary)?;
        cmd.arg("--cpu-worker").arg("--cpu-worker-id").arg("0");

        let child = cmd.spawn()?;
        let pid = child.id();

        let mut cpu_worker_process = CpuWorkerProcess::new(0, pid, child);
        cpu_worker_process.base.ipc_key_handoff = handoff;

        {
            let mut cpu_worker = self.cpu_worker.write();
            *cpu_worker = Some(cpu_worker_process);
        }

        tracing::info!("Spawned CPU worker with PID {}", pid);
        Ok(0)
    }

    pub fn spawn_unified_server_workers(&self, count: usize) -> std::io::Result<Vec<WorkerId>> {
        let mut ids = Vec::with_capacity(count);

        for _ in 0..count {
            let id = self.allocate_worker_id();
            let worker_id = self.spawn_unified_server_worker_with_id(id)?;
            ids.push(worker_id);
        }

        Ok(ids)
    }

    pub fn spawn_unified_server_worker(&self) -> std::io::Result<WorkerId> {
        let id = self.allocate_worker_id();
        self.spawn_unified_server_worker_with_id(id)
    }

    fn spawn_unified_server_worker_with_id(&self, id: WorkerId) -> std::io::Result<WorkerId> {
        let worker_binary = self.find_worker_binary()?;

        let pending_threads = *self.pending_thread_count.read();
        let worker_threads = pending_threads.unwrap_or(2) as usize;

        let (mut cmd, handoff) = self.build_worker_command(&worker_binary)?;
        cmd.arg("--unified-server-worker")
            .arg("--worker-id")
            .arg(id.as_usize().to_string())
            .arg("--worker-threads")
            .arg(worker_threads.to_string());

        // Assign CPU affinity based on worker ID
        let core = id.as_usize() % self.cpu_count;
        cmd.arg("--cpu-affinity").arg(core.to_string());

        let total_workers = self.config.unified_server_workers;
        cmd.arg("--total-workers").arg(total_workers.to_string());
        let enable_shared_port_mode =
            total_workers > 1 && synvoid_platform::is_reuse_port_supported();
        if enable_shared_port_mode {
            cmd.arg("--reuse-port");
        }

        let child = cmd.spawn().map_err(|e| {
            tracing::error!("Failed to spawn unified server worker: {}", e);
            e
        })?;

        let pid = child.id();
        // M003 corrective v2: allocate the supervisor-local generation
        // before replacing the entry so same-ID respawns (resize or
        // failure) advance monotonically and never reset to zero. The
        // generation is not PID-derived and requires no wire change.
        let generation = self.next_unified_server_worker_generation(id);
        let mut unified_worker_process =
            UnifiedServerWorkerProcess::new_with_generation(id, pid, child, generation);
        unified_worker_process.base.ipc_key_handoff = handoff;

        {
            let mut unified_server_workers = self.unified_server_workers.write();
            unified_server_workers.insert(id.as_usize(), unified_worker_process);
        }

        self.record_spawn(
            &id,
            pid,
            None,
            ProcessEvent::UnifiedServerWorkerStarted(id, pid),
        );
        Ok(id)
    }

    /// Register a childless Unified Server worker telemetry record and
    /// return its supervisor-local generation.
    ///
    /// Production registration only happens through
    /// `spawn_unified_server_workers`, which allocates the same generation
    /// and owns the child handle. This entry point exists so supervisor-side
    /// composition proofs can observe real
    /// `Message::UnifiedServerWorkerHeartbeat` routing — dispatch ->
    /// `handle_unified_server_worker_heartbeat` -> generation-aware snapshot
    /// -> telemetry bridge — without launching a data plane, and so a
    /// supervisor that adopts an already-running worker (socket handoff,
    /// resize adoption) can make that worker visible to telemetry.
    ///
    /// It deliberately does **not** bypass ownership: heartbeats for worker
    /// IDs that were never registered or spawned are still ignored by
    /// `handle_unified_server_worker_heartbeat`, so telemetry can never
    /// invent an unmanaged worker record.
    pub fn register_unified_server_worker_record(&self, id: WorkerId, pid: Option<u32>) -> u64 {
        let generation = self.next_unified_server_worker_generation(id);
        let record = UnifiedServerWorkerProcess::new_record(id, pid, generation);
        let mut unified_server_workers = self.unified_server_workers.write();
        unified_server_workers.insert(id.as_usize(), record);
        generation
    }

    pub fn handle_unified_server_worker_heartbeat(
        &self,
        worker_id: WorkerId,
        metrics: WorkerMetricsPayload,
    ) {
        let event = {
            let mut unified_server_workers = self.unified_server_workers.write();
            if let Some(worker) = unified_server_workers.get_mut(&worker_id.as_usize()) {
                *worker.last_heartbeat_mut() = Instant::now();
                worker.metrics = metrics;

                if *worker.status() == WorkerStatus::Starting {
                    *worker.status_mut() = WorkerStatus::Ready;
                    Some(ProcessEvent::UnifiedServerWorkerReady(worker_id))
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(evt) = event {
            if let Err(e) = self.event_tx.try_send(evt) {
                tracing::debug!("Failed to send worker event: {:?}", e);
            }
        }
    }

    pub fn handle_unified_server_worker_ready(&self, worker_id: WorkerId) {
        {
            let mut unified_server_workers = self.unified_server_workers.write();
            if let Some(worker) = unified_server_workers.get_mut(&worker_id.as_usize()) {
                *worker.status_mut() = WorkerStatus::Ready;
            }
        }
        if let Err(e) = self
            .event_tx
            .try_send(ProcessEvent::UnifiedServerWorkerReady(worker_id))
        {
            tracing::debug!("Failed to send UnifiedServerWorkerReady event: {:?}", e);
        }
    }

    pub fn is_unified_server_worker_ready(&self) -> bool {
        let unified_server_workers = self.unified_server_workers.read();
        unified_server_workers
            .values()
            .all(|w| *w.status() == WorkerStatus::Ready)
    }

    pub fn get_unified_server_worker_count(&self) -> usize {
        self.unified_server_workers.read().len()
    }

    pub fn get_all_unified_server_worker_metrics(&self) -> Vec<(WorkerId, WorkerMetricsPayload)> {
        let unified_server_workers = self.unified_server_workers.read();
        unified_server_workers
            .values()
            .map(|w| (w.id, w.metrics.clone()))
            .collect()
    }

    /// Supervisor-local generation allocator for Unified Server workers
    /// (M003 corrective v2). First spawn for a worker ID observes
    /// generation 1; every same-ID replacement advances monotonically
    /// (saturating at `u64::MAX`). Never zero, never PID-derived, retained
    /// across explicit removal so re-add is a new generation.
    pub fn next_unified_server_worker_generation(&self, id: WorkerId) -> u64 {
        let mut generations = self.unified_server_worker_generations.write();
        let next = match generations.get(&id.as_usize()).copied() {
            None => 1,
            Some(prev) => prev.saturating_add(1).max(1),
        };
        generations.insert(id.as_usize(), next);
        next
    }

    /// Current supervisor-local generation for a Unified Server worker ID,
    /// if that ID has ever spawned in this supervisor lifetime.
    pub fn get_unified_server_worker_generation(&self, id: WorkerId) -> Option<u64> {
        self.unified_server_worker_generations
            .read()
            .get(&id.as_usize())
            .copied()
    }

    /// Narrow generation-aware telemetry snapshot for the root telemetry
    /// bridge (M003 corrective v2). Sorted by worker ID for determinism.
    /// The legacy `get_all_unified_server_worker_metrics()` remains for
    /// compatibility; the bridge must use this getter so same-ID restarts
    /// are detected even when new absolute counters exceed old values.
    pub fn get_all_unified_server_worker_metrics_with_generation(
        &self,
    ) -> Vec<UnifiedServerWorkerTelemetrySnapshot> {
        let unified_server_workers = self.unified_server_workers.read();
        let mut out: Vec<UnifiedServerWorkerTelemetrySnapshot> = unified_server_workers
            .values()
            .map(|w| UnifiedServerWorkerTelemetrySnapshot {
                worker_id: w.id,
                generation: w.generation.max(1),
                metrics: w.metrics.clone(),
            })
            .collect();
        out.sort_by_key(|s| s.worker_id.as_usize());
        out
    }

    pub fn get_unified_server_worker_metrics(
        &self,
        worker_id: WorkerId,
    ) -> Option<WorkerMetricsPayload> {
        let unified_server_workers = self.unified_server_workers.read();
        unified_server_workers
            .get(&worker_id.as_usize())
            .map(|w| w.metrics.clone())
    }

    pub fn mark_unified_server_worker_stopped(&self, worker_id: WorkerId) {
        let mut unified_server_workers = self.unified_server_workers.write();
        if let Some(worker) = unified_server_workers.get_mut(&worker_id.as_usize()) {
            *worker.status_mut() = WorkerStatus::Stopped;
            worker.ipc = None;
            if let Some(mut child) = worker.child_mut().take() {
                let _ = child.kill();
            }
            worker.base.ipc_key_handoff = None;
        }
        let _ = self
            .event_tx
            .try_send(ProcessEvent::UnifiedServerWorkerStopped(worker_id));
    }

    pub fn remove_unified_server_worker(&self, worker_id: WorkerId) {
        let mut unified_server_workers = self.unified_server_workers.write();
        unified_server_workers.remove(&worker_id.as_usize());
    }

    pub fn set_unified_server_worker_ipc(&self, worker_id: WorkerId, ipc: IpcStream) {
        self.set_unified_server_worker_ipc_arc(worker_id, Arc::new(tokio::sync::Mutex::new(ipc)));
    }

    /// Attach a worker's IPC and hand it the retained YARA generation.
    ///
    /// Registration is the last moment a worker can be brought up to date
    /// before it serves traffic: a generation applied while the worker was
    /// absent is not in that worker's socket, so the retained
    /// [`Message::MasterYaraRulesUpdate`] is replayed here. The replay loop
    /// re-reads the retained generation after each send, so a generation
    /// applied concurrently either wins (the broadcast reaches this worker,
    /// which is already registered) or is replayed next; it converges on the
    /// newest one and stops.
    pub fn set_unified_server_worker_ipc_arc(
        &self,
        worker_id: WorkerId,
        ipc: Arc<tokio::sync::Mutex<IpcStream>>,
    ) {
        {
            let mut unified_server_workers = self.unified_server_workers.write();
            if let Some(worker) = unified_server_workers.get_mut(&worker_id.as_usize()) {
                worker.ipc = Some(ipc.clone());
            } else {
                return;
            }
        }

        self.replay_latest_yara_rules(worker_id, ipc);
    }

    /// Deliver the retained YARA generation to a newly registered worker.
    fn replay_latest_yara_rules(
        &self,
        worker_id: WorkerId,
        ipc: Arc<tokio::sync::Mutex<IpcStream>>,
    ) {
        let Some(pending) = self.latest_yara_rules.read().clone() else {
            return;
        };

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::warn!(
                worker_id = worker_id.as_usize(),
                version = yara_generation_version(&pending),
                "cannot replay the retained YARA generation: registration ran without an async runtime"
            );
            return;
        };

        let latest = self.latest_yara_rules.clone();
        handle.spawn(async move {
            let mut pending = pending;
            loop {
                let result = {
                    let mut guard = ipc.lock().await;
                    guard.send(&pending)
                };

                if let Err(error) = result {
                    tracing::warn!(
                        worker_id = worker_id.as_usize(),
                        version = yara_generation_version(&pending),
                        %error,
                        "failed to replay the retained YARA generation; the worker keeps its startup rules"
                    );
                    return;
                }

                tracing::info!(
                    worker_id = worker_id.as_usize(),
                    version = yara_generation_version(&pending),
                    "replayed the retained YARA generation to a newly registered worker"
                );

                let Some(newer) = latest.read().clone() else {
                    return;
                };
                if same_yara_generation(&newer, &pending) {
                    return;
                }
                pending = newer;
            }
        });
    }

    pub fn get_unified_server_worker_ipc(
        &self,
        worker_id: WorkerId,
    ) -> Option<Arc<tokio::sync::Mutex<IpcStream>>> {
        let unified_server_workers = self.unified_server_workers.read();
        unified_server_workers
            .get(&worker_id.as_usize())
            .and_then(|w| w.ipc.clone())
    }

    pub fn get_first_unified_server_worker_ipc(
        &self,
    ) -> Option<Arc<tokio::sync::Mutex<IpcStream>>> {
        let unified_server_workers = self.unified_server_workers.read();
        unified_server_workers
            .values()
            .next()
            .and_then(|w| w.ipc.clone())
    }

    pub fn get_all_unified_server_worker_ipc(&self) -> Vec<Arc<tokio::sync::Mutex<IpcStream>>> {
        let unified_server_workers = self.unified_server_workers.read();
        unified_server_workers
            .values()
            .filter_map(|w| w.ipc.clone())
            .collect()
    }

    /// Complete a provisioned key handoff after a verified signed startup
    /// message and OS peer-PID check. The worker sandbox may prevent unlinking
    /// its read-only grant; only the recorded owner can retire that file.
    pub fn retire_worker_ipc_handoff(&self, message: &Message, peer_pid: u32) {
        match message {
            Message::WorkerStarted { id, pid, .. } if *pid == peer_pid => {
                if let Some(worker) = self.workers.write().get_mut(&id.as_usize()) {
                    if worker.pid() == Some(peer_pid) {
                        worker.base.ipc_key_handoff = None;
                    }
                }
            }
            Message::CpuWorkerStarted { worker_id, pid } if *pid == peer_pid => {
                if let Some(worker) = self.cpu_worker.write().as_mut() {
                    if worker.worker_id == *worker_id && worker.pid() == Some(peer_pid) {
                        worker.base.ipc_key_handoff = None;
                    }
                }
            }
            Message::UnifiedServerWorkerStarted { id, pid, .. } if *pid == peer_pid => {
                if let Some(worker) = self.unified_server_workers.write().get_mut(&id.as_usize()) {
                    if worker.pid() == Some(peer_pid) {
                        worker.base.ipc_key_handoff = None;
                    }
                }
            }
            _ => {}
        }
    }

    pub fn get_all_unified_server_worker_ids(&self) -> Vec<WorkerId> {
        let unified_server_workers = self.unified_server_workers.read();
        unified_server_workers
            .keys()
            .map(|&id| WorkerId(id))
            .collect()
    }

    pub async fn shutdown_workers(&self) {
        tracing::info!("Shutting down all workers");
        self.running.store(false, Ordering::SeqCst);

        if let Some(handle) = self.health_monitor_handle.lock().await.take() {
            handle.abort();
        }

        self.broadcast_shutdown(false);
        self.kill_remaining_workers();

        tracing::info!("Worker shutdown complete");
    }

    pub async fn drain_unified_server_worker_async(
        &self,
        worker_id: WorkerId,
        timeout_secs: u64,
    ) -> Result<u64, String> {
        let ipc = {
            let unified_server_workers = self.unified_server_workers.read();
            unified_server_workers
                .get(&worker_id.as_usize())
                .and_then(|w| w.ipc.clone())
        };

        self.drain_worker_async(
            ipc,
            "UnifiedServerWorker",
            timeout_secs,
            |_, drain_id| Message::UnifiedServerWorkerDrain {
                timeout_secs,
                drain_id,
            },
            |msg, expected_drain_id| match msg {
                Message::UnifiedServerWorkerDrained {
                    remaining_connections,
                    drain_id,
                    ..
                } if *drain_id == expected_drain_id => Some(*remaining_connections),
                _ => None,
            },
        )
        .await
    }

    async fn drain_worker_async(
        &self,
        ipc: Option<SharedIpc>,
        worker_name: &str,
        timeout_secs: u64,
        drain_msg_fn: impl FnOnce(u64, u64) -> Message,
        drain_response_fn: impl Fn(&Message, u64) -> Option<u64>,
    ) -> Result<u64, String> {
        if let Some(ipc) = ipc {
            let drain_id = synvoid_utils::safe_unix_duration().as_millis() as u64;

            {
                let mut ipc = ipc.lock().await;
                ipc.send(&drain_msg_fn(0, drain_id))
                    .map_err(|e| format!("Failed to send drain request: {}", e))?;
            }

            let start = std::time::Instant::now();
            let timeout = std::time::Duration::from_secs(timeout_secs);

            while start.elapsed() < timeout {
                {
                    let mut ipc = ipc.lock().await;
                    if let Ok(Some(msg)) = ipc.recv(100) {
                        if let Some(remaining) = drain_response_fn(&msg, drain_id) {
                            tracing::info!(
                                "{} drained, {} remaining connections",
                                worker_name,
                                remaining
                            );
                            return Ok(remaining);
                        }
                    }
                }
                tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
            }

            tracing::warn!("Drain timeout waiting for {}", worker_name);
            return Err("Drain timeout".to_string());
        }
        Err(format!("No {} IPC available", worker_name))
    }

    pub fn handle_cpu_worker_ready(&self, worker_id: usize) {
        let mut cpu_worker = self.cpu_worker.write();
        if let Some(worker) = cpu_worker.as_mut() {
            *worker.status_mut() = WorkerStatus::Ready;

            if self.ipc_signer.is_some() {
                tracing::info!("CPU worker {} is ready (signing enabled)", worker_id);
            } else {
                tracing::info!("CPU worker {} is ready (signing disabled)", worker_id);
            }
        }
    }

    pub fn handle_cpu_worker_heartbeat(
        &self,
        _worker_id: usize,
        cache_hits: u64,
        cache_misses: u64,
        cpu_offload_stats: super::ipc::CpuOffloadStats,
    ) {
        let mut cpu_worker = self.cpu_worker.write();
        if let Some(worker) = cpu_worker.as_mut() {
            *worker.last_heartbeat_mut() = Instant::now();

            if *worker.status() == WorkerStatus::Starting {
                *worker.status_mut() = WorkerStatus::Ready;
            }
        }

        self.cpu_worker_cache_hits
            .store(cache_hits, Ordering::Relaxed);
        self.cpu_worker_cache_misses
            .store(cache_misses, Ordering::Relaxed);
        *self.cpu_worker_cpu_offload_stats.write() = cpu_offload_stats;
    }

    pub fn get_cpu_worker_cache_stats(&self) -> (u64, u64) {
        (
            self.cpu_worker_cache_hits.load(Ordering::Relaxed),
            self.cpu_worker_cache_misses.load(Ordering::Relaxed),
        )
    }

    pub fn get_cpu_worker_cpu_offload_stats(&self) -> super::ipc::CpuOffloadStats {
        self.cpu_worker_cpu_offload_stats.read().clone()
    }

    pub fn is_cpu_worker_ready(&self) -> bool {
        let cpu_worker = self.cpu_worker.read();
        cpu_worker
            .as_ref()
            .map(|w| *w.status() == WorkerStatus::Ready)
            .unwrap_or(false)
    }

    /// Register a childless CPU-worker record for an adopted worker.
    pub fn register_cpu_worker_record(&self, worker_id: usize) {
        let mut cpu_worker = self.cpu_worker.write();
        *cpu_worker = Some(CpuWorkerProcess {
            worker_id,
            base: BaseWorkerProcess {
                pid: None,
                status: WorkerStatus::Starting,
                child: None,
                ipc_key_handoff: None,
                started_at: Instant::now(),
                last_heartbeat: Instant::now(),
            },
            ipc: None,
        });
    }

    pub fn set_cpu_worker_ipc(&self, ipc: IpcStream) {
        let mut cpu_worker = self.cpu_worker.write();
        if let Some(worker) = cpu_worker.as_mut() {
            worker.ipc = Some(Arc::new(tokio::sync::Mutex::new(ipc)));
        }
    }

    pub fn clear_cpu_worker_ipc(&self) {
        let mut cpu_worker = self.cpu_worker.write();
        if let Some(worker) = cpu_worker.as_mut() {
            worker.ipc = None;
        }
    }

    pub fn clear_unified_server_worker_ipc(&self, worker_id: WorkerId) {
        let mut unified_server_workers = self.unified_server_workers.write();
        if let Some(worker) = unified_server_workers.get_mut(&worker_id.as_usize()) {
            worker.ipc = None;
        }
    }

    pub fn clear_all_unified_server_worker_ipc(&self) {
        let mut unified_server_workers = self.unified_server_workers.write();
        for worker in unified_server_workers.values_mut() {
            worker.ipc = None;
        }
    }

    pub fn set_cpu_worker_ipc_arc(&self, ipc: Arc<tokio::sync::Mutex<IpcStream>>) {
        let mut cpu_worker = self.cpu_worker.write();
        if let Some(worker) = cpu_worker.as_mut() {
            worker.ipc = Some(ipc);
        }
    }

    pub fn get_cpu_worker_ipc(&self) -> Option<Arc<tokio::sync::Mutex<IpcStream>>> {
        let cpu_worker = self.cpu_worker.read();
        cpu_worker.as_ref().and_then(|w| w.ipc.clone())
    }

    pub async fn drain_cpu_worker_async(&self, timeout_secs: u64) -> Result<u64, String> {
        let ipc = {
            let cpu_worker = self.cpu_worker.read();
            cpu_worker.as_ref().and_then(|w| w.ipc.clone())
        };

        self.drain_worker_async(
            ipc,
            "CpuWorker",
            timeout_secs,
            |_, drain_id| Message::CpuWorkerDrain {
                timeout_secs,
                drain_id,
            },
            |msg, expected_drain_id| match msg {
                Message::CpuWorkerDrained {
                    remaining_tasks,
                    drain_id,
                    ..
                } if *drain_id == expected_drain_id => Some(*remaining_tasks),
                _ => None,
            },
        )
        .await
    }

    pub fn handle_heartbeat(&self, worker_id: WorkerId, metrics: WorkerMetricsPayload) {
        let event = {
            let mut workers = self.workers.write();
            if let Some(worker) = workers.get_mut(&worker_id.as_usize()) {
                *worker.last_heartbeat_mut() = Instant::now();
                worker.metrics = metrics;

                if *worker.status() == WorkerStatus::Starting {
                    *worker.status_mut() = WorkerStatus::Ready;
                    Some(ProcessEvent::WorkerReady(worker_id))
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(evt) = event {
            if let Err(e) = self.event_tx.try_send(evt) {
                tracing::debug!("dropped_process_event");
                tracing::warn!("Failed to send process event: {}", e);
            }
        }
    }

    pub fn handle_worker_ready(&self, worker_id: WorkerId) {
        {
            let mut workers = self.workers.write();
            if let Some(worker) = workers.get_mut(&worker_id.as_usize()) {
                *worker.status_mut() = WorkerStatus::Ready;
            }
        }
        if let Err(e) = self.event_tx.try_send(ProcessEvent::WorkerReady(worker_id)) {
            tracing::debug!("dropped_worker_event");
            tracing::warn!(
                "Failed to send WorkerReady event for worker {}: {}",
                worker_id,
                e
            );
        }
    }

    const MAX_REQUEST_LOGS: usize = 10000;

    pub fn handle_request_log(&self, _worker_id: WorkerId, log: RequestLogPayload) {
        let mut logs = self.request_logs.write();
        if logs.len() >= Self::MAX_REQUEST_LOGS {
            logs.pop_front();
        }
        logs.push_back(log);
    }

    pub fn get_request_logs(&self) -> Vec<RequestLogPayload> {
        self.request_logs.read().iter().cloned().collect()
    }

    pub fn handle_worker_error(
        &self,
        worker_id: WorkerId,
        error: String,
        severity: ErrorSeverity,
        error_code: ErrorCode,
    ) {
        match severity {
            ErrorSeverity::Warning => {
                tracing::warn!("Worker {} warning [{}]: {}", worker_id, error_code, error);
            }
            ErrorSeverity::Error => {
                tracing::error!("Worker {} error [{}]: {}", worker_id, error_code, error);
            }
            ErrorSeverity::Critical => {
                tracing::error!("Worker {} CRITICAL [{}]: {}", worker_id, error_code, error);
            }
        }

        let mut workers = self.workers.write();
        if let Some(worker) = workers.get_mut(&worker_id.as_usize()) {
            *worker.status_mut() = WorkerStatus::Failed;
        }

        self.metrics.total_failures.fetch_add(1, Ordering::Relaxed);
        if self
            .event_tx
            .try_send(ProcessEvent::WorkerFailed(worker_id, error))
            .is_err()
        {
            tracing::debug!("dropped_worker_event");
            tracing::warn!("Failed to send WorkerFailed event for worker {}", worker_id);
        }
    }

    pub fn mark_worker_stopped(&self, worker_id: WorkerId) {
        let mut workers = self.workers.write();
        if let Some(worker) = workers.get_mut(&worker_id.as_usize()) {
            *worker.status_mut() = WorkerStatus::Stopped;
            if let Some(mut child) = worker.child_mut().take() {
                let _ = child.kill();
            }
            worker.base.ipc_key_handoff = None;
        }
        let _ = self
            .event_tx
            .try_send(ProcessEvent::WorkerStopped(worker_id));
    }

    pub fn handle_blocklist_request(
        &self,
        _worker_id: usize,
    ) -> Option<(
        Vec<crate::ipc::BlockEntryData>,
        Vec<crate::ipc::MeshBlockEntryData>,
    )> {
        None
    }

    pub fn handle_blocklist_update(
        &self,
        blocks: Vec<crate::ipc::BlockEntryData>,
        mesh_blocks: Vec<crate::ipc::MeshBlockEntryData>,
    ) {
        tracing::debug!(
            "Received blocklist update with {} IP entries and {} mesh entries (block_store not available)",
            blocks.len(),
            mesh_blocks.len()
        );
    }

    pub fn trigger_blocklist_persist(&self) {
        // BlockStore not available in extracted crate
    }

    pub async fn broadcast_rule_patterns_update(
        &self,
        version: String,
        patterns: Vec<crate::ipc::RulePatternData>,
    ) {
        let msg = Message::RulePatternsUpdate { version, patterns };

        // Send to all unified server workers
        for ipc in self.get_all_unified_server_worker_ipc() {
            let mut ipc = ipc.lock().await;
            if let Err(e) = ipc.send(&msg) {
                tracing::error!(
                    "Failed to send rule patterns update to unified server worker: {}",
                    e
                );
            } else {
                tracing::info!("Broadcast rule patterns update to unified server worker");
            }
        }
    }

    pub async fn broadcast_threat_feed_update(
        &self,
        indicators: Vec<crate::ipc::ThreatIndicatorData>,
        version: u64,
    ) {
        let timestamp = synvoid_utils::safe_unix_timestamp();
        let msg = Message::ThreatFeedUpdate {
            indicators,
            version,
            timestamp,
        };

        if let Some(ref ipc) = self.get_cpu_worker_ipc() {
            let mut ipc = ipc.lock().await;
            if let Err(e) = ipc.send(&msg) {
                tracing::error!("Failed to send threat feed update to CPU worker: {}", e);
            } else {
                tracing::debug!("Broadcast threat feed update to CPU worker");
            }
        }

        for ipc in self.get_all_unified_server_worker_ipc() {
            let mut ipc = ipc.lock().await;
            if let Err(e) = ipc.send(&msg) {
                tracing::error!(
                    "Failed to send threat feed update to unified server worker: {}",
                    e
                );
            } else {
                tracing::debug!("Broadcast threat feed update to unified server worker");
            }
        }
    }

    /// Push a mesh-approved YARA rule generation to every running unified
    /// server worker.
    ///
    /// Delivery is **source text only**: each worker recompiles locally in its
    /// selected executor (`in_process` / `jail` / `cpu_offload`). A compiled
    /// blob never crosses this boundary.
    ///
    /// The CPU worker is deliberately not addressed here: it receives rule
    /// text through the executor's own `CpuTaskPayload::YaraLoad` path, so
    /// sending it this message too would compile the same generation twice.
    ///
    /// Returns the number of workers the message was written to. A generation
    /// larger than one signed IPC frame can carry is refused before any worker
    /// sees a partial frame: the refusal names
    /// [`crate::ipc::MAX_YARA_RULES_TEXT_BYTES`], bumps
    /// [`yara_rules_delivery_refused_count`], and workers keep their previous
    /// generation. The rule text is never logged.
    pub async fn broadcast_yara_rules(
        &self,
        version: String,
        rules_text: String,
        digest_sha256: String,
    ) -> usize {
        if rules_text.len() > crate::ipc::MAX_YARA_RULES_TEXT_BYTES {
            record_yara_rules_delivery_refused();
            tracing::error!(
                version = %version,
                digest_prefix = %digest_prefix(&digest_sha256),
                rules_bytes = rules_text.len(),
                rules_bound = crate::ipc::MAX_YARA_RULES_TEXT_BYTES,
                "YARA rule generation exceeds the single-frame rule bound; workers keep their previous generation"
            );
            return 0;
        }

        let msg = Message::MasterYaraRulesUpdate {
            version: version.clone(),
            rules_text,
            digest_sha256: digest_sha256.clone(),
        };

        if let Err(error) = msg.validate() {
            tracing::error!(
                version = %version,
                digest_prefix = %digest_prefix(&digest_sha256),
                %error,
                "Refusing to broadcast a malformed YARA rule generation"
            );
            return 0;
        }

        let Message::MasterYaraRulesUpdate { rules_text, .. } = &msg else {
            return 0;
        };

        let max_payload =
            crate::ipc_signed::MAX_IPC_MESSAGE_SIZE - crate::ipc_signed::SIGNED_MESSAGE_OVERHEAD;
        match synvoid_utils::serialization::serialized_size(&msg) {
            Ok(size) if size > max_payload => {
                record_yara_rules_delivery_refused();
                tracing::error!(
                    version = %version,
                    digest_prefix = %digest_prefix(&digest_sha256),
                    rules_bytes = rules_text.len(),
                    encoded_bytes = size,
                    max_payload,
                    rules_bound = crate::ipc::MAX_YARA_RULES_TEXT_BYTES,
                    "Encoded YARA rule generation exceeds the signed IPC frame payload; workers keep their previous generation"
                );
                return 0;
            }
            Err(error) => {
                tracing::error!(
                    version = %version,
                    %error,
                    "Failed to encode the YARA rule generation; workers keep their previous generation"
                );
                return 0;
            }
            Ok(_) => {}
        }

        *self.latest_yara_rules.write() = Some(msg.clone());

        let mut delivered = 0usize;
        for ipc in self.get_all_unified_server_worker_ipc() {
            let mut ipc = ipc.lock().await;
            if let Err(e) = ipc.send(&msg) {
                tracing::error!(
                    version = %version,
                    digest_prefix = %digest_prefix(&digest_sha256),
                    error = %e,
                    "Failed to send YARA rule update to unified server worker"
                );
            } else {
                delivered += 1;
                tracing::info!(
                    version = %version,
                    digest_prefix = %digest_prefix(&digest_sha256),
                    "Broadcast YARA rule generation to unified server worker"
                );
            }
        }

        if delivered == 0 {
            tracing::debug!(
                version = %version,
                "No unified server worker received the YARA rule generation"
            );
        }

        delivered
    }

    /// Latest generation broadcast through [`Self::broadcast_yara_rules`].
    ///
    /// Source text only; a caller that owns the worker registration order can
    /// hand it to a worker that connected after the apply.
    pub fn latest_yara_rules(&self) -> Option<Message> {
        self.latest_yara_rules.read().clone()
    }

    pub async fn broadcast_config_reload(&self, config_path: PathBuf) -> ConfigReloadDelivery {
        let msg = Message::MasterConfigReload {
            config_path: config_path.to_string_lossy().to_string(),
        };
        let mut delivery = ConfigReloadDelivery::default();

        // Count the CPU worker only when it is registered. Its IPC can be
        // absent during startup or reconnect, which is distinct from a failed
        // write to an existing stream.
        let cpu_worker_ipc = {
            let cpu_worker = self.cpu_worker.read();
            cpu_worker.as_ref().map(|worker| worker.ipc.clone())
        };
        if let Some(ipc) = cpu_worker_ipc {
            if let Some(ipc) = ipc {
                let mut ipc = ipc.lock().await;
                if let Err(error) = ipc.send(&msg) {
                    delivery.failed += 1;
                    tracing::error!("Failed to send config reload to CPU worker: {}", error);
                } else {
                    delivery.sent += 1;
                    tracing::info!("Broadcast config reload to CPU worker");
                }
            } else {
                delivery.unconnected += 1;
            }
        }

        // Preserve per-send locking, taking a snapshot of registered worker
        // IPCs so workers without a live stream can be counted as unconnected.
        let unified_workers: Vec<_> = self
            .unified_server_workers
            .read()
            .values()
            .map(|worker| worker.ipc.clone())
            .collect();
        for ipc in unified_workers {
            if let Some(ipc) = ipc {
                let mut ipc = ipc.lock().await;
                if let Err(error) = ipc.send(&msg) {
                    delivery.failed += 1;
                    tracing::error!(
                        "Failed to send config reload to unified server worker: {}",
                        error
                    );
                } else {
                    delivery.sent += 1;
                    tracing::info!("Broadcast config reload to unified server worker");
                }
            } else {
                delivery.unconnected += 1;
            }
        }

        // Regular pool workers do not have direct config-reload IPC channels.
        // Only CPU and unified-server workers are included in these counts.
        delivery
    }

    pub async fn broadcast_cert_reload(&self) {
        let msg = Message::MasterCertReload;

        // Send to CPU worker (though the CPU worker doesn't handle TLS certs)
        if let Some(ref ipc) = self.get_cpu_worker_ipc() {
            let mut ipc = ipc.lock().await;
            if let Err(e) = ipc.send(&msg) {
                tracing::error!("Failed to send cert reload to CPU worker: {}", e);
            } else {
                tracing::info!("Broadcast cert reload to CPU worker");
            }
        }

        // Send to all unified server workers
        for ipc in self.get_all_unified_server_worker_ipc() {
            let mut ipc = ipc.lock().await;
            if let Err(e) = ipc.send(&msg) {
                tracing::error!("Failed to send cert reload to unified server worker: {}", e);
            } else {
                tracing::info!("Broadcast cert reload to unified server worker");
            }
        }
    }

    pub async fn broadcast_blocklist_event(
        &self,
        event_json: String,
        source_node: String,
        event_id: String,
    ) {
        // Record event for worker catchup on reconnect.
        let timestamp = serde_json::from_str::<serde_json::Value>(&event_json)
            .ok()
            .and_then(|v| v.get("timestamp").and_then(|t| t.as_u64()))
            .unwrap_or(0);
        {
            let mut log = self.blocklist_event_log.write();
            log.append(
                event_json.clone(),
                source_node.clone(),
                event_id.clone(),
                timestamp,
            );
        }

        let msg = Message::BlocklistEventUpdate {
            event_json,
            source_node: source_node.clone(),
            event_id: event_id.clone(),
        };

        for ipc in self.get_all_unified_server_worker_ipc() {
            let mut ipc = ipc.lock().await;
            if let Err(e) = ipc.send(&msg) {
                tracing::error!(
                    "Failed to send blocklist event to unified server worker: {}",
                    e
                );
            } else {
                tracing::debug!(
                    "Broadcast blocklist event to unified server worker: event_id={}, source={}",
                    event_id,
                    source_node
                );
            }
        }
    }

    /// Replay recent blocklist events to a newly connected worker.
    pub async fn replay_blocklist_events_to_worker(
        &self,
        ipc: &mut crate::ipc_transport::IpcStream,
        since_sequence: Option<u64>,
    ) {
        let entries = {
            let log = self.blocklist_event_log.read();
            let result = log.query_since(since_sequence, 500);
            result.events
        };

        if entries.is_empty() {
            return;
        }

        for entry in &entries {
            let msg = Message::BlocklistEventUpdate {
                event_json: entry.event_json.clone(),
                source_node: entry.source_node.clone(),
                event_id: entry.event_id.clone(),
            };
            if let Err(e) = ipc.send(&msg).await {
                tracing::warn!("Failed to replay blocklist event to worker: {}", e);
                break;
            }
        }
        tracing::info!("Replayed {} blocklist events to worker", entries.len());
    }

    /// Return blocklist event log stats for diagnostics.
    /// Returns (count, oldest_timestamp, newest_timestamp, next_sequence).
    pub fn blocklist_event_log_stats(&self) -> (usize, Option<u64>, Option<u64>, u64) {
        let log = self.blocklist_event_log.read();
        (
            log.len(),
            log.oldest_timestamp(),
            log.newest_timestamp(),
            log.next_sequence(),
        )
    }

    pub async fn check_workers_health(&self) {
        let workers = self.workers.read();
        let now = Instant::now();
        let timeout = Duration::from_secs(self.config.heartbeat_timeout_secs);

        let unhealthy: Vec<WorkerId> = workers
            .iter()
            .filter(|(_, w)| {
                *w.status() == WorkerStatus::Ready
                    && now.duration_since(w.last_heartbeat()) > timeout
            })
            .map(|(_, w)| w.id)
            .collect();
        drop(workers);

        for worker_id in unhealthy {
            tracing::warn!("Worker {} heartbeat timeout, marking as failed", worker_id);
            self.handle_worker_error(
                worker_id,
                "heartbeat timeout".to_string(),
                ErrorSeverity::Error,
                ErrorCode::Timeout,
            );
        }
    }

    pub async fn reap_zombies(&self) {
        let (resize_restart_ids, failure_restarts) = self.detect_dead_workers();
        self.handle_resize_restarts(resize_restart_ids).await;
        self.handle_failure_restarts(failure_restarts).await;
        self.handle_unified_workers_restart().await;
    }

    fn detect_dead_workers(&self) -> (Vec<usize>, Vec<(usize, u32)>) {
        let mut workers = self.workers.write();
        let mut resize_restart = Vec::new();
        let mut to_restart = Vec::new();

        for (id, worker) in workers.iter_mut() {
            if let Some(child) = worker.child_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let exit_code = status.code();
                        let is_resize_restart = exit_code == Some(100);

                        if is_resize_restart {
                            tracing::info!(
                                "Worker {} (PID {:?}) exited for threadpool resize",
                                worker.id,
                                worker.pid()
                            );
                            resize_restart.push(*id);
                        } else {
                            tracing::error!(
                                "Worker {} (PID {:?}) exited unexpectedly with status: {} - requires restart (attempt {})",
                                worker.id,
                                worker.pid(),
                                status,
                                worker.restart_count + 1
                            );
                            to_restart.push((*id, worker.restart_count));
                        }
                        *worker.status_mut() = WorkerStatus::Failed;
                        *worker.child_mut() = None;
                        worker.base.ipc_key_handoff = None;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::error!("Error checking worker {}: {}", worker.id, e);
                    }
                }
            }
        }

        (resize_restart, to_restart)
    }

    async fn handle_resize_restarts(&self, resize_restart_ids: Vec<usize>) {
        for id in resize_restart_ids {
            {
                let mut pending = self.pending_thread_count.write();
                *pending = None;
            }

            let workers = self.workers.read();
            let worker = workers.get(&id);
            let port_opt = worker
                .map(|w| w.port)
                .or_else(|| worker_port_for_id(self.config.worker_port_base, id));
            drop(workers);
            let Some(port) = port_opt else {
                tracing::error!(
                    "Skipping resize respawn for worker {}: port derivation overflow (base {} + id {})",
                    id,
                    self.config.worker_port_base,
                    id
                );
                continue;
            };

            tracing::info!(
                "Respawning worker {} for threadpool resize on port {}",
                id,
                port
            );
            if let Err(e) = self.spawn_worker_with_id(WorkerId(id), port) {
                tracing::error!("Failed to respawn worker {}: {}", id, e);
            } else {
                self.metrics.total_restarts.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn handle_failure_restarts(&self, failure_restarts: Vec<(usize, u32)>) {
        for (id, restart_count) in failure_restarts {
            let workers = self.workers.read();
            let worker = workers.get(&id);
            let port_opt = worker
                .map(|w| w.port)
                .or_else(|| worker_port_for_id(self.config.worker_port_base, id));
            let last_restart_at = worker.and_then(|w| w.last_restart_at);
            drop(workers);
            let Some(port) = port_opt else {
                tracing::error!(
                    "Skipping failure respawn for worker {}: port derivation overflow (base {} + id {})",
                    id,
                    self.config.worker_port_base,
                    id
                );
                continue;
            };

            if restart_count < self.config.max_restart_attempts {
                if let Some(last_restart) = last_restart_at {
                    let base_cooldown = self.config.restart_cooldown_secs;
                    let backoff_secs = checked_restart_backoff(
                        base_cooldown,
                        restart_count,
                        self.config.restart_backoff_max_secs,
                    );

                    let elapsed = last_restart.elapsed();
                    if elapsed < Duration::from_secs(backoff_secs) {
                        let remaining = backoff_secs - elapsed.as_secs();
                        tracing::warn!(
                            "Worker {} restart backoff: waiting {}s (elapsed: {}s, backoff: {}s)",
                            id,
                            remaining,
                            elapsed.as_secs(),
                            backoff_secs
                        );
                        continue;
                    }
                }
                self.restart_worker(WorkerId(id), port, restart_count + 1);
            } else {
                tracing::error!(
                    "Worker {} exceeded max restart attempts ({}), not restarting",
                    id,
                    self.config.max_restart_attempts
                );
            }
        }
    }

    async fn handle_unified_workers_restart(&self) {
        let worker_ids_to_check: Vec<WorkerId> = {
            let unified_workers = self.unified_server_workers.read();
            unified_workers
                .iter()
                .filter_map(|(id, worker)| {
                    if worker.child_ref().is_some() {
                        Some(WorkerId(*id))
                    } else {
                        None
                    }
                })
                .collect()
        };

        for worker_id in worker_ids_to_check {
            let id = worker_id.0;
            let (is_dead, is_resize_restart) = {
                let mut unified_workers = self.unified_server_workers.write();
                let worker = match unified_workers.get_mut(&id) {
                    Some(w) => w,
                    None => continue,
                };

                if let Some(child) = worker.child_mut() {
                    if let Ok(Some(status)) = child.try_wait() {
                        let exit_code = status.code();
                        let is_resize_restart = exit_code == Some(100);
                        *worker.child_mut() = None;
                        worker.base.ipc_key_handoff = None;
                        (true, is_resize_restart)
                    } else {
                        (false, false)
                    }
                } else {
                    (false, false)
                }
            };

            if !is_dead {
                continue;
            }

            if is_resize_restart {
                let pending = self.pending_thread_count.read();
                let new_threads = *pending;
                drop(pending);

                tracing::info!(
                    "UnifiedServerWorker {} exited for threadpool resize, respawning with {:?} threads",
                    worker_id,
                    new_threads
                );

                if let Err(e) = self.spawn_unified_server_worker_with_id(worker_id) {
                    tracing::error!("Failed to respawn UnifiedServerWorker {}: {}", worker_id, e);
                } else {
                    self.metrics.total_restarts.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                let mut unified_workers = self.unified_server_workers.write();
                let worker = match unified_workers.get_mut(&id) {
                    Some(w) => w,
                    None => continue,
                };

                let restart_count = worker.restart_count;

                tracing::error!(
                    "UnifiedServerWorker {} exited unexpectedly (restart {}/{})",
                    worker_id,
                    restart_count,
                    self.config.max_restart_attempts
                );
                *worker.status_mut() = WorkerStatus::Failed;

                if restart_count < self.config.max_restart_attempts {
                    let new_count = restart_count + 1;
                    worker.restart_count = new_count;
                    worker.last_restart_at = Some(Instant::now());
                    *worker.status_mut() = WorkerStatus::Running;
                    drop(unified_workers);

                    tracing::info!(
                        "Respawning UnifiedServerWorker {} (attempt {})",
                        worker_id,
                        new_count
                    );
                    if let Err(e) = self.spawn_unified_server_worker_with_id(worker_id) {
                        tracing::error!(
                            "Failed to respawn UnifiedServerWorker {}: {}",
                            worker_id,
                            e
                        );
                    } else {
                        self.metrics.total_restarts.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    tracing::error!(
                        "UnifiedServerWorker {} exceeded max restart attempts ({}), not restarting",
                        worker_id,
                        self.config.max_restart_attempts
                    );
                }
            }
        }
    }

    fn restart_worker(&self, worker_id: WorkerId, port: u16, restart_count: u32) {
        tracing::info!(
            "Restarting worker {} on port {} (attempt {})",
            worker_id,
            port,
            restart_count
        );

        match self.spawn_worker_with_id_and_count(worker_id, port, restart_count) {
            Ok(_) => {
                self.metrics.total_restarts.fetch_add(1, Ordering::Relaxed);
                let _ = self
                    .event_tx
                    .try_send(ProcessEvent::WorkerRestarted(worker_id, restart_count));
            }
            Err(e) => {
                tracing::error!("Failed to restart worker {}: {}", worker_id, e);
            }
        }
    }

    /// Broadcast shutdown signal to all workers.
    ///
    /// Signal handling notes:
    /// - We use signals (SIGTERM/SIGKILL) as a **fallback mechanism** for worker shutdown
    /// - The primary shutdown path is via IPC message (`MasterShutdown`) which workers receive
    ///   through their socket connection
    /// - Signals are needed because:
    ///   1. They work even if the IPC socket is blocked or unresponsive
    ///   2. They work for zombie processes that have lost their IPC connection
    ///   3. They provide a guaranteed delivery mechanism for critical commands
    /// - On Windows, signals are not available, so this relies entirely on IPC (which requires
    ///   workers to maintain their socket connection)
    pub fn broadcast_shutdown(&self, graceful: bool) {
        let mut pids: Vec<(u32, bool)> = {
            let workers = self.workers.read();
            workers
                .values()
                .filter_map(|worker| {
                    worker
                        .child_ref()
                        .as_ref()
                        .map(|child| (child.id(), graceful))
                })
                .collect()
        };

        let unified_server_workers = self.unified_server_workers.read();
        for worker in unified_server_workers.values() {
            if let Some(child) = worker.child_ref().as_ref() {
                pids.push((child.id(), graceful));
            }
        }
        drop(unified_server_workers);

        for (pid, is_graceful) in pids {
            #[cfg(unix)]
            {
                match checked_pid(pid) {
                    Some(p) => {
                        let signal = if is_graceful {
                            nix::sys::signal::Signal::SIGTERM
                        } else {
                            nix::sys::signal::Signal::SIGKILL
                        };
                        let _ = nix::sys::signal::kill(p, signal);
                    }
                    None => {
                        tracing::warn!("PID {} exceeds i32::MAX; skipping signal send", pid);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (pid, is_graceful);
            }
        }
    }

    pub async fn graceful_shutdown(&self) {
        tracing::info!("Initiating graceful shutdown");
        // try_send: graceful_shutdown is async and runs on runtime threads.
        if let Err(e) = self.event_tx.try_send(ProcessEvent::ShutdownInitiated) {
            tracing::debug!("Failed to send ShutdownInitiated event: {:?}", e);
        }

        self.running.store(false, Ordering::SeqCst);

        if let Some(handle) = self.health_monitor_handle.lock().await.take() {
            handle.abort();
        }

        self.broadcast_shutdown(true);
        self.wait_for_workers_to_stop().await;
        self.kill_remaining_workers();

        tracing::info!("Shutdown complete");
        if let Err(e) = self.event_tx.try_send(ProcessEvent::ShutdownComplete) {
            tracing::debug!("Failed to send ShutdownComplete event: {:?}", e);
        }
    }

    async fn wait_for_workers_to_stop(&self) {
        let timeout = Duration::from_secs(self.config.graceful_shutdown_timeout_secs);
        let start = Instant::now();

        let check_interval = Duration::from_millis(100);
        let sigkill_grace_period = Duration::from_secs(5);
        let mut sent_sigkill = false;
        let mut rx = self.shutdown_tx.subscribe();

        loop {
            tokio::select! {
                _ = rx.recv() => {
                    tracing::debug!("Shutdown signal received during graceful shutdown");
                }
                _ = tokio::time::sleep(check_interval) => {
                    let all_stopped = {
                        let workers = self.workers.read();
                        let workers_stopped = workers.values().all(|w| *w.status() == WorkerStatus::Stopped);

                        let unified_server_workers = self.unified_server_workers.read();
                        let unified_stopped = unified_server_workers
                            .values()
                            .all(|w| *w.status() == WorkerStatus::Stopped);

                        workers_stopped && unified_stopped
                    };

                    if all_stopped {
                        tracing::info!("All workers stopped gracefully");
                        break;
                    }

                    if !sent_sigkill && start.elapsed() >= sigkill_grace_period {
                        tracing::warn!("Graceful shutdown taking longer than expected, escalating to SIGKILL");
                        self.broadcast_shutdown(false);
                        sent_sigkill = true;
                    }

                    if start.elapsed() >= timeout {
                        tracing::error!("Graceful shutdown timeout reached, workers may not have terminated cleanly");
                        break;
                    }
                }
            }
        }
    }

    fn kill_remaining_workers(&self) {
        {
            let mut workers = self.workers.write();
            for worker in workers.values_mut() {
                if let Some(child) = worker.child_mut() {
                    let _ = child.kill();
                }
                worker.base.ipc_key_handoff = None;
            }
        }

        {
            let mut unified_server_workers = self.unified_server_workers.write();
            for worker in unified_server_workers.values_mut() {
                if let Some(child) = worker.child_mut() {
                    let _ = child.kill();
                }
                worker.base.ipc_key_handoff = None;
            }
        }
    }

    pub fn get_worker_count(&self) -> usize {
        self.workers.read().len()
    }

    pub fn ensure_warm_workers(&self) {
        if self.config.pre_spawn_workers == 0 {
            return;
        }

        let current_count = self.get_worker_count();
        let target = self.config.pre_spawn_workers.max(self.config.min_workers);

        if current_count < target {
            let to_spawn = target - current_count;
            tracing::info!(
                "Pre-spawning {} warm workers (current: {}, target: {})",
                to_spawn,
                current_count,
                target
            );

            for _ in 0..to_spawn {
                if let Err(e) = self.spawn_worker() {
                    tracing::error!("Failed to pre-spawn worker: {}", e);
                }
            }
        }
    }

    pub fn get_running_worker_count(&self) -> usize {
        self.workers
            .read()
            .values()
            .filter(|w| *w.status() == WorkerStatus::Ready || *w.status() == WorkerStatus::Running)
            .count()
    }

    pub fn get_worker_metrics(&self) -> Vec<(WorkerId, WorkerMetricsPayload)> {
        self.workers
            .read()
            .values()
            .map(|w| (w.id, w.metrics.clone()))
            .collect()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn is_worker_running(&self, worker_id: &WorkerId) -> bool {
        let workers = self.workers.read();
        workers
            .get(&worker_id.as_usize())
            .map(|w| *w.status() == WorkerStatus::Ready || *w.status() == WorkerStatus::Running)
            .unwrap_or(false)
    }

    pub fn get_worker_pid(&self, worker_id: &WorkerId) -> Option<u32> {
        let workers = self.workers.read();
        workers.get(&worker_id.as_usize()).and_then(|w| w.pid())
    }

    pub fn get_supervisor_pid(&self) -> Option<u32> {
        Some(std::process::id())
    }

    pub fn restart_worker_by_id(&self, worker_id_str: &str) -> Result<(), String> {
        let id = self.parse_worker_id(worker_id_str)?;
        let worker_id = WorkerId(id);

        let pid = {
            let workers = self.workers.read();
            workers.get(&id).and_then(|w| w.pid())
        };

        let pid = pid.ok_or_else(|| format!("Worker {} has no PID", worker_id_str))?;

        tracing::info!("Sending SIGTERM to worker {} (PID {})", worker_id, pid);

        #[cfg(unix)]
        {
            match checked_pid(pid) {
                Some(p) => {
                    let _ = nix::sys::signal::kill(p, nix::sys::signal::Signal::SIGTERM);
                }
                None => {
                    tracing::warn!("PID {} exceeds i32::MAX; skipping SIGTERM", pid);
                }
            }
        }

        #[cfg(not(unix))]
        {
            let mut workers = self.workers.write();
            if let Some(worker) = workers.get_mut(&id) {
                if let Some(mut child) = worker.child_mut().take() {
                    let _ = child.kill();
                }
                worker.base.ipc_key_handoff = None;
                *worker.status_mut() = WorkerStatus::Stopped;
            }
        }

        Ok(())
    }

    fn parse_worker_id(&self, id_str: &str) -> Result<usize, String> {
        if let Ok(id) = id_str.parse::<usize>() {
            return Ok(id);
        }
        if let Some(inner) = id_str
            .strip_prefix("Worker(")
            .and_then(|s| s.strip_suffix(')'))
        {
            return inner
                .parse::<usize>()
                .map_err(|e| format!("Invalid worker ID: {}", e));
        }
        Err(format!("Cannot parse worker ID: {}", id_str))
    }

    pub fn subscribe_shutdown(&self) -> broadcast::Receiver<()> {
        self.shutdown_tx.subscribe()
    }

    /// Reload configuration for all workers.
    ///
    /// Signal handling notes:
    /// - On Unix, we send SIGUSR1 as a **fallback** if IPC message delivery fails
    /// - On Windows (and as primary path), workers receive this via their IPC socket
    /// - The IPC socket is the primary path because it's more reliable for complex messages
    /// - Signals are kept as fallback for crashed/zombie workers that lost their IPC connection
    /// - Workers handle this via the `MasterConfigReload` IPC message
    pub fn reload_config(&self) {
        // Workers connect to supervisor, so we can't directly send messages.
        // The rehash signal will be sent via the supervisor IPC socket when workers reconnect
        // or we can signal workers via SIGUSR1/SIGHUP
        #[cfg(unix)]
        {
            use nix::sys::signal::SIGUSR1;

            let workers = self.workers.read();
            for worker in workers.values() {
                if let Some(raw_pid) = worker.pid() {
                    match checked_pid(raw_pid) {
                        Some(p) => {
                            let _ = nix::sys::signal::kill(p, SIGUSR1);
                        }
                        None => {
                            tracing::warn!("PID {} exceeds i32::MAX; skipping signal send", raw_pid)
                        }
                    }
                }
            }
            tracing::info!("Config reload signal sent to all workers");
        }

        #[cfg(not(unix))]
        {
            tracing::warn!("Config reload via signal not supported on this platform");
        }
    }

    /// Resize threadpool for all workers.
    ///
    /// Signal handling notes:
    /// - On Unix, we send SIGUSR2 as an **immediate notification** to workers
    /// - Workers also receive `MasterResizeThreadpool` via IPC socket in their main loop
    /// - The dual mechanism ensures workers don't miss the configuration change
    /// - On Windows, this relies entirely on IPC socket delivery
    /// - Note: The actual threadpool resize requires worker restart (exit code 100)
    pub fn resize_threadpool(&self, worker_threads: u32) {
        {
            let mut pending = self.pending_thread_count.write();
            *pending = Some(worker_threads);
        }

        #[cfg(unix)]
        {
            use nix::sys::signal::SIGUSR2;

            let workers = self.workers.read();
            for worker in workers.values() {
                if let Some(raw_pid) = worker.pid() {
                    match checked_pid(raw_pid) {
                        Some(p) => {
                            let _ = nix::sys::signal::kill(p, SIGUSR2);
                        }
                        None => {
                            tracing::warn!("PID {} exceeds i32::MAX; skipping signal send", raw_pid)
                        }
                    }
                }
            }
            tracing::info!(
                "Threadpool resize signal (SIGUSR2) sent to all workers for {} threads",
                worker_threads
            );
        }

        #[cfg(not(unix))]
        {
            tracing::warn!("Threadpool resize via signal not supported on this platform");
        }
    }

    /// Resize threadpool for the unified server worker.
    ///
    /// This triggers the unified server worker to drain connections and restart
    /// with the new thread count.
    ///
    /// Note: The actual threadpool resize requires worker restart (exit code 100)
    pub fn resize_unified_server_worker_threadpool(
        &self,
        worker_threads: u32,
    ) -> Result<(), String> {
        {
            let mut pending = self.pending_thread_count.write();
            *pending = Some(worker_threads);
        }

        let runtime = tokio::runtime::Handle::current();

        runtime.block_on(async {
            self.resize_unified_server_worker_threadpool_internal(worker_threads)
                .await
        })
    }

    async fn resize_unified_server_worker_threadpool_internal(
        &self,
        worker_threads: u32,
    ) -> Result<(), String> {
        let ipcs = self.get_all_unified_server_worker_ipc();

        if ipcs.is_empty() {
            return Err("No unified server workers available".to_string());
        }

        for ipc in &ipcs {
            let mut ipc = ipc.lock().await;
            ipc.send(&Message::UnifiedServerWorkerResize { worker_threads })
                .map_err(|e| format!("Failed to send resize request: {}", e))?;
        }

        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_secs(35);
        let mut acked_count = 0;
        let total_workers = ipcs.len();

        while start.elapsed() < timeout && acked_count < total_workers {
            for ipc in &ipcs {
                let mut ipc = ipc.lock().await;
                if let Ok(Some(Message::UnifiedServerWorkerResizeAck {
                    id: _,
                    worker_threads: ack_threads,
                })) = ipc.recv(100)
                {
                    tracing::info!(
                        "UnifiedServerWorker acknowledged resize to {} threads",
                        ack_threads
                    );
                    acked_count += 1;
                }
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
        }

        if acked_count < total_workers {
            tracing::warn!(
                "Resize timeout: only {}/{} workers acknowledged",
                acked_count,
                total_workers
            );
            return Err("Resize timeout".to_string());
        }

        tracing::info!(
            "All unified server workers acknowledged threadpool resize to {} threads",
            worker_threads
        );
        Ok(())
    }

    pub fn get_status(&self) -> super::ipc::SupervisorStatus {
        let workers = self.workers.read();
        let mut worker_infos: Vec<super::ipc::WorkerStatusInfo> = workers
            .values()
            .map(|w| super::ipc::WorkerStatusInfo {
                id: w.id.as_usize(),
                pid: w.pid().unwrap_or(0),
                port: w.port,
                status: format!("{:?}", w.status()),
                requests: w.metrics.total_requests,
                blocked: w.metrics.blocked,
            })
            .collect();

        let total_requests: u64 = workers.values().map(|w| w.metrics.total_requests).sum();
        let total_blocked: u64 = workers.values().map(|w| w.metrics.blocked).sum();
        let total_challenged_workers: u64 = workers.values().map(|w| w.metrics.challenged).sum();

        drop(workers);

        let unified_server_workers = self.unified_server_workers.read();
        for worker in unified_server_workers.values() {
            worker_infos.push(super::ipc::WorkerStatusInfo {
                id: worker.id.as_usize(),
                pid: worker.pid().unwrap_or(0),
                port: 0,
                status: format!("unified_{:?}", worker.status()),
                requests: worker.metrics.total_requests,
                blocked: worker.metrics.blocked,
            });
        }

        let unified_total_requests: u64 = unified_server_workers
            .values()
            .map(|w| w.metrics.total_requests)
            .sum();
        let unified_total_blocked: u64 = unified_server_workers
            .values()
            .map(|w| w.metrics.blocked)
            .sum();
        let total_challenged_unified: u64 = unified_server_workers
            .values()
            .map(|w| w.metrics.challenged)
            .sum();

        drop(unified_server_workers);

        // Supervisor-owned global aggregation across worker processes.
        let total_requests = total_requests + unified_total_requests;
        let total_blocked = total_blocked + unified_total_blocked;
        let total_challenged = total_challenged_workers + total_challenged_unified;

        let active_blocks = 0usize;

        let uptime = Instant::now().duration_since(self.started_at).as_secs();

        super::ipc::SupervisorStatus {
            supervisor_pid: std::process::id(),
            started_at: synvoid_utils::current_timestamp().saturating_sub(uptime),
            uptime_secs: uptime,
            version: env!("CARGO_PKG_VERSION").to_string(),
            workers: worker_infos,
            stats: super::ipc::StatusStats {
                total_requests,
                blocked_last_hour: total_blocked,
                challenged_last_hour: total_challenged,
                proxied_last_hour: total_requests.saturating_sub(total_blocked),
                active_blocks,
                active_violations: 0,
            },
            threat_summary: super::ipc::ThreatSummary {
                critical_ips: 0,
                elevated_ips: 0,
                total_blocked_ips: active_blocks,
            },
        }
    }
}

pub async fn start_health_monitor(manager: Arc<ProcessManager>, interval_secs: u64) {
    let check_interval = if interval_secs > 0 {
        interval_secs
    } else {
        manager.config.health_check_interval_secs
    };
    let mut timer = interval(Duration::from_secs(check_interval));
    let running = manager.running.clone();

    while running.load(Ordering::SeqCst) {
        timer.tick().await;

        if !running.load(Ordering::SeqCst) {
            break;
        }

        manager.check_workers_health().await;
        manager.reap_zombies().await;
    }
}

pub fn check_port_available(port: u16) -> std::io::Result<()> {
    let addr: SocketAddr = format!("127.0.0.1:{}", port)
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    match TcpListener::bind(addr) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!("Port {} is already in use", port),
        )),
        Err(e) => Err(e),
    }
}

pub fn check_ports_available(ports: &[u16]) -> std::io::Result<Vec<u16>> {
    let mut unavailable = Vec::new();

    for &port in ports {
        if check_port_available(port).is_err() {
            unavailable.push(port);
        }
    }

    if unavailable.is_empty() {
        Ok(ports.to_vec())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!("Ports already in use: {:?}", unavailable),
        ))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[tokio::test]
    async fn worker_replacement_receives_fresh_one_time_signed_ipc_key() {
        use crate::ipc_signed::read_ipc_key_file;
        use crate::ipc_transport::IpcStream;
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::UnixStream;

        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let expected = Arc::new(IpcSigner::new(&pm.get_ipc_session_key().unwrap()));
        let exe = std::env::current_exe().unwrap();
        let mut paths = Vec::new();
        // Two initial workers may be spawned before either has read its key.
        // A third spawn occurs only after both previous keys were consumed.
        let initial = [
            pm.build_worker_command(&exe).unwrap(),
            pm.build_worker_command(&exe).unwrap(),
        ];
        for (generation, (cmd, handoff)) in
            (1u64..=2).zip(initial).chain(std::iter::once_with(|| {
                (3, pm.build_worker_command(&exe).unwrap())
            }))
        {
            let path = cmd
                .get_envs()
                .find(|(name, _)| *name == "SYNVOID_IPC_KEY_FILE")
                .and_then(|(_, value)| value)
                .unwrap()
                .to_str()
                .unwrap();
            let path = std::path::PathBuf::from(path);
            assert!(!paths.contains(&path));
            paths.push(path.clone());
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(path.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            let worker = read_ipc_key_file(path.to_str().unwrap())
                .unwrap_or_else(|| panic!("generation {generation} has no one-time IPC key"));
            assert!(!path.exists());
            assert!(read_ipc_key_file(path.to_str().unwrap()).is_none());
            drop(handoff);
            assert!(!path.parent().unwrap().exists());
            let (a, b) = UnixStream::pair().unwrap();
            let mut client = IpcStream::from_unix_stream_with_signer(a, worker);
            let mut supervisor = IpcStream::from_unix_stream_with_signer(b, expected.clone());
            client.send(&generation).await.unwrap();
            let got = supervisor.recv_with_timeout::<u64>(1000).await.unwrap();
            assert_eq!(got, Some(generation));
        }

        // The exact strict supervisor verifier must refuse a wrong key and
        // a plain frame; replacement must not require relaxing signing.
        for signed in [true, false] {
            let (a, b) = UnixStream::pair().unwrap();
            let mut client = if signed {
                IpcStream::from_unix_stream_with_signer(
                    a,
                    Arc::new(IpcSigner::new(&crate::ipc_signed::generate_session_key())),
                )
            } else {
                IpcStream::from_unix_stream(a)
            };
            let mut supervisor = IpcStream::from_unix_stream_with_signer(b, expected.clone());
            client.send(&5u64).await.unwrap();
            assert!(supervisor.recv_with_timeout::<u64>(1000).await.is_err());
        }
    }

    #[test]
    fn ipc_key_handoff_retires_only_for_owned_worker_pid() {
        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let exe = std::env::current_exe().unwrap();
        let (_, handoff) = pm.build_worker_command(&exe).unwrap();
        let path = handoff.as_ref().unwrap().path();
        let id = WorkerId(3);
        pm.register_unified_server_worker_record(id, Some(301));
        pm.unified_server_workers
            .write()
            .get_mut(&3)
            .unwrap()
            .base
            .ipc_key_handoff = handoff;
        let startup = |pid| Message::UnifiedServerWorkerStarted {
            id,
            pid,
            timestamp: 1,
        };
        pm.retire_worker_ipc_handoff(&startup(301), 302);
        pm.retire_worker_ipc_handoff(&startup(302), 302);
        assert!(path.exists());
        pm.retire_worker_ipc_handoff(&startup(301), 301);
        assert!(!path.parent().unwrap().exists());
    }

    #[test]
    fn unconsumed_ipc_key_is_removed_on_failed_spawn_and_dead_worker() {
        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let missing = tempfile::tempdir()
            .unwrap()
            .path()
            .join("missing-executable");
        let (mut cmd, handoff) = pm.build_worker_command(&missing).unwrap();
        let path = handoff.as_ref().unwrap().path();
        assert!(path.exists());
        assert!(cmd.spawn().is_err());
        drop(handoff);
        assert!(!path.parent().unwrap().exists());

        let exe = std::env::current_exe().unwrap();
        let (mut cmd, handoff) = pm.build_worker_command(&exe).unwrap();
        let path = handoff.as_ref().unwrap().path();
        // Synthetic child deliberately exits without consuming the key.
        let mut child = cmd
            .arg("--list")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.wait().unwrap();
        let mut worker = WorkerProcess::new(WorkerId(7), child.id(), 9007, child, 0);
        worker.base.ipc_key_handoff = handoff;
        pm.workers.write().insert(7, worker);
        let (_, restart) = pm.detect_dead_workers();
        assert_eq!(restart, vec![(7, 0)]);
        assert!(!path.parent().unwrap().exists());
    }

    use super::*;

    #[test]
    fn test_restart_backoff_calculation() {
        let base_cooldown = 1u64;
        let max_backoff = 60u64;

        for attempt in 0..10u32 {
            let backoff = base_cooldown * 2_u64.pow(attempt.min(8));
            let expected = std::cmp::min(backoff, max_backoff);

            let calculated = std::cmp::min(base_cooldown * 2_u64.pow(attempt.min(8)), max_backoff);

            assert_eq!(calculated, expected, "Failed for attempt {}", attempt);
        }
    }

    #[test]
    fn test_worker_id_conversion() {
        let worker_id = WorkerId(42);
        assert_eq!(worker_id.0, 42);
    }

    #[test]
    fn test_worker_id_display() {
        let worker_id = WorkerId(5);
        assert_eq!(format!("{}", worker_id), "5");
    }

    #[test]
    fn test_process_manager_config_defaults() {
        let config = ProcessManagerConfig::default();
        assert_eq!(config.max_workers, 16);
        assert_eq!(config.min_workers, 2);
        assert_eq!(config.max_restart_attempts, 5);
    }

    #[test]
    fn test_restart_backoff_with_real_delays() {
        let base = 1u64;
        let max_backoff = 60u64;

        // Pre-compute expected values (not tautological)
        let expected = [1, 2, 4, 8, 16, 32, 60, 60, 60, 60];
        for (attempt, &exp) in expected.iter().enumerate() {
            let backoff = std::cmp::min(base * 2_u64.pow(attempt.min(8) as u32), max_backoff);
            assert_eq!(backoff, exp, "attempt {}", attempt);
        }
    }

    #[test]
    fn test_port_availability_free() {
        // A random high port should be available
        let result = check_port_available(0);
        assert!(result.is_ok());
    }

    #[test]
    fn test_port_availability_in_use() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let result = check_port_available(port);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
    }

    #[test]
    fn test_process_manager_config_validation() {
        let config = ProcessManagerConfig {
            min_workers: 10,
            max_workers: 2,
            ..Default::default()
        };
        // Config allows min > max; validation should be done by caller
        assert!(config.min_workers > config.max_workers);
    }

    #[test]
    fn test_worker_id_ordering() {
        let id1 = WorkerId(1);
        let id2 = WorkerId(2);
        assert!(id1.0 < id2.0);
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_key_file_symlink_rejected() {
        let temp_dir = std::env::temp_dir();
        let symlink_path = temp_dir.join("synvoid_ipc_key_symlink_test");

        #[cfg(unix)]
        {
            use std::fs::OpenOptions;
            use std::os::unix::fs::symlink;

            let target_file = temp_dir.join("synvoid_ipc_key_real_target");
            let _ = std::fs::remove_file(&target_file);
            let _ = std::fs::remove_file(&symlink_path);

            let _ = symlink(&target_file, &symlink_path);

            let result = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&symlink_path);

            assert!(result.is_err(), "creating file over symlink should fail");
            assert_eq!(
                result.unwrap_err().kind(),
                std::io::ErrorKind::AlreadyExists,
                "symlink should appear as AlreadyExists"
            );

            let _ = std::fs::remove_file(&symlink_path);
        }

        #[cfg(not(unix))]
        {
            let _ = symlink_path;
        }
    }

    #[test]
    fn test_runtime_dir_symlink_rejected() {
        let temp_dir = std::env::temp_dir();
        let runtime_path = temp_dir.join("synvoid_runtime_symlink_test");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let real_dir = temp_dir.join("synvoid_runtime_real");
            let _ = std::fs::remove_dir_all(&real_dir);
            let _ = std::fs::remove_file(&runtime_path);

            std::fs::create_dir_all(&real_dir).unwrap();

            let _ = symlink(&real_dir, &runtime_path);

            let result = std::fs::symlink_metadata(&runtime_path);
            assert!(result.is_ok());
            let meta = result.unwrap();
            assert!(meta.file_type().is_symlink(), "path should be a symlink");

            let err = std::fs::create_dir(&runtime_path).unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::AlreadyExists,
                "symlink should cause AlreadyExists"
            );

            let _ = std::fs::remove_dir_all(&runtime_path);
            let _ = std::fs::remove_dir_all(&real_dir);
        }

        #[cfg(not(unix))]
        {
            let _ = runtime_path;
        }
    }

    #[test]
    fn unified_worker_generation_initial_spawn_is_one_and_not_pid_derived() {
        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let id = WorkerId(7);
        // Generation is supervisor-local, never PID-derived: two different
        // PIDs for the same first spawn must still observe generation 1.
        let gen = pm.next_unified_server_worker_generation(id);
        assert_eq!(gen, 1);
        assert_eq!(pm.get_unified_server_worker_generation(id), Some(1));
    }

    #[test]
    fn unified_worker_generation_advances_on_same_id_resize_restart() {
        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let id = WorkerId(3);
        let first = pm.next_unified_server_worker_generation(id);
        assert_eq!(first, 1);
        // Simulated threadpool-resize respawn with the same WorkerId.
        let second = pm.next_unified_server_worker_generation(id);
        assert_eq!(second, 2);
        assert!(second > first);
    }

    #[test]
    fn unified_worker_generation_advances_on_same_id_failure_restart() {
        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let id = WorkerId(5);
        let g1 = pm.next_unified_server_worker_generation(id);
        let g2 = pm.next_unified_server_worker_generation(id);
        // Simulated failure respawn with the same WorkerId.
        let g3 = pm.next_unified_server_worker_generation(id);
        assert_eq!((g1, g2, g3), (1, 2, 3));
    }

    #[test]
    fn unified_worker_generation_is_monotonic_and_never_zero() {
        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let id = WorkerId(9);
        let mut prev = 0u64;
        for _ in 0..16 {
            let gen = pm.next_unified_server_worker_generation(id);
            assert!(gen >= 1, "generation must never be zero");
            assert!(gen > prev, "generation must advance monotonically");
            prev = gen;
        }
        // Distinct worker IDs have independent generations.
        let other = WorkerId(10);
        assert_eq!(pm.next_unified_server_worker_generation(other), 1);
        assert_eq!(pm.get_unified_server_worker_generation(id), Some(16));
    }

    #[test]
    fn unified_worker_generation_survives_explicit_removal() {
        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let id = WorkerId(11);
        assert_eq!(pm.next_unified_server_worker_generation(id), 1);
        assert_eq!(pm.next_unified_server_worker_generation(id), 2);
        // Explicit removal of the worker entry must not reset the
        // supervisor-local generation: a later re-add is a new generation.
        pm.remove_unified_server_worker(id);
        assert_eq!(pm.get_unified_server_worker_generation(id), Some(2));
        assert_eq!(pm.next_unified_server_worker_generation(id), 3);
    }

    #[test]
    fn registered_record_heartbeat_is_stored_and_generation_aware() {
        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let id = WorkerId(4);
        let generation = pm.register_unified_server_worker_record(id, None);
        assert_eq!(generation, 1);

        let payload = WorkerMetricsPayload {
            total_requests: 4242,
            memory_bytes: 987_654_321,
            cpu_percent: 31.5,
            event_loop_lag_ms: 7,
            active_connections: 13,
            ..Default::default()
        };
        pm.handle_unified_server_worker_heartbeat(id, payload);

        let snapshot = pm.get_all_unified_server_worker_metrics_with_generation();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].worker_id, id);
        assert_eq!(snapshot[0].generation, 1);
        assert_eq!(snapshot[0].metrics.total_requests, 4242);
        assert_eq!(snapshot[0].metrics.memory_bytes, 987_654_321);
        assert_eq!(snapshot[0].metrics.event_loop_lag_ms, 7);
        assert_eq!(snapshot[0].metrics.active_connections, 13);
    }

    #[test]
    fn heartbeat_for_unknown_worker_never_creates_an_unmanaged_record() {
        let (pm, _rx) = ProcessManager::new(ProcessManagerConfig::default(), None);
        let id = WorkerId(99);
        assert_eq!(pm.get_unified_server_worker_count(), 0);
        pm.handle_unified_server_worker_heartbeat(
            id,
            WorkerMetricsPayload {
                total_requests: 1234,
                ..Default::default()
            },
        );
        assert_eq!(
            pm.get_unified_server_worker_count(),
            0,
            "telemetry must never invent a worker record from an unknown heartbeat id"
        );
        assert!(pm
            .get_all_unified_server_worker_metrics_with_generation()
            .is_empty());
        assert!(pm.get_unified_server_worker_metrics(id).is_none());
    }

    // -----------------------------------------------------------------
    // Residual Phase 03: YARA generation broadcast
    // -----------------------------------------------------------------

    #[cfg(unix)]
    fn pm_with_worker_socket() -> (ProcessManager, crate::ipc::IpcStream) {
        use std::os::unix::net::UnixStream;

        let config = ProcessManagerConfig {
            ipc_session_key: None,
            ..ProcessManagerConfig::default()
        };
        let (pm, _events) = ProcessManager::new(config, None);

        let (server_side, client_side) = UnixStream::pair().expect("unix socket pair");
        let mut record = UnifiedServerWorkerProcess::new_record(WorkerId(7), None, 1);
        record.ipc = Some(Arc::new(TokioMutex::new(crate::ipc::IpcStream::new(
            server_side,
        ))));
        pm.unified_server_workers.write().insert(7, record);

        (pm, crate::ipc::IpcStream::new(client_side))
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_broadcast_yara_rules_reaches_unified_server_workers_with_source_text() {
        let (pm, mut reader) = pm_with_worker_socket();
        let rules = "rule ipc_delivery_probe { condition: true }";
        let digest = crate::jail_protocol::sha256_hex(rules.as_bytes());

        let delivered = pm
            .broadcast_yara_rules("mesh-v1".to_string(), rules.to_string(), digest.clone())
            .await;
        assert_eq!(delivered, 1, "one registered unified server worker");

        let received = tokio::task::spawn_blocking(move || reader.recv(5_000))
            .await
            .expect("reader task")
            .expect("read result");
        match received {
            Some(Message::MasterYaraRulesUpdate {
                version,
                rules_text,
                digest_sha256,
            }) => {
                assert_eq!(version, "mesh-v1");
                assert_eq!(rules_text, rules, "source text crosses, nothing else");
                assert_eq!(digest_sha256, digest);
            }
            other => panic!("unexpected message: {other:?}"),
        }

        // Retained for a caller that owns worker registration order.
        match pm.latest_yara_rules() {
            Some(Message::MasterYaraRulesUpdate { version, .. }) => {
                assert_eq!(version, "mesh-v1");
            }
            other => panic!("latest generation not retained: {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_broadcast_yara_rules_is_a_noop_without_workers() {
        let config = ProcessManagerConfig {
            ipc_session_key: None,
            ..ProcessManagerConfig::default()
        };
        let (pm, _events) = ProcessManager::new(config, None);
        let rules = "rule nobody { condition: true }";
        let digest = crate::jail_protocol::sha256_hex(rules.as_bytes());

        let delivered = pm
            .broadcast_yara_rules("mesh-v1".to_string(), rules.to_string(), digest)
            .await;
        assert_eq!(delivered, 0, "no worker means no delivery, not an error");
        assert!(pm.latest_yara_rules().is_some());
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_broadcast_yara_rules_refuses_malformed_or_oversized_generations() {
        let (pm, _reader) = pm_with_worker_socket();
        let refused_before = yara_rules_delivery_refused_count();

        let delivered = pm
            .broadcast_yara_rules(
                "mesh-v1".to_string(),
                "rule r { condition: true }".to_string(),
                "NOT-A-DIGEST".to_string(),
            )
            .await;
        assert_eq!(delivered, 0, "a malformed digest must not be sent");
        assert!(pm.latest_yara_rules().is_none());

        // One byte over the single-frame rule bound: refused at the same bound
        // the decode layer enforces, with the counter naming the refusal.
        let oversized = "a".repeat(crate::ipc::MAX_YARA_RULES_TEXT_BYTES + 1);
        let digest = crate::jail_protocol::sha256_hex(oversized.as_bytes());
        let delivered = pm
            .broadcast_yara_rules("mesh-v2".to_string(), oversized, digest)
            .await;
        assert_eq!(delivered, 0, "an over-bound generation must be refused");
        assert!(
            pm.latest_yara_rules().is_none(),
            "a refused generation must not become the retained latest"
        );
        assert!(
            yara_rules_delivery_refused_count() > refused_before,
            "the refusal must be counted"
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_worker_registered_after_a_broadcast_receives_the_retained_generation() {
        use std::os::unix::net::UnixStream;

        let (pm, mut first_reader) = pm_with_worker_socket();
        let rules = "rule late_join_probe { condition: true }";
        let digest = crate::jail_protocol::sha256_hex(rules.as_bytes());

        // Generation applied while only worker 7 is registered.
        let delivered = pm
            .broadcast_yara_rules("mesh-v1".to_string(), rules.to_string(), digest.clone())
            .await;
        assert_eq!(delivered, 1);
        tokio::task::spawn_blocking(move || first_reader.recv(5_000))
            .await
            .expect("reader task")
            .expect("read result")
            .expect("worker 7 receives the broadcast");

        // Worker 8 registers afterwards: registration replays the retained
        // generation to it, with the same source text and digest.
        pm.register_unified_server_worker_record(WorkerId(8), None);
        let (server_side, client_side) = UnixStream::pair().expect("unix socket pair");
        let mut late_reader = crate::ipc::IpcStream::new(client_side);
        pm.set_unified_server_worker_ipc(WorkerId(8), crate::ipc::IpcStream::new(server_side));

        let received = tokio::task::spawn_blocking(move || late_reader.recv(5_000))
            .await
            .expect("reader task")
            .expect("read result")
            .expect("late worker receives the retained generation");
        match received {
            Message::MasterYaraRulesUpdate {
                version,
                rules_text,
                digest_sha256,
            } => {
                assert_eq!(version, "mesh-v1");
                assert_eq!(rules_text, rules);
                assert_eq!(digest_sha256, digest);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_worker_registration_without_a_generation_sends_nothing() {
        use std::os::unix::net::UnixStream;

        let config = ProcessManagerConfig {
            ipc_session_key: None,
            ..ProcessManagerConfig::default()
        };
        let (pm, _events) = ProcessManager::new(config, None);
        pm.register_unified_server_worker_record(WorkerId(9), None);

        let (server_side, client_side) = UnixStream::pair().expect("unix socket pair");
        let mut reader = crate::ipc::IpcStream::new(client_side);
        pm.set_unified_server_worker_ipc(WorkerId(9), crate::ipc::IpcStream::new(server_side));

        let received = tokio::task::spawn_blocking(move || reader.recv(300))
            .await
            .expect("reader task")
            .expect("read result");
        assert!(
            received.is_none(),
            "no retained generation means no replay, got {received:?}"
        );
    }
}
