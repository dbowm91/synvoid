use crate::config::PortHoneypotConfig;
use crate::responses::HoneypotResponderRegistry;
use crate::rotation::PortManager;
use crate::PortHoneypotRunner;
use parking_lot::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

#[derive(Debug, thiserror::Error)]
enum ControllerStopError {
    #[error("honeypot runner aborted after stop timeout; state={state}")]
    AbortedAfterTimeout { state: &'static str },
}

/// Restores controller state when the stop path exits, including when the
/// `stop()` future itself is cancelled.
///
/// `Drop` is the only place cleanup is written now: success, timeout, abort and
/// cancellation all reach it, so there is no exit path that can skip it. Each
/// operation is idempotent, so a second `stop()` or a concurrent caller is
/// unaffected.
struct StopCleanup<'a> {
    controller: &'a PortHoneypotController,
}

impl Drop for StopCleanup<'_> {
    fn drop(&mut self) {
        let controller = self.controller;
        controller.runner.write().take();
        controller.port_manager.resume();
        *controller.pause_reason.write() = None;
        *controller.pause_until.write() = None;
        controller.record_command("stop", "admin");
        controller.task_owned.store(false, Ordering::Release);
    }
}

struct StopTaskGuard {
    task: Option<JoinHandle<()>>,
    task_owned: Arc<AtomicBool>,
    armed: bool,
}

impl StopTaskGuard {
    fn new(task: JoinHandle<()>, task_owned: Arc<AtomicBool>) -> Self {
        Self {
            task: Some(task),
            task_owned,
            armed: true,
        }
    }

    fn handle_mut(&mut self) -> &mut JoinHandle<()> {
        self.task.as_mut().expect("stop guard owns the task")
    }

    async fn abort_and_join(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }

    fn finish(&mut self) {
        self.task.take();
        self.armed = false;
    }
}

impl Drop for StopTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if self.armed {
            self.task_owned.store(false, Ordering::Release);
        }
    }
}

/// Who last changed the honeypot state, for status and audit.
///
/// `source` is `admin` for the HTTP admin surface and `mesh:<node>` for a
/// signed peer command. The record is deliberately narrow: it is the
/// truthfulness seam that stops a mesh command from being reported as an
/// operator action (or vice versa).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LastControlCommand {
    pub command: String,
    pub source: String,
    pub reason: Option<String>,
    pub duration_secs: Option<u32>,
    pub at: u64,
}

/// Runtime supervisor for the honeypot.
///
/// The controller owns the runner lifecycle so `enable` can construct a new
/// runner after `disable` (a runner instance is a single terminal lifecycle).
/// The admin handler and the mesh facade share one controller/`PortManager`
/// instance, so pause state cannot diverge.
#[derive(Clone)]
pub struct PortHoneypotController {
    runner: Arc<RwLock<Option<Arc<PortHoneypotRunner>>>>,
    /// One port/rotation/pause model shared by every runner this controller
    /// creates and by the mesh facade.
    port_manager: Arc<PortManager>,
    task: Arc<RwLock<Option<JoinHandle<()>>>>,
    task_owned: Arc<AtomicBool>,
    stop_lock: Arc<tokio::sync::Mutex<()>>,
    config: Arc<RwLock<PortHoneypotConfig>>,
    init_error: Arc<RwLock<Option<String>>>,
    pause_reason: Arc<RwLock<Option<String>>>,
    pause_until: Arc<RwLock<Option<std::time::Instant>>>,
    last_command: Arc<RwLock<Option<LastControlCommand>>>,
}

impl PortHoneypotController {
    /// A controller with no runner (disabled or failed initialization).
    pub fn new(config: PortHoneypotConfig) -> Self {
        // A controller can create runners after a disable/enable cycle. It
        // must carry the same responder registry the startup runner uses, or
        // `response_mode.mode = "responder"` silently falls back to the
        // detector banner. Build the built-in set here; an embedding that
        // needs AI responders keeps using `from_runner`, which inherits the
        // runner's populated manager.
        let port_manager = Arc::new(PortManager::new(
            Arc::new(config.clone()),
            HoneypotResponderRegistry::with_builtin_responders(),
        ));
        Self {
            runner: Arc::new(RwLock::new(None)),
            port_manager,
            task: Arc::new(RwLock::new(None)),
            task_owned: Arc::new(AtomicBool::new(false)),
            stop_lock: Arc::new(tokio::sync::Mutex::new(())),
            config: Arc::new(RwLock::new(config)),
            init_error: Arc::new(RwLock::new(None)),
            pause_reason: Arc::new(RwLock::new(None)),
            pause_until: Arc::new(RwLock::new(None)),
            last_command: Arc::new(RwLock::new(None)),
        }
    }

    /// Attach an already-constructed runner (startup path).
    pub fn from_runner(runner: Arc<PortHoneypotRunner>) -> Self {
        let config = runner.config().clone();
        let port_manager = runner.port_manager().clone();
        Self {
            runner: Arc::new(RwLock::new(Some(runner))),
            port_manager,
            task: Arc::new(RwLock::new(None)),
            task_owned: Arc::new(AtomicBool::new(false)),
            stop_lock: Arc::new(tokio::sync::Mutex::new(())),
            config: Arc::new(RwLock::new(config)),
            init_error: Arc::new(RwLock::new(None)),
            pause_reason: Arc::new(RwLock::new(None)),
            pause_until: Arc::new(RwLock::new(None)),
            last_command: Arc::new(RwLock::new(None)),
        }
    }

    pub fn with_init_error(self, error: String) -> Self {
        *self.init_error.write() = Some(error);
        self
    }

    pub fn get_config(&self) -> PortHoneypotConfig {
        self.config.read().clone()
    }

    pub fn init_error(&self) -> Option<String> {
        self.init_error.read().clone()
    }

    pub fn port_manager(&self) -> &Arc<PortManager> {
        &self.port_manager
    }

    pub fn get_runner(&self) -> Option<Arc<PortHoneypotRunner>> {
        self.runner.read().clone()
    }

    pub fn is_running(&self) -> bool {
        self.runner
            .read()
            .as_ref()
            .map(|runner| runner.is_running())
            .unwrap_or(false)
    }

    /// Whether a runner task is currently owned by this controller.
    ///
    /// The task exists from `start`/`attach_task` until its runner has
    /// finished tearing down, so `false` covers both "never started" and
    /// "stopped and drained". Shutdown and admin paths use this to decide
    /// whether a stop still has a task to await.
    pub fn has_task(&self) -> bool {
        self.task_owned.load(Ordering::Acquire)
    }

    /// Adopt a runner task that the composition root spawned itself.
    ///
    /// Startup-only. `build_port_honeypot` must construct the runner before a
    /// controller can exist, so the worker composition root spawns
    /// `runner.run()` and hands the handle here. Without this the controller
    /// could only *signal* that runner but not await its writer drain: worker
    /// shutdown previously aborted the task, losing a queued connection row,
    /// and an admin disable/enable could overlap the old writer with a new
    /// one.
    ///
    /// At most one task is owned. A second attachment is refused (the
    /// incoming task is aborted and a warning logged) rather than replacing
    /// the first: overwriting would orphan a task that nothing ever awaits.
    pub fn attach_task(&self, task: JoinHandle<()>) {
        let mut slot = self.task.write();
        if slot.is_some() {
            drop(slot);
            tracing::warn!(
                "port honeypot controller already owns a runner task; aborting duplicate"
            );
            task.abort();
            return;
        }
        self.task_owned.store(true, Ordering::Release);
        *slot = Some(task);
    }

    pub fn current_port(&self) -> u16 {
        self.runner
            .read()
            .as_ref()
            .map(|runner| runner.current_port())
            .unwrap_or(0)
    }

    pub fn active_ports(&self) -> Vec<u16> {
        self.runner
            .read()
            .as_ref()
            .map(|runner| runner.active_ports())
            .unwrap_or_default()
    }

    pub fn is_paused(&self) -> bool {
        self.runner
            .read()
            .as_ref()
            .map(|runner| runner.port_manager().is_paused())
            .unwrap_or(false)
    }

    pub fn pause_reason(&self) -> Option<String> {
        self.pause_reason.read().clone()
    }

    fn record_command(&self, command: &str, source: &str) {
        self.record_control_command(command, source, None, None);
    }

    /// Record a state change and who requested it.
    ///
    /// The admin path records `admin`; the mesh adapter records
    /// `mesh:<node>` after a signed command is applied. Public so the
    /// composition root can label the command with its wire semantics
    /// (`enable`/`disable`) instead of the internal start/stop verb.
    pub fn record_control_command(
        &self,
        command: &str,
        source: &str,
        reason: Option<String>,
        duration_secs: Option<u32>,
    ) {
        *self.last_command.write() = Some(LastControlCommand {
            command: command.to_string(),
            source: source.to_string(),
            reason,
            duration_secs,
            at: crate::time::unix_timestamp_secs(),
        });
    }

    /// Start a new runner from the current config.
    ///
    /// Waits for the first listener to bind (or a reported error) so the admin
    /// response reflects reality rather than a spawned task that may fail
    /// immediately.
    pub async fn start(&self) -> Result<(), String> {
        if self.is_running() || self.has_task() {
            return Err("honeypot is already running".to_string());
        }

        let config = self.get_config();
        let runner = PortHoneypotRunner::new_with_port_manager(config, self.port_manager.clone())
            .map_err(|e| e.to_string())?;
        self.start_runner(runner).await
    }

    async fn start_runner(&self, runner: Arc<PortHoneypotRunner>) -> Result<(), String> {
        let runner_for_task = runner.clone();
        let task = tokio::spawn(async move {
            runner_for_task.run().await;
        });

        *self.runner.write() = Some(runner.clone());
        *self.task.write() = Some(task);
        self.task_owned.store(true, Ordering::Release);
        *self.init_error.write() = None;

        // Readiness: wait up to 2 s for a bound port or a recorded error.
        for _ in 0..40 {
            if !self.active_ports().is_empty() {
                self.record_command("start", "admin");
                return Ok(());
            }
            if let Some(error) = runner.last_error() {
                self.stop().await.ok();
                return Err(error);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let error = runner
            .last_error()
            .unwrap_or_else(|| "honeypot did not bind a port within 2s".to_string());
        self.stop().await.ok();
        Err(error)
    }

    /// Stop the active runner and drain its writer.
    pub async fn stop(&self) -> Result<(), String> {
        self.stop_with_timeout(Duration::from_secs(10))
            .await
            .map_err(|error| error.to_string())
    }

    async fn stop_with_timeout(&self, timeout: Duration) -> Result<(), ControllerStopError> {
        self.stop_with_timeout_and_gate(timeout, None).await
    }

    async fn stop_with_timeout_and_gate(
        &self,
        timeout: Duration,
        started: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<(), ControllerStopError> {
        let _stop = self.stop_lock.lock().await;
        let runner = self.runner.read().clone();
        if runner.is_none() && self.task.read().is_none() {
            return Ok(());
        }

        // Cleanup must survive this future being dropped. `stop()` is awaited by
        // admin handlers, so a client disconnecting cancels it mid-await; before
        // this guard the runner was already aborted and the ports stayed paused
        // because the cleanup lines below never ran. Every operation here is
        // idempotent, so the guard also owns the normal path.
        let _cleanup = StopCleanup { controller: self };

        if let Some(runner) = runner.as_ref() {
            runner.stop();
        }
        if let Some(started) = started {
            let _ = started.send(());
        }

        let task = { self.task.write().take() };
        let stop_error = if let Some(task) = task {
            let mut task = StopTaskGuard::new(task, self.task_owned.clone());
            if tokio::time::timeout(timeout, task.handle_mut())
                .await
                .is_err()
            {
                task.abort_and_join().await;
                metrics::counter!("honeypot_stop_timeout_total").increment(1);
                Some(ControllerStopError::AbortedAfterTimeout {
                    state: "runner task aborted",
                })
            } else {
                task.finish();
                None
            }
        } else {
            None
        };

        match stop_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Pause accepting connections while keeping the runner and storage alive.
    pub fn pause(&self, reason: &str, duration: Option<u32>) -> Result<(), String> {
        let runner = self
            .runner
            .read()
            .clone()
            .ok_or_else(|| "honeypot is not running".to_string())?;
        if !runner.is_running() {
            return Err("honeypot is not running".to_string());
        }

        runner.pause(reason);
        let until =
            duration.map(|secs| std::time::Instant::now() + Duration::from_secs(secs as u64));
        *self.pause_reason.write() = Some(reason.to_string());
        *self.pause_until.write() = until;
        self.record_control_command("pause", "admin", Some(reason.to_string()), duration);

        if let Some(secs) = duration {
            let controller = self.clone();
            let reason = reason.to_string();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(secs as u64)).await;
                // Auto-resume only if this pause is still the active one.
                if controller.pause_reason.read().as_deref() == Some(reason.as_str()) {
                    controller.resume().ok();
                }
            });
        }

        Ok(())
    }

    /// Resume accepting connections after a pause.
    pub fn resume(&self) -> Result<(), String> {
        let runner = self
            .runner
            .read()
            .clone()
            .ok_or_else(|| "honeypot is not running".to_string())?;
        runner.resume();
        *self.pause_reason.write() = None;
        *self.pause_until.write() = None;
        self.record_command("resume", "admin");
        Ok(())
    }

    /// Apply a new config. A running honeypot is restarted with a new runner
    /// constructed *before* the old one is stopped, so a bad config cannot
    /// leave the old runner torn down without a replacement.
    pub async fn update_config(&self, new_config: PortHoneypotConfig) -> Result<(), String> {
        new_config
            .validate_resource_limits()
            .map_err(|e| e.to_string())?;

        let was_running = self.is_running() || self.has_task();
        if !was_running {
            *self.config.write() = new_config;
            return Ok(());
        }

        let prospective = PortHoneypotRunner::new_with_port_manager(
            new_config.clone(),
            self.port_manager.clone(),
        )
        .map_err(|e| e.to_string())?;
        let previous_config = self.get_config();
        self.stop().await?;
        *self.config.write() = new_config;

        match self.start_runner(prospective).await {
            Ok(()) => Ok(()),
            Err(error) => {
                // Best-effort restore of the previous config. The old runner's
                // writer is terminal, so this constructs a new instance.
                *self.config.write() = previous_config.clone();
                if let Ok(restored) = PortHoneypotRunner::new_with_port_manager(
                    previous_config,
                    self.port_manager.clone(),
                ) {
                    let _ = self.start_runner(restored).await;
                }
                Err(error)
            }
        }
    }

    /// Status DTO used by the admin handler.
    pub fn status(&self) -> crate::mesh_control::HoneypotStatus {
        let last = self.last_control_command();
        crate::mesh_control::HoneypotStatus {
            enabled: self.is_running(),
            paused: self.is_paused(),
            pause_reason: self.pause_reason(),
            pause_timestamp: self
                .pause_until
                .read()
                .map(|instant| instant.elapsed().as_secs()),
            active_ports: self.active_ports(),
            last_control_command: last.as_ref().and_then(control_command_from_record),
            last_control_source: last.as_ref().map(|record| record.source.clone()),
            last_control_time: last.as_ref().map(|record| record.at),
        }
    }

    /// Last control command and its source, for logs/audit.
    pub fn last_control_command(&self) -> Option<LastControlCommand> {
        self.last_command.read().clone()
    }

    /// Last control command verb, kept for callers that only want the label.
    pub fn last_command(&self) -> Option<String> {
        self.last_control_command().map(|record| record.command)
    }
}

fn control_command_from_record(
    record: &LastControlCommand,
) -> Option<crate::mesh_control::HoneypotControlCommand> {
    use crate::mesh_control::HoneypotControlCommand;
    match record.command.as_str() {
        "start" | "enable" => Some(HoneypotControlCommand::Enable),
        "stop" | "disable" => Some(HoneypotControlCommand::Disable),
        "pause" => Some(HoneypotControlCommand::Pause {
            reason: record.reason.clone().unwrap_or_default(),
            duration_secs: record.duration_secs,
        }),
        "resume" => Some(HoneypotControlCommand::Resume),
        _ => None,
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ControllerStatus {
    pub enabled: bool,
    pub paused: bool,
    pub pause_reason: Option<String>,
    pub active_ports: Vec<u16>,
    pub total_connections: u64,
}

#[cfg(test)]
mod tests {
    use super::{ControllerStopError, PortHoneypotController};
    use crate::{
        config::{PortHoneypotConfig, ResponseModeConfig, StablePortConfig, StorageConfig},
        runner::RunnerLifecycle,
        PortHoneypotRunner,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Sets a flag when dropped.
    ///
    /// A joined task has had its future dropped before the join returns, so
    /// asserting this flag immediately after `stop` returns proves the stop
    /// path *joined* the aborted task rather than only calling `abort()`. The
    /// `StopTaskGuard` drop path also aborts, which is why the previous
    /// assertion on `has_task()`/pause state alone passed with the join
    /// removed.
    struct DropSignal(Arc<AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn controller_from_runner_uses_the_runners_runtime_config() {
        let config = PortHoneypotConfig {
            site_scope: "tenant-a".into(),
            storage: StorageConfig {
                database_path: ":memory:".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let runner = PortHoneypotRunner::new(config).unwrap();
        let controller = PortHoneypotController::from_runner(runner);
        assert_eq!(controller.get_config().site_scope, "tenant-a");
    }

    #[tokio::test]
    async fn controller_created_runners_keep_the_configured_responder() {
        // A controller built without a startup runner (disabled-at-startup
        // then enabled) must still carry the built responder set. Before the
        // fix its `PortManager` had an empty registry, so a configured
        // responder silently degraded to the detector banner after every
        // controller-driven restart.
        let config = PortHoneypotConfig {
            enabled: true,
            bind_address: std::net::IpAddr::from([127, 0, 0, 1]),
            min_port: 0,
            max_port: 0,
            min_rotation_interval_secs: 3600,
            max_rotation_interval_secs: 3600,
            response_mode: ResponseModeConfig {
                mode: ResponseModeConfig::MODE_RESPONDER.to_string(),
                responder_type: Some("vulnerable".to_string()),
            },
            stable_ports: vec![StablePortConfig {
                port: 0,
                service: "auto".to_string(),
                responder: "default".to_string(),
            }],
            storage: StorageConfig {
                database_path: ":memory:".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let controller = PortHoneypotController::new(config);

        let responder_names = |controller: &PortHoneypotController| {
            controller
                .get_runner()
                .expect("a started controller has a runner")
                .port_manager()
                .select_ports()
                .into_iter()
                .map(|(_, responder)| responder.name().to_string())
                .collect::<Vec<_>>()
        };

        controller.start().await.expect("first start binds");
        assert_eq!(responder_names(&controller), ["default"]);

        controller.stop().await.expect("first stop drains");
        controller.start().await.expect("restart binds");
        assert_eq!(
            responder_names(&controller),
            ["default"],
            "a controller-restarted runner must keep the configured responder"
        );

        controller.stop().await.expect("final stop drains");
    }

    #[tokio::test]
    async fn stop_drains_a_connection_queued_at_shutdown() {
        // The initial (startup) runner used to live in the worker's legacy
        // handle list, so shutdown aborted it instead of awaiting its writer
        // drain. This test reproduces the loss: a row is queued but not yet
        // flushed when `stop()` is called.
        // The runner publishes the *requested* stable port, so a `0` would be
        // reported verbatim and cannot be connected to. Probe for a free
        // loopback port instead and drop the probe before the runner binds.
        let port = {
            let probe = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .expect("probe bind");
            probe.local_addr().expect("probe addr").port()
        };

        let config = PortHoneypotConfig {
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
            connection_timeout_ms: 1_000,
            read_timeout_ms: 2_000,
            storage: StorageConfig {
                database_path: ":memory:".to_string(),
                // A very long flush interval keeps the row buffered until
                // shutdown, so the assertion below proves the drain instead
                // of observing an incidental periodic flush.
                writer: crate::config::StorageWriterConfig {
                    queue_capacity: 64,
                    batch_size: 64,
                    flush_interval_ms: 60_000,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let controller = PortHoneypotController::new(config);
        controller.start().await.expect("honeypot binds");
        let runner = controller
            .get_runner()
            .expect("a started controller has a runner");
        assert_eq!(
            controller.active_ports(),
            vec![port],
            "the runner must publish exactly the probed port"
        );

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect to the honeypot");
        client
            .write_all(b"GET /admin HTTP/1.1\r\nHost: honeypot\r\n\r\n")
            .await
            .expect("send request");
        // Half-close so the handler leaves its read loop and queues the row;
        // read to EOF so the handler has returned before `stop()` runs.
        client
            .shutdown()
            .await
            .expect("the client write half closes");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("the handler closes the connection")
            .expect("read the honeypot response");

        assert_eq!(
            runner.storage().get_connection_count().expect("count"),
            0,
            "the row must still be buffered, not flushed"
        );

        controller.stop().await.expect("stop drains");

        assert_eq!(
            runner.storage().get_connection_count().expect("count"),
            1,
            "stop() must drain the queued connection row before returning"
        );
        assert!(!controller.has_task(), "the task must be taken and awaited");
        assert!(!controller.is_running());
        assert_eq!(
            runner.test_lifecycle(),
            RunnerLifecycle::Stopped,
            "stop() must await the runner teardown, not just signal it"
        );
    }

    #[tokio::test]
    async fn attach_task_owns_the_startup_runner_and_stop_awaits_it() {
        let config = PortHoneypotConfig {
            enabled: true,
            bind_address: std::net::IpAddr::from([127, 0, 0, 1]),
            min_port: 0,
            max_port: 0,
            min_rotation_interval_secs: 3600,
            max_rotation_interval_secs: 3600,
            stable_ports: vec![StablePortConfig {
                port: 0,
                service: "auto".to_string(),
                responder: "default".to_string(),
            }],
            storage: StorageConfig {
                database_path: ":memory:".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let runner = PortHoneypotRunner::new(config).expect("runner");
        let controller = PortHoneypotController::from_runner(runner.clone());
        assert!(
            !controller.has_task(),
            "a controller built from a runner does not own a task until one is attached"
        );

        let runner_for_task = runner.clone();
        controller.attach_task(tokio::spawn(async move {
            runner_for_task.run().await;
        }));
        assert!(controller.has_task(), "the attached task is now owned");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while controller.active_ports().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "the attached runner must bind"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        controller.stop().await.expect("stop awaits the task");
        assert!(!controller.has_task());
        assert_eq!(
            runner.test_lifecycle(),
            RunnerLifecycle::Stopped,
            "the attached task must be joined, not aborted"
        );

        // A second start after stop proves the old task released lifecycle
        // ownership; nothing overlaps the previous runner.
        controller.start().await.expect("restart after stop");
        assert!(controller.has_task());
        assert!(!controller.active_ports().is_empty());
        controller.stop().await.expect("final stop drains");
    }

    #[tokio::test]
    async fn attach_task_refuses_a_second_task() {
        let config = PortHoneypotConfig {
            storage: StorageConfig {
                database_path: ":memory:".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let controller = PortHoneypotController::new(config);

        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        controller.attach_task(tokio::spawn(async move {
            let _ = wait.await;
        }));
        assert!(controller.has_task());

        let (duplicate_release, duplicate_wait) = tokio::sync::oneshot::channel::<()>();
        controller.attach_task(tokio::spawn(async move {
            let _ = duplicate_wait.await;
        }));
        // The duplicate is aborted, so dropping its sender cannot hang it.
        drop(duplicate_release);

        // The first task is still the owned one: stop must await it (release
        // it so the test does not wait out the timeout).
        release.send(()).expect("first task still waits");
        controller.stop().await.expect("stop awaits the owned task");
        assert!(!controller.has_task());
        assert!(!controller.is_running());
    }

    #[tokio::test]
    async fn stop_timeout_aborts_joins_and_always_clears_pause_state() {
        let config = PortHoneypotConfig {
            storage: StorageConfig {
                database_path: ":memory:".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let controller = PortHoneypotController::new(config);
        controller.port_manager.pause("maintenance");
        *controller.pause_reason.write() = Some("maintenance".to_string());
        *controller.pause_until.write() = Some(std::time::Instant::now());
        controller.task_owned.store(true, Ordering::Release);

        let joined = Arc::new(AtomicBool::new(false));
        let signal = DropSignal(Arc::clone(&joined));
        controller.attach_task(tokio::spawn(async move {
            let _signal = signal;
            std::future::pending::<()>().await;
        }));
        // Await the stop future directly, with no intermediate task: a spawn
        // would give the runtime a scheduler turn in which the aborted task is
        // dropped anyway, so this assertion would pass even if `stop` only
        // called `abort()` and never joined.
        let error = controller
            .stop_with_timeout(Duration::from_millis(1))
            .await
            .expect_err("timeout is typed");
        assert!(matches!(
            error,
            ControllerStopError::AbortedAfterTimeout { .. }
        ));
        assert!(!controller.has_task(), "timed-out task is no longer owned");
        assert!(
            joined.load(Ordering::Acquire),
            "the timed-out task must be joined (and therefore dropped) before stop returns"
        );
        assert!(!controller.port_manager.is_paused());
        assert_eq!(controller.pause_reason(), None);
        assert!(controller.pause_until.read().is_none());
    }

    #[tokio::test]
    async fn cancelled_stop_still_restores_pause_state() {
        let config = PortHoneypotConfig {
            storage: StorageConfig {
                database_path: ":memory:".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let controller = PortHoneypotController::new(config);
        controller.port_manager.pause("maintenance");
        *controller.pause_reason.write() = Some("maintenance".to_string());
        *controller.pause_until.write() = Some(std::time::Instant::now());
        controller.task_owned.store(true, Ordering::Release);

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        controller.attach_task(tokio::spawn(async {
            std::future::pending::<()>().await;
        }));
        let stopping = controller.clone();
        let handle = tokio::spawn(async move {
            stopping
                .stop_with_timeout_and_gate(Duration::from_secs(60), Some(started_tx))
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("stop reached the injected seam")
            .expect("stop start signal");

        // Drop the stop future while it is still waiting on the runner task —
        // this is the admin-client-disconnect path that previously skipped
        // every cleanup statement.
        handle.abort();
        assert!(handle.await.expect_err("aborted task").is_cancelled());

        assert!(
            !controller.port_manager.is_paused(),
            "a cancelled stop must still resume the port manager"
        );
        assert_eq!(controller.pause_reason(), None);
        assert!(controller.pause_until.read().is_none());
        assert!(!controller.has_task(), "the runner task is not left owned");
    }

    #[tokio::test]
    async fn stop_is_idempotent_after_task_has_been_joined() {
        let config = PortHoneypotConfig {
            storage: StorageConfig {
                database_path: ":memory:".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let controller = PortHoneypotController::new(config);

        // A real task: the previous version of this test never started one, so
        // a post-join regression (a second stop trying to re-take or re-await
        // the joined handle) was unexercised.
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let joined = Arc::new(AtomicBool::new(false));
        let signal = DropSignal(Arc::clone(&joined));
        controller.attach_task(tokio::spawn(async move {
            let _signal = signal;
            let _ = wait.await;
        }));
        release.send(()).expect("task is waiting");
        controller.stop().await.expect("first stop joins the task");
        assert!(
            joined.load(Ordering::Acquire),
            "the first stop must join the task, not only abort it"
        );
        assert!(!controller.has_task());

        controller
            .stop()
            .await
            .expect("stop after a joined task is a no-op");
        controller
            .stop()
            .await
            .expect("repeated stop stays idempotent");
        assert!(!controller.has_task());
        assert!(!controller.is_paused());
    }

    #[tokio::test]
    async fn controller_can_construct_without_a_runner() {
        let config = PortHoneypotConfig {
            storage: StorageConfig {
                database_path: ":memory:".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let controller = PortHoneypotController::new(config);
        assert!(!controller.is_running());
        assert!(controller.active_ports().is_empty());
        assert!(controller.pause("maintenance", None).is_err());
    }
}
