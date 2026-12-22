use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time;

use crate::config::PortHoneypotConfig;
use crate::protocol::{Confidence, ProtocolDetector};
use crate::responders::AiResponderBudget;
use crate::responses::{HoneypotContext, HoneypotResponder, HoneypotResponse, ResponseType};
use crate::storage::HoneypotRecord;
use crate::storage_writer::HoneypotWriter;

/// One port to bind and the responder selected for it, if any.
///
/// The responder is carried with the accepted socket so `handle_connection`
/// can consult it without a second port-manager lookup.
pub type PortResponderBinding = (u16, Option<Arc<dyn HoneypotResponder>>);

/// A successfully bound socket together with its port binding.
type BoundPort = (u16, Option<Arc<dyn HoneypotResponder>>, TcpListener);

/// Maximum mock-protocol turns per TCP connection (bounded work).
const MAX_RESPONDER_TURNS: usize = 32;

/// Stable metric label for a responder response kind.
fn response_kind_label(response_type: &ResponseType) -> &'static str {
    match response_type {
        ResponseType::Static => "static",
        ResponseType::Dynamic => "dynamic",
        ResponseType::AiGenerated => "ai_generated",
        ResponseType::VulnerableApp => "vulnerable_app",
        ResponseType::Error => "error",
    }
}

/// RAII guard that decrements per-IP connection count on drop.
/// When the count reaches zero, the entry is removed from the map.
pub(crate) struct IpConnGuard {
    ip_counts: Arc<RwLock<HashMap<IpAddr, usize>>>,
    ip_key: IpAddr,
}

impl IpConnGuard {
    pub(crate) fn new(ip_counts: Arc<RwLock<HashMap<IpAddr, usize>>>, ip_key: IpAddr) -> Self {
        Self { ip_counts, ip_key }
    }
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut counts = self.ip_counts.write();
        if let Some(c) = counts.get_mut(&self.ip_key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                counts.remove(&self.ip_key);
            }
        }
    }
}

/// RAII accounting for a handler, released even when the handler panics.
struct ActiveConnectionGuard {
    active: Arc<AtomicUsize>,
    idle_notify: Arc<Notify>,
    shutdown_state: Arc<parking_lot::Mutex<ShutdownHandlerState>>,
    shutting_down: Arc<AtomicBool>,
}

#[derive(Default)]
struct ShutdownHandlerState {
    grace_expired: bool,
    drain_result_recorded: bool,
}

impl ActiveConnectionGuard {
    fn new(
        active: Arc<AtomicUsize>,
        idle_notify: Arc<Notify>,
        shutdown_state: Arc<parking_lot::Mutex<ShutdownHandlerState>>,
        shutting_down: Arc<AtomicBool>,
    ) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        Self {
            active,
            idle_notify,
            shutdown_state,
            shutting_down,
        }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        let shutdown_state = self.shutdown_state.lock();
        let previous = self.active.fetch_sub(1, Ordering::AcqRel);
        if self.shutting_down.load(Ordering::Acquire) && !shutdown_state.grace_expired {
            metrics::counter!("honeypot_shutdown_handlers_drained").increment(1);
        }
        drop(shutdown_state);
        if previous == 1 {
            // `notify_one` retains a permit if the waiter is between checking
            // the count and registering, so wait_idle cannot miss the edge.
            self.idle_notify.notify_one();
        }
    }
}

pub struct PortHoneypotListener {
    config: Arc<PortHoneypotConfig>,
    writer: Arc<HoneypotWriter>,
    detector: Arc<ProtocolDetector>,
    current_port: Arc<RwLock<u16>>,
    active_ports: Arc<RwLock<Vec<u16>>>,
    active_connections: Arc<AtomicUsize>,
    handlers_idle: Arc<Notify>,
    shutting_down: Arc<AtomicBool>,
    admission_gate: Arc<RwLock<()>>,
    shutdown_handler_state: Arc<parking_lot::Mutex<ShutdownHandlerState>>,
    shutdown_tx: broadcast::Sender<()>,
    ip_connection_counts: Arc<RwLock<HashMap<IpAddr, usize>>>,
    global_semaphore: Arc<Semaphore>,
    ai_budget: Option<Arc<AiResponderBudget>>,
    rate_limiter: Arc<RwLock<Option<Arc<dyn crate::runner::HoneypotRateLimiter + Send + Sync>>>>,
    telemetry_sink: Arc<RwLock<Option<Arc<dyn crate::threat_intel::HoneypotTelemetrySink>>>>,
    intel_sink: Arc<RwLock<Option<Arc<dyn crate::intel_pipeline::HoneypotIntelSink>>>>,
    ip_aggregator: Arc<crate::intel_pipeline::IpHitAggregator>,
    origin_node_id: Arc<RwLock<Option<String>>>,
    mesh_publication_enabled: Arc<AtomicBool>,
    last_bind_error: Arc<RwLock<Option<String>>>,
}

#[derive(Debug, Clone)]
pub struct ConnectionEvent {
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_port: u16,
    pub service: String,
    pub protocol: String,
    pub detected_pattern: Option<String>,
    pub payload_hex: String,
    pub confidence: crate::protocol::Confidence,
}

impl PortHoneypotListener {
    pub fn new(
        config: PortHoneypotConfig,
        writer: HoneypotWriter,
        ai_budget: Option<Arc<AiResponderBudget>>,
    ) -> Result<Arc<Self>, crate::config::HoneypotConfigError> {
        config.validate_resource_limits()?;
        let (shutdown_tx, _) = broadcast::channel(1);
        let max_concurrent = config.max_concurrent_connections;

        let aggregator_window = config.threat_intel.scoring.decay_half_life_secs;
        Ok(Arc::new(Self {
            config: Arc::new(config),
            writer: Arc::new(writer),
            detector: Arc::new(ProtocolDetector::new()),
            current_port: Arc::new(RwLock::new(0)),
            active_ports: Arc::new(RwLock::new(Vec::new())),
            active_connections: Arc::new(AtomicUsize::new(0)),
            handlers_idle: Arc::new(Notify::new()),
            shutting_down: Arc::new(AtomicBool::new(false)),
            admission_gate: Arc::new(RwLock::new(())),
            shutdown_handler_state: Arc::new(parking_lot::Mutex::new(
                ShutdownHandlerState::default(),
            )),
            shutdown_tx,
            ip_connection_counts: Arc::new(RwLock::new(HashMap::new())),
            global_semaphore: Arc::new(Semaphore::new(max_concurrent)),
            ai_budget,
            rate_limiter: Arc::new(RwLock::new(None)),
            telemetry_sink: Arc::new(RwLock::new(None)),
            intel_sink: Arc::new(RwLock::new(None)),
            ip_aggregator: Arc::new(crate::intel_pipeline::IpHitAggregator::new(
                aggregator_window,
            )),
            origin_node_id: Arc::new(RwLock::new(None)),
            mesh_publication_enabled: Arc::new(AtomicBool::new(false)),
            last_bind_error: Arc::new(RwLock::new(None)),
        }))
    }

    pub fn set_telemetry_sink(&self, sink: Arc<dyn crate::threat_intel::HoneypotTelemetrySink>) {
        *self.telemetry_sink.write() = Some(sink);
    }

    pub fn set_intel_sink(&self, sink: Arc<dyn crate::intel_pipeline::HoneypotIntelSink>) {
        *self.intel_sink.write() = Some(sink);
    }

    pub fn set_origin_node_id(&self, node_id: Option<String>) {
        *self.origin_node_id.write() = node_id;
    }

    pub fn set_mesh_publication_enabled(&self, enabled: bool) {
        self.mesh_publication_enabled
            .store(enabled, Ordering::Relaxed);
    }

    pub fn current_port(&self) -> u16 {
        *self.current_port.read()
    }

    /// Build a listener and its storage writer from a runtime config.
    ///
    /// Convenience for embedding applications that manage the listener
    /// directly; the runner constructs one long-lived writer and uses `new`.
    pub fn from_config(
        config: PortHoneypotConfig,
        ai_budget: Option<Arc<AiResponderBudget>>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        let storage = crate::storage::HoneypotStorage::new(&config.storage)?;
        let writer = HoneypotWriter::new(storage, config.storage.writer.clone());
        Ok(Self::new(config, writer, ai_budget)?)
    }

    /// Every port currently bound by this listener.
    pub fn active_ports(&self) -> Vec<u16> {
        self.active_ports.read().clone()
    }

    /// The last partial-bind error, if a requested port was unavailable.
    pub fn last_bind_error(&self) -> Option<String> {
        self.last_bind_error.read().clone()
    }

    /// Install the per-IP admission limiter used before a handler is spawned.
    pub fn set_rate_limiter(
        &self,
        limiter: Arc<dyn crate::runner::HoneypotRateLimiter + Send + Sync>,
    ) {
        *self.rate_limiter.write() = Some(limiter);
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }

    pub async fn is_port_available(&self, port: u16) -> bool {
        let addr = SocketAddr::new(self.config.bind_address, port);
        TcpListener::bind(addr).await.is_ok()
    }

    pub async fn find_available_port(
        &self,
        min_port: u16,
        max_port: u16,
        max_attempts: usize,
    ) -> Option<u16> {
        use rand::Rng;

        let mut rng = rand::rng();
        let ports: Vec<u16> = (min_port..=max_port).collect();

        for _ in 0..max_attempts {
            let idx = rng.random_range(0..ports.len());
            let port = ports[idx];

            if self.is_port_available(port).await {
                return Some(port);
            }
        }

        None
    }

    pub async fn start_on_port(self: &Arc<Self>, port: u16) -> Result<(), std::io::Error> {
        self.start_on_ports(&[(port, None)]).await.map(|_| ())
    }

    /// Bind every requested port and run one accept loop per socket.
    ///
    /// Each binding carries the responder selected for that port (if any); the
    /// responder is handed to every accepted connection so `responder` mode
    /// can answer with its bytes. All listeners share the same global
    /// semaphore, per-IP map, and connection counter, so N ports do not
    /// multiply the configured caps.
    /// Binding is best-effort per port: a shortfall is reported through the
    /// returned list and a metric, never by substituting a different port.
    pub async fn start_on_ports(
        self: &Arc<Self>,
        ports: &[PortResponderBinding],
    ) -> Result<Vec<u16>, std::io::Error> {
        // A listener is reused across pause/rotation cycles. Those cycles only
        // reopen admission after the previous accept loops and handler drain
        // have completed.
        {
            let _admission = self.admission_gate.write();
            self.shutdown_handler_state.lock().grace_expired = false;
            self.shutdown_handler_state.lock().drain_result_recorded = false;
            self.shutting_down.store(false, Ordering::Release);
        }
        let mut bound: Vec<BoundPort> = Vec::with_capacity(ports.len());
        let mut first_error: Option<std::io::Error> = None;
        *self.last_bind_error.write() = None;

        for (port, responder) in ports {
            let addr = SocketAddr::new(self.config.bind_address, *port);
            match TcpListener::bind(addr).await {
                Ok(listener) => bound.push((*port, responder.clone(), listener)),
                Err(e) => {
                    metrics::counter!("honeypot_listener_bind_failures_total").increment(1);
                    tracing::warn!("Failed to bind honeypot port {}: {}", port, e);
                    *self.last_bind_error.write() =
                        Some(format!("port {port} could not bind: {e}"));
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }

        if bound.is_empty() {
            return Err(first_error.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "no honeypot ports could be bound",
                )
            }));
        }

        let bound_ports: Vec<u16> = bound.iter().map(|(port, _, _)| *port).collect();
        *self.active_ports.write() = bound_ports.clone();
        *self.current_port.write() = bound_ports[0];
        metrics::gauge!("honeypot_running").set(1.0);
        tracing::info!(ports = ?bound_ports, "Port honeypot listening");

        let mut join_set = tokio::task::JoinSet::new();
        for (port, responder, listener) in bound {
            let listener_owner = Arc::clone(self);
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            join_set.spawn(async move {
                loop {
                    tokio::select! {
                        result = listener.accept() => {
                            match result {
                                Ok((stream, remote_addr)) => {
                                    listener_owner
                                        .admit_and_spawn(
                                            stream,
                                            remote_addr,
                                            port,
                                            responder.as_ref(),
                                        )
                                        .await;
                                }
                                Err(e) => {
                                    tracing::error!("Accept error on port {}: {}", port, e);
                                }
                            }
                        }
                        _ = shutdown_rx.recv() => break,
                    }
                }
            });
        }

        while join_set.join_next().await.is_some() {}

        self.drain_shutdown_handlers().await;

        self.active_ports.write().clear();
        *self.current_port.write() = 0;
        metrics::gauge!("honeypot_running").set(0.0);
        Ok(bound_ports)
    }

    /// Wait until every accepted handler has dropped its RAII accounting guard.
    /// Registering the notification before checking the counter prevents a
    /// completion between the count read and waiter registration from being
    /// missed. `true` means idle; `false` means the bound expired.
    async fn wait_idle(&self, timeout: Duration) -> bool {
        let wait = async {
            loop {
                let notified = self.handlers_idle.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active_connections.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        };

        tokio::time::timeout(timeout, wait).await.is_ok()
    }

    /// Test seam for deterministic admission/accounting assertions.
    #[cfg(test)]
    pub(crate) async fn test_admit_and_spawn(
        self: &Arc<Self>,
        stream: TcpStream,
        remote_addr: SocketAddr,
        local_port: u16,
        responder: Option<&Arc<dyn HoneypotResponder>>,
    ) {
        self.admit_and_spawn(stream, remote_addr, local_port, responder)
            .await;
    }

    #[cfg(test)]
    pub(crate) fn test_is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Apply the shared admission budget to one accepted connection.
    ///
    /// The global permit and the per-IP count are acquired before a handler
    /// task is spawned, so the caps bound both queued and active handlers.
    async fn admit_and_spawn(
        self: &Arc<Self>,
        stream: TcpStream,
        remote_addr: SocketAddr,
        local_port: u16,
        responder: Option<&Arc<dyn HoneypotResponder>>,
    ) {
        let ip_key = remote_addr.ip();

        // Check again after any awaited rate-limit operation. The read gate is
        // held until the handler is counted and spawned, so shutdown's write
        // gate closes admission before the idle wait begins.
        let limiter = self.rate_limiter.read().clone();
        if let Some(limiter) = limiter {
            let decision = limiter.check_rate_limit(&ip_key.to_string()).await;
            if !decision.allowed {
                metrics::counter!("honeypot_connections_rejected_rate_limit").increment(1);
                tracing::debug!(
                    remote_ip = %ip_key,
                    "Honeypot connection rejected: rate limit"
                );
                drop(stream);
                return;
            }
        }

        let _admission = self.admission_gate.read();
        if self.shutting_down.load(Ordering::Acquire) {
            metrics::counter!("honeypot_connections_rejected_shutdown_total").increment(1);
            tracing::debug!(remote_ip = %remote_addr.ip(), "Honeypot connection rejected: shutdown");
            drop(stream);
            return;
        }

        let global_permit = match Arc::clone(&self.global_semaphore).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                metrics::counter!("honeypot_connections_rejected_global_limit").increment(1);
                tracing::debug!(
                    remote_ip = %remote_addr.ip(),
                    "Honeypot connection rejected: global limit reached"
                );
                drop(stream);
                return;
            }
        };

        let admitted = {
            let mut counts = self.ip_connection_counts.write();
            let count = counts.entry(ip_key).or_insert(0);
            if *count >= self.config.max_connections_per_ip {
                false
            } else {
                *count += 1;
                true
            }
        };

        if !admitted {
            metrics::counter!("honeypot_connections_rejected_per_ip_limit").increment(1);
            tracing::debug!(
                remote_ip = %remote_addr.ip(),
                max = self.config.max_connections_per_ip,
                "Honeypot connection rejected: per-IP limit reached"
            );
            drop(global_permit);
            drop(stream);
            return;
        }

        let ip_guard = IpConnGuard::new(Arc::clone(&self.ip_connection_counts), ip_key);
        let active_guard = ActiveConnectionGuard::new(
            self.active_connections.clone(),
            self.handlers_idle.clone(),
            self.shutdown_handler_state.clone(),
            self.shutting_down.clone(),
        );
        let config = self.config.clone();
        let writer = self.writer.clone();
        let detector = self.detector.clone();
        let ai_budget = self.ai_budget.clone();
        let responder = responder.cloned();
        let telemetry_sink = self.telemetry_sink.read().clone();
        let intel_sink = self.intel_sink.read().clone();
        let ip_aggregator = self.ip_aggregator.clone();
        let origin_node_id = self.origin_node_id.read().clone();
        let mesh_publication_enabled = self.mesh_publication_enabled.load(Ordering::Relaxed);

        metrics::counter!("honeypot_connections_accepted").increment(1);

        tokio::spawn(async move {
            let _active_guard = active_guard;
            handle_connection(
                stream,
                remote_addr,
                local_port,
                &config,
                &writer,
                &detector,
                responder.as_ref(),
                global_permit,
                ip_guard,
                ai_budget.as_ref(),
                telemetry_sink.as_ref(),
                intel_sink.as_ref(),
                &ip_aggregator,
                origin_node_id.as_deref(),
                mesh_publication_enabled,
            )
            .await;
        });
    }

    /// Close admission, broadcast to accept loops, and wait for active handlers
    /// within the configured bounded grace period. Concurrent callers share the
    /// same shutdown/drain outcome.
    pub async fn shutdown(&self) {
        {
            let _admission = self.admission_gate.write();
            self.shutting_down.store(true, Ordering::Release);
        }
        let _ = self.shutdown_tx.send(());
        // A cancelled `start_on_ports` future never reaches its own cleanup,
        // so clear the published state here. The accept tasks exit on the
        // broadcast and their sockets drop with the task.
        self.active_ports.write().clear();
        *self.current_port.write() = 0;
        metrics::gauge!("honeypot_running").set(0.0);
        self.drain_shutdown_handlers().await;
    }

    async fn drain_shutdown_handlers(&self) {
        {
            let state = self.shutdown_handler_state.lock();
            if state.drain_result_recorded {
                return;
            }
        }
        let grace = Duration::from_millis(self.config.connection_timeout_ms.saturating_add(1_000))
            .min(Duration::from_secs(5));
        let drained = self.wait_idle(grace).await;
        let abandoned = {
            let mut state = self.shutdown_handler_state.lock();
            if state.drain_result_recorded {
                return;
            }
            let active = self.active_connections.load(Ordering::Acquire);
            if !drained && active > 0 {
                state.grace_expired = true;
            }
            state.drain_result_recorded = true;
            if drained {
                0
            } else {
                active
            }
        };
        if abandoned == 0 {
            tracing::debug!(?grace, "Honeypot handlers drained during shutdown");
        } else {
            metrics::counter!("honeypot_shutdown_handlers_abandoned").increment(abandoned as u64);
            tracing::warn!(
                abandoned,
                ?grace,
                "Honeypot handlers abandoned after shutdown grace"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_connection(
    mut stream: TcpStream,
    remote_addr: SocketAddr,
    local_port: u16,
    config: &PortHoneypotConfig,
    writer: &HoneypotWriter,
    detector: &ProtocolDetector,
    responder: Option<&Arc<dyn HoneypotResponder>>,
    _global_permit: OwnedSemaphorePermit,
    _ip_guard: IpConnGuard,
    ai_budget: Option<&Arc<AiResponderBudget>>,
    telemetry_sink: Option<&Arc<dyn crate::threat_intel::HoneypotTelemetrySink>>,
    intel_sink: Option<&Arc<dyn crate::intel_pipeline::HoneypotIntelSink>>,
    ip_aggregator: &crate::intel_pipeline::IpHitAggregator,
    origin_node_id: Option<&str>,
    mesh_publication_enabled: bool,
) {
    let start = Instant::now();
    let max_payload = config.max_payload_size;
    let mut payload = Vec::with_capacity(max_payload.min(4096));
    let mut payload_truncated = false;
    let mut total_bytes_received: usize = 0;
    let mut total_bytes_sent: usize = 0;

    // Phase 1: Initial read with connection timeout
    let mut buf = [0u8; 4096];
    let initial_timeout = Duration::from_millis(config.connection_timeout_ms);

    let initial_read = match time::timeout(initial_timeout, stream.read(&mut buf)).await {
        Ok(Ok(0)) => {
            // EOF immediately — no data
            drop(_global_permit);
            drop(_ip_guard);
            return;
        }
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            tracing::debug!(remote_ip = %remote_addr.ip(), error = %e, "Honeypot initial read error");
            metrics::counter!("honeypot_handler_errors").increment(1);
            drop(_global_permit);
            drop(_ip_guard);
            return;
        }
        Err(_) => {
            metrics::counter!("honeypot_connections_timed_out_initial").increment(1);
            tracing::debug!(remote_ip = %remote_addr.ip(), "Honeypot connection timed out (initial)");
            drop(_global_permit);
            drop(_ip_guard);
            return;
        }
    };

    total_bytes_received += initial_read;
    let remaining = max_payload.saturating_sub(payload.len());
    let take = initial_read.min(remaining);
    payload.extend_from_slice(&buf[..take]);
    if initial_read > remaining {
        payload_truncated = true;
    }

    // Protocol detection
    let detection = detector.detect(&payload);
    let (protocol, service) = detection
        .as_ref()
        .map(|d| (d.protocol.clone(), d.service.clone()))
        .unwrap_or_else(|| ("unknown".to_string(), "unknown".to_string()));

    let payload_hex = hex::encode(&payload);

    // When the AI budget's circuit is open (too many provider failures), use
    // the configured protocol fallback instead of the detector banner or an AI
    // call — in both banner and responder modes.
    let circuit_open = ai_budget
        .map(|budget| budget.circuit_breaker.is_open())
        .unwrap_or(false);

    // Responder bytes are opt-in: only `response_mode.mode == "responder"`
    // consults the per-port responder. `banner`/`cycling` never do.
    let mut responder_response: Option<HoneypotResponse> = None;
    if config.response_mode.uses_responder() {
        if circuit_open {
            metrics::counter!(
                "honeypot_responder_selected_total",
                "kind" => "ai_circuit_fallback"
            )
            .increment(1);
            responder_response = Some(HoneypotResponse::with_options(
                crate::ai_budget::fallback_response(&protocol),
                ResponseType::Static,
                false,
                false,
            ));
        } else if let Some(responder) = responder {
            let context = HoneypotContext {
                remote_ip: remote_addr.ip().to_string(),
                remote_port: remote_addr.port(),
                local_port,
                service: service.clone(),
                protocol: protocol.clone(),
                payload: payload.clone(),
                payload_hex: payload_hex.clone(),
                detected_pattern: detection.as_ref().map(|d| d.evidence.clone()),
                bytes_received: total_bytes_received as u32,
                duration_ms: start.elapsed().as_millis() as u32,
                connection_start: start,
            };

            // A slow or AI-backed responder must not outlive the connection's
            // read budget: bound the call, never log the payload it saw.
            let deadline = Duration::from_millis(config.read_timeout_ms.max(1));
            match time::timeout(deadline, responder.respond_async(&payload, &context)).await {
                Ok(response) if !response.data.is_empty() => {
                    metrics::counter!(
                        "honeypot_responder_selected_total",
                        "kind" => response_kind_label(&response.response_type)
                    )
                    .increment(1);
                    responder_response = Some(response);
                }
                Ok(_) => {
                    metrics::counter!("honeypot_responder_empty_fallback_total").increment(1);
                }
                Err(_) => {
                    metrics::counter!("honeypot_responder_error_total", "kind" => "timeout")
                        .increment(1);
                    metrics::counter!("honeypot_responder_empty_fallback_total").increment(1);
                }
            }
        } else {
            metrics::counter!("honeypot_responder_empty_fallback_total").increment(1);
        }
    }

    let write_timeout = Duration::from_millis(config.connection_timeout_ms);
    let mut close_after_response = false;
    let mut interactive_follow_up = responder_response
        .as_ref()
        .is_some_and(|r| r.follow_up_expected && !r.close_connection);
    let mut interactive_turns = responder_response
        .as_ref()
        .is_some_and(|r| r.interactive_turns && interactive_follow_up);

    // Write the responder's bytes when it produced any; otherwise fall through
    // to the detector banner, which stays byte-identical to the pre-responder
    // behavior.
    let responder_wrote_bytes = match responder_response {
        Some(response) => {
            close_after_response = response.close_connection;
            total_bytes_sent += response.data.len();
            if let Err(e) = time::timeout(write_timeout, stream.write_all(&response.data)).await {
                tracing::debug!(remote_ip = %remote_addr.ip(), error = %e, "Honeypot write error");
            }
            true
        }
        None => false,
    };

    if !responder_wrote_bytes {
        // Banner lookup uses normalized protocol (lowercase)
        let banner = detector.get_banner_for_service(&protocol, local_port);

        let effective_banner = if circuit_open {
            let fallback = crate::ai_budget::fallback_response(&protocol);
            Some(crate::protocol::ServiceBanner {
                service: service.clone(),
                banner: fallback,
                response_for_payload: None,
            })
        } else {
            banner
        };

        // Send banner + response_for_payload
        if let Some(ref banner_data) = effective_banner {
            let mut write_buf = banner_data.banner.clone();

            if !payload.is_empty() {
                if let Some(response) = &banner_data.response_for_payload {
                    write_buf.extend_from_slice(response);
                }
            }

            total_bytes_sent += write_buf.len();

            if let Err(e) = time::timeout(write_timeout, stream.write_all(&write_buf)).await {
                tracing::debug!(remote_ip = %remote_addr.ip(), error = %e, "Honeypot write error");
            }
        }
    }

    if close_after_response {
        let _ = time::timeout(write_timeout, stream.shutdown()).await;
    } else {
        // Phase 2: Subsequent reads with read timeout; optional mock-protocol turns.
        let read_timeout = Duration::from_millis(config.read_timeout_ms);
        let mut turns = 0usize;
        loop {
            if payload.len() >= max_payload {
                payload_truncated = true;
                break;
            }

            match time::timeout(read_timeout, stream.read(&mut buf)).await {
                Ok(Ok(0)) => break, // EOF
                Ok(Ok(n)) => {
                    total_bytes_received += n;
                    let remaining = max_payload.saturating_sub(payload.len());
                    let take = n.min(remaining);
                    if take > 0 {
                        payload.extend_from_slice(&buf[..take]);
                    }
                    if n > remaining {
                        payload_truncated = true;
                    }

                    if interactive_turns
                        && config.response_mode.uses_responder()
                        && turns < MAX_RESPONDER_TURNS
                    {
                        if let Some(responder) = responder {
                            turns += 1;
                            let turn_payload = buf[..n].to_vec();
                            let context = HoneypotContext {
                                remote_ip: remote_addr.ip().to_string(),
                                remote_port: remote_addr.port(),
                                local_port,
                                service: service.clone(),
                                protocol: protocol.clone(),
                                payload: turn_payload.clone(),
                                payload_hex: hex::encode(&turn_payload),
                                detected_pattern: detection.as_ref().map(|d| d.evidence.clone()),
                                bytes_received: total_bytes_received as u32,
                                duration_ms: start.elapsed().as_millis() as u32,
                                connection_start: start,
                            };
                            let deadline = Duration::from_millis(config.read_timeout_ms.max(1));
                            match time::timeout(
                                deadline,
                                responder.respond_async(&turn_payload, &context),
                            )
                            .await
                            {
                                Ok(response) if !response.data.is_empty() => {
                                    total_bytes_sent += response.data.len();
                                    let _ = time::timeout(
                                        write_timeout,
                                        stream.write_all(&response.data),
                                    )
                                    .await;
                                    close_after_response = response.close_connection;
                                    interactive_follow_up =
                                        response.follow_up_expected && !response.close_connection;
                                    interactive_turns =
                                        response.interactive_turns && interactive_follow_up;
                                    if close_after_response {
                                        break;
                                    }
                                }
                                _ => {
                                    interactive_turns = false;
                                }
                            }
                        }
                    }
                }
                Ok(Err(e)) => {
                    tracing::debug!(remote_ip = %remote_addr.ip(), error = %e, "Honeypot read error");
                    metrics::counter!("honeypot_handler_errors").increment(1);
                    break;
                }
                Err(_) => {
                    metrics::counter!("honeypot_connections_timed_out_read").increment(1);
                    tracing::debug!(remote_ip = %remote_addr.ip(), "Honeypot connection timed out (read)");
                    break;
                }
            }
        }
    }

    if payload_truncated {
        metrics::counter!("honeypot_payload_truncated").increment(1);
    }

    let duration = start.elapsed();

    let record = HoneypotRecord {
        id: 0,
        timestamp: crate::time::unix_timestamp_secs() as i64,
        remote_ip: remote_addr.ip().to_string(),
        remote_port: remote_addr.port(),
        local_port,
        protocol: protocol.clone(),
        service: service.clone(),
        confidence: detection
            .as_ref()
            .map(|d| d.confidence)
            .unwrap_or(Confidence::Low),
        payload: payload.clone(),
        payload_hex,
        detected_pattern: Some(
            detection
                .as_ref()
                .map(|d| d.evidence.clone())
                .unwrap_or_default(),
        ),
        bytes_received: total_bytes_received as u32,
        bytes_sent: total_bytes_sent as u32,
        duration_ms: duration.as_millis() as u32,
        connection_info: format!("{}:{}", remote_addr.ip(), remote_addr.port()),
        payload_truncated,
        payload_hash: None,
        payload_length: None,
    };

    if let Err(error) = writer.try_write_record(record.clone()) {
        match error {
            tokio::sync::mpsc::error::TrySendError::Full(_) => {
                tracing::warn!("Honeypot record dropped: writer queue full");
                metrics::counter!("honeypot_storage_drops_total", "reason" => "queue_full")
                    .increment(1);
            }
            tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                tracing::warn!("Honeypot record dropped: writer closed");
                metrics::counter!("honeypot_storage_drops_total", "reason" => "writer_closed")
                    .increment(1);
            }
        }
        metrics::counter!("honeypot_storage_drops").increment(1);
    } else {
        let dispatch = crate::intel_pipeline::IntelDispatchContext {
            scoring: &config.threat_intel.scoring,
            aggregator: ip_aggregator,
            site_scope: &config.site_scope,
            origin_node_id,
            threat_intel_enabled: config.threat_intel.enabled,
            mesh_publication_enabled: config.threat_intel.mesh_enabled
                || mesh_publication_enabled,
            telemetry_sink,
            intel_sink,
        };
        crate::intel_pipeline::dispatch_intel(&record, &dispatch);
    }

    tracing::debug!(
        remote_ip = %remote_addr.ip(),
        remote_port = remote_addr.port(),
        local_port,
        protocol = %protocol,
        service = %service,
        bytes_received = total_bytes_received,
        bytes_sent = total_bytes_sent,
        duration_ms = duration.as_millis(),
        payload_truncated,
        "Honeypot connection recorded"
    );
}
