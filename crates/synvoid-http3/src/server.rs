use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{error::Elapsed, timeout_at, Instant as TokioInstant};

use metrics::{counter, gauge};

use synvoid_config::http::Http3Config;
use synvoid_config::MainConfig;
use synvoid_metrics::bandwidth::get_global_bandwidth_tracker_or_log;
use synvoid_metrics::WorkerMetrics;
use synvoid_platform::socket_bind::bind_udp_reuse;
use synvoid_proxy::Router;
use synvoid_proxy::UpstreamClientRegistry;
use synvoid_waf::access::AcceptGlobalRateAction;
use synvoid_waf::{FloodDecision, FloodProtector};

use crate::Http3WafBackend;

// Listener-local handshake limits, separate from established connections and streams.
const MAX_PENDING_HANDSHAKES: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
// Until listener-specific configuration exists, use a fixed application cap.
const MAX_ESTABLISHED_SESSIONS: usize = 1024;
const MAX_ACTIVE_REQUESTS_PER_LISTENER: usize = 1024;
const MAX_ACTIVE_REQUESTS_PER_CONNECTION: usize = 100;

async fn run_handshake<F>(
    permit: OwnedSemaphorePermit,
    deadline: TokioInstant,
    handshake: F,
) -> Result<F::Output, Elapsed>
where
    F: std::future::Future,
{
    let _permit = permit;
    timeout_at(deadline, handshake).await
}

fn try_admit_session(sessions: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    match Arc::clone(sessions).try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            counter!("synvoid.http3.session.rejected").increment(1);
            None
        }
    }
}

fn try_admit_request(
    listener: &Arc<Semaphore>,
    connection: &Arc<Semaphore>,
) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), &'static str> {
    let connection_permit = Arc::clone(connection)
        .try_acquire_owned()
        .map_err(|_| "connection")?;
    let listener_permit = Arc::clone(listener)
        .try_acquire_owned()
        .map_err(|_| "listener")?;
    Ok((connection_permit, listener_permit))
}

fn close_overloaded(connection: &quinn::Connection) {
    connection.close(
        quinn::VarInt::from_u64(h3::error::Code::H3_EXCESSIVE_LOAD.value())
            .expect("HTTP/3 error code fits QUIC varint"),
        b"",
    );
}

pub struct Http3Server {
    addr: SocketAddr,
    config: Http3Config,
    router: Arc<Router>,
    waf: Arc<dyn Http3WafBackend>,
    flood_protector: Option<Arc<FloodProtector>>,
    upstream_client_registry: Arc<UpstreamClientRegistry>,
    metrics: Option<Arc<WorkerMetrics>>,
    shutdown_rx: broadcast::Receiver<()>,
    trusted_proxies: Vec<String>,
    main_config: Arc<MainConfig>,
    prebound_socket: Option<std::net::UdpSocket>,
    listener_id: Option<synvoid_config::ListenerId>,
    connection_opened: Option<Arc<dyn Fn() + Send + Sync>>,
    connection_closed: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Http3Server {
    pub fn new(
        addr: SocketAddr,
        config: Http3Config,
        router: Router,
        waf: Arc<dyn Http3WafBackend>,
        main_config: MainConfig,
        shutdown_rx: broadcast::Receiver<()>,
    ) -> Self {
        let trusted_proxies = main_config.server.trusted_proxies.clone();

        Self {
            addr,
            config,
            router: Arc::new(router),
            waf,
            flood_protector: None,
            upstream_client_registry: Arc::new(UpstreamClientRegistry::new()),
            metrics: None,
            shutdown_rx,
            trusted_proxies,
            main_config: Arc::new(main_config),
            prebound_socket: None,
            listener_id: None,
            connection_opened: None,
            connection_closed: None,
        }
    }

    pub fn with_udp_socket(mut self, socket: std::net::UdpSocket) -> Self {
        self.prebound_socket = Some(socket);
        self
    }

    pub fn with_listener_plan(mut self, plan: synvoid_config::HttpListenerPlan) -> Self {
        self.listener_id = Some(plan.id.clone());
        self
    }

    pub fn with_connection_callbacks(
        mut self,
        opened: Arc<dyn Fn() + Send + Sync>,
        closed: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        self.connection_opened = Some(opened);
        self.connection_closed = Some(closed);
        self
    }

    pub fn with_flood_protector(mut self, flood_protector: Arc<FloodProtector>) -> Self {
        self.flood_protector = Some(flood_protector);
        self
    }

    pub fn with_metrics(mut self, metrics: Arc<WorkerMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub async fn serve(
        self,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.serve_with_budgets(
            tls_config,
            MAX_ESTABLISHED_SESSIONS,
            MAX_ACTIVE_REQUESTS_PER_LISTENER,
            MAX_ACTIVE_REQUESTS_PER_CONNECTION,
        )
        .await
    }

    pub(crate) async fn serve_with_budgets(
        mut self,
        tls_config: Arc<rustls::ServerConfig>,
        session_cap: usize,
        request_cap: usize,
        connection_request_cap: usize,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let quic_server_config = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .map_err(|e| format!("Failed to create QUIC server config: {}", e))?;

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server_config));

        let transport_config = Arc::get_mut(&mut server_config.transport)
            .ok_or_else(|| "Failed to get transport config".to_string())?;
        // RFC 9114 §6.2.1: one control and two QPACK unidirectional streams.
        transport_config.max_concurrent_uni_streams(3_u8.into());
        transport_config.max_concurrent_bidi_streams(100_u32.into());

        let idle_timeout = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(60))
            .map_err(|e| format!("Failed to create idle timeout: {}", e))?;
        transport_config.max_idle_timeout(Some(idle_timeout));

        let std_socket = match self.prebound_socket.take() {
            Some(socket) => socket,
            None => bind_udp_reuse(self.addr)?,
        };
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            std_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| format!("Failed to create QUIC endpoint: {}", e))?;

        tracing::info!("HTTP/3 server listening on {} [SO_REUSEPORT]", self.addr);

        let self_arc = Arc::new(self);
        let mut shutdown_rx = self_arc.shutdown_rx.resubscribe();
        let handshakes = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
        let sessions = Arc::new(Semaphore::new(session_cap));
        let request_slots = Arc::new(Semaphore::new(request_cap));
        let mut connections = JoinSet::new();

        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.recv() => {
                    tracing::info!("HTTP/3 server received shutdown signal");
                    break;
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(e) = result {
                        tracing::warn!("HTTP/3 connection task failed: {}", e);
                    }
                }
                incoming = endpoint.accept() => {
                    match incoming {
                        Some(conn) => {
                            match self_arc.waf.accept_global_rate_action() {
                                AcceptGlobalRateAction::Allow => {}
                                AcceptGlobalRateAction::DropBlackhole => {
                                    counter!("synvoid.http3.global_blackhole_drop").increment(1);
                                    conn.ignore();
                                    continue;
                                }
                                AcceptGlobalRateAction::DropLimited => {
                                    counter!("synvoid.http3.global_rate_limited").increment(1);
                                    conn.ignore();
                                    continue;
                                }
                            }

                            let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                                counter!("synvoid.http3.handshake.rejected").increment(1);
                                // Do not spawn work or send an extra packet at capacity.
                                conn.ignore();
                                continue;
                            };
                            let deadline = TokioInstant::now() + HANDSHAKE_TIMEOUT;
                            let s = self_arc.clone();
                            let sessions = Arc::clone(&sessions);
                            let request_slots = Arc::clone(&request_slots);
                            connections.spawn(async move {
                                let connection = match run_handshake(permit, deadline, async move { conn.await }).await {
                                    Ok(Ok(connection)) => connection,
                                    Ok(Err(e)) => {
                                        counter!("synvoid.http3.connection.errors").increment(1);
                                        tracing::debug!("QUIC handshake failed: {}", e);
                                        return;
                                    }
                                    Err(_) => {
                                        counter!("synvoid.http3.handshake.timeout").increment(1);
                                        return;
                                    }
                                };
                                let Some(session_permit) = try_admit_session(&sessions) else {
                                    close_overloaded(&connection);
                                    return;
                                };
                                if let Err(e) = s.handle_quic_connection(connection, session_permit, request_slots, connection_request_cap).await {
                                    tracing::debug!("HTTP/3 connection error: {}", e);
                                }
                            });
                        }
                        None => {
                            tracing::info!("HTTP/3 endpoint closed");
                            break;
                        }
                    }
                }
            }
        }

        endpoint.close(0u32.into(), b"Server shutdown");
        while let Some(result) = connections.join_next().await {
            if let Err(e) = result {
                tracing::warn!("HTTP/3 connection task failed: {}", e);
            }
        }
        tracing::info!("HTTP/3 server shutdown complete");
        Ok(())
    }

    async fn handle_quic_connection(
        self: Arc<Self>,
        connection: quinn::Connection,
        // Keep the lease until H3 setup/serving terminates, including early errors.
        _session_permit: OwnedSemaphorePermit,
        listener_request_slots: Arc<Semaphore>,
        connection_request_cap: usize,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let remote_addr = connection.remote_address();
        let client_ip = remote_addr.ip();

        if let Some(listener_id) = self.listener_id.as_ref() {
            counter!(
                "synvoid.http.listener_accepted_total",
                "listener" => listener_id.to_string(),
                "transport" => "http3"
            )
            .increment(1);
        }
        tracing::debug!("HTTP/3 connection from {}", remote_addr);

        if let Some(ref fp) = self.flood_protector {
            match fp.check_tcp_connection(client_ip) {
                FloodDecision::Blackholed => {
                    counter!("synvoid.http3.flood_blackhole").increment(1);
                    return Ok(());
                }
                FloodDecision::RateLimited => {
                    counter!("synvoid.http3.flood_limited").increment(1);
                    return Ok(());
                }
                FloodDecision::Allowed => {}
            }
        }

        let closed_connection = connection.clone();
        let server_builder = h3::server::builder();
        let mut h3_conn = server_builder
            .build(h3_quinn::Connection::new(connection))
            .await
            .map_err(|e| {
                counter!("synvoid.http3.connection.errors").increment(1);
                format!("Failed to create H3 connection: {}", e)
            })?;

        gauge!("synvoid.http3.connections").increment(1.0);
        counter!("synvoid.http3.connections.total").increment(1);
        if let Some(opened) = self.connection_opened.as_ref() {
            opened();
        }

        let connection_request_slots = Arc::new(Semaphore::new(connection_request_cap));
        let mut requests = JoinSet::new();
        loop {
            while let Some(result) = requests.try_join_next() {
                if let Err(e) = result {
                    tracing::warn!("HTTP/3 request task failed: {}", e);
                }
            }
            let accepted = tokio::select! {
                biased;
                _ = closed_connection.closed() => break,
                accepted = h3_conn.accept() => accepted,
            };
            match accepted {
                Ok(Some(resolver)) => {
                    let request_permits = match try_admit_request(
                        &listener_request_slots,
                        &connection_request_slots,
                    ) {
                        Ok(permits) => permits,
                        Err(scope) => {
                            counter!("synvoid.http3.request_admission_rejected_total", "scope" => scope).increment(1);
                            // h3 0.0.8 registers accepted streams before resolution and has no
                            // pre-resolve rejection API. Close instead of parsing at capacity.
                            close_overloaded(&closed_connection);
                            break;
                        }
                    };
                    let s = self.clone();
                    requests.spawn(async move {
                        let _permits = request_permits;
                        if let Err(e) = s.handle_request(resolver, remote_addr).await {
                            tracing::debug!("HTTP/3 request error: {}", e);
                        }
                    });
                }
                Ok(None) => {
                    tracing::debug!("HTTP/3 connection closed by peer");
                    break;
                }
                Err(e) => {
                    tracing::debug!("HTTP/3 accept error: {}", e);
                    counter!("synvoid.http3.connection.errors").increment(1);
                    break;
                }
            }
        }

        // Do not return session capacity until all owned request futures have dropped.
        requests.shutdown().await;
        gauge!("synvoid.http3.connections").decrement(1.0);
        if let Some(closed) = self.connection_closed.as_ref() {
            closed();
        }
        Ok(())
    }

    async fn handle_request(
        self: Arc<Self>,
        resolver: h3::server::RequestResolver<h3_quinn::Connection, bytes::Bytes>,
        remote_addr: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let start = Instant::now();
        let max_request_size = self.config.max_request_size;
        let flow = match crate::prepare_http3_request_dispatch(
            start,
            resolver,
            remote_addr,
            &self.trusted_proxies,
            self.listener_id.as_ref().map(|id| id.as_str()),
            &self.router,
            self.waf.connection_limiter().as_ref(),
            self.waf.is_over_bandwidth_limit(),
        )
        .await
        {
            Ok(crate::Http3RequestDispatchOutcome::Continue(flow)) => *flow,
            Ok(crate::Http3RequestDispatchOutcome::Respond) => {
                return Ok(());
            }
            Err(e) => return Err(Box::new(e)),
        };

        let crate::Http3RequestDispatchContext {
            prelude,
            mut request_stream,
            connection_guard,
        } = flow;
        let crate::Http3RequestPrelude {
            parts,
            route_result,
            client_ip,
            path,
            host,
            query_string,
            user_agent,
        } = prelude;
        let method = parts.method.clone();

        tracing::trace!("HTTP/3 {} {} from {}", method, parts.uri, remote_addr);

        let bandwidth = get_global_bandwidth_tracker_or_log();

        let metadata = crate::Http3RequestMetadata {
            start,
            route_result,
            path,
            method,
            headers: parts.headers,
            host,
            query_string,
            user_agent,
            client_ip,
        };

        let deps = crate::Http3DispatchDeps {
            max_request_size,
            streaming_waf_for_body: self.waf.streaming(),
            streaming_waf_for_upstream: self.waf.streaming(),
            connection_limiter: self.waf.connection_limiter(),
            main_config: self.main_config.clone(),
            upstream_client_registry: self.upstream_client_registry.clone(),
            bandwidth,
            metrics: self.metrics.clone(),
        };

        crate::handle_http3_request_dispatch(
            metadata,
            deps,
            &mut request_stream,
            connection_guard.as_ref(),
            self.waf.as_ref(),
        )
        .await?;

        Ok(())
    }
}

#[cfg(test)]
mod handshake_budget_tests {
    use super::*;

    #[tokio::test]
    async fn releases_admission_after_completed_handshake() {
        let slots = Arc::new(Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().unwrap();
        assert!(slots.clone().try_acquire_owned().is_err());
        let result =
            run_handshake(permit, TokioInstant::now() + HANDSHAKE_TIMEOUT, async { 7 }).await;
        assert_eq!(result.unwrap(), 7);
        assert!(slots.try_acquire_owned().is_ok());
    }

    #[tokio::test]
    async fn deadline_releases_admission() {
        let slots = Arc::new(Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().unwrap();
        let result = run_handshake(permit, TokioInstant::now(), std::future::pending::<()>()).await;
        assert!(result.is_err());
        assert!(slots.try_acquire_owned().is_ok());
    }
}

#[cfg(test)]
mod established_session_budget_tests {
    use super::*;

    #[test]
    fn session_admission_rejects_at_capacity_and_recovers() {
        let sessions = Arc::new(Semaphore::new(1));
        let lease = try_admit_session(&sessions).unwrap();
        assert!(try_admit_session(&sessions).is_none());
        drop(lease);
        assert!(try_admit_session(&sessions).is_some());
    }

    #[tokio::test]
    async fn established_and_handshake_budgets_are_independent() {
        let sessions = Arc::new(Semaphore::new(1));
        let handshakes = Arc::new(Semaphore::new(1));
        let _session = try_admit_session(&sessions).unwrap();
        let handshake = handshakes.try_acquire_owned().unwrap();
        assert!(
            run_handshake(handshake, TokioInstant::now() + HANDSHAKE_TIMEOUT, async {
                true
            })
            .await
            .unwrap()
        );
        assert!(try_admit_session(&sessions).is_none());
    }
}

#[cfg(test)]
mod request_budget_tests {
    use super::*;

    #[test]
    fn independent_request_limits_release_on_denial_and_drop() {
        let listener = Arc::new(Semaphore::new(2));
        let a = Arc::new(Semaphore::new(1));
        let b = Arc::new(Semaphore::new(1));
        let c = Arc::new(Semaphore::new(1));
        let a_lease = try_admit_request(&listener, &a).unwrap();
        assert_eq!(try_admit_request(&listener, &a).unwrap_err(), "connection");
        assert_eq!(listener.available_permits(), 1);
        let b_lease = try_admit_request(&listener, &b).unwrap();
        assert_eq!(try_admit_request(&listener, &c).unwrap_err(), "listener");
        assert_eq!(c.available_permits(), 1);
        drop(a_lease);
        let c_lease = try_admit_request(&listener, &c).unwrap();
        assert_eq!(listener.available_permits(), 0);
        drop((b_lease, c_lease));
        assert_eq!(listener.available_permits(), 2);
        assert_eq!(a.available_permits(), 1);
        assert_eq!(b.available_permits(), 1);
        assert_eq!(c.available_permits(), 1);
    }
}
