#![allow(
    dead_code,
    unused_mut,
    clippy::type_complexity,
    clippy::collapsible_match
)]

use hyper::server::conn::http2 as http2_server;
use hyper_util::rt::TokioExecutor;
use hyper_util::rt::TokioIo;
use metrics::counter;
use nix::sys::socket::{recv, MsgFlags};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_rustls::TlsAcceptor;

use crate::config::HttpConfig;
use crate::config::MainConfig;
use crate::proxy::client_registry::UpstreamClientRegistry;
use crate::proxy::ProxyServer;
use crate::proxy::RouterHandle;
use crate::router::Router;
use crate::waf::{AcceptGlobalRateAction, FloodDecision, FloodProtector, WafHandle};
use crate::RunningFlag;
use synvoid_http::response_helpers::{
    into_wire_response, wire_build_response_with_alt_svc, WireResponse,
};

use synvoid_tls::CertResolver;
use synvoid_tls::InternalTlsConfig;

const ALPN_HTTP2: &[u8] = b"h2";

use synvoid_http::framing::is_valid_http_request_start;

// The permit follows the actual socket through TLS and protocol ownership
// transfers, rather than tracking the lifetime of a request or driver task.
const TLS_SOCKET_SLOTS_PER_LISTENER: usize = 1024;

struct AdmittedTcpStream {
    io: tokio::net::TcpStream,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl tokio::io::AsyncRead for AdmittedTcpStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.get_mut().io), cx, buf)
    }
}

impl tokio::io::AsyncWrite for AdmittedTcpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.get_mut().io), cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.get_mut().io), cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.get_mut().io), cx)
    }
}

#[cfg(test)]
#[tokio::test]
async fn https_socket_slot_follows_the_transport_owner() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let slots = Arc::new(tokio::sync::Semaphore::new(1));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (io, _) = listener.accept().await.unwrap();
    let transport = AdmittedTcpStream {
        io,
        _slot: slots.clone().try_acquire_owned().unwrap(),
    };
    let mut next_owner = Box::new(transport);
    assert!(slots.clone().try_acquire_owned().is_err());
    client.write_all(b"x").await.unwrap();
    let mut byte = [0];
    next_owner.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, *b"x");
    drop(next_owner);
    assert!(slots.clone().try_acquire_owned().is_ok());
}

pub(crate) struct HttpsConnection {
    io: Mutex<Option<TokioIo<tokio_rustls::server::TlsStream<AdmittedTcpStream>>>>,
    drop_requested: RunningFlag,
    ja4_hash: Mutex<Option<String>>,
    /// The handshake the peer actually completed (corrective phase 02, C2).
    ///
    /// Snapshotted once, before the stream is handed to a driver, so both the
    /// H1 `TlsInfo` and the H2 request extension report the same negotiated
    /// facts instead of asserting "no SNI, unauthenticated".
    handshake: synvoid_tls::tenant::HandshakeFacts,
    /// Shared by every request on this connection so the 421 mismatch log
    /// fires once per connection rather than once per coalesced stream.
    tls_mismatch_log_gate: Arc<std::sync::atomic::AtomicBool>,
}

impl HttpsConnection {
    fn new(stream: tokio_rustls::server::TlsStream<AdmittedTcpStream>) -> Self {
        let client_hello_bytes = extract_client_hello_bytes_from_stream(&stream);
        let ja4_hash =
            client_hello_bytes.and_then(|bytes| synvoid_tls::sni_peek::compute_ja4(&bytes));
        let handshake =
            synvoid_tls::tenant::HandshakeFacts::from_server_connection(stream.get_ref().1);
        Self {
            io: Mutex::new(Some(TokioIo::new(stream))),
            drop_requested: RunningFlag::new(),
            ja4_hash: Mutex::new(ja4_hash),
            handshake,
            tls_mismatch_log_gate: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// The negotiated handshake facts (SNI, client certificate, ALPN).
    pub(crate) fn handshake_facts(&self) -> &synvoid_tls::tenant::HandshakeFacts {
        &self.handshake
    }

    /// Per-request TLS facts carrying this connection's shared log gate.
    pub(crate) fn tls_facts(&self) -> synvoid_http::request_preparation::ConnectionTlsFacts {
        synvoid_http::request_preparation::ConnectionTlsFacts::new(
            self.handshake.server_name.clone(),
            self.handshake.client_authenticated,
            self.handshake.peer_certificates_present,
        )
        .with_mismatch_log_gate(Arc::clone(&self.tls_mismatch_log_gate))
    }

    pub(crate) fn request_drop(&self) {
        self.drop_requested.stop();
    }

    pub(crate) fn should_drop(&self) -> bool {
        !self.drop_requested.is_running()
    }

    fn take_stream(&self) -> Option<TokioIo<tokio_rustls::server::TlsStream<AdmittedTcpStream>>> {
        self.io.lock().take()
    }

    /// Take the raw caller-owned TLS stream (JA4 already extracted at
    /// construction) for the EggServe direct driver.
    fn take_inner_stream(&self) -> Option<tokio_rustls::server::TlsStream<AdmittedTcpStream>> {
        self.io.lock().take().map(|io| io.into_inner())
    }

    pub(crate) fn get_ja4(&self) -> Option<String> {
        self.ja4_hash.lock().clone()
    }
}

pub struct HttpsServer {
    addr: SocketAddr,
    config: InternalTlsConfig,
    cert_resolver: Arc<CertResolver>,
    router: RouterHandle,
    waf: WafHandle,
    http_config: HttpConfig,
    main_config: Arc<MainConfig>,
    flood_protector: Option<Arc<FloodProtector>>,
    metrics: Option<Arc<crate::metrics::WorkerMetrics>>,
    shutdown_rx: broadcast::Receiver<()>,
    // Legacy field retained for compatibility; request dispatch uses the
    // canonical `synvoid-http` backend stages.
    proxy_servers: Arc<tokio::sync::RwLock<std::collections::HashMap<String, Arc<ProxyServer>>>>,
    drain_state: Option<Arc<crate::worker::drain_state::WorkerDrainState>>,
    #[cfg(feature = "mesh")]
    mesh_config: Option<Arc<crate::mesh::config::MeshConfig>>,
    #[cfg(feature = "mesh")]
    mesh_transport: Option<Arc<crate::mesh::transports::MeshTransportManager>>,
    #[cfg(feature = "mesh")]
    mesh_proxy: Option<Arc<crate::mesh::MeshProxy>>,
    ipc: Option<Arc<tokio::sync::Mutex<crate::process::ipc_transport::IpcStream>>>,
    worker_id: Option<crate::process::ipc::WorkerId>,
    /// Set-once handle to the worker-local request-log sink, cloned from
    /// `ServerSharedState`. Resolved per request at emit time.
    request_log_sink: synvoid_http::RequestLogSinkHandle,
    serverless_manager: Option<Arc<crate::serverless::manager::ServerlessManager>>,
    connection_limit: Arc<tokio::sync::Semaphore>,
    app_servers: Option<
        Arc<
            tokio::sync::RwLock<
                std::collections::HashMap<
                    String,
                    Arc<crate::app_server::granian::GranianSupervisor>,
                >,
            >,
        >,
    >,
    upstream_client_registry: Arc<UpstreamClientRegistry>,
    prebound_listener: Option<std::net::TcpListener>,
    listener_id: Option<String>,
    listener_http2: bool,
    alt_svc: Option<String>,
    /// Per-site and per-listener handshake policies (M3 designs B and C).
    ///
    /// `None` means this listener never allocated anything new: it uses one
    /// global `ServerConfig` exactly as before.
    tenant_configs: Option<Arc<synvoid_tls::TenantServerConfigs>>,
}

/// Describe the TLS profile this listener actually offers, for the startup banner.
///
/// Phase 140. The banner used to hardcode `"TLS 1.3"` and interpolate `"with"` /
/// `"without"` from `config.prefer_post_quantum`. Both were over-claims:
///
/// - `prefer_post_quantum` is **telemetry** — it selects nothing. Hybrid key
///   exchange is available because `synvoid-tls` unconditionally enables rustls's
///   `prefer-post-quantum` cargo feature, so the meaningful fact is a compile-time
///   one, not a per-listener setting.
/// - the protocol range is chosen by `tls_1_3_only` /
///   `enable_tls_12_fallback`, so printing "TLS 1.3" unconditionally was wrong on
///   exactly the configurations that most needed a reader to know.
///
/// Hybrid PQ availability follows `synvoid-tls`'s unconditional rustls features,
/// not the root `post-quantum` marker or `prefer_post_quantum` telemetry.
fn tls_profile_description(config: &InternalTlsConfig) -> String {
    let protocols = if config.tls_1_3_only {
        "TLS 1.3 only"
    } else if config.enable_tls_12_fallback {
        "TLS 1.3 + TLS 1.2 (fallback enabled)"
    } else {
        "TLS 1.3 + TLS 1.2 (compatibility mode)"
    };
    format!("{protocols}, hybrid PQ key exchange compiled in")
}

impl HttpsServer {
    pub fn new(
        addr: SocketAddr,
        config: InternalTlsConfig,
        cert_resolver: Arc<CertResolver>,
        router: RouterHandle,
        waf: WafHandle,
        http_config: HttpConfig,
        main_config: MainConfig,
        shutdown_rx: broadcast::Receiver<()>,
    ) -> Self {
        Self {
            addr,
            config,
            cert_resolver,
            router,
            waf,
            http_config,
            main_config: Arc::new(main_config),
            flood_protector: None,
            metrics: None,
            shutdown_rx,
            proxy_servers: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            drain_state: None,
            #[cfg(feature = "mesh")]
            mesh_config: None,
            #[cfg(feature = "mesh")]
            mesh_transport: None,
            #[cfg(feature = "mesh")]
            mesh_proxy: None,
            ipc: None,
            worker_id: None,
            request_log_sink: synvoid_http::empty_sink_handle(),
            serverless_manager: None,
            connection_limit: Arc::new(tokio::sync::Semaphore::new(10000)),
            app_servers: None,
            upstream_client_registry: Arc::new(UpstreamClientRegistry::new()),
            prebound_listener: None,
            listener_id: None,
            listener_http2: true,
            alt_svc: None,
            tenant_configs: None,
        }
    }

    pub fn with_tcp_listener(mut self, listener: std::net::TcpListener) -> Self {
        self.prebound_listener = Some(listener);
        self
    }

    pub fn with_listener_plan(mut self, plan: crate::config::HttpListenerPlan) -> Self {
        self.listener_id = Some(plan.id.to_string());
        self.listener_http2 = plan.http2;
        self
    }

    /// Install the deduplicated per-policy `ServerConfig` map (M3 designs B
    /// and C). Without it this listener builds the single global config.
    pub fn with_tenant_server_configs(
        mut self,
        configs: Arc<synvoid_tls::TenantServerConfigs>,
    ) -> Self {
        self.tenant_configs = Some(configs);
        self
    }

    pub fn with_upstream_client_registry(mut self, registry: Arc<UpstreamClientRegistry>) -> Self {
        self.upstream_client_registry = registry;
        self
    }

    pub fn with_alt_svc(mut self, alt_svc: String) -> Self {
        self.alt_svc = Some(alt_svc);
        self
    }

    pub fn with_flood_protector(mut self, flood_protector: Arc<FloodProtector>) -> Self {
        self.flood_protector = Some(flood_protector);
        self
    }

    pub fn with_metrics(mut self, metrics: Arc<crate::metrics::WorkerMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub fn with_drain_state(
        mut self,
        drain_state: Arc<crate::worker::drain_state::WorkerDrainState>,
    ) -> Self {
        self.drain_state = Some(drain_state);
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_mesh_config(mut self, mesh_config: Arc<crate::mesh::config::MeshConfig>) -> Self {
        self.mesh_config = Some(mesh_config);
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_mesh_transport(
        mut self,
        mesh_transport: Arc<crate::mesh::transports::MeshTransportManager>,
    ) -> Self {
        self.mesh_transport = Some(mesh_transport);
        self
    }

    /// Install the worker-local mesh egress handle for `BackendType::Mesh`.
    #[cfg(feature = "mesh")]
    pub fn with_mesh_proxy(mut self, mesh_proxy: Arc<crate::mesh::MeshProxy>) -> Self {
        self.mesh_proxy = Some(mesh_proxy);
        self
    }

    pub fn with_ipc(
        mut self,
        ipc: Arc<tokio::sync::Mutex<crate::process::ipc_transport::IpcStream>>,
        worker_id: crate::process::ipc::WorkerId,
    ) -> Self {
        self.ipc = Some(ipc);
        self.worker_id = Some(worker_id);
        self
    }

    pub fn with_request_log_sink(mut self, sink: synvoid_http::RequestLogSinkHandle) -> Self {
        self.request_log_sink = sink;
        self
    }

    pub fn with_serverless_manager(
        mut self,
        serverless_manager: Arc<crate::serverless::manager::ServerlessManager>,
    ) -> Self {
        self.serverless_manager = Some(serverless_manager);
        self
    }

    pub fn with_connection_limit(mut self, connection_limit: Arc<tokio::sync::Semaphore>) -> Self {
        self.connection_limit = connection_limit;
        self
    }

    pub fn with_app_servers(
        mut self,
        app_servers: Arc<
            tokio::sync::RwLock<
                std::collections::HashMap<
                    String,
                    Arc<crate::app_server::granian::GranianSupervisor>,
                >,
            >,
        >,
    ) -> Self {
        self.app_servers = Some(app_servers);
        self
    }

    pub async fn serve(mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        synvoid_proxy::local_proxy_cache_purge_hub()
            .register_registry(Arc::clone(&self.upstream_client_registry));
        #[cfg(feature = "mesh")]
        if let Some(notifier) =
            crate::worker::unified_server::mesh_observability::shared_mesh_purge_notifier()
        {
            self.upstream_client_registry
                .set_mesh_purge_notifier(Some(notifier));
        }
        if !self.config.enabled {
            tracing::info!("HTTPS server disabled");
            return Ok(());
        }

        if synvoid_tls::HYBRID_PQ_KEY_EXCHANGE_COMPILED_IN {
            tracing::info!(
                "Post-quantum cryptography: hybrid TLS key exchange compiled in (rustls prefer-post-quantum)"
            );
        }

        let alpn: &[&[u8]] = if self.listener_http2 {
            &[b"h2", b"http/1.1"]
        } else {
            &[b"http/1.1"]
        };
        // M3 designs B and C: when per-site or per-listener policies exist,
        // startup already built one `ServerConfig` per distinct policy and this
        // uses the global pointer. Otherwise build today's single config, so a
        // deployment with no policy allocates nothing new.
        let tenant_configs = match self.tenant_configs.take() {
            Some(configs) => configs,
            None => Arc::new(synvoid_tls::TenantServerConfigs::global_only(
                self.cert_resolver.build_server_config(alpn)?,
            )),
        };
        let acceptor = TlsAcceptor::from(tenant_configs.global());

        let std_listener = match self.prebound_listener.take() {
            Some(listener) => listener,
            None => synvoid_platform::socket_bind::bind_tcp_reuse(self.addr)?,
        };
        let listener = TcpListener::from_std(std_listener)?;
        tracing::info!(
            "HTTPS server listening on {} ({}) alpn={} [SO_REUSEPORT]",
            self.addr,
            tls_profile_description(&self.config),
            if self.listener_http2 {
                "h2,http/1.1"
            } else {
                "http/1.1"
            },
        );

        for watch_dir in self.cert_resolver.certificate_watch_directories() {
            synvoid_tls::cert_resolver::watch_for_cert_changes(
                self.cert_resolver.clone(),
                watch_dir,
            );
        }

        let router_handle = self.router.clone();
        let waf = self.waf.clone();
        let http_config = self.http_config.clone();
        let main_config = self.main_config.clone();
        let flood_protector = self.flood_protector.clone();
        let metrics = self.metrics.clone();
        let drain_state = self.drain_state.clone();
        #[cfg(feature = "mesh")]
        let mesh_config = self.mesh_config.clone();
        #[cfg(feature = "mesh")]
        let mesh_transport = self.mesh_transport.clone();
        #[cfg(feature = "mesh")]
        let mesh_proxy = self.mesh_proxy.clone();
        let ipc = self.ipc.clone();
        let worker_id = self.worker_id;
        let request_log_sink = self.request_log_sink.clone();
        let serverless_manager = self.serverless_manager.clone();
        let connection_limit = self.connection_limit.clone();
        let app_servers = self.app_servers.clone();
        let upstream_client_registry = self.upstream_client_registry.clone();
        let listener_id = self.listener_id.clone();
        let alt_svc = self.alt_svc.clone();

        let h2_header_list_size = self.http_config.tls_h2_header_list_size();
        // Phase 70: TLS-H1 parser controls are applied per-connection through
        // the shared root-local H1 policy helper
        // Phase 77: ALPN-selected TLS-H1 uses the same qualified EggServe
        // projector as plaintext (constructed once per listener); H2 keeps
        // the Hyper path below untouched.
        let eggserve =
            crate::http::eggserve_h1::project_eggserve_h1(&self.http_config).map_err(|e| {
                Box::new(std::io::Error::other(format!(
                    "eggserve H1 projection failed: {e}"
                ))) as Box<dyn std::error::Error + Send + Sync>
            })?;
        let eggserve_policy = eggserve.policy;
        let eggserve_state = eggserve.state;
        let socket_slots = Arc::new(tokio::sync::Semaphore::new(TLS_SOCKET_SLOTS_PER_LISTENER));
        let handshake_slots = Arc::new(tokio::sync::Semaphore::new(
            TLS_HANDSHAKE_SLOTS_PER_LISTENER,
        ));

        loop {
            tokio::select! {
                _ = self.shutdown_rx.recv() => {
                    tracing::info!("HTTPS server received shutdown signal");
                    break;
                }
                result = listener.accept() => {
                    match result {
                        Ok((stream, client_addr)) => {
                            if let Some(listener_id) = listener_id.as_ref() {
                                counter!(
                                    "synvoid.http.listener_accepted_total",
                                    "listener" => listener_id.to_string()
                                )
                                .increment(1);
                            }
                            let client_ip = client_addr.ip();

                            // L3/L4 flood protection BEFORE TLS handshake (fixes bug
                            // where check was done after handshake)
                            if let Some(ref fp) = flood_protector {
                                match fp.check_tcp_connection(client_ip) {
                                    FloodDecision::Blackholed => {
                                        counter!("synvoid.tls.flood_blackhole").increment(1);
                                        tracing::debug!("TLS connection blackholed for {}", client_ip);
                                        drop(stream);
                                        continue;
                                    }
                                    FloodDecision::RateLimited => {
                                        counter!("synvoid.tls.flood_limited").increment(1);
                                        tracing::debug!("TLS connection rate limited for {}", client_ip);
                                        drop(stream);
                                        continue;
                                    }
                                    FloodDecision::Allowed => {}
                                }
                            }

                            match waf.load().rate_limiter.accept_global_rate_action() {
                                AcceptGlobalRateAction::Allow => {}
                                AcceptGlobalRateAction::DropBlackhole => {
                                    counter!("synvoid.tls.global_blackhole_drop").increment(1);
                                    drop(stream);
                                    continue;
                                }
                                AcceptGlobalRateAction::DropLimited => {
                                    counter!("synvoid.tls.global_rate_limited").increment(1);
                                    drop(stream);
                                    continue;
                                }
                            }

                            let Ok(socket_slot) = socket_slots.clone().try_acquire_owned() else {
                                counter!("synvoid.tls.socket_admission_rejected_total").increment(1);
                                continue;
                            };
                            let Ok(handshake_slot) = handshake_slots.clone().try_acquire_owned() else {
                                counter!("synvoid.tls.handshake_admission_rejected_total").increment(1);
                                continue;
                            };
                            let handshake_deadline = tokio::time::Instant::now() + TLS_HANDSHAKE_DEADLINE;
                            let tenant_configs = tenant_configs.clone();
                            let acceptor = acceptor.clone();
                            let handshake_shutdown = self.shutdown_rx.resubscribe();
                            let router_handle = router_handle.clone();
                            let router = router_handle.load();
                            let waf = waf.clone();
                            let http_config = http_config.clone();
                            let main_config = main_config.clone();
                            let metrics_h2 = metrics.clone();
                            let metrics_h1 = metrics.clone();
                            let drain_state_h2 = drain_state.clone();
                            let drain_state_h1 = drain_state.clone();
                            let ipc_h2 = ipc.clone();
                            let ipc_h1 = ipc.clone();
                            let request_log_sink_h2 = request_log_sink.clone();
                            let request_log_sink_h1 = request_log_sink.clone();
                            let worker_id_h2 = worker_id;
                            let worker_id_h1 = worker_id;
                            #[cfg(feature = "mesh")]
                            let mesh_config_h2 = mesh_config.clone();
                            #[cfg(feature = "mesh")]
                            let mesh_config_h1 = mesh_config.clone();
                            #[cfg(feature = "mesh")]
                            let mesh_transport_h2 = mesh_transport.clone();
                            #[cfg(feature = "mesh")]
                            let mesh_transport_h1 = mesh_transport.clone();
                            #[cfg(feature = "mesh")]
                            let mesh_proxy_h2 = mesh_proxy.clone();
                            #[cfg(feature = "mesh")]
                            let mesh_proxy_h1 = mesh_proxy.clone();
                            let serverless_manager_h2 = serverless_manager.clone();
                            let serverless_manager_h1 = serverless_manager.clone();
                            let connection_limit_h2 = connection_limit.clone();
                            let connection_limit_h1 = connection_limit.clone();
                            let shutdown_rx_h1 = self.shutdown_rx.resubscribe();
                            let app_servers_h2 = app_servers.clone();
                            let app_servers_h1 = app_servers.clone();
                            let upstream_client_registry = upstream_client_registry.clone();
                            // Phase 01: capture the local socket address for
                            // routing before the TLS handshake consumes the
                            // stream. Previously the peer address was passed
                            // as `local_addr`, breaking IP-based vhost
                            // selection on the HTTPS path.
                            let local_addr = stream.local_addr().ok();
                            // Clone-once per accepted connection: the async
                            // task below moves these into the H1 branch.
                            let eggserve_policy_conn = eggserve_policy.clone();
                            let eggserve_state_conn = eggserve_state.clone();

                            if http_config.strict_protocol_validation {
                                let raw_fd = stream.as_raw_fd();
                                let mut peek_buf = [0u8; 16];
                                if let Ok(1..) = recv(
                                    raw_fd,
                                    &mut peek_buf,
                                    MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
                                ) {
                                    if is_valid_http_request_start(&peek_buf) {
                                        counter!("synvoid.tls.http_on_tls_port").increment(1);
                                        tracing::debug!(
                                            "Rejected HTTP connection on TLS port from {}",
                                            client_ip
                                        );
                                    }
                                }
                            }

                            let listener_id_conn = listener_id.clone();
                            let alt_svc_conn = alt_svc.clone();
                            tokio::spawn(async move {
                                let listener_id = listener_id_conn;
                                let alt_svc = alt_svc_conn;
                                // Include tenant/SNI selection in the admitted task, not the
                                // accept loop. The deadline covers both peek and TLS accept.
                                let handshake = async {
                                    let (acceptor, requires_client_auth, client_auth_site) =
                                        if tenant_configs.is_multiplexed() {
                                            let sni = peek_sni_name(&stream).await;
                                            let config = tenant_configs
                                                .select(listener_id.as_deref(), sni.as_deref());
                                            let site = sni
                                                .as_deref()
                                                .and_then(|name| tenant_configs.site_for_sni(name))
                                                .map(str::to_string);
                                            (
                                                TlsAcceptor::from(config.clone()),
                                                tenant_configs.requires_client_auth(&config),
                                                site,
                                            )
                                        } else {
                                            (acceptor.clone(), false, None)
                                        };
                                    let stream = AdmittedTcpStream { io: stream, _slot: socket_slot };
                                    (acceptor.accept(stream).await, requires_client_auth, client_auth_site)
                                };
                                let Some((result, requires_client_auth, client_auth_site)) =
                                    budget_tls_handshake(
                                        handshake_slot,
                                        handshake_shutdown,
                                        handshake_deadline,
                                        handshake,
                                    ).await
                                else {
                                    return;
                                };
                                match result {
                                    Ok(tls_stream) => {
                                        counter!("synvoid.tls.handshakes").increment(1);
                                        counter!("synvoid.tls.handshakes", "result" => "success").increment(1);
                                        tracing::debug!(
                                            "TLS handshake completed for {}",
                                            client_addr
                                        );

                                        let alpn_protocol = tls_stream.get_ref().1.alpn_protocol();
                                        let is_http2 = alpn_protocol.map(|p| p == ALPN_HTTP2).unwrap_or(false);

                                        if is_http2 {
                                            tracing::debug!("Negotiated HTTP/2 for {}", client_addr);
                                            counter!("synvoid.tls.alpn", "protocol" => "h2").increment(1);

                                            let https_conn = Arc::new(HttpsConnection::new(tls_stream));
                                            let https_conn_clone = https_conn.clone();

                                            let io = match https_conn.io.lock().take() {
                                                Some(io) => io,
                                                None => {
                                                    tracing::error!("Failed to take IO from HTTPS connection");
                                                    return;
                                                }
                                            };

                                            let conn = http2_server::Builder::new(TokioExecutor::new())
                                                .max_header_list_size(h2_header_list_size)
                                                .serve_connection(io, hyper::service::service_fn({
                                                    let metrics = metrics_h2.clone();
                                                    let drain_state = drain_state_h2.clone();
                                                    #[cfg(feature = "mesh")]
                                                    let mesh_config = mesh_config_h2.clone();
                                                    #[cfg(feature = "mesh")]
                                                    let mesh_transport = mesh_transport_h2.clone();
                                                    #[cfg(feature = "mesh")]
                                                    let mesh_proxy = mesh_proxy_h2.clone();
                                                    let ipc = ipc_h2.clone();
                                                    let serverless_manager = serverless_manager_h2.clone();
                                                    let connection_limit = connection_limit_h2.clone();
                                                    let app_servers = app_servers_h2.clone();
                                                    let upstream_client_registry = upstream_client_registry.clone();
                                                    move |req| {
                                                        let listener_id = listener_id.clone();
                                                        let alt_svc = alt_svc.clone();
                                                        let router_handle = router_handle.clone();
                                                        let router = router_handle.load();
                                                        let waf = waf.clone();
                                                        let http_config = http_config.clone();
                                                        let main_config = main_config.clone();
                                                        let client_addr = client_addr;
                                                        let local_addr = local_addr;
                                                        let https_conn = https_conn_clone.clone();
                                                        let metrics = metrics.clone();
                                                        let drain_state = drain_state.clone();
                                                        #[cfg(feature = "mesh")]
                                                        let mesh_config = mesh_config.clone();
                                                        #[cfg(feature = "mesh")]
                                                        let mesh_transport = mesh_transport.clone();
                                                        #[cfg(feature = "mesh")]
                                                        let mesh_proxy = mesh_proxy.clone();
                                                        let ipc = ipc.clone();
                                                        let worker_id = worker_id_h2;
                                                        let request_log_sink = request_log_sink_h2.clone();
                                                        let serverless_manager = serverless_manager.clone();
                                                        let connection_limit = connection_limit.clone();
                                                        let app_servers = app_servers.clone();
                                                        let upstream_client_registry = upstream_client_registry.clone();
                                                        async move {
                                                            #[cfg(feature = "mesh")]
                                                            {
                                                                Self::handle_request_with_cache(req, client_addr, local_addr, listener_id.clone(), alt_svc.clone(), router, waf, http_config, main_config, https_conn, metrics, drain_state, mesh_config, mesh_transport, mesh_proxy, ipc, worker_id, serverless_manager, connection_limit, app_servers, upstream_client_registry, request_log_sink.clone()).await
                                                            }
                                                            #[cfg(not(feature = "mesh"))]
                                                            {
                                                                Self::handle_request_with_cache(req, client_addr, local_addr, listener_id.clone(), alt_svc.clone(), router, waf, http_config, main_config, https_conn, metrics, drain_state, ipc, worker_id, serverless_manager, connection_limit, app_servers, upstream_client_registry, request_log_sink.clone()).await
                                                            }
                                                        }
                                                    }
                                                }));

                                            tokio::spawn(async move {
                                                if let Err(e) = conn.await {
                                                    tracing::debug!("HTTP/2 connection error: {}", e);
                                                }
                                                if https_conn.should_drop() {
                                                    if let Some(stream) = https_conn.take_stream() {
                                                        drop(stream);
                                                    }
                                                }
                                            });
                                        } else {
                                            counter!("synvoid.tls.alpn", "protocol" => "http1.1").increment(1);

                                            // Phase 77: completed Rustls
                                            // TlsStream goes directly to the
                                            // EggServe direct H1 driver (no
                                            // TokioIo wrap; EggServe owns its
                                            // Hyper adapter internally). JA4
                                            // is computed before transport
                                            // ownership moves; H2 above is
                                            // unchanged.
                                            let https_conn =
                                                Arc::new(HttpsConnection::new(tls_stream));
                                            let ja4_hash = https_conn.get_ja4();
                                            let io = match https_conn.take_inner_stream() {
                                                Some(io) => io,
                                                None => {
                                                    tracing::error!(
                                                        "Failed to take IO from HTTPS connection"
                                                    );
                                                    return;
                                                }
                                            };

                                            let conn_shutdown =
                                                eggserve_server::ConnectionShutdown::new();
                                            let service_ctx = crate::http::service_core::NeutralServiceContext {
                                                router: router.clone(),
                                                // Seed the connection context; the service
                                                // resolves each H1 request's WAF snapshot.
                                                waf: waf.load(),
                                                // Alt-Svc stays an
                                                // HTTP-plane concern (None
                                                // here, as before).
                                                alt_svc: alt_svc.clone(),
                                                main_config: main_config.clone(),
                                                http_config: http_config.clone(),
                                                metrics: metrics_h1.clone(),
                                                ipc: ipc_h1.clone(),
                                                worker_id: worker_id_h1,
                                                drain_state: drain_state_h1.clone(),
                                                listener_id: listener_id.clone(),
                                                upstream_client_registry: upstream_client_registry.clone(),
                                                connection_limit: connection_limit_h1.clone(),
                                                app_servers: app_servers_h1.clone(),
                                                #[cfg(feature = "mesh")]
                                                mesh_config: mesh_config_h1.clone(),
                                                request_log_sink: request_log_sink_h1.clone(),
                                                #[cfg(feature = "mesh")]
                                                mesh_transport: mesh_transport_h1.clone(),
                                                #[cfg(feature = "mesh")]
                                                mesh_proxy: mesh_proxy_h1.clone(),
                                                serverless_manager: serverless_manager_h1.clone(),
                                                #[cfg(feature = "dns")]
                                                acme_http01: None,
                                            };
                                            let waf_refresh_handle = waf.clone();
                                            let router_refresh_handle = router_handle.clone();
                                            let service = crate::http::eggserve_h1::EggserveH1Service::new(
                                                service_ctx,
                                                conn_shutdown.clone(),
                                                ja4_hash,
                                                crate::proxy::ForwardedProtocol::Https,
                                                local_addr,
                                                drain_state_h1.clone(),
                                            )
                                            .with_waf_refresh(Arc::new(move || waf_refresh_handle.load()))
                                            .with_router_refresh(Arc::new(move || router_refresh_handle.load()))
                                            // Phase 02 (C2): the request path must
                                            // see the handshake this connection
                                            // actually completed.
                                            .with_tls_facts(https_conn.tls_facts());
                                            let policy = eggserve_policy_conn;
                                            let state = eggserve_state_conn;
                                            let context =
                                                crate::http::eggserve_h1::h1_connection_context(
                                                    local_addr,
                                                    client_addr,
                                                    Some(tls_info_from_handshake(
                                                        https_conn.handshake_facts(),
                                                    )),
                                                );
                                            let worker_shutdown =
                                                shutdown_rx_h1.resubscribe();
                                            let https_conn_for_task = https_conn.clone();
                                            tokio::spawn(async move {
                                                // Phase 79: signal-then-drain
                                                // (same contract as the
                                                // plaintext lane): worker
                                                // shutdown signals
                                                // `conn_shutdown` and the
                                                // SAME EggServe driver
                                                // future is polled to its
                                                // normal bounded completion.
                                                let conn_future = eggserve_server::serve_http1_connection_with_policy(
                                                    io,
                                                    service,
                                                    policy,
                                                    context,
                                                    state,
                                                    &conn_shutdown,
                                                );
                                                let outcome = crate::http::eggserve_h1::drive_h1_connection(
                                                    conn_future,
                                                    &conn_shutdown,
                                                    worker_shutdown,
                                                )
                                                .await;
                                                tracing::debug!("HTTPS-H1 connection outcome: {:?}", outcome);
                                                if https_conn_for_task.should_drop() {
                                                    if let Some(stream) =
                                                        https_conn_for_task.take_stream()
                                                    {
                                                        drop(stream);
                                                    }
                                                }
                                            });
                                        }
                                    }
                                    Err(e) => {
                                        counter!("synvoid.tls.handshakes").increment(1);
                                        counter!("synvoid.tls.handshakes", "result" => "failed").increment(1);

                                        if requires_client_auth {
                                            counter!(
                                                "synvoid_tls_client_auth_failures_total",
                                                "site" => client_auth_site.clone().unwrap_or_else(|| "global".to_string()),
                                                "listener" => listener_id.clone().unwrap_or_else(|| "default".to_string()),
                                            )
                                            .increment(1);
                                        }
                                        let error_str = e.to_string().to_lowercase();
                                        if error_str.contains("version") || error_str.contains("protocol") {
                                            counter!("synvoid.tls.handshakes", "reason" => "version_mismatch").increment(1);
                                            tracing::warn!(
                                                "TLS handshake failed due to protocol version mismatch for {}: {}. \
                                                Consider enabling enable_tls_12_fallback if legacy clients need TLS 1.2 support.",
                                                client_addr,
                                                e
                                            );
                                        } else if error_str.contains("certificate") || error_str.contains("cert") {
                                            counter!("synvoid.tls.handshakes", "reason" => "certificate_error").increment(1);
                                        } else {
                                            counter!("synvoid.tls.handshakes", "reason" => "other").increment(1);
                                        }

                                        tracing::debug!(
                                            "TLS handshake failed for {}: {}",
                                            client_addr,
                                            e
                                        );
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            tracing::error!("HTTPS accept error: {}", e);
                        }
                    }
                }
            }
        }

        tracing::info!("HTTPS server shutdown complete");
        Ok(())
    }

    #[allow(clippy::too_many_arguments, unused_variables)]
    async fn handle_request_with_cache(
        mut req: hyper::Request<hyper::body::Incoming>,
        client_addr: SocketAddr,
        local_addr: Option<SocketAddr>,
        listener_id: Option<String>,
        alt_svc: Option<String>,
        router: Arc<Router>,
        waf: WafHandle,
        http_config: HttpConfig,
        main_config: Arc<MainConfig>,
        http_conn: Arc<HttpsConnection>,
        metrics: Option<Arc<crate::metrics::WorkerMetrics>>,
        drain_state: Option<Arc<crate::worker::drain_state::WorkerDrainState>>,
        #[cfg(feature = "mesh")] mesh_config: Option<Arc<crate::mesh::config::MeshConfig>>,
        #[cfg(feature = "mesh")] mesh_transport: Option<
            Arc<crate::mesh::transports::MeshTransportManager>,
        >,
        #[cfg(feature = "mesh")] mesh_proxy: Option<Arc<crate::mesh::MeshProxy>>,
        ipc: Option<Arc<tokio::sync::Mutex<crate::process::ipc_transport::IpcStream>>>,
        worker_id: Option<crate::process::ipc::WorkerId>,
        serverless_manager: Option<Arc<crate::serverless::manager::ServerlessManager>>,
        connection_limit: Arc<tokio::sync::Semaphore>,
        app_servers: Option<
            Arc<
                tokio::sync::RwLock<
                    HashMap<String, Arc<crate::app_server::granian::GranianSupervisor>>,
                >,
            >,
        >,
        upstream_client_registry: Arc<UpstreamClientRegistry>,
        request_log_sink: synvoid_http::RequestLogSinkHandle,
    ) -> Result<WireResponse, hyper::Error> {
        // Phase 01 (TLS convergence): converged request policy.
        //
        // Transport-specific work stays in `serve()` above: TCP accept,
        // L3/L4 flood protection, TLS handshake, ALPN negotiation,
        // certificate/SNI selection, JA4 extraction, and connection
        // lifecycle. Everything below is the same canonical composition as
        // `HttpServer::handle_request`:
        // `prepare_http_request_flow` (frontdoor + traffic control +
        // preflight + streaming fast path + body policy + challenge paths)
        // followed by `handle_http_request_postlude` (buffered WAF decision
        // mapping + backend dispatch + accounting).
        //
        // Transport adaptations at the boundary (documented, tested):
        // - `ForwardedProtocol::Https` so upstreams observe `X-Forwarded-Proto: https`;
        // - `ja4_hash` from the TLS handshake threaded into both the
        //   streaming fast-path header check (prelude) and the buffered WAF
        //   check (postlude); plaintext HTTP passes `None`;
        // - `alt_svc: None` (Alt-Svc advertisement remains an HTTP-plane
        //   concern; the canonical builder simply omits the header);
        // - `local_addr` captured before the handshake (previously the peer
        //   address was mis-passed as local, breaking IP-based vhost
        //   selection; now matches the HTTP accept-loop behavior);
        // - `mesh_proxy` (the worker-local egress handle, installed by the
        //   HTTPS server builder, so `BackendType::Mesh` works on TLS
        //   listeners too).
        //
        // Intentional convergences (behavior changes vs the old HTTPS-local
        // pipeline, each covered by the stage matrix in
        // `architecture/http_request_pipeline.md`):
        // - trusted-proxy client-IP resolution, internal drain endpoints,
        //   connection limiting, trust-token bypass, transfer-framing
        //   fail-closed validation, WebSocket upgrade validation/dispatch,
        //   canonical streaming fast-path conditions, body-policy 413
        //   fail-closed, canonical WAF-decision mapping/accounting, upload
        //   validation, WASM filter, and response transforms now match HTTP.
        // - The old per-site `ProxyServer` response-cache map is no longer
        //   consulted (plaintext HTTP never used it). If shared response
        //   caching returns, it must land in canonical `synvoid-http`
        //   backend dispatch so both transports inherit it together.
        // - Request byte/metric accounting uses the canonical
        //   `WorkerMetrics`/`BandwidthProtocol::Http` path. TLS-handshake,
        //   ALPN, and flood counters (`synvoid.tls.*`) remain
        //   transport-specific above.
        let request_queue_started_at = Instant::now();
        let _permit = match crate::http::service_core::try_admit_request(&connection_limit) {
            Ok(p) => p,
            Err(_) => {
                return Ok(wire_build_response_with_alt_svc(
                    503,
                    "Service Unavailable".to_string(),
                    "text/plain",
                    &alt_svc,
                    &main_config,
                ));
            }
        };
        let request_queue_time_ms = request_queue_started_at.elapsed().as_millis() as u64;
        if let Some(metrics) = &metrics {
            metrics.record_request_queue_time_ms(request_queue_time_ms);
        }

        let start = Instant::now();
        // Phase 02 (C2): hand the canonical request path the TLS facts this
        // connection actually negotiated. The enforcement stays per request,
        // because one HTTP/2 connection can coalesce several authorities.
        req.extensions_mut().insert(http_conn.tls_facts());
        let ja4_hash = http_conn.get_ja4();
        let request_drop: Arc<dyn Fn() + Send + Sync> = {
            let http_conn = http_conn.clone();
            Arc::new(move || http_conn.request_drop())
        };
        let waf = waf.load();
        let flow = synvoid_http::prepare_http_request_flow(
            synvoid_http::hyper_adapter::adapt_hyper_request(req),
            client_addr.ip(),
            local_addr,
            listener_id.as_deref(),
            drain_state.clone(),
            Arc::clone(&router),
            Arc::clone(&waf),
            alt_svc.clone(),
            Arc::clone(&main_config),
            http_config.clone(),
            metrics.clone(),
            ipc.clone(),
            worker_id,
            start,
            Arc::clone(&request_drop),
            crate::http::server::send_request_log_with_sink,
            request_log_sink.clone(),
            #[cfg(feature = "mesh")]
            mesh_config.clone(),
            #[cfg(feature = "mesh")]
            mesh_transport.clone(),
            #[cfg(feature = "mesh")]
            serverless_manager.clone(),
            Arc::clone(&upstream_client_registry),
            ja4_hash.clone(),
            None,
        )
        .await?;

        let client_ip = flow.client_ip;
        let prepared = match flow.outcome {
            synvoid_http::RequestPreparationOutcome::Continue(prepared) => *prepared,
            synvoid_http::RequestPreparationOutcome::Respond(response) => {
                return Ok(into_wire_response(response));
            }
        };

        let _drain_guard = crate::http::server::DrainGuard::new(drain_state);
        let plugin_backend_arc: Option<Arc<dyn synvoid_http::WasmFilterBackend + Send + Sync>> =
            router
                .plugin_manager()
                .and_then(|pm| {
                    let arc_any: Arc<dyn std::any::Any + Send + Sync> = Arc::clone(pm);
                    arc_any.downcast::<crate::plugin::PluginManager>().ok()
                })
                .map(|arc| arc as Arc<dyn synvoid_http::WasmFilterBackend + Send + Sync>);
        let axum_router_lookup_arc: Option<
            Arc<dyn synvoid_http::AxumDynamicRouterLookup + Send + Sync>,
        > = router
            .plugin_manager()
            .and_then(|pm| {
                let arc_any: Arc<dyn std::any::Any + Send + Sync> = Arc::clone(pm);
                arc_any.downcast::<crate::plugin::PluginManager>().ok()
            })
            .map(|arc| arc as Arc<dyn synvoid_http::AxumDynamicRouterLookup + Send + Sync>);

        synvoid_http::handle_http_request_postlude(
            synvoid_http::HttpRequestPostludeContext {
                prepared,
                client_ip,
                router: Arc::clone(&router),
                waf: Arc::clone(&waf),
                alt_svc: alt_svc.clone(),
                main_config: Arc::clone(&main_config),
                http_config: http_config.clone(),
                metrics: metrics.clone(),
                ipc: ipc.clone(),
                worker_id,
                start,
                app_servers: app_servers.clone(),
                axum_router_lookup: axum_router_lookup_arc,
                plugin_backend: plugin_backend_arc,
                upstream_client_registry: Arc::clone(&upstream_client_registry),
                request_drop: Arc::clone(&request_drop),
                request_log: crate::http::server::send_request_log_with_sink,
                request_log_sink: request_log_sink.clone(),
                ja4_hash,
                forwarded_protocol: synvoid_proxy::ForwardedProtocol::Https,
                #[cfg(feature = "mesh")]
                serverless_manager: serverless_manager.clone(),
                #[cfg(feature = "mesh")]
                mesh_transport: mesh_transport.clone(),
                #[cfg(feature = "mesh")]
                mesh_proxy: mesh_proxy.clone(),
            },
            |method, url, headers, body, timeout| {
                let url = url.to_string();
                Box::pin(async move {
                    crate::http_client::send_request_via_quic_tunnel(
                        method, &url, headers, body, timeout,
                    )
                    .await
                })
            },
            |body, site_id, last_modified, rights_config| async move {
                synvoid_static_files::image_rights::apply_image_rights_marking(
                    body,
                    site_id,
                    last_modified,
                    rights_config,
                )
                .await
            },
            synvoid_metrics::record_http_request_latency,
        )
        .await
    }
}

// Per HTTPS listener instance (not a host-wide or established socket cap).
const TLS_HANDSHAKE_SLOTS_PER_LISTENER: usize = 128;
const TLS_HANDSHAKE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

async fn budget_tls_handshake<T>(
    _slot: tokio::sync::OwnedSemaphorePermit,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
    deadline: tokio::time::Instant,
    handshake: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = shutdown.recv() => {
            counter!("synvoid.tls.handshake_budget_ended_total", "reason" => "shutdown").increment(1);
            None
        }
        result = tokio::time::timeout_at(deadline, handshake) => match result {
            Ok(result) => Some(result),
            Err(_) => {
                counter!("synvoid.tls.handshake_budget_ended_total", "reason" => "deadline").increment(1);
                None
            }
        },
    }
}

#[cfg(test)]
#[tokio::test]
async fn handshake_budget_releases_admission_on_success_deadline_or_shutdown() {
    use std::time::Duration;
    let slots = Arc::new(tokio::sync::Semaphore::new(1));
    let (shutdown, rx) = tokio::sync::broadcast::channel(1);
    let slot = slots.clone().try_acquire_owned().unwrap();
    assert!(slots.clone().try_acquire_owned().is_err());
    assert_eq!(
        budget_tls_handshake(
            slot,
            rx,
            tokio::time::Instant::now() + Duration::from_secs(1),
            async { 42 }
        )
        .await,
        Some(42)
    );

    let slot = slots.clone().try_acquire_owned().unwrap();
    assert_eq!(
        budget_tls_handshake(
            slot,
            shutdown.subscribe(),
            tokio::time::Instant::now() + Duration::from_millis(1),
            std::future::pending::<()>()
        )
        .await,
        None
    );

    let slot = slots.clone().try_acquire_owned().unwrap();
    let rx = shutdown.subscribe();
    shutdown.send(()).unwrap();
    assert_eq!(
        budget_tls_handshake(
            slot,
            rx,
            tokio::time::Instant::now() + Duration::from_secs(1),
            std::future::pending::<()>()
        )
        .await,
        None
    );
    assert_eq!(slots.available_permits(), 1);
}

/// Peek the ClientHello without consuming it and return the SNI name (M3).
///
/// `TcpStream::peek` awaits readability and copies bytes without removing them,
/// so the handshake that follows sees the same record. A bounded timeout keeps
/// the peek from using the entire handshake deadline, and a ClientHello larger than the
/// buffer falls back to the global config instead of stalling.
async fn peek_sni_name(stream: &tokio::net::TcpStream) -> Option<String> {
    const PEEK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(PEEK_TIMEOUT, stream.peek(&mut buf)).await {
        Ok(Ok(n)) if n > 5 => synvoid_tls::extract_sni(&buf[..n]).ok().flatten(),
        _ => None,
    }
}

fn extract_client_hello_bytes_from_stream(
    stream: &tokio_rustls::server::TlsStream<AdmittedTcpStream>,
) -> Option<Vec<u8>> {
    use std::os::fd::{AsRawFd, FromRawFd};

    let tcp_stream = &stream.get_ref().0;
    let fd = tcp_stream.io.as_raw_fd();
    // Dup the fd so the temporary TcpStream owns a new descriptor; the original
    // TlsStream retains its fd. Without dup, from_raw_fd would close the live fd on drop.
    let dup_fd = nix::unistd::dup(fd).ok()?;
    // SAFETY: dup_fd is a valid fd from dup(); we transfer ownership to TcpStream.
    let mut tcp_stream = unsafe { std::net::TcpStream::from_raw_fd(dup_fd) };
    let mut peek_buf = vec![0u8; 4096];
    match tcp_stream.peek(&mut peek_buf) {
        Ok(n) if n > 5 => Some(peek_buf[..n].to_vec()),
        _ => None,
    }
}

/// Render the negotiated handshake facts as the EggServe H1 connection
/// `TlsInfo`.
///
/// The literal this replaces claimed "no SNI, unauthenticated" for every
/// session, which is why a `require = true` site could not tell an mTLS peer
/// from an anonymous one. `peer_certificate_chain` stays `None`: the EggServe
/// contract makes it opt-in (`tls_expose_peer_chain`) and SynVoid exposes no
/// such switch, so populating it would allocate DER per connection for a
/// field documented as absent unless enabled.
fn tls_info_from_handshake(
    facts: &synvoid_tls::tenant::HandshakeFacts,
) -> eggserve_primitives::TlsInfo {
    eggserve_primitives::TlsInfo {
        protocol_version: facts.protocol_version.clone(),
        server_name: facts.server_name.clone(),
        alpn: facts.alpn.clone(),
        client_authenticated: facts.client_authenticated,
        peer_certificates_present: facts.peer_certificates_present,
        peer_certificate_chain: None,
    }
}

pub fn create_tls_acceptor(
    _config: &InternalTlsConfig,
    cert_resolver: &CertResolver,
) -> Result<TlsAcceptor, Box<dyn std::error::Error + Send + Sync>> {
    let server_config = cert_resolver.build_server_config(&[])?;
    Ok(TlsAcceptor::from(server_config))
}

/// Proxy raw TCP between a client and upstream, used for TLS passthrough mode.
/// The initial client_hello_bytes are forwarded first, then bidirectional copy.
pub async fn proxy_raw_tcp(
    mut client_stream: tokio::net::TcpStream,
    upstream_addr: std::net::SocketAddr,
    client_hello_bytes: Vec<u8>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut upstream = tokio::net::TcpStream::connect(upstream_addr).await?;
    counter!("synvoid.tls.passthrough.connection").increment(1);

    // Forward the already-read ClientHello to upstream
    upstream.write_all(&client_hello_bytes).await?;

    let (mut client_read, mut client_write) = client_stream.split();
    let (mut upstream_read, mut upstream_write) = upstream.split();

    // Bidirectional copy
    let client_to_upstream = async {
        let mut buf = vec![0u8; 65536];
        loop {
            let n = match client_read.read(&mut buf).await {
                Ok(0) => return Ok::<_, std::io::Error>(()),
                Ok(n) => n,
                Err(e) => return Err(e),
            };
            upstream_write.write_all(&buf[..n]).await?;
        }
    };

    let upstream_to_client = async {
        let mut buf = vec![0u8; 65536];
        loop {
            let n = match upstream_read.read(&mut buf).await {
                Ok(0) => return Ok::<_, std::io::Error>(()),
                Ok(n) => n,
                Err(e) => return Err(e),
            };
            client_write.write_all(&buf[..n]).await?;
        }
    };

    match tokio::try_join!(client_to_upstream, upstream_to_client) {
        Ok(_) => {
            tracing::debug!("TLS passthrough connection completed");
        }
        Err(e) => {
            tracing::debug!("TLS passthrough connection error: {}", e);
        }
    }

    counter!("synvoid.tls.passthrough.completed").increment(1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_http::framing::{is_tls_client_hello, HTTP_VALID_METHODS};

    // Behavior tests for the sniff helpers live canonically in
    // `crates/synvoid-http/src/framing.rs`; this module only pins the
    // canonical constant and root-local constants.
    #[test]
    fn test_is_tls_client_hello_spot_check() {
        assert!(is_tls_client_hello(&[0x16, 0x03, 0x01]));
        assert!(!is_tls_client_hello(b"GET / HTTP/1.1"));
    }

    #[test]
    fn test_alpn_http2_constant() {
        assert_eq!(ALPN_HTTP2, b"h2");
        assert_eq!(ALPN_HTTP2.len(), 2);
    }

    #[test]
    fn test_internal_paths_are_canonical() {
        // Phase 01: internal health/ready/drain endpoints are handled by the
        // canonical `synvoid-http` frontdoor (`request_parse::
        // classify_internal_endpoint`), not by TLS-local constants. Pin the
        // canonical paths here so a drift is caught at the transport edge.
        assert_eq!(
            synvoid_http::request_parse::classify_internal_endpoint(
                "/__internal__/health",
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                true,
            ),
            synvoid_http::request_parse::InternalEndpointAction::Health
        );
        assert_eq!(
            synvoid_http::request_parse::classify_internal_endpoint(
                "/__internal__/ready",
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                true,
            ),
            synvoid_http::request_parse::InternalEndpointAction::Ready
        );
    }

    #[test]
    fn test_http_valid_methods_complete() {
        assert_eq!(HTTP_VALID_METHODS.len(), 9);
        assert!(HTTP_VALID_METHODS.contains(&"GET"));
        assert!(HTTP_VALID_METHODS.contains(&"POST"));
        assert!(HTTP_VALID_METHODS.contains(&"PUT"));
        assert!(HTTP_VALID_METHODS.contains(&"DELETE"));
        assert!(HTTP_VALID_METHODS.contains(&"HEAD"));
        assert!(HTTP_VALID_METHODS.contains(&"OPTIONS"));
        assert!(HTTP_VALID_METHODS.contains(&"PATCH"));
        assert!(HTTP_VALID_METHODS.contains(&"CONNECT"));
        assert!(HTTP_VALID_METHODS.contains(&"TRACE"));
    }

    // ------------------------------------------------------------------
    // Corrective phase 02 (finding C2, decision D-C2 = A)
    //
    // Every test below completes a real rustls handshake and then hands the
    // facts that handshake produced to the canonical preflight. None of them
    // builds a TlsInfo or ConnectionTlsFacts literal: the finding was that
    // the transport asserted "no SNI, unauthenticated" instead of reporting
    // the handshake, so a literal would reproduce the bug rather than test it.
    // ------------------------------------------------------------------

    use std::io::{Read, Write};
    use std::sync::mpsc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::{
        ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, ServerConfig,
        SignatureScheme, StreamOwned,
    };
    use synvoid_config::site::SiteConfig;
    use synvoid_config::tls::ClientAuthConfig;
    use synvoid_http::inbound::{InboundBody, InboundRequest};
    use synvoid_http::request_preparation::{
        site_client_auth_mismatch, ConnectionTlsFacts, SiteClientAuthMismatch,
    };
    use synvoid_http::{
        prepare_request_preflight, BufferedRequestWaf, ChallengePathWaf, EarlyWafHooks,
        RequestBodyWaf, RequestPreflightOutcome,
    };
    use synvoid_tls::tenant::HandshakeFacts;
    use synvoid_tls::{ClientAuthPolicy, HandshakePolicy, TenantConfigPlan, TenantServerConfigs};

    const MTLS_HOST: &str = "mtls.example.com";
    const OTHER_HOST: &str = "other.example.com";
    const PERMISSIVE_HOST: &str = "permissive.example.com";
    const PUBLIC_HOST: &str = "public.example.com";

    fn crypto_provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    /// Accepts whatever certificate the listener presents.
    ///
    /// These tests assert on the client's authentication, not the server's, so
    /// a pinned server chain would add fixture noise without covering anything
    /// the certification suites do not already cover.
    struct AcceptAnyServerCert {
        provider: Arc<CryptoProvider>,
    }

    impl std::fmt::Debug for AcceptAnyServerCert {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AcceptAnyServerCert")
                .finish_non_exhaustive()
        }
    }

    impl ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// A client identity: the DER the client presents and the PKCS#8 key.
    struct ClientIdentity {
        cert: CertificateDer<'static>,
        key: Vec<u8>,
    }

    /// One CA plus one leaf it signed.
    ///
    /// The CA is written to disk because ca_cert_path is a path; the leaf stays
    /// in DER because rustls takes it that way. Both halves come from the same
    /// generation, so the handshake and the tenant builder agree by
    /// construction.
    struct Phase02Pki {
        /// Keeps the fixture directory alive for the whole test.
        _dir: tempfile::TempDir,
        server_cert_path: std::path::PathBuf,
        server_key_path: std::path::PathBuf,
        site_ca_path: std::path::PathBuf,
        site_client: ClientIdentity,
        foreign_client: ClientIdentity,
    }

    fn ca_and_leaf(name: &str) -> (String, ClientIdentity) {
        let ca_key = rcgen::KeyPair::generate().expect("generate CA key");
        let ca = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("CA parameters")
            .self_signed(&ca_key)
            .expect("self-signed CA");
        let leaf_key = rcgen::KeyPair::generate().expect("generate leaf key");
        let leaf = rcgen::CertificateParams::new(vec![name.to_string()])
            .expect("leaf parameters")
            .signed_by(&leaf_key, &ca, &ca_key)
            .expect("CA-signed leaf");
        (
            ca.pem(),
            ClientIdentity {
                cert: leaf.der().clone(),
                key: leaf_key.serialize_der(),
            },
        )
    }

    fn phase02_pki(label: &str) -> Phase02Pki {
        let dir = tempfile::Builder::new()
            .prefix(&format!("synvoid-phase02-{label}-"))
            .tempdir()
            .expect("fixture directory");
        let server = rcgen::generate_simple_self_signed(vec![MTLS_HOST.to_string()])
            .expect("server certificate");
        let server_cert_path = dir.path().join("default.pem");
        let server_key_path = dir.path().join("default.key");
        std::fs::write(&server_cert_path, server.cert.pem()).expect("write server cert");
        std::fs::write(&server_key_path, server.key_pair.serialize_pem())
            .expect("write server key");

        let (site_ca_pem, site_client) = ca_and_leaf("phase02-site-client.invalid");
        let site_ca_path = dir.path().join("ca.pem");
        std::fs::write(&site_ca_path, site_ca_pem).expect("write site CA");
        // A second, unrelated CA signs the client that must be refused.
        let (foreign_ca_pem, foreign_client) = ca_and_leaf("phase02-foreign-client.invalid");
        std::fs::write(dir.path().join("foreign-ca.pem"), foreign_ca_pem)
            .expect("write foreign CA");

        Phase02Pki {
            _dir: dir,
            server_cert_path,
            server_key_path,
            site_ca_path,
            site_client,
            foreign_client,
        }
    }

    fn requiring_client_auth(ca: &std::path::Path) -> HandshakePolicy {
        HandshakePolicy {
            client_auth: ClientAuthPolicy {
                enabled: true,
                ca_cert_path: Some(ca.to_path_buf()),
                require: true,
            },
            floor: None,
        }
    }

    fn optional_client_auth(ca: &std::path::Path) -> HandshakePolicy {
        HandshakePolicy {
            client_auth: ClientAuthPolicy {
                enabled: true,
                ca_cert_path: Some(ca.to_path_buf()),
                require: false,
            },
            floor: None,
        }
    }

    /// The tenant map the listener really builds: one policy per site, then the
    /// process-wide default.
    fn tenant_configs(pki: &Phase02Pki, global: HandshakePolicy) -> TenantServerConfigs {
        let resolver = CertResolver::new(InternalTlsConfig {
            enabled: true,
            cert_path: Some(pki.server_cert_path.clone()),
            key_path: Some(pki.server_key_path.clone()),
            watch_dir: None,
            prefer_post_quantum: false,
            tls_1_3_only: true,
            enable_tls_12_fallback: false,
            ocsp_stapling_enabled: false,
            ..Default::default()
        });
        resolver
            .load_certificates()
            .expect("fixture certificate loads");
        let plan = TenantConfigPlan {
            global,
            // The listener tier is deliberately empty: [[http.listeners]] tls
            // is a bool, so no listener policy can be expressed (finding C3).
            listeners: Vec::new(),
            sites: vec![
                (
                    "mtls".to_string(),
                    vec![MTLS_HOST.to_string()],
                    requiring_client_auth(&pki.site_ca_path),
                ),
                (
                    "other".to_string(),
                    vec![OTHER_HOST.to_string()],
                    requiring_client_auth(&pki.site_ca_path),
                ),
                (
                    "permissive".to_string(),
                    vec![PERMISSIVE_HOST.to_string()],
                    optional_client_auth(&pki.site_ca_path),
                ),
            ],
        };
        TenantServerConfigs::build(&resolver, &[], &plan).expect("tenant configs build")
    }

    fn client_auth_config(path: &std::path::Path, require: bool) -> ClientAuthConfig {
        ClientAuthConfig {
            enabled: true,
            ca_cert_path: Some(path.to_string_lossy().into_owned()),
            require,
        }
    }

    fn routed_site(domain: &str, client_auth: Option<(&std::path::Path, bool)>) -> SiteConfig {
        let mut site = SiteConfig::default_fallback_site("http://127.0.0.1:9".to_string());
        site.site.domains = vec![domain.to_string()];
        if let Some((path, require)) = client_auth {
            site.tls.client_auth = client_auth_config(path, require);
        }
        site
    }

    fn mtls_site(pki: &Phase02Pki) -> SiteConfig {
        routed_site(MTLS_HOST, Some((&pki.site_ca_path, true)))
    }

    fn routed_sites(pki: &Phase02Pki) -> std::collections::HashMap<String, SiteConfig> {
        let mut sites = std::collections::HashMap::new();
        sites.insert("mtls".to_string(), mtls_site(pki));
        sites.insert(
            "other".to_string(),
            routed_site(OTHER_HOST, Some((&pki.site_ca_path, true))),
        );
        sites.insert(
            "permissive".to_string(),
            routed_site(PERMISSIVE_HOST, Some((&pki.site_ca_path, false))),
        );
        sites.insert("public".to_string(), routed_site(PUBLIC_HOST, None));
        sites
    }

    const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    fn bound(socket: &std::net::TcpStream) {
        socket
            .set_read_timeout(Some(IO_TIMEOUT))
            .expect("read timeout is settable");
        socket
            .set_write_timeout(Some(IO_TIMEOUT))
            .expect("write timeout is settable");
    }

    struct Negotiated {
        /// The facts the server derived from the completed handshake, or the
        /// reason no handshake completed.
        facts: Result<HandshakeFacts, String>,
        /// The client's own view, kept so a hang is reported as a failure.
        #[allow(dead_code)]
        client: Result<(), String>,
    }

    /// Accept one connection, complete the server handshake, snapshot the
    /// negotiated facts, then echo four bytes.
    ///
    /// The facts are snapshotted before the echo, mirroring
    /// HttpsConnection::new, which snapshots before handing the stream to a
    /// driver.
    fn drive_server(
        listener: &std::net::TcpListener,
        config: Arc<ServerConfig>,
    ) -> Result<HandshakeFacts, String> {
        let (socket, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        bound(&socket);
        let connection =
            rustls::ServerConnection::new(config).map_err(|e| format!("server connection: {e}"))?;
        let mut stream = StreamOwned::new(connection, socket);
        {
            let StreamOwned { conn, sock } = &mut stream;
            conn.complete_io(sock)
                .map_err(|e| format!("server io: {e}"))?;
        }
        let facts = HandshakeFacts::from_server_connection(&stream.conn);
        let mut buf = [0u8; 4];
        stream
            .read_exact(&mut buf)
            .map_err(|e| format!("server read: {e}"))?;
        stream
            .write_all(&buf)
            .map_err(|e| format!("server write: {e}"))?;
        Ok(facts)
    }

    /// Run one real handshake. The server side is driven on its own thread so
    /// both termination paths - a server-side rejection and a client-side
    /// success - are observable, which TLS 1.3 requires because the client's
    /// certificate arrives after the client considers the handshake finished.
    fn negotiate(
        server_config: Arc<ServerConfig>,
        sni: Option<&str>,
        identity: Option<&ClientIdentity>,
    ) -> Negotiated {
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(drive_server(&listener, server_config));
        });

        let builder = ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 is compiled in")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert {
                provider: crypto_provider(),
            }));
        let mut config = match identity {
            Some(identity) => builder
                .with_client_auth_cert(
                    vec![identity.cert.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key.clone())),
                )
                .expect("the client identity is usable"),
            None => builder.with_no_client_auth(),
        };
        // The load-bearing line for the omitted-SNI case: the name still
        // verifies the server, but no SNI extension is sent.
        config.enable_sni = sni.is_some();

        let name = ServerName::try_from(sni.unwrap_or(MTLS_HOST).to_string()).expect("server name");
        let socket = TcpStream::connect(addr).expect("connect loopback");
        bound(&socket);
        let mut stream = StreamOwned::new(
            ClientConnection::new(Arc::new(config), name).expect("client connection"),
            socket,
        );
        let client = {
            let StreamOwned { conn, sock } = &mut stream;
            match conn.complete_io(sock) {
                Ok(_) => {
                    // Best effort: a rejected client certificate turns this
                    // into an alert rather than a reply.
                    let _ = stream.write_all(b"ping");
                    let _ = stream.flush();
                    let mut buf = [0u8; 4];
                    let _ = stream.read_exact(&mut buf);
                    Ok(())
                }
                Err(error) => Err(format!("client io: {error}")),
            }
        };

        let facts = rx
            .recv_timeout(IO_TIMEOUT)
            .unwrap_or_else(|_| Err("server thread did not report in time".to_string()));
        Negotiated { facts, client }
    }

    /// The negotiated facts carried as the request extension the H2 lane
    /// inserts. This mirrors HttpsConnection::tls_facts; each request gets its
    /// own log gate, which is irrelevant to the decisions asserted here.
    fn facts_extension(facts: &HandshakeFacts) -> ConnectionTlsFacts {
        ConnectionTlsFacts::new(
            facts.server_name.clone(),
            facts.client_authenticated,
            facts.peer_certificates_present,
        )
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Verdict {
        Continued,
        Rejected(u16),
    }

    struct Phase02Waf;

    impl EarlyWafHooks for Phase02Waf {
        fn verify_trust_token(&self, _client_ip: std::net::IpAddr, _token: &str) -> bool {
            false
        }
    }

    impl RequestBodyWaf for Phase02Waf {
        fn streaming(&self) -> Option<Box<dyn synvoid_http::shared_handler::StreamingWafScanner>> {
            None
        }

        fn check_request_body(&self, _chunk: &[u8]) -> (bool, Option<synvoid_proxy::WafDecision>) {
            (true, None)
        }
    }

    impl ChallengePathWaf for Phase02Waf {
        fn generate_challenge_page(
            &self,
            _ip: &std::net::IpAddr,
            _app_path: Option<&str>,
        ) -> (String, Option<String>) {
            (String::new(), None)
        }

        fn css_enabled(&self) -> bool {
            false
        }

        fn css_session_cookie_name(&self) -> String {
            String::new()
        }

        fn record_css_asset_request(
            &self,
            _session_id: &str,
            _asset_name: &str,
        ) -> (
            synvoid_challenge::css::AssetRequestResult,
            synvoid_challenge::css::CssAssetAction,
        ) {
            (
                synvoid_challenge::css::AssetRequestResult::UnknownAsset,
                synvoid_challenge::css::CssAssetAction::DropConnection,
            )
        }

        fn css_verified_cookie_name(&self) -> String {
            String::new()
        }

        fn css_window_secs(&self) -> u64 {
            0
        }
    }

    #[async_trait::async_trait]
    impl BufferedRequestWaf for Phase02Waf {
        fn error_page_theme(&self) -> Arc<synvoid_config::theme::ThemeConfig> {
            Arc::new(synvoid_config::theme::ThemeConfig::default())
        }

        fn render_page_with_theme(
            &self,
            _status: u16,
            _message: Option<&str>,
            _override_theme: Option<&synvoid_config::theme::ThemeConfig>,
        ) -> String {
            String::new()
        }

        fn connection_limiter(&self) -> Option<Arc<synvoid_waf::ConnectionLimiter>> {
            None
        }

        fn is_over_bandwidth_limit(&self) -> bool {
            false
        }

        fn honeypot_ban_duration_secs(&self) -> u64 {
            0
        }

        fn stream_tarpit(
            &self,
            _path: &str,
            _user_agent: Option<&str>,
        ) -> synvoid_http::streaming_waf_decision::TarpitStream {
            Box::pin(futures::stream::empty())
        }

        fn generate_tarpit_response(&self, _path: &str) -> String {
            String::new()
        }

        async fn check_request_full(
            &self,
            _site_id: Option<&str>,
            _ip: std::net::IpAddr,
            _method: &str,
            _path: &str,
            _query: Option<&str>,
            _headers: &http::HeaderMap,
            _body: Option<&[u8]>,
            _ua: Option<&str>,
            _ja4_hash: Option<&str>,
            _site_bot_config: Option<&synvoid_config::site::SiteBotConfig>,
            _site_attack_config: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
        ) -> synvoid_proxy::WafDecision {
            synvoid_proxy::WafDecision::Pass
        }

        async fn check_request_full_owned(
            self: Arc<Self>,
            _site_id: Option<String>,
            _ip: std::net::IpAddr,
            _method: String,
            _path: String,
            _query: Option<String>,
            _headers: http::HeaderMap,
            _body: Option<bytes::Bytes>,
            _ua: Option<String>,
            _ja4_hash: Option<String>,
            _site_bot_config: Option<synvoid_config::site::SiteBotConfig>,
            _site_attack_config: Option<synvoid_config::site::SiteAttackDetectionConfig>,
        ) -> synvoid_proxy::WafDecision
        where
            Self: Sync,
        {
            synvoid_proxy::WafDecision::Pass
        }
    }

    /// Drive the canonical preflight exactly as both TLS lanes do: an inbound
    /// request whose parts carry the connection's TLS facts.
    async fn verdict_for(
        host: &str,
        facts: Option<ConnectionTlsFacts>,
        pki: &Phase02Pki,
    ) -> Verdict {
        let main_config = Arc::new(MainConfig::default());
        let router = Arc::new(Router::new(&main_config, routed_sites(pki)));
        let request = hyper::Request::builder()
            .method("GET")
            .uri("/")
            .header("host", host)
            .body(())
            .expect("request builds");
        let (parts, _) = request.into_parts();
        let mut inbound = InboundRequest {
            parts,
            body: InboundBody::empty(),
            upgrade: None,
        };
        if let Some(facts) = facts {
            inbound.parts.extensions.insert(facts);
        }
        let http_config = HttpConfig::default();
        let outcome = prepare_request_preflight(
            inbound,
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            None,
            None,
            router,
            Arc::new(Phase02Waf),
            None,
            main_config,
            &http_config,
            |_status, _site, _bypassed, _method, _path, _ua| {},
            || {},
        )
        .await
        .expect("preflight never fails for a well-framed request");
        match outcome {
            RequestPreflightOutcome::Continue(_) => Verdict::Continued,
            RequestPreflightOutcome::Respond(response) => {
                Verdict::Rejected(response.status().as_u16())
            }
        }
    }

    /// Design A: the transport reports the handshake instead of asserting it.
    #[tokio::test]
    async fn tls_info_reports_the_negotiated_sni_and_client_certificate() {
        let pki = phase02_pki("tls-info");
        let tenants = tenant_configs(&pki, HandshakePolicy::default());
        let negotiated = negotiate(
            tenants.select(None, Some(MTLS_HOST)),
            Some(MTLS_HOST),
            Some(&pki.site_client),
        );
        negotiated
            .client
            .as_ref()
            .unwrap_or_else(|error| panic!("client handshake must succeed: {error}"));
        let facts = negotiated
            .facts
            .expect("the TLS 1.3 handshake must complete");

        // H1 lane: the TlsInfo the EggServe service now reports.
        let info = tls_info_from_handshake(&facts);
        assert_eq!(info.server_name.as_deref(), Some(MTLS_HOST));
        assert!(info.client_authenticated);
        assert!(info.peer_certificates_present);
        assert_eq!(info.protocol_version.as_deref(), Some("TLSv1.3"));
        assert_eq!(
            info.peer_certificate_chain, None,
            "the chain stays opt-in; SynVoid exposes no tls_expose_peer_chain surface"
        );

        // H2 lane: the same facts travel as a request extension, which is what
        // the preflight reads. Continue proves the extension decided the
        // outcome, because the control below has no extension at all.
        assert_eq!(
            verdict_for(MTLS_HOST, Some(facts_extension(&facts)), &pki).await,
            Verdict::Continued,
            "the request extension must carry the authenticated handshake to the site check"
        );
        assert_eq!(
            verdict_for(MTLS_HOST, None, &pki).await,
            Verdict::Rejected(421),
            "without the extension the same request must fail closed"
        );
    }

    /// C2: the trigger that made the requirement opt-in by the client.
    #[tokio::test]
    async fn mutual_tls_site_rejects_a_connection_that_omitted_sni() {
        let pki = phase02_pki("omitted-sni");
        let tenants = tenant_configs(&pki, HandshakePolicy::default());

        // The bypass shape from the finding: no SNI selects the process-wide
        // config, which requests no certificate, so the request arrives
        // anonymous while its Host names the protected site.
        let global = tenants.select(None, None);
        assert!(
            !tenants.requires_client_auth(&global),
            "precondition: an SNI-less handshake falls back to a config with no client verifier"
        );
        let negotiated = negotiate(global, None, None);
        let facts = negotiated
            .facts
            .expect("the global handshake must still complete");
        assert_eq!(facts.server_name, None);
        assert!(!facts.client_authenticated);
        assert_eq!(
            site_client_auth_mismatch(&mtls_site(&pki), MTLS_HOST, Some(&facts_extension(&facts))),
            Some(SiteClientAuthMismatch::NoClientCertificate)
        );
        assert_eq!(
            verdict_for(MTLS_HOST, Some(facts_extension(&facts)), &pki).await,
            Verdict::Rejected(421),
            "a matching Host must not be enough on its own"
        );

        // The same shape with a certificate: even an authenticated client that
        // sent no SNI must not be bound to a site by Host alone.
        let strict = tenant_configs(&pki, requiring_client_auth(&pki.site_ca_path));
        let negotiated = negotiate(strict.select(None, None), None, Some(&pki.site_client));
        let facts = negotiated
            .facts
            .expect("a global policy that requires client auth still completes");
        assert_eq!(facts.server_name, None);
        assert!(
            facts.client_authenticated,
            "the global policy did request and verify a certificate"
        );
        assert_eq!(
            site_client_auth_mismatch(&mtls_site(&pki), MTLS_HOST, Some(&facts_extension(&facts))),
            Some(SiteClientAuthMismatch::MissingSni)
        );
        assert_eq!(
            verdict_for(MTLS_HOST, Some(facts_extension(&facts)), &pki).await,
            Verdict::Rejected(421)
        );
    }

    /// C2: domain fronting - authenticate elsewhere, then address this site.
    #[tokio::test]
    async fn mutual_tls_site_rejects_a_foreign_sni_with_a_matching_host() {
        let pki = phase02_pki("foreign-sni");
        let tenants = tenant_configs(&pki, HandshakePolicy::default());
        assert_eq!(tenants.site_for_sni(OTHER_HOST), Some("other"));

        let negotiated = negotiate(
            tenants.select(None, Some(OTHER_HOST)),
            Some(OTHER_HOST),
            Some(&pki.site_client),
        );
        let facts = negotiated
            .facts
            .expect("the neighbouring site policy must complete");
        assert_eq!(facts.server_name.as_deref(), Some(OTHER_HOST));
        assert!(
            facts.client_authenticated,
            "the certificate verified against the same CA, which is exactly why Host alone was unsafe"
        );

        assert_eq!(
            site_client_auth_mismatch(&mtls_site(&pki), MTLS_HOST, Some(&facts_extension(&facts))),
            Some(SiteClientAuthMismatch::SniMismatch)
        );
        assert_eq!(
            verdict_for(MTLS_HOST, Some(facts_extension(&facts)), &pki).await,
            Verdict::Rejected(421),
            "an authenticated name must not be reused for another site"
        );
        // Control: the same connection facts serve the site they name.
        assert_eq!(
            verdict_for(OTHER_HOST, Some(facts_extension(&facts)), &pki).await,
            Verdict::Continued
        );
    }

    /// Design B positive path.
    #[tokio::test]
    async fn mutual_tls_site_accepts_a_confirmed_client_certificate() {
        let pki = phase02_pki("confirmed");
        let tenants = tenant_configs(&pki, HandshakePolicy::default());
        let negotiated = negotiate(
            tenants.select(None, Some(MTLS_HOST)),
            Some(MTLS_HOST),
            Some(&pki.site_client),
        );
        let facts = negotiated.facts.expect("the mTLS handshake must complete");
        assert!(facts.client_authenticated);
        assert!(facts.peer_certificates_present);
        assert_eq!(
            verdict_for(MTLS_HOST, Some(facts_extension(&facts)), &pki).await,
            Verdict::Continued
        );
        // Both sides canonicalize: a Host carrying a port and a different case
        // names the same site, because the SNI never carries either.
        assert_eq!(
            verdict_for("MTLS.Example.COM:8443", Some(facts_extension(&facts)), &pki).await,
            Verdict::Continued,
            "the SNI/Host comparison must use the phase 02 canonicalizer"
        );
    }

    /// The site CA is enforced at the handshake, so no request exists to reject.
    #[tokio::test]
    async fn mutual_tls_site_rejects_a_certificate_from_another_ca() {
        let pki = phase02_pki("foreign-ca");
        let tenants = tenant_configs(&pki, HandshakePolicy::default());

        let refused = negotiate(
            tenants.select(None, Some(MTLS_HOST)),
            Some(MTLS_HOST),
            Some(&pki.foreign_client),
        );
        assert!(
            refused.facts.is_err(),
            "a certificate signed by another CA must fail the handshake"
        );

        // No request exists on a failed handshake, so the 421 counter cannot
        // fire. What a rejection would be labelled with is the site that owns
        // the SNI, which is the label the counter carries.
        assert_eq!(tenants.site_for_sni(MTLS_HOST), Some("mtls"));

        // Control: the CA the site declares admits the same client shape, so
        // the refusal above is the CA and not the fixture.
        let admitted = negotiate(
            tenants.select(None, Some(MTLS_HOST)),
            Some(MTLS_HOST),
            Some(&pki.site_client),
        );
        assert!(
            admitted.facts.is_ok(),
            "the site CA must admit its own leaf"
        );
    }

    /// Regression: only require = true is gated.
    #[tokio::test]
    async fn site_without_client_auth_is_unaffected() {
        let pki = phase02_pki("unaffected");
        let tenants = tenant_configs(&pki, HandshakePolicy::default());

        // A site that declares no client auth is served on every handshake
        // shape, including the anonymous SNI-less one from the finding.
        let negotiated = negotiate(tenants.select(None, None), None, None);
        let facts = negotiated
            .facts
            .expect("the global handshake must still complete");
        assert_eq!(
            verdict_for(PUBLIC_HOST, Some(facts_extension(&facts)), &pki).await,
            Verdict::Continued
        );
        assert_eq!(
            verdict_for(PUBLIC_HOST, None, &pki).await,
            Verdict::Continued
        );

        // require = false still requests a certificate and still admits an
        // anonymous client.
        let permissive = negotiate(
            tenants.select(None, Some(PERMISSIVE_HOST)),
            Some(PERMISSIVE_HOST),
            None,
        );
        let facts = permissive
            .facts
            .expect("require = false must admit an anonymous client");
        assert_eq!(facts.server_name.as_deref(), Some(PERMISSIVE_HOST));
        assert!(!facts.client_authenticated);
        assert_eq!(
            site_client_auth_mismatch(
                &routed_site(PERMISSIVE_HOST, Some((&pki.site_ca_path, false))),
                PERMISSIVE_HOST,
                Some(&facts_extension(&facts)),
            ),
            None
        );
        assert_eq!(
            verdict_for(PERMISSIVE_HOST, Some(facts_extension(&facts)), &pki).await,
            Verdict::Continued
        );
    }
}
