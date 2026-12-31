#![allow(
    clippy::type_complexity,
    clippy::collapsible_match,
    clippy::manual_div_ceil,
    clippy::unnecessary_to_owned,
    clippy::field_reassign_with_default,
    clippy::collapsible_if
)]

use metrics::counter;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::sync::Semaphore;

use crate::waf::WafHandle;
use crate::worker::drain_state::WorkerDrainState;
use synvoid_config::http::HttpConfig;
use synvoid_config::MainConfig;
use synvoid_metrics::WorkerMetrics;
use synvoid_proxy::{RouterHandle, UpstreamClientRegistry};
use synvoid_waf::{FloodDecision, FloodProtector};

#[cfg(feature = "mesh")]
use synvoid_mesh::config::MeshConfig;
#[cfg(feature = "mesh")]
use synvoid_mesh::transports::MeshTransportManager;
#[cfg(feature = "mesh")]
use synvoid_mesh::MeshProxy;
use tokio::sync::RwLock;

mod accept_loop;
mod connection_types;
mod observability;

pub(crate) use connection_types::DrainGuard;
pub(crate) use observability::send_request_log_with_sink;

use connection_types::*;

/// Per-tenant backend handles that are each owned by a different subsystem
/// (serverless runtime, app-server supervisor map, plugin manager).
///
/// Grouped separately from `HttpServerRuntime` so the per-request call
/// site can read `runtime.backends.serverless` rather than threading
/// three independent `Option<Arc<...>>` fields. Each field is
/// independently `None`/replaceable.
#[derive(Clone, Default)]
#[allow(dead_code)]
pub(crate) struct HttpAppBackends {
    pub serverless_manager: Option<Arc<crate::serverless::manager::ServerlessManager>>,
    pub app_servers:
        Option<Arc<RwLock<HashMap<String, Arc<crate::app_server::GranianSupervisor>>>>>,
    /// Type-erased handle to the root `PluginManager`. Cast to
    /// `&dyn synvoid_http::WasmFilterBackend` and
    /// `&dyn synvoid_http::AxumDynamicRouterLookup` at the use site
    /// (the existing `downcast_ref` pattern at server.rs:309, 313).
    pub plugin_manager: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

/// Composition struct that groups the long-lived "what the HTTP server
/// has" dependencies into a single cloneable bag. Introduced in RHP-S03
/// so that `run_accept_loop` and `HttpServer::handle_request` can take
/// one `HttpServerRuntime` parameter instead of 20+ concrete parameters,
/// and so that the accept loop clones the bag once per connection
/// instead of cloning each dependency once per connection.
///
/// Root-only (per `plans/server_runtime_context_design.md` §3.1):
/// `WafCore`, `WorkerDrainState`, `FloodProtector`, and `PluginManager`
/// (via `dyn Any`) all live in root.
#[derive(Clone)]
#[allow(dead_code)]
pub(crate) struct HttpServerRuntime {
    pub router: RouterHandle,
    pub waf: WafHandle,
    pub flood_protector: Option<Arc<FloodProtector>>,
    pub http_config: HttpConfig,
    pub alt_svc: Option<String>,
    pub main_config: Arc<MainConfig>,
    pub drain_state: Option<Arc<WorkerDrainState>>,
    pub metrics: Option<Arc<WorkerMetrics>>,
    pub ipc: Option<Arc<tokio::sync::Mutex<crate::process::ipc_transport::IpcStream>>>,
    pub worker_id: Option<crate::process::ipc::WorkerId>,
    /// Set-once handle to the worker-local request-log sink, cloned from
    /// `ServerSharedState`. Resolved per request at emit time.
    pub request_log_sink: synvoid_http::RequestLogSinkHandle,
    pub connection_limit: Arc<Semaphore>,
    pub upstream_client_registry: Arc<UpstreamClientRegistry>,
    pub listener_id: Option<String>,
    pub backends: HttpAppBackends,
    #[cfg(feature = "mesh")]
    pub mesh_config: Option<Arc<MeshConfig>>,
    #[cfg(feature = "mesh")]
    pub mesh_transport: Option<Arc<MeshTransportManager>>,
    #[cfg(feature = "mesh")]
    pub mesh_proxy: Option<Arc<MeshProxy>>,
    #[cfg(feature = "dns")]
    pub acme_http01: Option<Arc<dyn synvoid_http::AcmeHttp01Challenge>>,
}

#[allow(dead_code)]
pub struct HttpServer {
    addr: SocketAddr,
    shutdown_rx: broadcast::Receiver<()>,
    runtime: HttpServerRuntime,
    prebound_listener: Option<std::net::TcpListener>,
}

impl HttpServer {
    pub fn new(
        addr: SocketAddr,
        router: RouterHandle,
        waf: WafHandle,
        http_config: HttpConfig,
        shutdown_rx: broadcast::Receiver<()>,
        main_config: MainConfig,
    ) -> Self {
        let max_connections = http_config.max_connections as usize;

        let runtime = HttpServerRuntime {
            router,
            waf,
            flood_protector: None,
            http_config,
            alt_svc: None,
            main_config: Arc::new(main_config),
            drain_state: None,
            metrics: None,
            ipc: None,
            worker_id: None,
            request_log_sink: synvoid_http::empty_sink_handle(),
            connection_limit: Arc::new(Semaphore::new(max_connections)),
            upstream_client_registry: Arc::new(UpstreamClientRegistry::new()),
            listener_id: None,
            backends: HttpAppBackends::default(),
            #[cfg(feature = "mesh")]
            mesh_config: None,
            #[cfg(feature = "mesh")]
            mesh_transport: None,
            #[cfg(feature = "mesh")]
            mesh_proxy: None,
            #[cfg(feature = "dns")]
            acme_http01: None,
        };

        Self {
            addr,
            shutdown_rx,
            runtime,
            prebound_listener: None,
        }
    }

    pub fn with_tcp_listener(mut self, listener: std::net::TcpListener) -> Self {
        self.prebound_listener = Some(listener);
        self
    }

    pub fn with_listener_plan(mut self, plan: synvoid_config::HttpListenerPlan) -> Self {
        self.runtime.listener_id = Some(plan.id.to_string());
        self
    }

    pub fn with_upstream_client_registry(mut self, registry: Arc<UpstreamClientRegistry>) -> Self {
        self.runtime.upstream_client_registry = registry;
        self
    }

    pub fn with_serverless_manager(
        mut self,
        manager: Arc<crate::serverless::manager::ServerlessManager>,
    ) -> Self {
        self.runtime.backends.serverless_manager = Some(manager);
        self
    }

    pub fn with_metrics(mut self, metrics: Arc<WorkerMetrics>) -> Self {
        self.runtime.metrics = Some(metrics);
        self
    }

    pub fn with_ipc(
        mut self,
        ipc: Arc<tokio::sync::Mutex<crate::process::ipc_transport::IpcStream>>,
        worker_id: crate::process::ipc::WorkerId,
    ) -> Self {
        self.runtime.ipc = Some(ipc);
        self.runtime.worker_id = Some(worker_id);
        self
    }

    pub fn with_request_log_sink(mut self, sink: synvoid_http::RequestLogSinkHandle) -> Self {
        self.runtime.request_log_sink = sink;
        self
    }

    pub fn with_flood_protector(mut self, flood_protector: Arc<FloodProtector>) -> Self {
        self.runtime.flood_protector = Some(flood_protector);
        self
    }

    pub fn with_alt_svc(mut self, alt_svc: String) -> Self {
        self.runtime.alt_svc = Some(alt_svc);
        self
    }

    pub fn with_drain_state(mut self, drain_state: Arc<WorkerDrainState>) -> Self {
        self.runtime.drain_state = Some(drain_state);
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_mesh_config(mut self, mesh_config: Option<Arc<MeshConfig>>) -> Self {
        self.runtime.mesh_config = mesh_config;
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_mesh_transport(mut self, transport: Option<Arc<MeshTransportManager>>) -> Self {
        self.runtime.mesh_transport = transport;
        self
    }

    pub fn with_app_servers(
        mut self,
        app_servers: Option<
            Arc<RwLock<HashMap<String, Arc<crate::app_server::GranianSupervisor>>>>,
        >,
    ) -> Self {
        self.runtime.backends.app_servers = app_servers;
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_mesh_proxy(mut self, pool: Option<Arc<MeshProxy>>) -> Self {
        self.runtime.mesh_proxy = pool;
        self
    }

    #[cfg(feature = "dns")]
    pub fn with_acme_http01(
        mut self,
        handler: Option<Arc<dyn synvoid_http::AcmeHttp01Challenge>>,
    ) -> Self {
        self.runtime.acme_http01 = handler;
        self
    }

    // NOTE (eggbench qualification): `serve` is intentionally NOT
    // mesh-gated. The `--no-default-features` minimal build is the
    // documented WAF/proxy data-plane profile and must bind its HTTP
    // listener; the accept loop itself carries no mesh dependency (mesh
    // fields inside are individually cfg-gated). Gating this on mesh
    // silently reduced minimal binaries to no-listen stubs.
    pub async fn serve(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        synvoid_proxy::local_proxy_cache_purge_hub()
            .register_registry(Arc::clone(&self.runtime.upstream_client_registry));
        #[cfg(feature = "mesh")]
        if let Some(notifier) =
            crate::worker::unified_server::mesh_observability::shared_mesh_purge_notifier()
        {
            self.runtime
                .upstream_client_registry
                .set_mesh_purge_notifier(Some(notifier));
        }
        accept_loop::run_accept_loop(
            self.addr,
            self.shutdown_rx,
            self.runtime,
            self.prebound_listener,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_http::response_transform::path_looks_like_image;
    #[cfg(feature = "mesh")]
    use synvoid_mesh::proxy::get_cached_regex;

    // Behavior tests for the protocol-sniff helpers live canonically in
    // `crates/synvoid-http/src/framing.rs`; this module only covers
    // root-local connection behavior below.

    #[test]
    fn test_protocol_validating_stream_initial_bytes() {
        let stream = ProtocolValidatingStream::<std::io::Cursor<Vec<u8>>>::new(
            std::io::Cursor::new(vec![]),
            b"Hello World".to_vec(),
        );
        assert_eq!(stream.initial_bytes.as_ref().map(|s| s.len()), Some(11));
    }

    /// Regression guard: an empty replay buffer must not be modelled as a
    /// pending replay. Returning `Ready(Ok(()))` with zero bytes filled is
    /// EOF to the reader, which closed every connection with no response on
    /// the default (`strict_protocol_validation = false`) path.
    #[test]
    fn test_protocol_validating_stream_empty_replay_is_not_eof() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, ReadBuf};

        fn first_poll<S: AsyncRead + Unpin>(stream: S) -> Poll<std::io::Result<usize>> {
            let mut stream = stream;
            let mut storage = vec![0u8; 64];
            let mut buf = ReadBuf::new(&mut storage);
            let waker = futures::task::noop_waker();
            let mut cx = Context::from_waker(&waker);
            match Pin::new(&mut stream).poll_read(&mut cx, &mut buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }

        // Empty replay: the underlying stream has the real payload, which must
        // be delivered rather than being reported as EOF.
        let payload = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let empty_replay =
            ProtocolValidatingStream::new(std::io::Cursor::new(payload.to_vec()), Vec::new());
        assert!(
            empty_replay.initial_bytes.is_none(),
            "empty replay must be normalized to None, not Some(empty)"
        );
        assert!(
            matches!(first_poll(empty_replay), Poll::Ready(Ok(n)) if n == payload.len()),
            "first poll_read must yield the payload, never a 0-byte Ready(Ok) EOF"
        );

        // Non-empty replay is still replayed in full, ahead of the stream.
        // `poll_read` now always delegates after replaying, so a single call
        // yields the 4 stashed bytes plus whatever the inner stream has (4
        // more) — the reader sees the whole 8-byte stream, never a gap.
        let replayed =
            ProtocolValidatingStream::new(std::io::Cursor::new(b"tail".to_vec()), b"head".to_vec());
        assert!(
            matches!(first_poll(replayed), Poll::Ready(Ok(8))),
            "replay + underlying stream must both be delivered"
        );
    }

    #[test]
    #[cfg(feature = "mesh")]
    fn test_get_cached_regex_valid_pattern() {
        let pattern = r"\.(?:jpe?g|png|gif)$";
        let regex = get_cached_regex(pattern);
        assert!(regex.is_some());

        let regex2 = get_cached_regex(pattern);
        assert!(regex2.is_some());
    }

    #[test]
    #[cfg(feature = "mesh")]
    fn test_get_cached_regex_invalid_pattern() {
        let pattern = r"[";
        let regex = get_cached_regex(pattern);
        assert!(regex.is_none());
    }

    #[test]
    #[cfg(feature = "mesh")]
    fn test_get_cached_regex_caches_result() {
        let pattern = r"test\d+";
        let regex1 = get_cached_regex(pattern);
        let regex2 = get_cached_regex(pattern);
        assert!(regex1.is_some());
        assert!(regex2.is_some());
        assert_eq!(
            regex1.map(|r| r.as_str().to_string()),
            regex2.map(|r| r.as_str().to_string())
        );
    }

    #[test]
    fn test_image_protection_regex_matches() {
        assert!(path_looks_like_image("/image.jpg"));
        assert!(path_looks_like_image("/image.jpeg"));
        assert!(path_looks_like_image("/image.png"));
        assert!(path_looks_like_image("/image.gif"));
        assert!(path_looks_like_image("/image.webp"));
        assert!(path_looks_like_image("/image.bmp"));
        assert!(path_looks_like_image("/image.svg"));
        assert!(path_looks_like_image("/image.ico"));
        assert!(path_looks_like_image("/image.jpg?querystring"));
    }

    #[test]
    fn test_image_protection_regex_no_match() {
        assert!(!path_looks_like_image("/image.txt"));
        assert!(!path_looks_like_image("/image.html"));
        assert!(!path_looks_like_image("/image"));
        assert!(!path_looks_like_image("/jpeg"));
        assert!(!path_looks_like_image("/image.png#anchor"));
    }
}
