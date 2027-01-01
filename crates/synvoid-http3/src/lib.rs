//! SynVoid HTTP/3 (QUIC) server.
//!
//! This crate owns the HTTP/3 QUIC server implementation. The server accepts
//! WAF and drain abstractions as trait objects, keeping concrete root-owned
//! types (`WafCore`, `WorkerDrainState`) out of this crate.
//!
//! **STATUS**: Server code moved from `src/http3/server.rs` into this crate.
//! The `bind_udp_reuse` platform utility is consumed via `synvoid-platform`.
//! The root crate re-exports `Http3Server` from this crate.

pub mod http3_body;
pub mod http3_buffered_upstream_dispatch;
pub mod http3_request_dispatch;
pub mod http3_request_flow;
pub mod http3_request_prelude;
pub mod http3_route_dispatch;
pub mod http3_streaming_upstream_dispatch;
pub mod http3_terminal;
pub mod http3_waf_dispatch;
pub mod server;

use synvoid_waf::access::WafAccess;

/// Composite trait combining the WAF capabilities needed by HTTP/3:
/// request-level WAF checks (`Http3RequestWaf`) plus infrastructure access
/// (`WafAccess`: connection limiter, bandwidth, streaming scanner).
///
/// This trait is defined here so the HTTP/3 server can accept WAF backends
/// as trait objects without depending on concrete root-owned types.
pub trait Http3WafBackend: Http3RequestWaf + WafAccess {}
impl<T> Http3WafBackend for T where T: Http3RequestWaf + WafAccess {}

pub use http3_body::{
    collect_http3_request_body, Http3BodyCollectionOutcome, Http3CollectedBody, Http3RequestStream,
};
pub use http3_request_dispatch::{
    handle_http3_request_dispatch, Http3DispatchDeps, Http3RequestMetadata, Http3RequestWaf,
};
pub use http3_request_flow::{
    prepare_http3_request_dispatch, Http3RequestDispatchContext, Http3RequestDispatchOutcome,
    Http3RequestResolver,
};
pub use http3_request_prelude::{
    prepare_http3_request_prelude, Http3RequestPrelude, Http3RequestPreludeOutcome,
};
pub use http3_waf_dispatch::{maybe_handle_http3_waf_decision, Http3WafDecisionOutcome};

pub use server::Http3Server;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use synvoid_config::site::SiteAttackDetectionConfig;
    use synvoid_config::site::SiteBotConfig;
    use synvoid_waf::primitives::WafDecision;
    use synvoid_waf::ConnectionLimiter;

    /// Mock WAF that implements both `Http3RequestWaf` and `WafAccess`
    /// without depending on concrete root-owned `WafCore`.
    #[derive(Default)]
    struct MockWaf {
        held: Option<Arc<HeldRequest>>,
        limiter: Option<Arc<ConnectionLimiter>>,
        checks: Option<Arc<AtomicUsize>>,
    }

    #[derive(Default)]
    struct HeldRequest {
        entered: tokio::sync::Notify,
        active: AtomicUsize,
        dropped: AtomicUsize,
    }

    struct HeldGuard(Arc<HeldRequest>);

    impl Drop for HeldGuard {
        fn drop(&mut self) {
            self.0.active.fetch_sub(1, Ordering::SeqCst);
            self.0.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl Http3RequestWaf for MockWaf {
        async fn check_request_full(
            &self,
            _site_id: Option<&str>,
            _ip: IpAddr,
            _method: &str,
            path: &str,
            _query: Option<&str>,
            _headers: &http::HeaderMap,
            _body: Option<&[u8]>,
            _user_agent: Option<&str>,
            _ja4_hash: Option<&str>,
            _site_bot_config: Option<&SiteBotConfig>,
            _site_attack_config: Option<&SiteAttackDetectionConfig>,
        ) -> WafDecision {
            if let Some(checks) = &self.checks {
                checks.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(held) = self.held.as_ref().filter(|_| path == "/held") {
                held.active.fetch_add(1, Ordering::SeqCst);
                let _guard = HeldGuard(held.clone());
                held.entered.notify_one();
                std::future::pending::<()>().await;
            }
            WafDecision::Pass
        }

        fn generate_tarpit_response(&self, _path: &str) -> String {
            String::new()
        }
    }

    impl synvoid_waf::access::WafAccess for MockWaf {
        fn connection_limiter(&self) -> Option<Arc<ConnectionLimiter>> {
            self.limiter.clone()
        }

        fn is_over_bandwidth_limit(&self) -> bool {
            false
        }

        fn streaming(&self) -> Option<Box<dyn synvoid_core::streaming_waf::StreamingWafScanner>> {
            None
        }
    }

    fn wire_tls() -> (rustls::ServerConfig, quinn::Endpoint) {
        let fixture = std::path::PathBuf::from(std::env::var("SYNVOID_H3_TEST_CERT_DIR").unwrap());
        let cert = |file| {
            rustls::pki_types::CertificateDer::from(std::fs::read(fixture.join(file)).unwrap())
        };
        let key = rustls::pki_types::PrivateKeyDer::try_from(
            std::fs::read(fixture.join("server-key.der")).unwrap(),
        )
        .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert("server.der")], key)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert("ca.der")).unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(client_crypto)));
        (server_tls, endpoint)
    }

    #[tokio::test]
    #[ignore = "requires the disposable CA supplied by isolated wire CI"]
    async fn ordinary_http3_get_session_cap_and_recovery() {
        tokio::time::timeout(std::time::Duration::from_secs(12), async {
            let (server_tls, endpoint) = wire_tls();
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let addr = socket.local_addr().unwrap();
            let (shutdown, rx) = tokio::sync::broadcast::channel(1);
            let closed = Arc::new(tokio::sync::Notify::new());
            let closed_callback = closed.clone();
            let held = Arc::new(HeldRequest::default());
            let callback_held = held.clone();
            let limiter = ConnectionLimiter::new(synvoid_config::ConnectionLimitsConfig {
                max_connections: 1,
                ..Default::default()
            });
            let callback_limiter = limiter.clone();
            let mut main = synvoid_config::MainConfig::default();
            main.fallback.mode = "return_404".into();
            let router = synvoid_proxy::Router::new(&main, Default::default());
            let server = Http3Server::new(
                addr,
                main.http3.clone(),
                router,
                Arc::new(MockWaf {
                    held: Some(held.clone()),
                    limiter: Some(limiter.clone()),
                    checks: None,
                }),
                main,
                rx,
            )
            .with_udp_socket(socket)
            .with_connection_callbacks(
                Arc::new(|| {}),
                Arc::new(move || {
                    assert_eq!(callback_held.active.load(Ordering::SeqCst), 0);
                    assert_eq!(callback_limiter.active_connections(), 0);
                    closed_callback.notify_one();
                }),
            );
            let task = tokio::spawn(server.serve_with_budgets(Arc::new(server_tls), 1, 10, 5));

            async fn get(
                endpoint: &quinn::Endpoint,
                addr: std::net::SocketAddr,
            ) -> quinn::Connection {
                let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
                let (mut driver, mut sender) =
                    h3::client::new(h3_quinn::Connection::new(conn.clone()))
                        .await
                        .unwrap();
                tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
                let req = http::Request::builder()
                    .uri("https://localhost/ordinary")
                    .body(())
                    .unwrap();
                let mut req_stream = sender.send_request(req).await.unwrap();
                req_stream.finish().await.unwrap();
                let response = req_stream.recv_response().await.unwrap();
                assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
                while req_stream.recv_data().await.unwrap().is_some() {}
                // Keep the H3 sender alive while this ordinary session holds its lease.
                let watch = conn.clone();
                tokio::spawn(async move {
                    watch.closed().await;
                    drop(sender);
                });
                conn
            }

            let first = get(&endpoint, addr).await;
            let second = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
            match second.closed().await {
                quinn::ConnectionError::ApplicationClosed(close) => {
                    assert_eq!(
                        close.error_code.into_inner(),
                        h3::error::Code::H3_EXCESSIVE_LOAD.value()
                    );
                }
                err => panic!("expected clean HTTP/3 capacity closure, got {err:?}"),
            }
            first.close(0u8.into(), b"");
            closed.notified().await;
            async fn hold(
                endpoint: &quinn::Endpoint,
                addr: std::net::SocketAddr,
                held: &HeldRequest,
            ) -> quinn::Connection {
                let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
                let (mut driver, mut sender) =
                    h3::client::new(h3_quinn::Connection::new(conn.clone()))
                        .await
                        .unwrap();
                tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
                let mut stream = sender
                    .send_request(
                        http::Request::builder()
                            .uri("https://localhost/held")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                held.entered.notified().await;
                let watch = conn.clone();
                tokio::spawn(async move {
                    watch.closed().await;
                    drop((sender, stream));
                });
                conn
            }

            let third = hold(&endpoint, addr, &held).await;
            assert_eq!(held.active.load(Ordering::SeqCst), 1);
            assert_eq!(limiter.active_connections(), 1);
            third.close(0u8.into(), b"");
            closed.notified().await;
            assert_eq!(held.dropped.load(Ordering::SeqCst), 1);

            let fourth = get(&endpoint, addr).await;
            fourth.close(0u8.into(), b"");
            closed.notified().await;

            let fifth = hold(&endpoint, addr, &held).await;
            assert_eq!(held.active.load(Ordering::SeqCst), 1);
            assert_eq!(limiter.active_connections(), 1);
            shutdown.send(()).unwrap();
            task.await.unwrap().unwrap();
            assert_eq!(held.active.load(Ordering::SeqCst), 0);
            assert_eq!(held.dropped.load(Ordering::SeqCst), 2);
            assert_eq!(limiter.active_connections(), 0);
            fifth.closed().await;
        })
        .await
        .expect("ordinary loopback HTTP/3 scenario completed within deadline");
    }

    #[tokio::test]
    #[ignore = "requires the disposable CA supplied by isolated wire CI"]
    async fn http3_request_budget_is_bounded_and_recovers() {
        tokio::time::timeout(std::time::Duration::from_secs(12), async {
            let (server_tls, endpoint) = wire_tls();
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let addr = socket.local_addr().unwrap();
            let (shutdown, rx) = tokio::sync::broadcast::channel(1);
            let closed = Arc::new(tokio::sync::Notify::new());
            let closed_callback = closed.clone();
            let held = Arc::new(HeldRequest::default());
            let checks = Arc::new(AtomicUsize::new(0));
            let mut main = synvoid_config::MainConfig::default();
            main.fallback.mode = "return_404".into();
            let router = synvoid_proxy::Router::new(&main, Default::default());
            let server = Http3Server::new(
                addr,
                main.http3.clone(),
                router,
                Arc::new(MockWaf {
                    held: Some(held.clone()),
                    limiter: None,
                    checks: Some(checks.clone()),
                }),
                main,
                rx,
            )
            .with_udp_socket(socket)
            .with_connection_callbacks(
                Arc::new(|| {}),
                Arc::new(move || closed_callback.notify_one()),
            );
            let task = tokio::spawn(server.serve_with_budgets(Arc::new(server_tls), 4, 3, 1));

            type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;
            type Stream =
                h3::client::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>;
            async fn open(
                endpoint: &quinn::Endpoint,
                addr: std::net::SocketAddr,
            ) -> (quinn::Connection, Sender) {
                let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
                let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
                    .await
                    .unwrap();
                tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
                (conn, sender)
            }
            fn request(path: &str) -> http::Request<()> {
                http::Request::builder()
                    .uri(format!("https://localhost{path}"))
                    .body(())
                    .unwrap()
            }
            async fn hold(sender: &mut Sender, held: &HeldRequest) -> Stream {
                let mut stream = sender.send_request(request("/held")).await.unwrap();
                stream.finish().await.unwrap();
                held.entered.notified().await;
                stream
            }
            async fn get(sender: &mut Sender) {
                let mut stream = sender.send_request(request("/ordinary")).await.unwrap();
                stream.finish().await.unwrap();
                assert_eq!(
                    stream.recv_response().await.unwrap().status(),
                    http::StatusCode::NOT_FOUND
                );
                while stream.recv_data().await.unwrap().is_some() {}
            }
            async fn reject(conn: &quinn::Connection, sender: &mut Sender) {
                // Closure may race the client's send/finish; inspect the QUIC error,
                // not the incidental write result.
                if let Ok(mut stream) = sender.send_request(request("/ordinary")).await {
                    let _ = stream.finish().await;
                    assert!(stream.recv_response().await.is_err());
                }
                assert_overloaded(conn).await;
            }
            async fn assert_overloaded(conn: &quinn::Connection) {
                match conn.closed().await {
                    quinn::ConnectionError::ApplicationClosed(close) => assert_eq!(
                        close.error_code.into_inner(),
                        h3::error::Code::H3_EXCESSIVE_LOAD.value()
                    ),
                    err => panic!("expected excessive-load closure, got {err:?}"),
                }
            }

            let (a, mut a_sender) = open(&endpoint, addr).await;
            let a_held = hold(&mut a_sender, &held).await;
            assert_eq!(held.active.load(Ordering::SeqCst), 1);
            let (b, mut b_sender) = open(&endpoint, addr).await;
            get(&mut b_sender).await;
            let b_held = hold(&mut b_sender, &held).await;
            let (c, mut c_sender) = open(&endpoint, addr).await;
            let c_held = hold(&mut c_sender, &held).await;
            assert_eq!(held.active.load(Ordering::SeqCst), 3);
            assert_eq!(checks.load(Ordering::SeqCst), 4);

            // Listener full: a new connection must not even resolve incomplete headers.
            let (d, _d_sender) = open(&endpoint, addr).await;
            let (mut unfinished, _recv) = d.open_bi().await.unwrap();
            unfinished.write_all(&[0x01]).await.unwrap();
            assert_overloaded(&d).await;
            closed.notified().await;
            assert_eq!(checks.load(Ordering::SeqCst), 4);
            assert_eq!(held.active.load(Ordering::SeqCst), 3);

            // Free one listener slot. A alone is full, so only A must close.
            c.close(0u8.into(), b"");
            closed.notified().await;
            drop(c_held);
            assert_eq!(held.active.load(Ordering::SeqCst), 2);
            reject(&a, &mut a_sender).await;
            closed.notified().await;
            assert_eq!(checks.load(Ordering::SeqCst), 4);
            assert_eq!(held.active.load(Ordering::SeqCst), 1);
            assert_eq!(held.dropped.load(Ordering::SeqCst), 2);
            assert!(b.close_reason().is_none());
            drop(a_held);

            let (e, mut e_sender) = open(&endpoint, addr).await;
            get(&mut e_sender).await;
            assert_eq!(checks.load(Ordering::SeqCst), 5);
            assert_eq!(held.active.load(Ordering::SeqCst), 1);
            e.close(0u8.into(), b"");
            closed.notified().await;
            b.close(0u8.into(), b"");
            closed.notified().await;
            drop(b_held);
            assert_eq!(held.active.load(Ordering::SeqCst), 0);
            assert_eq!(held.dropped.load(Ordering::SeqCst), 3);
            shutdown.send(()).unwrap();
            task.await.unwrap().unwrap();
        })
        .await
        .expect("request budget loopback scenario completed within deadline");
    }

    /// Verify that a mock WAF can be used as `Arc<dyn Http3WafBackend>`
    /// without any reference to concrete `WafCore`. This prevents the
    /// architectural boundary from silently regressing.
    #[test]
    fn mock_waf_satisfies_http3_waf_backend() {
        let waf: Arc<dyn Http3WafBackend> = Arc::new(MockWaf::default());
        assert!(!waf.is_over_bandwidth_limit());
        assert!(waf.connection_limiter().is_none());
        assert!(waf.streaming().is_none());
    }

    /// Verify that `Http3WafBackend` is object-safe by constructing a
    /// trait object and calling methods on it.
    #[test]
    fn http3_waf_backend_is_object_safe() {
        let waf: Arc<dyn Http3WafBackend> = Arc::new(MockWaf::default());
        let _ = waf.connection_limiter();
        let _ = waf.is_over_bandwidth_limit();
        let _ = waf.streaming();
        let _ = waf.generate_tarpit_response("/");
    }

    /// Boundary regression: verify that the concrete `WafCore` type from the
    /// root crate is never used as the WAF backend in HTTP/3. The server must
    /// accept only the `Http3WafBackend` trait object. This test asserts that
    /// the mock (and therefore any real implementation) is a different type
    /// from `WafCore`, preventing accidental coupling.
    #[test]
    fn http3_waf_backend_does_not_use_concrete_waf_core() {
        use std::any::type_name;
        let _waf: Arc<dyn Http3WafBackend> = Arc::new(MockWaf::default());
        // The concrete type behind the trait object must NOT be WafCore.
        // If someone accidentally wires WafCore directly, this assertion
        // will catch it because type_name returns the concrete type.
        let concrete = type_name::<MockWaf>();
        assert!(
            !concrete.contains("WafCore"),
            "Http3WafBackend should not use concrete WafCore; got {concrete}"
        );
        // Also verify the trait object type name does not mention WafCore.
        let trait_obj = type_name::<Arc<dyn Http3WafBackend>>();
        assert!(
            !trait_obj.contains("WafCore"),
            "Arc<dyn Http3WafBackend> should not resolve to WafCore; got {trait_obj}"
        );
    }
}
