use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use http::{HeaderMap, Method};
use metrics::counter;

use synvoid_config::MainConfig;
use synvoid_metrics::bandwidth::BandwidthTracker;
use synvoid_metrics::WorkerMetrics;
use synvoid_proxy::client_registry::UpstreamClientRegistry;
use synvoid_proxy::RouteTarget;
use synvoid_waf::{ConnectionLimitError, ConnectionLimiter};

use crate::http3_body::Http3RequestStream;
use crate::http3_buffered_upstream_dispatch::handle_http3_buffered_upstream_pass;
use crate::http3_streaming_upstream_dispatch::handle_http3_streaming_upstream_pass;
use synvoid_http::traffic_control::ConnectionTokenGuard;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

async fn maybe_enforce_http3_site_connection_limits(
    connection_guard: Option<&ConnectionTokenGuard>,
    connection_limiter: Option<&Arc<ConnectionLimiter>>,
    route_target: &RouteTarget,
    client_ip: IpAddr,
) -> Result<(), ConnectionLimitError> {
    let site_traffic_config = &route_target.site_config.traffic_shaping.connection;
    if let Some(guard) = connection_guard {
        guard
            .maybe_enforce_site_connection_limits(
                connection_limiter,
                &route_target.site_id,
                client_ip,
                site_traffic_config.max_connections,
                site_traffic_config.max_connections_per_ip,
            )
            .await
    } else {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_http3_found_route<W>(
    start: Instant,
    route_target: &RouteTarget,
    stream_scanned_upstream_mode: bool,
    path: &str,
    method: &Method,
    headers: &HeaderMap,
    host: &str,
    client_ip: IpAddr,
    request_stream: &mut W,
    max_request_size: usize,
    body_bytes: Vec<u8>,
    streaming_waf: Option<Box<dyn synvoid_http::shared_handler::StreamingWafScanner>>,
    connection_guard: Option<&ConnectionTokenGuard>,
    connection_limiter: Option<&Arc<ConnectionLimiter>>,
    main_config: &Arc<MainConfig>,
    upstream_client_registry: &Arc<UpstreamClientRegistry>,
    bandwidth: Option<&Arc<BandwidthTracker>>,
    metrics: Option<&Arc<WorkerMetrics>>,
) -> Result<(), BoxError>
where
    W: Http3RequestStream,
{
    if let Err(e) = maybe_enforce_http3_site_connection_limits(
        connection_guard,
        connection_limiter,
        route_target,
        client_ip,
    )
    .await
    {
        tracing::warn!(
            "HTTP/3 per-site connection limit exceeded for site {}: {}",
            route_target.site_id,
            e
        );
        counter!("synvoid.http3.connection_limited").increment(1);
        crate::http3_terminal::finalize_http3_request(request_stream, start).await?;
        return Ok(());
    }

    if stream_scanned_upstream_mode {
        counter!("synvoid.http3.request.streaming_path").increment(1);
        handle_http3_streaming_upstream_pass(
            start,
            route_target,
            path,
            method,
            headers,
            host,
            client_ip,
            request_stream,
            max_request_size,
            streaming_waf,
            main_config,
            upstream_client_registry,
            bandwidth,
            metrics,
        )
        .await?;
    } else {
        handle_http3_buffered_upstream_pass(
            start,
            route_target,
            path,
            method,
            headers,
            host,
            client_ip,
            request_stream,
            body_bytes,
            main_config,
            upstream_client_registry,
            bandwidth,
            metrics,
        )
        .await?;
    }

    Ok(())
}

#[cfg(test)]
mod site_lease_tests {
    use super::*;
    use crate::{Http3RequestWaf, Http3Server};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use synvoid_waf::WafDecision;

    struct Waf(Arc<ConnectionLimiter>);
    #[async_trait::async_trait]
    impl Http3RequestWaf for Waf {
        async fn check_request_full(
            &self,
            _site_id: Option<&str>,
            _ip: IpAddr,
            _method: &str,
            _path: &str,
            _query: Option<&str>,
            _headers: &HeaderMap,
            _body: Option<&[u8]>,
            _ua: Option<&str>,
            _ja4: Option<&str>,
            _bot: Option<&synvoid_config::site::SiteBotConfig>,
            _attack: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
        ) -> WafDecision {
            WafDecision::Pass
        }
        fn generate_tarpit_response(&self, _: &str) -> String {
            String::new()
        }
    }
    impl synvoid_waf::access::WafAccess for Waf {
        fn connection_limiter(&self) -> Option<Arc<ConnectionLimiter>> {
            Some(self.0.clone())
        }
        fn is_over_bandwidth_limit(&self) -> bool {
            false
        }
        fn streaming(&self) -> Option<Box<dyn synvoid_core::streaming_waf::StreamingWafScanner>> {
            None
        }
    }

    #[tokio::test]
    #[ignore = "requires the disposable CA supplied by isolated wire CI"]
    async fn http3_site_promotion_works_at_global_cap_one_and_recovers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(std::time::Duration::from_secs(12), async {
            let fixture =
                std::path::PathBuf::from(std::env::var("SYNVOID_H3_TEST_CERT_DIR").unwrap());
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
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
            )));
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let addr = socket.local_addr().unwrap();
            let (shutdown, rx) = tokio::sync::broadcast::channel(1);
            let limiter = ConnectionLimiter::new(synvoid_config::ConnectionLimitsConfig {
                max_connections: 1,
                max_connections_per_ip: 1,
                ..Default::default()
            });
            let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_addr = upstream.local_addr().unwrap();
            let seen = Arc::new(AtomicUsize::new(0));
            let seen_upstream = seen.clone();
            let upstream_limiter = limiter.clone();
            let upstream_task = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut tcp, _) = upstream.accept().await.unwrap();
                    let mut request = Vec::new();
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let mut buf = [0u8; 1024];
                        let n = tcp.read(&mut buf).await.unwrap();
                        assert!(n > 0);
                        request.extend_from_slice(&buf[..n]);
                        assert!(request.len() < 8192);
                    }
                    assert_eq!(upstream_limiter.active_connections(), 1);
                    assert!(upstream_limiter
                        .check_site_limit("localhost", Some(1))
                        .await
                        .is_err());
                    seen_upstream.fetch_add(1, Ordering::SeqCst);
                    tcp.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .unwrap();
                }
            });
            let mut main = MainConfig::default_config();
            main.fallback.mode = "return_404".into();
            let mut site = synvoid_config::SiteConfig::default_fallback_site(format!(
                "http://{upstream_addr}"
            ));
            site.site.domains = vec!["localhost".into()];
            site.traffic_shaping.connection.max_connections = Some(1);
            site.traffic_shaping.connection.max_connections_per_ip = Some(1);
            let router = synvoid_proxy::Router::new(&main, HashMap::from([(site.site_id(), site)]));
            let server = Http3Server::new(
                addr,
                main.http3.clone(),
                router,
                Arc::new(Waf(limiter.clone())),
                main,
                rx,
            )
            .with_udp_socket(socket);
            let server_task = tokio::spawn(server.serve(Arc::new(server_tls)));
            let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
            let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .unwrap();
            let client_task =
                tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
            for expected in 1..=2 {
                let request = http::Request::builder()
                    .uri("https://localhost/ordinary")
                    .header("host", "localhost")
                    .body(())
                    .unwrap();
                let mut stream = sender.send_request(request).await.unwrap();
                stream.finish().await.unwrap();
                assert_eq!(
                    stream.recv_response().await.unwrap().status(),
                    http::StatusCode::OK
                );
                let mut body = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    use bytes::Buf;
                    let n = chunk.remaining();
                    body.extend_from_slice(&chunk.copy_to_bytes(n));
                }
                assert_eq!(body, b"ok");
                while limiter.active_connections() != 0 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(seen.load(Ordering::SeqCst), expected);
                assert!(limiter.check_site_limit("localhost", Some(1)).await.is_ok());
            }
            upstream_task.await.unwrap();
            conn.close(0u8.into(), b"");
            drop(sender);
            shutdown.send(()).unwrap();
            server_task.await.unwrap().unwrap();
            let _ = client_task.await;
        })
        .await
        .expect("bounded H3 site lease wire proof");
    }
}
