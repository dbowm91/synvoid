//! # HTTP/3 Request Pipeline Stages
//!
//! This module implements the HTTP/3 request dispatch pipeline.
//! Each stage maps to the shared vocabulary in `architecture/http_request_pipeline.md`:
//!
//! 1. **Metadata Normalization** — `Http3RequestPrelude` / `Http3RequestMetadata`
//! 2. **Route Resolution** — `RouteResult` (from prelude)
//! 3. **Body Policy** — `http3_body::collect_http3_request_body`
//! 4. **WAF Evaluation** — `waf.check_request_full()` → `http3_waf_dispatch::maybe_handle_http3_waf_decision()`
//! 5. **Terminal Response** — `http3_terminal::maybe_handle_http3_terminal_route_result()`
//! 6. **Upstream Dispatch** — `http3_route_dispatch::handle_http3_found_route()`
//! 7. **Accounting** — inline bandwidth/metrics recording

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use http::{HeaderMap, Method};
use metrics::counter;

use synvoid_config::{site::SiteAttackDetectionConfig, site::SiteBotConfig, MainConfig};
use synvoid_metrics::bandwidth::{BandwidthProtocol, BandwidthTracker};
use synvoid_metrics::WorkerMetrics;
use synvoid_proxy::client_registry::UpstreamClientRegistry;
use synvoid_proxy::{RouteResult, RouteTarget};
use synvoid_waf::{ConnectionLimiter, WafDecision};

use crate::http3_body::{
    collect_http3_request_body, Http3BodyCollectionOutcome, Http3RequestStream,
};
use crate::http3_request_prelude::Http3RequestPrelude;
use crate::http3_route_dispatch::handle_http3_found_route;
use crate::http3_terminal::maybe_handle_http3_terminal_route_result;
use crate::http3_waf_dispatch::{maybe_handle_http3_waf_decision, Http3WafDecisionOutcome};
use synvoid_http::traffic_control::ConnectionTokenGuard;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub struct Http3DispatchDeps {
    pub max_request_size: usize,
    pub streaming_waf_for_body: Option<Box<dyn synvoid_http::shared_handler::StreamingWafScanner>>,
    pub streaming_waf_for_upstream:
        Option<Box<dyn synvoid_http::shared_handler::StreamingWafScanner>>,
    pub connection_limiter: Option<Arc<ConnectionLimiter>>,
    pub main_config: Arc<MainConfig>,
    pub upstream_client_registry: Arc<UpstreamClientRegistry>,
    pub bandwidth: Option<Arc<BandwidthTracker>>,
    pub metrics: Option<Arc<WorkerMetrics>>,
}

pub struct Http3RequestMetadata {
    pub start: Instant,
    pub route_result: RouteResult,
    pub path: String,
    pub method: Method,
    pub headers: HeaderMap,
    pub host: String,
    pub query_string: Option<String>,
    pub user_agent: Option<String>,
    pub client_ip: IpAddr,
}

impl From<&Http3RequestPrelude> for Http3RequestMetadata {
    fn from(prelude: &Http3RequestPrelude) -> Self {
        Self {
            start: Instant::now(),
            route_result: prelude.route_result.clone(),
            path: prelude.path.clone(),
            method: prelude.parts.method.clone(),
            headers: prelude.parts.headers.clone(),
            host: prelude.host.clone(),
            query_string: prelude.query_string.clone(),
            user_agent: prelude.user_agent.clone(),
            client_ip: prelude.client_ip,
        }
    }
}

#[async_trait]
#[allow(clippy::too_many_arguments)]
pub trait Http3RequestWaf: Send + Sync {
    async fn check_request_full(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body: Option<&[u8]>,
        user_agent: Option<&str>,
        ja4_hash: Option<&str>,
        site_bot_config: Option<&SiteBotConfig>,
        site_attack_config: Option<&SiteAttackDetectionConfig>,
    ) -> WafDecision;

    fn generate_tarpit_response(&self, path: &str) -> String;
}

fn should_stream_http3_upstream(route_target: &RouteTarget, headers: &HeaderMap) -> bool {
    let needs_body_transform = route_target
        .site_config
        .r#static
        .enable_minification
        .unwrap_or(false)
        || route_target
            .site_config
            .image_rights
            .enabled
            .unwrap_or(false)
        || route_target
            .site_config
            .r#static
            .enable_compression
            .unwrap_or(false);

    let content_length_u64: Option<u64> = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok());

    matches!(
        route_target.backend_type,
        synvoid_proxy::router::BackendType::Upstream
    ) && route_target.site_config.proxy.should_stream(
        content_length_u64,
        route_target.site_config.proxy.streaming_threshold_bytes,
    ) && !needs_body_transform
        && !synvoid_http_client::is_quictunnel_url(&route_target.upstream)
}

pub async fn handle_http3_request_dispatch<Waf, W>(
    metadata: Http3RequestMetadata,
    deps: Http3DispatchDeps,
    request_stream: &mut W,
    connection_guard: Option<&ConnectionTokenGuard>,
    waf: &Waf,
) -> Result<(), BoxError>
where
    Waf: Http3RequestWaf + ?Sized,
    W: Http3RequestStream,
{
    let Http3RequestMetadata {
        start,
        route_result,
        path,
        method,
        headers,
        host,
        query_string,
        user_agent,
        client_ip,
    } = metadata;

    let Http3DispatchDeps {
        max_request_size,
        streaming_waf_for_body,
        streaming_waf_for_upstream,
        connection_limiter,
        main_config,
        upstream_client_registry,
        bandwidth,
        metrics,
    } = deps;

    let stream_scanned_upstream_mode = match &route_result {
        RouteResult::Found(route_target) => should_stream_http3_upstream(route_target, &headers),
        _ => false,
    };

    // Resolve the same body policy as HTTP/1/2: per-site override, then the
    // global HTTP body cap, bounded by the HTTP/3 transport ceiling.
    let max_request_size = match &route_result {
        RouteResult::Found(route_target) => route_target
            .site_config
            .proxy
            .max_request_body_size(main_config.http.max_streaming_body_size)
            .min(max_request_size),
        _ => main_config
            .http
            .max_streaming_body_size
            .min(max_request_size),
    };

    let body_collection = collect_http3_request_body(
        stream_scanned_upstream_mode,
        max_request_size,
        client_ip,
        streaming_waf_for_body,
        request_stream,
    )
    .await?;

    let (body_bytes, request_body_size) = match body_collection {
        Http3BodyCollectionOutcome::Continue(collected) => {
            (collected.body_bytes, collected.request_body_size)
        }
        Http3BodyCollectionOutcome::Responded => {
            return Ok(());
        }
    };

    let body_slice: Option<&[u8]> = if body_bytes.is_empty() {
        None
    } else {
        Some(&body_bytes)
    };
    let waf_body_slice: Option<&[u8]> = if stream_scanned_upstream_mode {
        None
    } else {
        body_slice
    };

    // Only a routed target supplies a site identity. Unknown authorities
    // remain in global accounting and the global/IP WAF fallback.
    let site_id = match &route_result {
        RouteResult::Found(target) => Some(target.site_id.as_ref()),
        _ => None,
    };
    if request_body_size > 0 {
        if let Some(ref bw) = bandwidth {
            bw.record_ingress(request_body_size, BandwidthProtocol::Http3);
            if let Some(site_id) = site_id {
                bw.record_site_ingress(site_id, request_body_size);
            }
        }
    }

    tracing::trace!(
        client = %client_ip,
        method = %method,
        path = %path,
        body_size = body_bytes.len(),
        "HTTP/3 request body read"
    );

    let (waf_bot_config, waf_attack_config) = match &route_result {
        RouteResult::Found(route_target) => (
            Some(&route_target.site_config.bot),
            Some(&route_target.site_config.attack_detection),
        ),
        _ => (None, None),
    };

    let waf_decision = waf
        .check_request_full(
            site_id,
            client_ip,
            method.as_str(),
            &path,
            query_string.as_deref(),
            &headers,
            waf_body_slice,
            user_agent.as_deref(),
            None,
            waf_bot_config,
            waf_attack_config,
        )
        .await;

    let http_config = &main_config.http;
    let waf_dispatch_outcome = maybe_handle_http3_waf_decision(
        waf_decision,
        site_id,
        request_stream,
        bandwidth.as_ref(),
        Duration::from_secs(http_config.waf_stall_timeout_secs),
        http_config.max_stalled_requests,
        |tar_path| waf.generate_tarpit_response(tar_path),
    )
    .await?;

    if let Http3WafDecisionOutcome::EarlyReturn = waf_dispatch_outcome {
        return Ok(());
    }

    if maybe_handle_http3_terminal_route_result(&route_result, &host, request_stream, start).await?
    {
        return Ok(());
    }

    if let RouteResult::Found(route_target) = &route_result {
        if stream_scanned_upstream_mode {
            counter!("synvoid.http3.request.streaming_path").increment(1);
        }

        handle_http3_found_route(
            start,
            route_target,
            stream_scanned_upstream_mode,
            &path,
            &method,
            &headers,
            &host,
            client_ip,
            request_stream,
            max_request_size,
            body_bytes,
            streaming_waf_for_upstream,
            connection_guard,
            connection_limiter.as_ref(),
            &main_config,
            &upstream_client_registry,
            bandwidth.as_ref(),
            metrics.as_ref(),
        )
        .await?;
    } else {
        tracing::error!(
            host = %host,
            path = %path,
            "unhandled HTTP/3 route result after terminal handling; returning 500"
        );
        counter!("synvoid.http3.request.unhandled_route_result").increment(1);
        let response =
            crate::http3_body::build_json_error_response(http::StatusCode::INTERNAL_SERVER_ERROR);
        crate::http3_body::send_response_with_body(
            request_stream,
            response,
            bytes::Bytes::from_static(b"{\"error\":\"Internal server error\"}"),
        )
        .await?;
        crate::http3_terminal::finalize_http3_request(request_stream, start).await?;
    }

    Ok(())
}

#[cfg(test)]
mod site_identity_tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::convert::Infallible;
    use std::sync::Mutex;
    use synvoid_config::SiteConfig;
    use synvoid_proxy::Router;

    #[derive(Default)]
    struct BodyStream {
        read: bool,
        status: Option<http::StatusCode>,
        egress: u64,
        finished: bool,
    }
    #[async_trait::async_trait]
    impl Http3RequestStream for BodyStream {
        type Error = Infallible;
        async fn recv_data(&mut self) -> Result<Option<Bytes>, Infallible> {
            if std::mem::replace(&mut self.read, true) {
                Ok(None)
            } else {
                Ok(Some(Bytes::from_static(b"test")))
            }
        }
        async fn send_response(&mut self, response: http::Response<()>) -> Result<(), Infallible> {
            self.status = Some(response.status());
            Ok(())
        }
        async fn send_data(&mut self, body: Bytes) -> Result<(), Infallible> {
            self.egress += body.len() as u64;
            Ok(())
        }
        async fn finish(&mut self) -> Result<(), Infallible> {
            self.finished = true;
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordedWaf(Mutex<Vec<Option<String>>>);
    #[async_trait::async_trait]
    impl Http3RequestWaf for RecordedWaf {
        async fn check_request_full(
            &self,
            site_id: Option<&str>,
            _ip: IpAddr,
            _method: &str,
            _path: &str,
            _query: Option<&str>,
            _headers: &HeaderMap,
            body: Option<&[u8]>,
            _ua: Option<&str>,
            _ja4: Option<&str>,
            _bot: Option<&SiteBotConfig>,
            _attack: Option<&SiteAttackDetectionConfig>,
        ) -> WafDecision {
            assert_eq!(body, Some(b"test".as_slice()));
            self.0.lock().unwrap().push(site_id.map(str::to_owned));
            WafDecision::Block(403, "fixture".into())
        }
        fn generate_tarpit_response(&self, _: &str) -> String {
            unreachable!()
        }
    }

    async fn dispatch_host(
        main: &Arc<MainConfig>,
        router: &Arc<Router>,
        host: &str,
        waf: &RecordedWaf,
        bandwidth: &Arc<BandwidthTracker>,
    ) -> u64 {
        let request = http::Request::builder()
            .method(Method::POST)
            .uri("/ordinary")
            .header("host", host)
            .body(())
            .unwrap();
        let crate::Http3RequestPreludeOutcome::Continue(prelude) =
            crate::prepare_http3_request_prelude(
                request,
                "127.0.0.1:1234".parse().unwrap(),
                &[],
                None,
                router,
                false,
            )
        else {
            panic!("prelude rejected")
        };
        let mut stream = BodyStream::default();
        handle_http3_request_dispatch(
            Http3RequestMetadata::from(prelude.as_ref()),
            Http3DispatchDeps {
                max_request_size: 4096,
                streaming_waf_for_body: None,
                streaming_waf_for_upstream: None,
                connection_limiter: None,
                main_config: main.clone(),
                upstream_client_registry: Arc::new(UpstreamClientRegistry::new()),
                bandwidth: Some(bandwidth.clone()),
                metrics: None,
            },
            &mut stream,
            None,
            waf,
        )
        .await
        .unwrap();
        assert_eq!(stream.status, Some(http::StatusCode::FORBIDDEN));
        assert!(stream.finished);
        stream.egress
    }

    #[tokio::test]
    async fn unresolved_authorities_share_global_waf_and_never_create_site_bandwidth_keys() {
        let mut main = MainConfig::default_config();
        main.fallback.mode = "return_404".into();
        let main = Arc::new(main);
        let mut a = SiteConfig::default_fallback_site("http://127.0.0.1:9".into());
        a.site.domains = vec![
            "a.example".into(),
            "alias.example".into(),
            "*.wild.example".into(),
        ];
        let mut b = SiteConfig::default_fallback_site("http://127.0.0.1:9".into());
        b.site.domains = vec!["b.example".into()];
        let router = Arc::new(Router::new(
            &main,
            HashMap::from([(a.site_id(), a), (b.site_id(), b)]),
        ));
        let waf = RecordedWaf::default();
        let bandwidth = Arc::new(BandwidthTracker::new(1, false));
        let cases = [
            ("unknown-one.example", None),
            ("unknown-two.example", None),
            ("unknown-three.example", None),
            ("a.example", Some("a.example")),
            ("ALIAS.EXAMPLE", Some("a.example")),
            ("one.wild.example", Some("a.example")),
            ("two.wild.example", Some("a.example")),
            ("b.example", Some("b.example")),
        ];
        let mut total_egress = 0;
        for (host, expected) in cases {
            total_egress += dispatch_host(&main, &router, host, &waf, &bandwidth).await;
            assert_eq!(waf.0.lock().unwrap().last().unwrap().as_deref(), expected);
            if expected.is_none() {
                assert!(bandwidth.get_per_site().is_empty());
            }
        }
        let per_site = bandwidth.get_per_site();
        assert_eq!(per_site.len(), 2);
        assert_eq!(per_site["a.example"].bytes_received, 16);
        assert_eq!(per_site["b.example"].bytes_received, 4);
        assert!(per_site["a.example"].bytes_sent > per_site["b.example"].bytes_sent);
        assert_eq!(
            bandwidth.get_total_bytes_received(),
            (cases.len() * 4) as u64
        );
        assert_eq!(bandwidth.get_total_bytes_sent(), total_egress);
    }

    #[tokio::test]
    async fn configured_proxy_fallback_keeps_fixed_site_identity() {
        let mut main = MainConfig::default_config();
        main.fallback.mode = "proxy_to".into();
        main.fallback.upstream = Some("http://127.0.0.1:9".into());
        let main = Arc::new(main);
        let router = Arc::new(Router::new(&main, HashMap::new()));
        let waf = RecordedWaf::default();
        let bandwidth = Arc::new(BandwidthTracker::new(1, false));
        let mut total_egress = 0;
        for host in ["fallback-one.example", "fallback-two.example"] {
            total_egress += dispatch_host(&main, &router, host, &waf, &bandwidth).await;
            assert_eq!(
                waf.0.lock().unwrap().last().unwrap().as_deref(),
                Some("_fallback_")
            );
        }
        let per_site = bandwidth.get_per_site();
        assert_eq!(per_site.len(), 1);
        assert_eq!(per_site["_fallback_"].bytes_received, 8);
        assert_eq!(per_site["_fallback_"].bytes_sent, total_egress);
        assert_eq!(bandwidth.get_total_bytes_received(), 8);
        assert_eq!(bandwidth.get_total_bytes_sent(), total_egress);
    }
    #[tokio::test]
    #[ignore = "requires disposable CA supplied by isolated wire CI"]
    async fn successful_buffered_and_streamed_upstreams_account_to_configured_site_not_alias() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use synvoid_config::site::proxy::{
            BodyBufferingPolicy, ProxyUpstreamConfig, UpstreamTlsConfig,
        };
        struct Pass;
        #[async_trait::async_trait]
        impl Http3RequestWaf for Pass {
            async fn check_request_full(
                &self,
                site_id: Option<&str>,
                _ip: IpAddr,
                _method: &str,
                _path: &str,
                _query: Option<&str>,
                headers: &HeaderMap,
                _body: Option<&[u8]>,
                _ua: Option<&str>,
                _ja4: Option<&str>,
                _bot: Option<&SiteBotConfig>,
                _attack: Option<&SiteAttackDetectionConfig>,
            ) -> WafDecision {
                assert_eq!(site_id, Some("a.example"));
                assert_eq!(headers["host"], "alias.example");
                WafDecision::Pass
            }
            fn generate_tarpit_response(&self, _: &str) -> String {
                unreachable!()
            }
        }
        let fixture = std::path::PathBuf::from(std::env::var("SYNVOID_H3_TEST_CERT_DIR").unwrap());
        let cert = rustls::pki_types::CertificateDer::from(
            std::fs::read(fixture.join("server.der")).unwrap(),
        );
        let key = rustls::pki_types::PrivateKeyDer::try_from(
            std::fs::read(fixture.join("server-key.der")).unwrap(),
        )
        .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = Arc::new(tls);
        tokio::time::timeout(Duration::from_secs(12), async {
            for streaming in [false, true] {
                let listener=TcpListener::bind("127.0.0.1:0").unwrap();let port=listener.local_addr().unwrap().port();listener.set_nonblocking(true).unwrap();
                let tls=tls.clone();
                let upstream=tokio::task::spawn_blocking(move || {
                    let deadline=Instant::now()+Duration::from_secs(5);
                    let socket=loop {
                        match listener.accept() {
                            Ok((socket,_))=>break socket,
                            Err(e) if e.kind()==std::io::ErrorKind::WouldBlock && Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(5)),
                            Err(e)=>panic!("loopback accept: {e}"),
                        }
                    };
                    socket.set_nonblocking(false).unwrap();socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();socket.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                    fn respond(stream:&mut (impl Read+Write)) {
                        let mut req=Vec::new();loop {
                            if let Some(end)=req.windows(4).position(|w|w==b"\r\n\r\n") { if req[end+4..].windows(4).any(|w|w==b"test") {break;} }
                            let mut buf=[0u8;1024];let n=stream.read(&mut buf).unwrap();assert!(n>0);req.extend_from_slice(&buf[..n]);assert!(req.len()<8192);
                        }
                        let text=String::from_utf8_lossy(&req).to_ascii_lowercase();
                        assert!(text.contains("host: alias.example\r\n"),"original forwarded Host was changed: {text}");
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();stream.flush().unwrap();
                    }
                    if streaming {
                        let conn=rustls::ServerConnection::new(tls).unwrap();
                        let mut stream=rustls::StreamOwned::new(conn,socket);respond(&mut stream);stream.conn.send_close_notify();let _=stream.flush();
                    } else {respond(&mut &socket);}
                });
                let mut main=MainConfig::default_config();main.fallback.mode="return_404".into();let main=Arc::new(main);
                let mut site=SiteConfig::default_fallback_site(if streaming {format!("https://localhost:{port}")}else{format!("http://127.0.0.1:{port}")});
                site.site.domains=vec!["a.example".into(),"alias.example".into()];
                if streaming {
                    site.proxy.body_buffering_policy=Some(BodyBufferingPolicy::Streaming);
                    site.proxy.upstream=Some(ProxyUpstreamConfig { tls:Some(UpstreamTlsConfig{ca_cert:Some(fixture.join("ca.pem").to_string_lossy().into_owned()),..Default::default()}),..Default::default() });
                }
                let router=Arc::new(Router::new(&main,HashMap::from([(site.site_id(),site)])));
                let req=http::Request::builder().method(Method::POST).uri("/ordinary").header("host","alias.example").header("content-length","4").body(()).unwrap();
                let crate::Http3RequestPreludeOutcome::Continue(prelude)=crate::prepare_http3_request_prelude(req,"127.0.0.1:1234".parse().unwrap(),&[],None,&router,false) else {panic!("prelude rejected")};
                let bandwidth=Arc::new(BandwidthTracker::new(1,false));let mut stream=BodyStream::default();
                handle_http3_request_dispatch(Http3RequestMetadata::from(prelude.as_ref()),Http3DispatchDeps{max_request_size:4096,streaming_waf_for_body:None,streaming_waf_for_upstream:None,connection_limiter:None,main_config:main,upstream_client_registry:Arc::new(UpstreamClientRegistry::new()),bandwidth:Some(bandwidth.clone()),metrics:None},&mut stream,None,&Pass).await.unwrap();
                upstream.await.unwrap();
                assert_eq!(stream.status,Some(http::StatusCode::OK));assert_eq!(stream.egress,2);assert!(stream.finished);
                let sites=bandwidth.get_per_site();assert_eq!(sites.len(),1);assert_eq!(sites["a.example"].bytes_received,4);assert_eq!(sites["a.example"].bytes_sent,2);
                assert_eq!(bandwidth.get_total_bytes_received(),4);assert_eq!(bandwidth.get_total_bytes_sent(),2);
            }
        }).await.expect("bounded local upstream accounting proof");
    }
}
