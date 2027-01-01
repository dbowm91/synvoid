//! Behavioral regression: a buffered POST body must reach full WAF
//! inspection in the request postlude before upstream dispatch.
//!
//! The postlude previously passed `None` as the body to
//! `check_request_full_owned`, so a body of 256 KiB or less carrying
//! `Content-Length` skipped body inspection entirely and reached the
//! backend. These tests drive a real local (non-mesh) HTTP upstream behind
//! a default fallback site: a malicious POST body must be answered 403 and
//! must produce zero upstream hits, while a clean POST still passes through.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use synvoid::http::h1_policy;
use synvoid::http::service_core::{handle_neutral_request, NeutralServiceContext};
use synvoid::waf::waf_policy_parts_from;
use synvoid::WafCore;
use synvoid_config::{
    GlobalRateLimitConfig, HttpConfig, IpRateLimitConfig, MainConfig, SiteConfig,
};
use synvoid_http::hyper_adapter::adapt_hyper_request;
use synvoid_proxy::client_registry::UpstreamClientRegistry;
use synvoid_proxy::{ForwardedProtocol, Router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const SITE_HOST: &str = "waf-buffered-post.test";
const MALICIOUS_BODY: &[u8] = b"id=1' OR 1=1--";
const CLEAN_BODY: &[u8] = b"name=alice&message=hello";

#[derive(Clone)]
struct StubDrain;

#[async_trait::async_trait]
impl synvoid_http::internal_handlers::HttpDrainControl for StubDrain {
    async fn start_drain(&self, _drain_id: u64) -> bool {
        false
    }

    fn stop_accepting(&self) {}

    async fn get_status(&self) -> synvoid_http::internal_handlers::DrainStatusSnapshot {
        synvoid_http::internal_handlers::DrainStatusSnapshot {
            drain_id: 0,
            is_draining: false,
            active_connections: 0,
            idle_connections: 0,
            connections_drained: 0,
            drain_elapsed_secs: 0,
            drain_complete: true,
            stopped_accepting: false,
            short_requests: 0,
            long_requests: 0,
            streaming_requests: 0,
        }
    }

    fn is_draining(&self) -> bool {
        false
    }

    fn is_stopped_accepting(&self) -> bool {
        false
    }
}

fn permissive_ip_rate() -> IpRateLimitConfig {
    IpRateLimitConfig {
        per_second: 10_000,
        per_minute: 100_000,
        per_5min: 500_000,
        per_10min: 1_000_000,
        per_hour: 5_000_000,
        per_day: 10_000_000,
        burst: 1_000,
    }
}

fn waf_core() -> Arc<WafCore> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let mut main = MainConfig::default_config();
    main.defaults.ratelimit.ip = permissive_ip_rate();
    main.defaults.ratelimit.global = GlobalRateLimitConfig {
        per_second: 10_000,
        per_minute: 100_000,
        per_5min: 500_000,
        max_connections: 10_000,
    };
    main.rate_limit_memory.cleanup_interval_secs = 0;
    let mut parts = waf_policy_parts_from(&main, None, None);
    parts.data_dir = Some(std::env::temp_dir().join(format!(
        "synvoid-buffered-post-waf-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    )));
    Arc::new(WafCore::new(parts.into_core_config()))
}

/// Counting local upstream: drains each request body, records one hit, and
/// answers `200 upstream-ok` over HTTP/1.1.
async fn spawn_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upstream bind");
    let addr = listener.local_addr().expect("upstream addr");
    let spawn_hits = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            let hits = Arc::clone(&spawn_hits);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let hits = Arc::clone(&hits);
                        async move {
                            let _ = req.into_body().collect().await;
                            hits.fetch_add(1, Ordering::SeqCst);
                            let resp = hyper::Response::builder()
                                .status(hyper::StatusCode::OK)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from_static(b"upstream-ok")))
                                .expect("upstream response");
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    },
                );
                let io = hyper_util::rt::TokioIo::new(stream);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    (addr, hits)
}

fn local_site(upstream: SocketAddr) -> SiteConfig {
    let mut site = SiteConfig::default_fallback_site(format!("http://{upstream}"));
    site.site.domains = vec![SITE_HOST.to_string()];
    site.bot.challenge_type = Some("none".to_string());
    site.bot.block_scrapers = Some(false);
    site
}

fn edge_context(
    waf: Arc<WafCore>,
    upstream: SocketAddr,
) -> NeutralServiceContext<WafCore, StubDrain> {
    let main_config = Arc::new(MainConfig::default_config());
    let site = local_site(upstream);
    let sites = HashMap::from([(site.site_id(), site)]);
    NeutralServiceContext {
        router: Arc::new(Router::new(&main_config, sites)),
        waf,
        alt_svc: None,
        main_config,
        http_config: HttpConfig::default(),
        metrics: None,
        ipc: None,
        worker_id: None,
        drain_state: Some(Arc::new(StubDrain)),
        listener_id: None,
        upstream_client_registry: Arc::new(UpstreamClientRegistry::new()),
        connection_limit: Arc::new(Semaphore::new(64)),
        request_log_sink: synvoid_http::empty_sink_handle(),
        app_servers: None,
        #[cfg(feature = "mesh")]
        mesh_config: None,
        #[cfg(feature = "mesh")]
        mesh_transport: None,
        #[cfg(feature = "mesh")]
        mesh_proxy: None,
        serverless_manager: None,
        #[cfg(feature = "dns")]
        acme_http01: None,
    }
}

async fn spawn_edge_listener_h1(ctx: NeutralServiceContext<WafCore, StubDrain>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("edge bind");
    let addr = listener.local_addr().expect("edge addr");
    let http_config = ctx.http_config.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            let ctx = ctx.clone();
            let http_config = http_config.clone();
            let local_addr = addr;
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let ctx = ctx.clone();
                        async move {
                            let inbound = adapt_hyper_request(req);
                            let local = local_addr;
                            let drop = Arc::new(|| {}) as Arc<dyn Fn() + Send + Sync>;
                            handle_neutral_request(
                                &ctx,
                                inbound,
                                peer.ip(),
                                Some(local),
                                drop,
                                None,
                                ForwardedProtocol::Http,
                                None,
                            )
                            .await
                        }
                    },
                );
                let mut builder = hyper::server::conn::http1::Builder::new();
                h1_policy::configure_h1_builder(&mut builder, &http_config);
                let _ = builder.serve_connection(io, svc).await;
            });
        }
    });
    addr
}

async fn spawn_edge_listener_h2(ctx: NeutralServiceContext<WafCore, StubDrain>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("edge bind");
    let addr = listener.local_addr().expect("edge addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            let ctx = ctx.clone();
            let local_addr = addr;
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let ctx = ctx.clone();
                        async move {
                            let inbound = adapt_hyper_request(req);
                            let local = local_addr;
                            let drop = Arc::new(|| {}) as Arc<dyn Fn() + Send + Sync>;
                            handle_neutral_request(
                                &ctx,
                                inbound,
                                peer.ip(),
                                Some(local),
                                drop,
                                None,
                                ForwardedProtocol::Http,
                                None,
                            )
                            .await
                        }
                    },
                );
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
            });
        }
    });
    addr
}

async fn raw_http1_post(addr: SocketAddr, body: &[u8]) -> u16 {
    let mut stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .expect("connect timeout")
        .expect("client connect");
    let head = format!(
        "POST /api HTTP/1.1\r\n\
         Host: {SITE_HOST}\r\n\
         User-Agent: Mozilla/5.0\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let mut raw = head.into_bytes();
    raw.extend_from_slice(body);
    stream.write_all(&raw).await.expect("write");
    let mut text = String::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
            .await
            .expect("read timeout")
            .expect("read");
        if n == 0 {
            break;
        }
        text.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    text.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0)
}

async fn http2_post_status(addr: SocketAddr, body: &[u8]) -> u16 {
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .expect("connect timeout")
        .expect("client connect");
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake::<_, _, Full<Bytes>>(
        hyper_util::rt::TokioExecutor::new(),
        io,
    )
    .await
    .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri(format!("http://{SITE_HOST}/api"))
        .header("host", SITE_HOST)
        .header("user-agent", "Mozilla/5.0")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("content-length", body.len())
        .body(Full::new(Bytes::copy_from_slice(body)))
        .expect("h2 request");
    let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
        .await
        .expect("h2 response timeout")
        .expect("h2 send");
    resp.status().as_u16()
}

#[tokio::test]
async fn malicious_post_body_http1_blocked_before_upstream() {
    let (upstream_addr, hits) = spawn_upstream().await;
    let ctx = edge_context(waf_core(), upstream_addr);
    let edge = spawn_edge_listener_h1(ctx).await;

    let status = raw_http1_post(edge, MALICIOUS_BODY).await;
    assert_eq!(
        status, 403,
        "SQLi in a buffered POST body must be blocked by the postlude WAF check"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "blocked request must not reach the upstream"
    );
}

#[tokio::test]
async fn clean_post_body_http1_reaches_upstream() {
    let (upstream_addr, hits) = spawn_upstream().await;
    let ctx = edge_context(waf_core(), upstream_addr);
    let edge = spawn_edge_listener_h1(ctx).await;

    let status = raw_http1_post(edge, CLEAN_BODY).await;
    assert_eq!(status, 200, "clean POST must pass the WAF and be proxied");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "clean request must reach the upstream exactly once"
    );
}

#[tokio::test]
async fn malicious_post_body_http2_blocked_before_upstream() {
    let (upstream_addr, hits) = spawn_upstream().await;
    let ctx = edge_context(waf_core(), upstream_addr);
    let edge = spawn_edge_listener_h2(ctx).await;

    let status = http2_post_status(edge, MALICIOUS_BODY).await;
    assert_eq!(
        status, 403,
        "SQLi in a buffered POST body must be blocked over HTTP/2 as well"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "blocked request must not reach the upstream"
    );
}

#[tokio::test]
async fn clean_post_body_http2_reaches_upstream() {
    let (upstream_addr, hits) = spawn_upstream().await;
    let ctx = edge_context(waf_core(), upstream_addr);
    let edge = spawn_edge_listener_h2(ctx).await;

    let status = http2_post_status(edge, CLEAN_BODY).await;
    assert_eq!(
        status, 200,
        "clean HTTP/2 POST must pass the WAF and be proxied"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "clean request must reach the upstream exactly once"
    );
}
