//! Edge integration: buffered WAF runs before mesh egress on mesh-backed sites.
//! See `docs/two-node-trial-waf-mesh.md` for the staging matrix.

#![cfg(all(feature = "mesh", feature = "mesh-test-hooks"))]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use synvoid::http::service_core::{handle_neutral_request, NeutralServiceContext};
use synvoid::theme::ThemeConfig;
use synvoid::waf::attack_detection::AttackDetectionConfig;
use synvoid::{WafCore, WafCoreConfig};
use synvoid_config::defaults::{
    BlockedDefaults, BotDefaults, CssChallengeDefaults, ErrorPagesDefaults, PowChallengeDefaults,
};
use synvoid_config::limits::RateLimitMemoryConfig;
use synvoid_config::site::BackendConfig;
use synvoid_config::traffic::BandwidthConfig;
use synvoid_config::{ChallengeDefaults, TestModeConfig};
use synvoid_config::{
    GlobalRateLimitConfig, HttpConfig, IpRateLimitConfig, MainConfig, RateLimitConfigStore,
    SiteConfig,
};
use synvoid_http::hyper_adapter::adapt_hyper_request;
use synvoid_mesh::config::MeshConfig;
use synvoid_mesh::proxy::MeshProxy;
use synvoid_mesh::test_support;
use synvoid_mesh::topology::MeshTopology;
use synvoid_proxy::client_registry::UpstreamClientRegistry;
use synvoid_proxy::ForwardedProtocol;
use synvoid_proxy::Router;
use synvoid_waf::primitives::WafConfig as WafPolicyConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const SITE_HOST: &str = "blog.mesh-waf.test";
const MESH_SERVICE: &str = "trial-static";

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
            drain_complete: false,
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

fn edge_waf_core() -> Arc<WafCore> {
    Arc::new(WafCore::new(WafCoreConfig {
        rate_config: RateLimitConfigStore {
            ip: permissive_ip_rate(),
            global: GlobalRateLimitConfig {
                per_second: 10_000,
                per_minute: 100_000,
                per_5min: 500_000,
                max_connections: 10_000,
            },
            cleanup_interval_secs: 0,
        },
        memory_config: RateLimitMemoryConfig::default(),
        bot_config: BotDefaults::default(),
        endpoint_config: BlockedDefaults::default(),
        waf_config: WafPolicyConfig::new(
            false,
            false,
            "/login".to_string(),
            false,
            false,
            TestModeConfig::default(),
            3600,
        ),
        challenge_config: synvoid::waf::assembly::challenge_config_from(
            &BotDefaults::default(),
            &PowChallengeDefaults::default(),
            &CssChallengeDefaults::default(),
            &ThemeConfig::default(),
            &ChallengeDefaults::default(),
        ),
        whitelist: Vec::new(),
        attack_detection_config: Some(AttackDetectionConfig::default()),
        auth_manager: None,
        threat_level_config: None,
        ip_feed_config: None,
        probe_config: None,
        suspicious_words_config: None,
        upstream_errors_config: None,
        traffic_shaping_config: None,
        bandwidth_config: BandwidthConfig::default(),
        asn_scraping_config: None,
        geoip: None,
        geoip_identity: synvoid::waf::asn_tracker::ProviderIdentity::default(),
        data_dir: Some(std::env::temp_dir().join("synvoid-mesh-waf-guard-test")),
        test_mode: TestModeConfig::default(),
        tarpit_defaults: None,
        error_pages: ErrorPagesDefaults::default(),
        error_page_theme: ThemeConfig::default(),
    }))
}

fn mesh_site() -> SiteConfig {
    let mut site = SiteConfig::default_fallback_site("http://127.0.0.1:9".to_string());
    site.site.domains = vec![SITE_HOST.to_string()];
    site.bot.enabled = Some(false);
    site.proxy.backend = Some(BackendConfig::Mesh {
        upstream: MESH_SERVICE.to_string(),
    });
    site
}

fn mesh_proxy_for_edge() -> Arc<MeshProxy> {
    let cfg = Arc::new(MeshConfig {
        enabled: true,
        ..MeshConfig::default()
    });
    let topology = Arc::new(MeshTopology::new(Arc::clone(&cfg)));
    Arc::new(MeshProxy::new(cfg, topology, None))
}

fn edge_context(
    waf: Arc<WafCore>,
    proxy: Arc<MeshProxy>,
) -> NeutralServiceContext<WafCore, StubDrain> {
    let main_config = Arc::new(MainConfig::default_config());
    let site = mesh_site();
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
        mesh_config: None,
        mesh_transport: None,
        mesh_proxy: Some(proxy),
        serverless_manager: None,
        #[cfg(feature = "dns")]
        acme_http01: None,
    }
}

async fn spawn_edge_listener(ctx: NeutralServiceContext<WafCore, StubDrain>) -> SocketAddr {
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
                synvoid::http::h1_policy::configure_h1_builder(&mut builder, &http_config);
                let _ = builder.serve_connection(io, svc).await;
            });
        }
    });
    addr
}

async fn raw_http(addr: SocketAddr, raw: &[u8]) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("client connect");
    stream.write_all(raw).await.expect("write");
    stream.shutdown().await.expect("shutdown write");
    let mut buf = [0u8; 16 * 1024];
    let n = stream.read(&mut buf).await.expect("read");
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

#[tokio::test]
async fn malicious_get_at_edge_mesh_site_is_403_without_mesh_egress() {
    test_support::reset_route_request_probe();
    let waf = edge_waf_core();
    let proxy = mesh_proxy_for_edge();
    let ctx = edge_context(waf, Arc::clone(&proxy));
    let addr = spawn_edge_listener(ctx).await;

    let req = format!(
        "GET /search?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1\r\n\
         Host: {SITE_HOST}\r\n\
         User-Agent: Mozilla/5.0\r\n\
         Connection: close\r\n\r\n"
    );
    let (status, _) = raw_http(addr, req.as_bytes()).await;
    assert_eq!(status, 403, "SQLi on query must be blocked at the edge WAF");
    assert_eq!(
        test_support::route_request_call_count(),
        0,
        "mesh egress must not run when WAF blocks"
    );
}

#[tokio::test]
async fn malicious_post_body_at_edge_mesh_site_is_403_without_mesh_egress() {
    test_support::reset_route_request_probe();
    let waf = edge_waf_core();
    let proxy = mesh_proxy_for_edge();
    let ctx = edge_context(waf, Arc::clone(&proxy));
    let addr = spawn_edge_listener(ctx).await;

    let body = b"id=1' OR 1=1--";
    let req = format!(
        "POST /api HTTP/1.1\r\n\
         Host: {SITE_HOST}\r\n\
         User-Agent: Mozilla/5.0\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let mut raw = req.into_bytes();
    raw.extend_from_slice(body);
    let (status, _) = raw_http(addr, &raw).await;
    assert_eq!(
        status, 403,
        "SQLi in POST body must be blocked at the edge WAF"
    );
    assert_eq!(test_support::route_request_call_count(), 0);
}

#[tokio::test]
async fn spoofed_forwarding_headers_rebuilt_from_socket_at_edge() {
    test_support::reset_route_request_probe();
    let waf = edge_waf_core();
    let proxy = mesh_proxy_for_edge();
    let ctx = edge_context(waf, Arc::clone(&proxy));
    let addr = spawn_edge_listener(ctx).await;

    let req = format!(
        "GET / HTTP/1.1\r\n\
         Host: {SITE_HOST}\r\n\
         User-Agent: Mozilla/5.0\r\n\
         X-Forwarded-For: 203.0.113.9\r\n\
         Forwarded: for=203.0.113.9\r\n\
         Connection: close\r\n\r\n"
    );
    let (status, _) = raw_http(addr, req.as_bytes()).await;
    assert!(
        status == 200 || status == 502,
        "clean request should pass WAF (mesh may return 502 without a paired peer); got {status}"
    );
    assert!(
        test_support::route_request_call_count() > 0,
        "mesh backend must be attempted for a clean mesh-site request"
    );
    let meta = test_support::last_route_client_metadata().expect("mesh preface metadata");
    assert_eq!(
        meta.client_ip,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "client identity must come from the accepted socket, not spoofed headers"
    );
    assert!(
        test_support::last_route_forwarding_header_names().is_empty(),
        "client forwarding headers must not be relayed on the mesh hop"
    );
}
