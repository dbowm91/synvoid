//! ACME HTTP-01: active tokens exit at the frontdoor; other requests under
//! `/.well-known/acme-challenge/` must not set `skip_waf` in preflight and
//! must remain blockable by the buffered WAF stage.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use http_body_util::BodyExt;
use synvoid_challenge::css::{AssetRequestResult, CssAssetAction};
use synvoid_config::theme::ThemeConfig;
use synvoid_config::{HttpConfig, MainConfig, SiteConfig};
use synvoid_http::acme_http01::AcmeHttp01Challenge;
use synvoid_http::buffered_request_waf_dispatch::maybe_handle_buffered_request_waf;
use synvoid_http::inbound::{InboundBody, InboundRequest};
use synvoid_http::internal_handlers::{DrainStatusSnapshot, HttpDrainControl};
use synvoid_http::request_frontdoor::{
    prepare_request_frontdoor, RequestFrontdoorContext, RequestFrontdoorOutcome,
};
use synvoid_http::{
    prepare_request_after_preflight, prepare_request_preflight, BufferedRequestWaf,
    ChallengePathWaf, EarlyWafHooks, PreparedRequest, RequestBodyWaf, RequestPreflightOutcome,
    RequestPreparationOutcome, StreamingRequestFastPathOutcome,
};
use synvoid_proxy::Router;
use synvoid_waf::{ConnectionLimiter, WafDecision};

struct NoDrain;

#[async_trait::async_trait]
impl HttpDrainControl for NoDrain {
    async fn start_drain(&self, _drain_id: u64) -> bool {
        false
    }
    fn stop_accepting(&self) {}
    async fn get_status(&self) -> DrainStatusSnapshot {
        DrainStatusSnapshot {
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

struct StubAcme;

impl AcmeHttp01Challenge for StubAcme {
    fn acme_http01_response(&self, path: &str) -> Option<String> {
        if path == "/.well-known/acme-challenge/active-tok" {
            Some("key-auth".to_string())
        } else {
            None
        }
    }
}

/// WAF stub: blocks when the path is under the ACME challenge prefix and the
/// query names `attack-payload`.
struct AcmePathAttackWaf {
    theme: ThemeConfig,
    limiter: Option<Arc<ConnectionLimiter>>,
}

impl EarlyWafHooks for AcmePathAttackWaf {
    fn verify_trust_token(&self, _client_ip: IpAddr, _token: &str) -> bool {
        false
    }
}

impl RequestBodyWaf for AcmePathAttackWaf {
    fn streaming(&self) -> Option<Box<dyn synvoid_http::shared_handler::StreamingWafScanner>> {
        None
    }

    fn check_request_body(&self, _chunk: &[u8]) -> (bool, Option<WafDecision>) {
        (true, None)
    }
}

impl ChallengePathWaf for AcmePathAttackWaf {
    fn generate_challenge_page(
        &self,
        _ip: &IpAddr,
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
    ) -> (AssetRequestResult, CssAssetAction) {
        (
            AssetRequestResult::UnknownAsset,
            CssAssetAction::DropConnection,
        )
    }

    fn css_verified_cookie_name(&self) -> String {
        String::new()
    }

    fn css_window_secs(&self) -> u64 {
        0
    }
}

fn should_block_acme_path(method: &str, path: &str, query: Option<&str>) -> bool {
    if !path.starts_with("/.well-known/acme-challenge/") {
        return false;
    }
    if method.eq_ignore_ascii_case("POST") {
        return true;
    }
    query.is_some_and(|q| q.contains("attack-payload"))
}

#[async_trait::async_trait]
impl BufferedRequestWaf for AcmePathAttackWaf {
    fn error_page_theme(&self) -> Arc<ThemeConfig> {
        Arc::new(self.theme.clone())
    }

    fn render_page_with_theme(
        &self,
        _status: u16,
        message: Option<&str>,
        _override_theme: Option<&ThemeConfig>,
    ) -> String {
        message.unwrap_or("blocked").to_string()
    }

    fn connection_limiter(&self) -> Option<Arc<ConnectionLimiter>> {
        self.limiter.clone()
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
        _ip: IpAddr,
        method: &str,
        path: &str,
        query: Option<&str>,
        _headers: &http::HeaderMap,
        _body: Option<&[u8]>,
        _ua: Option<&str>,
        _ja4_hash: Option<&str>,
        _site_bot_config: Option<&synvoid_config::site::SiteBotConfig>,
        _site_attack_config: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
    ) -> WafDecision {
        if should_block_acme_path(method, path, query) {
            WafDecision::Block(403, "blocked".into())
        } else {
            WafDecision::Pass
        }
    }

    async fn check_request_full_owned(
        self: Arc<Self>,
        _site_id: Option<String>,
        _ip: IpAddr,
        method: String,
        path: String,
        query: Option<String>,
        _headers: http::HeaderMap,
        _body: Option<bytes::Bytes>,
        _ua: Option<String>,
        _ja4_hash: Option<String>,
        _site_bot_config: Option<synvoid_config::site::SiteBotConfig>,
        _site_attack_config: Option<synvoid_config::site::SiteAttackDetectionConfig>,
    ) -> WafDecision {
        self.check_request_full(
            None,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &method,
            &path,
            query.as_deref(),
            &http::HeaderMap::new(),
            None,
            None,
            None,
            None,
            None,
        )
        .await
    }
}

fn inbound(method: http::Method, path: &str) -> InboundRequest {
    let parts = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "example.com")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    InboundRequest {
        parts,
        body: InboundBody::empty(),
        upgrade: None,
    }
}

fn test_router() -> Arc<Router> {
    let mut site = SiteConfig::default_fallback_site("http://127.0.0.1:9".to_string());
    site.site.domains = vec!["example.com".to_string()];
    let main = MainConfig::default_config();
    let sites = HashMap::from([(site.site_id(), site)]);
    Arc::new(Router::new(&main, sites))
}

fn test_waf() -> Arc<AcmePathAttackWaf> {
    Arc::new(AcmePathAttackWaf {
        theme: ThemeConfig::default(),
        limiter: None,
    })
}

async fn frontdoor(
    inbound: InboundRequest,
    acme_http01: Option<Arc<dyn AcmeHttp01Challenge>>,
) -> RequestFrontdoorOutcome {
    prepare_request_frontdoor(RequestFrontdoorContext {
        req: inbound,
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        drain_state: None::<Arc<NoDrain>>,
        alt_svc: None,
        main_config: Arc::new(MainConfig::default_config()),
        acme_http01,
        #[cfg(feature = "mesh")]
        mesh_config: None,
        #[cfg(feature = "mesh")]
        mesh_transport: None,
    })
    .await
    .expect("frontdoor")
}

async fn skip_waf_from_frontdoor_then_preflight(
    acme_http01: Option<Arc<dyn AcmeHttp01Challenge>>,
    method: http::Method,
    path: &str,
) -> bool {
    let frontdoor_outcome = frontdoor(inbound(method, path), acme_http01).await;
    let RequestFrontdoorOutcome::Continue(frontdoor_req) = frontdoor_outcome else {
        panic!("expected frontdoor to continue to routing/WAF, got challenge response");
    };
    assert!(
        frontdoor_req
            .path
            .starts_with("/.well-known/acme-challenge/"),
        "preflight test paths must stay under the ACME challenge prefix"
    );

    let router = test_router();
    let waf = test_waf();
    let main_config = Arc::new(MainConfig::default_config());
    let http_config = HttpConfig::default();
    let outcome = prepare_request_preflight(
        frontdoor_req.req,
        frontdoor_req.client_ip,
        None,
        None,
        router,
        waf,
        None,
        main_config,
        &http_config,
        |_status, _site, _bypassed, _method, _path, _ua| {},
        || {},
    )
    .await
    .expect("preflight");

    match outcome {
        RequestPreflightOutcome::Continue(preflight) => {
            assert!(
                preflight.path.starts_with("/.well-known/acme-challenge/"),
                "expected ACME challenge path, got {}",
                preflight.path
            );
            preflight.skip_waf
        }
        RequestPreflightOutcome::Respond(response) => {
            panic!(
                "unexpected preflight response {} for {}",
                response.status(),
                path
            );
        }
    }
}

async fn buffered_waf_status_after_preparation(
    acme_http01: Option<Arc<dyn AcmeHttp01Challenge>>,
    method: http::Method,
    path: &str,
) -> u16 {
    let frontdoor_outcome = frontdoor(inbound(method.clone(), path), acme_http01).await;
    let RequestFrontdoorOutcome::Continue(frontdoor_req) = frontdoor_outcome else {
        panic!("expected frontdoor continue");
    };

    let router = test_router();
    let waf = test_waf();
    let main_config = Arc::new(MainConfig::default_config());
    let http_config = HttpConfig::default();
    let client_ip = frontdoor_req.client_ip;

    let preflight_outcome = prepare_request_preflight(
        frontdoor_req.req,
        client_ip,
        None,
        None,
        Arc::clone(&router),
        Arc::clone(&waf),
        None,
        Arc::clone(&main_config),
        &http_config,
        |_status, _site, _bypassed, _method, _path, _ua| {},
        || {},
    )
    .await
    .expect("preflight");

    let RequestPreflightOutcome::Continue(preflight) = preflight_outcome else {
        panic!("expected routed preflight");
    };
    assert!(
        !preflight.skip_waf,
        "ACME prefix must not bypass WAF in canonical preflight"
    );

    let start = std::time::Instant::now();
    let preparation = prepare_request_after_preflight(
        *preflight,
        client_ip,
        router,
        waf.clone(),
        main_config.clone(),
        http_config.clone(),
        None,
        None,
        None,
        start,
        |_status, _latency, _site, _method, _path, _ua, _internal| {},
        |_status, _bypassed| {},
        |body| async move { Ok(StreamingRequestFastPathOutcome::Continue(body)) },
        || {},
        None,
    )
    .await
    .expect("after preflight");

    let prepared = match preparation {
        RequestPreparationOutcome::Continue(prepared) => prepared,
        RequestPreparationOutcome::Respond(response) => {
            return response.status().as_u16();
        }
    };

    let PreparedRequest {
        target,
        skip_waf,
        method,
        path,
        parts,
        user_agent,
        ..
    } = *prepared;
    assert!(
        !skip_waf,
        "prepared request must carry skip_waf=false from preflight"
    );

    let query_string = parts.uri.query().map(|s| s.to_string());
    let headers = parts.headers.clone();
    let site_id = target.site_id.to_string();
    let method_for_waf = method.to_string();
    let path_for_waf = path.clone();
    let query_for_waf = query_string.clone();
    let user_agent_for_waf = user_agent.clone();
    let waf_for_check = Arc::clone(&waf);

    let blocked = maybe_handle_buffered_request_waf(
        target,
        skip_waf,
        site_id,
        client_ip,
        method_for_waf.clone(),
        path_for_waf.clone(),
        query_for_waf.clone(),
        headers,
        None,
        user_agent_for_waf.clone(),
        http_config,
        None,
        main_config,
        move || {
            let waf = waf_for_check;
            let method_for_waf = method_for_waf;
            let path_for_waf = path_for_waf;
            let query_for_waf = query_for_waf;
            let user_agent_for_waf = user_agent_for_waf;
            async move {
                waf.check_request_full_owned(
                    Some("example.com".to_string()),
                    client_ip,
                    method_for_waf,
                    path_for_waf,
                    query_for_waf,
                    http::HeaderMap::new(),
                    None,
                    user_agent_for_waf,
                    None,
                    None,
                    None,
                )
                .await
            }
        },
        || {},
        |_, _| {},
        || {},
        |_| {},
        |_| {},
        || 0,
        |_, msg| msg.to_string(),
        |path| path.to_string(),
    )
    .await
    .expect("attack on ACME path must be blocked by WAF when skip_waf is false");

    blocked.status().as_u16()
}

#[tokio::test]
async fn active_challenge_answered_when_acme_handler_attached() {
    let outcome = frontdoor(
        inbound(http::Method::GET, "/.well-known/acme-challenge/active-tok"),
        Some(Arc::new(StubAcme)),
    )
    .await;
    match outcome {
        RequestFrontdoorOutcome::Respond(resp) => {
            assert_eq!(resp.status(), 200);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"key-auth");
        }
        RequestFrontdoorOutcome::Continue(_) => panic!("expected challenge response"),
    }
}

#[tokio::test]
async fn non_challenge_acme_path_preflight_does_not_skip_waf_when_acme_enabled() {
    assert!(
        !skip_waf_from_frontdoor_then_preflight(
            Some(Arc::new(StubAcme)),
            http::Method::POST,
            "/.well-known/acme-challenge/unknown-tok",
        )
        .await
    );
}

#[tokio::test]
async fn non_challenge_acme_path_preflight_does_not_skip_waf_when_acme_disabled() {
    assert!(
        !skip_waf_from_frontdoor_then_preflight(
            None,
            http::Method::POST,
            "/.well-known/acme-challenge/unknown-tok",
        )
        .await
    );
}

#[tokio::test]
async fn unknown_get_with_attack_query_preflight_does_not_skip_waf_when_acme_enabled() {
    assert!(
        !skip_waf_from_frontdoor_then_preflight(
            Some(Arc::new(StubAcme)),
            http::Method::GET,
            "/.well-known/acme-challenge/unknown-tok?q=attack-payload",
        )
        .await
    );
}

#[tokio::test]
async fn unknown_get_with_attack_query_preflight_does_not_skip_waf_when_acme_disabled() {
    assert!(
        !skip_waf_from_frontdoor_then_preflight(
            None,
            http::Method::GET,
            "/.well-known/acme-challenge/unknown-tok?q=attack-payload",
        )
        .await
    );
}

#[tokio::test]
async fn post_on_non_challenge_acme_path_blocked_by_waf_when_acme_enabled() {
    assert_eq!(
        buffered_waf_status_after_preparation(
            Some(Arc::new(StubAcme)),
            http::Method::POST,
            "/.well-known/acme-challenge/unknown-tok",
        )
        .await,
        403
    );
}

#[tokio::test]
async fn post_on_non_challenge_acme_path_blocked_by_waf_when_acme_disabled() {
    assert_eq!(
        buffered_waf_status_after_preparation(
            None,
            http::Method::POST,
            "/.well-known/acme-challenge/unknown-tok",
        )
        .await,
        403
    );
}

#[tokio::test]
async fn attack_query_on_non_challenge_acme_path_blocked_by_waf_when_acme_enabled() {
    assert_eq!(
        buffered_waf_status_after_preparation(
            Some(Arc::new(StubAcme)),
            http::Method::GET,
            "/.well-known/acme-challenge/unknown-tok?q=attack-payload",
        )
        .await,
        403
    );
}

#[tokio::test]
async fn attack_query_on_non_challenge_acme_path_blocked_by_waf_when_acme_disabled() {
    assert_eq!(
        buffered_waf_status_after_preparation(
            None,
            http::Method::GET,
            "/.well-known/acme-challenge/unknown-tok?q=attack-payload",
        )
        .await,
        403
    );
}

#[tokio::test]
async fn routed_site_guard_survives_preparation_and_stream_response() {
    use futures::StreamExt;
    use std::convert::Infallible;
    use synvoid_config::site::proxy::BodyBufferingPolicy;
    use synvoid_http::ConnectionTokenGuard;

    let limiter = ConnectionLimiter::new(synvoid_config::ConnectionLimitsConfig {
        max_connections: 1,
        max_connections_per_ip: 1,
        ..Default::default()
    });
    let waf = Arc::new(AcmePathAttackWaf {
        theme: ThemeConfig::default(),
        limiter: Some(limiter.clone()),
    });
    let main = Arc::new(MainConfig::default_config());
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for streaming in [false, true] {
        let mut site = SiteConfig::default_fallback_site("http://127.0.0.1:9".into());
        site.site.domains = vec!["example.com".into(), "alias.example.com".into()];
        site.traffic_shaping.connection.max_connections = Some(1);
        site.traffic_shaping.connection.max_connections_per_ip = Some(1);
        if streaming {
            site.proxy.body_buffering_policy = Some(BodyBufferingPolicy::Streaming);
        }
        let router = Arc::new(Router::new(&main, HashMap::from([(site.site_id(), site)])));
        for (host, version) in [
            ("example.com", http::Version::HTTP_11),
            ("ALIAS.EXAMPLE.COM", http::Version::HTTP_2),
        ] {
            let parts = http::Request::builder()
                .version(version)
                .method("GET")
                .uri("/ordinary")
                .header("host", host)
                .body(())
                .unwrap()
                .into_parts()
                .0;
            let req = InboundRequest {
                parts,
                body: InboundBody::empty(),
                upgrade: None,
            };
            let preflight = prepare_request_preflight(
                req,
                ip,
                None,
                None,
                router.clone(),
                waf.clone(),
                None,
                main.clone(),
                &HttpConfig::default(),
                |_, _, _, _, _, _| {},
                || {},
            )
            .await
            .unwrap();
            let RequestPreflightOutcome::Continue(preflight) = preflight else {
                panic!("preflight rejected")
            };
            assert_eq!(preflight.target.site_id.as_ref(), "example.com");
            let guard = ConnectionTokenGuard::new(
                limiter.clone(),
                limiter.try_acquire("_http_", ip).await.unwrap(),
            );
            let pass_limiter = limiter.clone();
            let outcome = prepare_request_after_preflight(
                *preflight,
                ip,
                router.clone(),
                waf.clone(),
                main.clone(),
                HttpConfig::default(),
                None,
                None,
                Some(guard),
                std::time::Instant::now(),
                |_, _, _, _, _, _, _| {},
                |_, _| {},
                move |body| async move {
                    assert_eq!(pass_limiter.active_connections(), 1);
                    assert!(pass_limiter
                        .check_site_limit("example.com", Some(1))
                        .await
                        .is_err());
                    if streaming {
                        drop(body);
                        let frames = futures::stream::once(async {
                            Ok::<_, Infallible>(http_body::Frame::data(bytes::Bytes::from_static(
                                b"first",
                            )))
                        })
                        .chain(futures::stream::pending());
                        let body =
                            BodyExt::boxed(http_body_util::StreamBody::new(Box::pin(frames)));
                        Ok(StreamingRequestFastPathOutcome::Respond(
                            http::Response::new(body),
                        ))
                    } else {
                        Ok(StreamingRequestFastPathOutcome::Continue(body))
                    }
                },
                || {},
                None,
            )
            .await
            .unwrap();
            assert_eq!(limiter.active_connections(), 1);
            assert!(limiter
                .check_site_limit("example.com", Some(1))
                .await
                .is_err());
            match outcome {
                RequestPreparationOutcome::Continue(prepared) if !streaming => drop(prepared),
                RequestPreparationOutcome::Respond(mut response) if streaming => {
                    assert_eq!(response.status(), http::StatusCode::OK);
                    assert_eq!(
                        response
                            .body_mut()
                            .frame()
                            .await
                            .unwrap()
                            .unwrap()
                            .into_data()
                            .unwrap(),
                        bytes::Bytes::from_static(b"first")
                    );
                    assert_eq!(limiter.active_connections(), 1);
                    assert!(limiter.try_acquire("_http_", ip).await.is_err());
                    drop(response);
                }
                _ => panic!("unexpected preparation outcome"),
            }
            assert_eq!(limiter.active_connections(), 0);
            assert_eq!(limiter.active_connections_for_ip(ip), 0);
            assert!(limiter
                .check_site_limit("example.com", Some(1))
                .await
                .is_ok());
        }
    }
}

#[tokio::test]
async fn loopback_h1_h2_disconnect_releases_routed_stream_response_lease() {
    use bytes::Bytes;
    use futures::StreamExt;
    use std::convert::Infallible;
    use synvoid_config::site::proxy::BodyBufferingPolicy;
    use synvoid_http::{maybe_enforce_request_traffic_limits, TrafficControlOutcome};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for h2 in [false, true] {
            let limiter = ConnectionLimiter::new(synvoid_config::ConnectionLimitsConfig {
                max_connections: 1,
                max_connections_per_ip: 1,
                ..Default::default()
            });
            let waf = Arc::new(AcmePathAttackWaf {
                theme: ThemeConfig::default(),
                limiter: Some(limiter.clone()),
            });
            let main = Arc::new(MainConfig::default_config());
            let mut site = SiteConfig::default_fallback_site("http://127.0.0.1:9".into());
            site.site.domains = vec!["example.com".into(), "alias.example.com".into()];
            site.traffic_shaping.connection.max_connections = Some(1);
            site.proxy.body_buffering_policy = Some(BodyBufferingPolicy::Streaming);
            let router = Arc::new(Router::new(&main, HashMap::from([(site.site_id(), site)])));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (tcp, peer) = listener.accept().await.unwrap();
                let service = hyper::service::service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| {
                        let (router, waf, main) = (router.clone(), waf.clone(), main.clone());
                        async move {
                            let start = std::time::Instant::now();
                            let TrafficControlOutcome::Continue { conn_guard } =
                                maybe_enforce_request_traffic_limits(
                                    waf.connection_limiter(),
                                    peer.ip(),
                                    "/ordinary".into(),
                                    start,
                                    false,
                                    None,
                                    main.clone(),
                                    |_, _, _, _, _, _, _| {},
                                )
                                .await
                            else {
                                panic!("unexpected global denial")
                            };
                            let preflight = prepare_request_preflight(
                                synvoid_http::hyper_adapter::adapt_hyper_request(request),
                                peer.ip(),
                                None,
                                None,
                                router.clone(),
                                waf.clone(),
                                None,
                                main.clone(),
                                &HttpConfig::default(),
                                |_, _, _, _, _, _| {},
                                || {},
                            )
                            .await
                            .unwrap();
                            let RequestPreflightOutcome::Continue(preflight) = preflight else {
                                panic!("preflight rejected")
                            };
                            assert_eq!(preflight.target.site_id.as_ref(), "example.com");
                            let outcome = prepare_request_after_preflight(
                                *preflight,
                                peer.ip(),
                                router,
                                waf,
                                main,
                                HttpConfig::default(),
                                None,
                                None,
                                conn_guard,
                                start,
                                |_, _, _, _, _, _, _| {},
                                |_, _| {},
                                |body| async move {
                                    drop(body);
                                    let frames = futures::stream::once(async {
                                        Ok::<_, Infallible>(http_body::Frame::data(
                                            Bytes::from_static(b"held-chunk"),
                                        ))
                                    })
                                    .chain(futures::stream::pending());
                                    Ok(StreamingRequestFastPathOutcome::Respond(
                                        http::Response::new(BodyExt::boxed(
                                            http_body_util::StreamBody::new(Box::pin(frames)),
                                        )),
                                    ))
                                },
                                || {},
                                None,
                            )
                            .await
                            .unwrap();
                            let RequestPreparationOutcome::Respond(response) = outcome else {
                                panic!("response not returned")
                            };
                            Ok::<_, Infallible>(response)
                        }
                    },
                );
                let io = hyper_util::rt::TokioIo::new(tcp);
                if h2 {
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, service)
                    .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                }
            });
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            if h2 {
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake::<_, _, http_body_util::Empty<Bytes>>(
                        hyper_util::rt::TokioExecutor::new(),
                        hyper_util::rt::TokioIo::new(tcp),
                    )
                    .await
                    .unwrap();
                let driver = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let request = hyper::Request::builder()
                    .uri("http://alias.example.com/ordinary")
                    .header("host", "alias.example.com")
                    .body(http_body_util::Empty::new())
                    .unwrap();
                let mut response = sender.send_request(request).await.unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);
                assert_eq!(
                    response
                        .body_mut()
                        .frame()
                        .await
                        .unwrap()
                        .unwrap()
                        .into_data()
                        .unwrap(),
                    Bytes::from_static(b"held-chunk")
                );
                assert_eq!(limiter.active_connections(), 1);
                assert!(limiter
                    .check_site_limit("example.com", Some(1))
                    .await
                    .is_err());
                drop(response);
                drop(sender);
                driver.abort();
                let _ = driver.await;
            } else {
                let mut tcp = tcp;
                tcp.write_all(b"GET /ordinary HTTP/1.1\r\nHost: alias.example.com\r\n\r\n")
                    .await
                    .unwrap();
                let mut wire = Vec::new();
                while !wire
                    .windows(b"held-chunk".len())
                    .any(|w| w == b"held-chunk")
                {
                    let mut buf = [0u8; 1024];
                    let n = tcp.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    wire.extend_from_slice(&buf[..n]);
                }
                assert!(wire.starts_with(b"HTTP/1.1 200"));
                assert_eq!(limiter.active_connections(), 1);
                assert!(limiter
                    .check_site_limit("example.com", Some(1))
                    .await
                    .is_err());
                drop(tcp);
            }
            server.await.unwrap();
            // The H2 connection's stream driver may retire the body after the connection task returns.
            while limiter.active_connections() != 0 {
                tokio::task::yield_now().await;
            }
            assert!(limiter
                .check_site_limit("example.com", Some(1))
                .await
                .is_ok());
        }
    })
    .await
    .expect("loopback disconnect completes within deadline");
}
