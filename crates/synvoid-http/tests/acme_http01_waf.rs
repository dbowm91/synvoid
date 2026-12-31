//! ACME HTTP-01 must not bypass WAF by path prefix; only active tokens exit at the frontdoor.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use http_body_util::BodyExt;
use synvoid_config::SiteConfig;
use synvoid_http::acme_http01::AcmeHttp01Challenge;
use synvoid_http::buffered_request_waf_dispatch::maybe_handle_buffered_request_waf;
use synvoid_http::inbound::{InboundBody, InboundRequest};
use synvoid_http::internal_handlers::{DrainStatusSnapshot, HttpDrainControl};
use synvoid_http::request_frontdoor::{
    prepare_request_frontdoor, RequestFrontdoorContext, RequestFrontdoorOutcome,
};
use synvoid_http::waf_decision::full_request_waf_decision;
use synvoid_proxy::{BackendType, RouteTarget};
use synvoid_waf::WafDecision;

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

async fn frontdoor(
    inbound: InboundRequest,
    acme_http01: Option<Arc<dyn AcmeHttp01Challenge>>,
) -> RequestFrontdoorOutcome {
    prepare_request_frontdoor(RequestFrontdoorContext {
        req: inbound,
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        drain_state: None::<Arc<NoDrain>>,
        alt_svc: None,
        main_config: Arc::new(synvoid_config::MainConfig::default_config()),
        acme_http01,
        #[cfg(feature = "mesh")]
        mesh_config: None,
        #[cfg(feature = "mesh")]
        mesh_transport: None,
    })
    .await
    .expect("frontdoor")
}

fn minimal_proxy_target() -> RouteTarget {
    RouteTarget {
        site_id: Arc::from("default"),
        upstream: Arc::from("http://127.0.0.1:9"),
        site_config: Arc::new(SiteConfig::default_fallback_site(
            "http://127.0.0.1:9".to_string(),
        )),
        static_handler: None,
        backend_type: BackendType::Upstream,
        backend_socket: None,
        backend_plugin: None,
        tunnel_peer: None,
        tunnel_port: None,
        serverless_function: None,
        php_location_config: None,
        spin_app_name: None,
    }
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
async fn unknown_token_under_acme_path_continues_to_waf_with_handler_attached() {
    for method in [http::Method::GET, http::Method::POST] {
        let outcome = frontdoor(
            inbound(method, "/.well-known/acme-challenge/unknown-tok"),
            Some(Arc::new(StubAcme)),
        )
        .await;
        assert!(
            matches!(outcome, RequestFrontdoorOutcome::Continue(_)),
            "non-active requests must reach routing/WAF"
        );
    }
}

#[tokio::test]
async fn acme_path_without_handler_continues_to_waf() {
    let outcome = frontdoor(
        inbound(
            http::Method::POST,
            "/.well-known/acme-challenge/unknown-tok",
        ),
        None,
    )
    .await;
    assert!(matches!(outcome, RequestFrontdoorOutcome::Continue(_)));
}

#[tokio::test]
async fn acme_prefix_does_not_imply_skip_waf() {
    let decision = full_request_waf_decision(false, false, false, false, || async {
        WafDecision::Block(403, "blocked".into())
    })
    .await;
    assert!(matches!(decision, WafDecision::Block(403, _)));
}

#[tokio::test]
async fn attack_payload_on_acme_path_can_be_blocked_by_waf() {
    let path = "/.well-known/acme-challenge/unknown-tok?x=<script>alert(1)</script>";
    let blocked = maybe_handle_buffered_request_waf(
        minimal_proxy_target(),
        false,
        "default".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "POST".to_string(),
        path.to_string(),
        None,
        http::HeaderMap::new(),
        None,
        None,
        synvoid_config::HttpConfig::default(),
        None,
        Arc::new(synvoid_config::MainConfig::default_config()),
        || async {
            if path.contains("<script>") {
                WafDecision::Block(403, "xss".into())
            } else {
                WafDecision::Pass
            }
        },
        || {},
        |_, _| {},
        || {},
        |_| {},
        |_| {},
        || 0,
        |_, msg| msg.to_string(),
        |_| String::new(),
    )
    .await;

    let resp = blocked.expect("WAF should block suspicious acme-path request");
    assert_eq!(resp.status(), 403);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"xss");
}

#[tokio::test]
async fn acme_path_blocked_even_when_handler_not_attached() {
    let path = "/.well-known/acme-challenge/evil";
    let blocked = maybe_handle_buffered_request_waf(
        minimal_proxy_target(),
        false,
        "default".to_string(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "POST".to_string(),
        path.to_string(),
        None,
        http::HeaderMap::new(),
        None,
        None,
        synvoid_config::HttpConfig::default(),
        None,
        Arc::new(synvoid_config::MainConfig::default_config()),
        || async { WafDecision::Block(403, "deny".into()) },
        || {},
        |_, _| {},
        || {},
        |_| {},
        |_| {},
        || 0,
        |_, msg| msg.to_string(),
        |_| String::new(),
    )
    .await;
    assert!(blocked.is_some());
}
