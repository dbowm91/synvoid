use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use synvoid_http::acme_http01::AcmeHttp01Challenge;
use synvoid_http::inbound::{InboundBody, InboundRequest};
use synvoid_http::internal_handlers::{DrainStatusSnapshot, HttpDrainControl};
use synvoid_http::request_frontdoor::{prepare_request_frontdoor, RequestFrontdoorContext};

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
        if path == "/.well-known/acme-challenge/tok" {
            Some("body".to_string())
        } else {
            None
        }
    }
}

#[tokio::test]
async fn frontdoor_serves_acme_http01_before_routing() {
    let parts = http::Request::builder()
        .method("GET")
        .uri("/.well-known/acme-challenge/tok")
        .header("host", "example.com")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let inbound = InboundRequest {
        parts,
        body: InboundBody::empty(),
        upgrade: None,
    };

    let outcome = prepare_request_frontdoor(RequestFrontdoorContext {
        req: inbound,
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        drain_state: None::<Arc<NoDrain>>,
        alt_svc: None,
        main_config: Arc::new(synvoid_config::MainConfig::default_config()),
        acme_http01: Some(Arc::new(StubAcme)),
        #[cfg(feature = "mesh")]
        mesh_config: None,
        #[cfg(feature = "mesh")]
        mesh_transport: None,
    })
    .await
    .expect("frontdoor");

    use synvoid_http::request_frontdoor::RequestFrontdoorOutcome;
    match outcome {
        RequestFrontdoorOutcome::Respond(resp) => {
            assert_eq!(resp.status(), 200);
        }
        RequestFrontdoorOutcome::Continue(_) => panic!("expected ACME challenge response"),
    }
}
