use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header;
use http::Response;
use http_body_util::combinators::BoxBody;
use http_body_util::BodyExt;
use http_body_util::Full;

use synvoid_config::MainConfig;

use crate::acme_http01::AcmeHttp01Challenge;
use crate::inbound::InboundRequest;
use crate::internal_endpoint_dispatch::{dispatch_internal_endpoint, InternalEndpointDispatch};
use crate::request_parse::sanitize_and_resolve_client_ip;
#[cfg(feature = "mesh")]
use crate::special_request_paths::{maybe_handle_special_request_paths, SpecialRequestDispatch};
use crate::HttpDrainControl;

#[cfg(feature = "mesh")]
use synvoid_mesh::transports::MeshTransportManager;
#[cfg(feature = "mesh")]
use synvoid_mesh::MeshConfig;

pub struct FrontdoorRequest {
    pub req: InboundRequest,
    pub client_ip: IpAddr,
    pub path: String,
}

pub enum RequestFrontdoorOutcome {
    Continue(FrontdoorRequest),
    Respond(Response<BoxBody<Bytes, Infallible>>),
}

pub struct RequestFrontdoorContext<D> {
    pub req: InboundRequest,
    pub client_ip: IpAddr,
    pub drain_state: Option<Arc<D>>,
    pub alt_svc: Option<String>,
    pub main_config: Arc<MainConfig>,
    pub acme_http01: Option<Arc<dyn AcmeHttp01Challenge>>,
    #[cfg(feature = "mesh")]
    pub mesh_config: Option<Arc<MeshConfig>>,
    #[cfg(feature = "mesh")]
    pub mesh_transport: Option<Arc<MeshTransportManager>>,
}

pub async fn prepare_request_frontdoor<D: HttpDrainControl>(
    ctx: RequestFrontdoorContext<D>,
) -> Result<RequestFrontdoorOutcome, hyper::Error> {
    let RequestFrontdoorContext {
        mut req,
        client_ip,
        drain_state,
        alt_svc,
        main_config,
        acme_http01,
        #[cfg(feature = "mesh")]
        mesh_config,
        #[cfg(feature = "mesh")]
        mesh_transport,
    } = ctx;

    let client_ip = sanitize_and_resolve_client_ip(
        &mut req.parts.headers,
        &main_config.server.trusted_proxies,
        client_ip,
    );
    let path = req
        .parts
        .uri
        .path_and_query()
        .map(|pq| pq.path())
        .unwrap_or("/")
        .to_string();

    let drain_state_for_dispatch = drain_state;
    let alt_svc_for_dispatch = alt_svc.clone();
    let main_config_for_dispatch = Arc::clone(&main_config);

    let req = match dispatch_internal_endpoint(
        req,
        &path,
        client_ip,
        drain_state_for_dispatch,
        alt_svc_for_dispatch,
        main_config_for_dispatch,
    )
    .await?
    {
        InternalEndpointDispatch::Handled(response) => {
            return Ok(RequestFrontdoorOutcome::Respond(response));
        }
        InternalEndpointDispatch::NotHandled(req) => req,
    };

    if let Some(ref acme) = acme_http01 {
        if let Some(key_authorization) = acme.acme_http01_response(&path) {
            tracing::debug!(
                "Serving ACME HTTP-01 challenge at {} (from {})",
                path,
                client_ip
            );
            let response = Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from(key_authorization)).boxed())
                .unwrap_or_else(|e| {
                    tracing::error!("Failed to build ACME HTTP-01 response: {}", e);
                    crate::response_builder::fallback_error_boxed()
                });
            return Ok(RequestFrontdoorOutcome::Respond(response));
        }
    }

    #[cfg(feature = "mesh")]
    let req = match maybe_handle_special_request_paths(
        req,
        &path,
        client_ip,
        alt_svc,
        main_config,
        mesh_config,
        mesh_transport,
    )
    .await?
    {
        SpecialRequestDispatch::Handled(response) => {
            return Ok(RequestFrontdoorOutcome::Respond(response));
        }
        SpecialRequestDispatch::NotHandled(req) => req,
    };

    #[cfg(not(feature = "mesh"))]
    let req = req;

    Ok(RequestFrontdoorOutcome::Continue(FrontdoorRequest {
        req,
        client_ip,
        path,
    }))
}
