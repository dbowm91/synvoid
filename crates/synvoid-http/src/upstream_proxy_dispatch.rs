use std::sync::Arc;

use bytes::Bytes;
use futures::future::BoxFuture;
use http::Response;
use http_body_util::Full;

use synvoid_config::MainConfig;
use synvoid_http_client::eggfetch_transport::EggfetchResponseBody;
#[cfg(feature = "mesh")]
use synvoid_mesh::mesh::transport::MeshTransportManager;
use synvoid_metrics::WorkerMetrics;
use synvoid_proxy::{RouteTarget, Router, UpstreamClientRegistry};

use crate::handle_buffered_upstream_request;
use crate::handle_streaming_upstream_response;
use crate::response_helpers::WireResponse;
use crate::upstream_proxy_dispatch_plan::UpstreamProxyDispatchPlan;

#[allow(clippy::too_many_arguments)]
pub async fn handle_pass_upstream_proxy_phase<MarkImageRightsFn, MarkImageRightsFut>(
    target: RouteTarget,
    router: Arc<Router>,
    path: String,
    site_id: String,
    method: http::Method,
    parts: http::request::Parts,
    full_body_arc: Arc<Bytes>,
    dispatch_plan: UpstreamProxyDispatchPlan,
    alt_svc: Option<String>,
    main_config: Arc<MainConfig>,
    metrics: Option<Arc<WorkerMetrics>>,
    request_body_size: u64,
    client_ip: std::net::IpAddr,
    forwarded_protocol: synvoid_proxy::ForwardedProtocol,
    upstream_client_registry: Arc<UpstreamClientRegistry>,
    #[cfg(feature = "mesh")] mesh_transport: Option<Arc<MeshTransportManager>>,
    quictunnel_request: impl Fn(
        http::Method,
        &str,
        Option<http::HeaderMap>,
        Option<Bytes>,
        Option<std::time::Duration>,
    )
        -> BoxFuture<'static, anyhow::Result<synvoid_http_client::HttpResponse>>,
    on_upstream_success: impl Fn(),
    on_upstream_failure: impl Fn(),
    on_error_egress: impl Fn(u64),
    mark_image_rights: MarkImageRightsFn,
) -> Result<WireResponse, hyper::Error>
where
    MarkImageRightsFn: Fn(
        Bytes,
        String,
        Option<String>,
        Option<synvoid_config::site::SiteImageRightsConfig>,
    ) -> MarkImageRightsFut,
    MarkImageRightsFut: std::future::Future<Output = Bytes>,
{
    if let Some(streaming) = dispatch_plan.streaming {
        // Phase 60: eggfetch lane. The lane returns a streaming
        // `Response<EggfetchResponseBody>`; `handle_streaming_upstream_response`
        // stays generic over the body type. Request-build failures flow
        // through the same `Err` branch (→502) the legacy transport used.
        let request_result: anyhow::Result<Response<EggfetchResponseBody>> = async {
            let uri: http::Uri = dispatch_plan.upstream_target.url.parse().map_err(|e| {
                anyhow::anyhow!(
                    "eggfetch lane: invalid upstream URL {}: {}",
                    dispatch_plan.upstream_target.url,
                    e
                )
            })?;
            let mut req = http::Request::builder()
                .method(method.clone())
                .uri(uri)
                .body(Full::new(full_body_arc.as_ref().clone()))
                .map_err(|e| anyhow::anyhow!("eggfetch lane: failed to build request: {}", e))?;
            // Mirror the legacy helpers: caller headers replace, not append.
            *req.headers_mut() = streaming.forward_headers;
            streaming
                .client
                .execute(req, Some(dispatch_plan.upstream_target.timeout), None)
                .await
                .map_err(anyhow::Error::from)
        }
        .await;

        return handle_streaming_upstream_response(
            request_result,
            target,
            site_id,
            request_body_size,
            dispatch_plan.headers_to_filter.clone(),
            dispatch_plan.upstream_target.max_response_size,
            alt_svc,
            main_config,
            metrics,
            on_upstream_success,
            on_upstream_failure,
            on_error_egress,
        )
        .await;
    }

    let dispatch_plan_forwarding_client = dispatch_plan.forwarding_client;
    let dispatch_plan_upstream_url = dispatch_plan.upstream_target.url;
    let dispatch_plan_upstream_timeout = dispatch_plan.upstream_target.timeout;
    let dispatch_plan_upstream_max_response_size = dispatch_plan.upstream_target.max_response_size;
    let dispatch_plan_headers_to_filter = dispatch_plan.headers_to_filter;
    let site_proxy_cache = upstream_client_registry.site_proxy_cache(
        &site_id,
        target.site_config.proxy.cache.as_ref(),
    );
    let quictunnel_request = quictunnel_request;
    let mark_image_rights = mark_image_rights;
    handle_buffered_upstream_request(
        target,
        router,
        path,
        site_id,
        method,
        parts,
        full_body_arc,
        dispatch_plan_forwarding_client,
        dispatch_plan_upstream_url,
        dispatch_plan_upstream_timeout,
        dispatch_plan_upstream_max_response_size,
        dispatch_plan_headers_to_filter,
        alt_svc,
        main_config,
        metrics,
        request_body_size,
        client_ip,
        forwarded_protocol,
        site_proxy_cache,
        #[cfg(feature = "mesh")]
        mesh_transport,
        quictunnel_request,
        on_upstream_success,
        on_upstream_failure,
        on_error_egress,
        mark_image_rights,
    )
    .await
}
