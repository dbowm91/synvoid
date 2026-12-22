use std::future::Future;
use std::sync::Arc;

use bytes::Bytes;
use futures::future::BoxFuture;
use http::Response;
use http_body_util::BodyExt;
use http_body_util::Full;

use synvoid_config::MainConfig;
use synvoid_http_client::eggfetch_transport::{native_to_httpresponse, EggfetchUpstreamClient};
#[cfg(feature = "mesh")]
use synvoid_mesh::mesh::transport::MeshTransportManager;
use synvoid_metrics::bandwidth::{BandwidthProtocol, EgressDirection};
use synvoid_metrics::WorkerMetrics;

use synvoid_proxy::{apply_response_size_limit, filter_response_headers_buf};
use synvoid_proxy::{ForwardedProtocol, RouteTarget, Router, SiteProxyCacheHandle};

use crate::upstream_buffered_proxy_cache::{
    maybe_store_proxy_cache, record_proxy_cache_lookup_miss, should_consult_proxy_cache,
    try_proxy_cache_hit,
};

use crate::response_helpers::{
    apply_security_headers_for_origin, wire_build_response_with_alt_svc, WireBody, WireResponse,
};
use crate::upstream_response_transform::{
    rewrite_upstream_cookies_if_enabled, transform_upstream_response,
};
use crate::upstream_streaming_dispatch::{handle_streaming_upstream_response, is_event_stream};

#[allow(clippy::too_many_arguments)]
pub async fn handle_buffered_upstream_request<MarkImageRightsFn, MarkImageRightsFut>(
    target: RouteTarget,
    router: Arc<Router>,
    path: String,
    site_id: String,
    method: http::Method,
    parts: http::request::Parts,
    full_body_arc: Arc<Bytes>,
    forwarding_client: Arc<EggfetchUpstreamClient>,
    upstream_url: String,
    upstream_timeout: std::time::Duration,
    upstream_max_response_size: Option<usize>,
    headers_to_filter: ahash::AHashSet<http::header::HeaderName>,
    alt_svc: Option<String>,
    main_config: Arc<MainConfig>,
    metrics: Option<Arc<WorkerMetrics>>,
    request_body_size: u64,
    client_ip: std::net::IpAddr,
    forwarded_protocol: ForwardedProtocol,
    site_proxy_cache: Option<Arc<SiteProxyCacheHandle>>,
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
    MarkImageRightsFut: Future<Output = Bytes>,
{
    // Phase 01 (TLS convergence): the buffered upstream path now forwards the
    // canonical `X-Forwarded-*` set like the streaming path does. Previously
    // this function sent only method/url/body and dropped client headers,
    // which diverged from `HttpsServer`'s streaming dispatch that built
    // forward headers explicitly.
    let forward_headers = synvoid_proxy::build_forward_headers(
        client_ip,
        &parts.headers,
        target
            .site_config
            .proxy
            .headers
            .as_ref()
            .unwrap_or(&synvoid_config::site::ProxyHeadersConfig::default()),
        forwarded_protocol,
    );
    let quictunnel_upstream = synvoid_http_client::is_quictunnel_url(&target.upstream);
    let consult_proxy_cache = should_consult_proxy_cache(
        site_proxy_cache.as_deref(),
        &method,
        &parts.headers,
        target.site_config.proxy.stream_event_responses,
        quictunnel_upstream,
    );

    let mut cache_hit = false;
    let resp = if consult_proxy_cache {
        if let Some(handle) = site_proxy_cache.as_ref() {
            if let Some(hit) = try_proxy_cache_hit(
                handle,
                &method,
                &path,
                &site_id,
                &parts.headers,
                forwarded_protocol,
            )
            .await
            {
                cache_hit = true;
                Some(Ok(hit))
            } else {
                record_proxy_cache_lookup_miss();
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let resp = if let Some(already) = resp {
        already
    } else if quictunnel_upstream {
        quictunnel_request(
            method.clone(),
            &upstream_url,
            Some(forward_headers),
            Some(full_body_arc.as_ref().clone()),
            Some(upstream_timeout),
        )
        .await
    } else if target.site_config.proxy.stream_event_responses {
        // Keep the inbound body buffered and its prior WAF pass intact. Only
        // upstream response headers decide whether to start an SSE stream.
        let result: anyhow::Result<_> = async {
            let req = http::Request::builder()
                .method(method.clone())
                .uri(&upstream_url)
                .body(Full::new(full_body_arc.as_ref().clone()))?;
            let (mut req_parts, body) = req.into_parts();
            req_parts.headers = forward_headers;
            Ok(forwarding_client
                .execute(
                    http::Request::from_parts(req_parts, body),
                    Some(upstream_timeout),
                    None,
                )
                .await?)
        }
        .await;
        match result {
            Ok(response) if is_event_stream(response.headers()) => {
                return handle_streaming_upstream_response(
                    Ok(response),
                    target,
                    site_id,
                    request_body_size,
                    headers_to_filter,
                    upstream_max_response_size,
                    alt_svc,
                    main_config,
                    metrics,
                    on_upstream_success,
                    on_upstream_failure,
                    on_error_egress,
                )
                .await;
            }
            Ok(response) => Ok(native_to_httpresponse(response, None).await),
            Err(error) => Err(error),
        }
    } else {
        // Phase 60: eggfetch lane. `max_response_size` stays enforced by the
        // post-hoc `apply_response_size_limit` check below (→502), exactly
        // like the legacy path which collected unbounded (`from_hyper`
        // with `None`) and checked after: passing the limit into the lane
        // would map oversize to 200-empty instead.
        forwarding_client
            .send_buffered(
                method.clone(),
                &upstream_url,
                Some(full_body_arc.as_ref().clone()),
                forward_headers,
                Some(upstream_timeout),
                None,
            )
            .await
    };

    match resp {
        Ok(resp) => {
            on_upstream_success();

            if consult_proxy_cache && !cache_hit {
                if let Some(handle) = site_proxy_cache.as_ref() {
                    maybe_store_proxy_cache(
                        handle,
                        &method,
                        &path,
                        &site_id,
                        &parts.headers,
                        forwarded_protocol,
                        &resp,
                    );
                }
            }

            let status = resp.status_code();
            let content_type = resp
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let last_modified = resp
                .headers
                .get("last-modified")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let headers: http::HeaderMap =
                filter_response_headers_buf(&resp.headers, &headers_to_filter);
            let body = resp.body;
            if apply_response_size_limit(&body, upstream_max_response_size).is_err() {
                return Ok(wire_build_response_with_alt_svc(
                    502,
                    "Bad Gateway".to_string(),
                    "text/plain",
                    &alt_svc,
                    &main_config,
                ));
            }

            let accept_encoding = parts
                .headers
                .get("accept-encoding")
                .and_then(|v: &http::HeaderValue| v.to_str().ok())
                .map(|s| s.to_string());
            let transformed = transform_upstream_response(
                target.clone(),
                router.clone(),
                path.clone(),
                site_id.clone(),
                headers,
                body,
                status,
                content_type,
                last_modified,
                accept_encoding,
                #[cfg(feature = "mesh")]
                mesh_transport.clone(),
                mark_image_rights,
            )
            .await;
            let body = transformed.body;
            let body_len = transformed.body_len;
            let mut headers = transformed.headers;

            if let Some(m) = &metrics {
                m.bandwidth
                    .record_proxied(request_body_size, body_len, &target.upstream);
                m.bandwidth
                    .record_site_proxied(&site_id, request_body_size, body_len);
                m.bandwidth.record_egress(
                    body_len,
                    BandwidthProtocol::Http,
                    EgressDirection::Proxied,
                );
                m.bandwidth.record_site_egress(&site_id, body_len);
            }

            let mut builder = Response::builder().status(status);
            for (key, value) in headers.iter() {
                if let (Ok(k), Ok(v)) = (
                    http::header::HeaderName::from_bytes(key.as_str().as_bytes()),
                    http::HeaderValue::from_bytes(value.as_bytes()),
                ) {
                    builder = builder.header(k, v);
                }
            }

            if let Some(alt_svc) = &alt_svc {
                builder = builder.header("Alt-Svc", alt_svc.as_str());
            }

            // Audit finding S6a: cookie hardening is opt-in per site and
            // runs after the upstream headers have been filtered.
            let request_host = parts
                .headers
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            rewrite_upstream_cookies_if_enabled(
                &mut headers,
                request_host,
                matches!(forwarded_protocol, ForwardedProtocol::Https),
                target.site_config.security_headers.rewrite_upstream_cookies,
            );

            // Audit finding S2: CORS needs the request Origin, so the grant
            // is decided here where the request is still in hand.
            let request_origin = parts
                .headers
                .get(http::header::ORIGIN)
                .and_then(|value| value.to_str().ok());
            builder = apply_security_headers_for_origin(
                builder,
                &target.site_config.security_headers,
                main_config.security.global_security_headers,
                request_origin,
            );

            Ok(builder
                .body(WireBody::Plain(Full::new(body).boxed()))
                .unwrap_or_else(|_| {
                    wire_build_response_with_alt_svc(
                        500,
                        crate::reason_phrase(500).to_string(),
                        "text/plain",
                        &alt_svc,
                        &main_config,
                    )
                }))
        }
        Err(e) => {
            on_upstream_failure();
            tracing::error!("Upstream error: {}", e);
            let error_body = "Bad Gateway".to_string();
            on_error_egress(error_body.len() as u64);
            Ok(wire_build_response_with_alt_svc(
                502,
                error_body,
                "text/plain",
                &alt_svc,
                &main_config,
            ))
        }
    }
}
