use std::convert::Infallible;
use std::sync::Arc;

use ahash::AHashSet;
use bytes::Bytes;
use http::Response;
use http_body_util::combinators::BoxBody;
use http_body_util::BodyExt;

use synvoid_config::MainConfig;
use synvoid_metrics::{
    bandwidth::{BandwidthProtocol, EgressDirection},
    WorkerMetrics,
};
use synvoid_proxy::{apply_response_size_limit, filter_response_headers_buf, RouteTarget};

use crate::response_helpers::apply_security_headers;
use crate::{reason_phrase, response_builder::build_response_with_alt_svc};

pub(crate) fn is_event_stream(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("text/event-stream"))
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_streaming_upstream_response<B>(
    request_result: anyhow::Result<Response<B>>,
    target: RouteTarget,
    site_id: String,
    request_body_size: u64,
    headers_to_filter: AHashSet<http::header::HeaderName>,
    max_response_size: Option<usize>,
    alt_svc: Option<String>,
    main_config: Arc<MainConfig>,
    metrics: Option<Arc<WorkerMetrics>>,
    on_upstream_success: impl Fn(),
    on_upstream_failure: impl Fn(),
    on_error_egress: impl Fn(u64),
) -> Result<Response<BoxBody<Bytes, Infallible>>, hyper::Error>
where
    B: http_body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: std::fmt::Debug + Send + Sync + 'static,
{
    match request_result {
        Ok(upstream_resp) => {
            on_upstream_success();

            let (resp_parts, upstream_body) = upstream_resp.into_parts();
            let body_len = resp_parts
                .headers
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let is_chunked = resp_parts
                .headers
                .get("transfer-encoding")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.contains("chunked"))
                .unwrap_or(false);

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

            let status = resp_parts.status.as_u16();
            let filtered_headers =
                filter_response_headers_buf(&resp_parts.headers, &headers_to_filter);
            let mut builder = Response::builder().status(status);
            for (key, value) in filtered_headers.iter() {
                if let Ok(v) = value.to_str() {
                    builder = builder.header(key.as_str(), v);
                }
            }
            if let Some(alt_svc) = &alt_svc {
                builder = builder.header("Alt-Svc", alt_svc.as_str());
            }
            let builder = apply_security_headers(
                builder,
                &target.site_config.security_headers,
                main_config.security.global_security_headers,
            );

            let should_zero_copy = (target.site_config.proxy.stream_event_responses
                && is_event_stream(&resp_parts.headers))
                || body_len > ZERO_COPY_THRESHOLD
                || (body_len == 0 && is_chunked);
            if should_zero_copy {
                if body_len > 0
                    && max_response_size
                        .map(|max_size| body_len > max_size as u64)
                        .unwrap_or(false)
                {
                    return Ok(build_response_with_alt_svc(
                        502,
                        "Bad Gateway".to_string(),
                        "text/plain",
                        &alt_svc,
                        &main_config,
                    ));
                }

                return Ok(builder
                    .body(crate::response_helpers::swallow_body_errors(
                        synvoid_http_client::eggfetch_transport::SyncBody::new(upstream_body),
                    ))
                    .unwrap_or_else(|_| {
                        build_response_with_alt_svc(
                            500,
                            reason_phrase(500).to_string(),
                            "text/plain",
                            &alt_svc,
                            &main_config,
                        )
                    }));
            }

            match upstream_body.collect().await {
                Ok(collected) => {
                    let body_bytes = collected.to_bytes();
                    if apply_response_size_limit(&body_bytes, max_response_size).is_err() {
                        return Ok(build_response_with_alt_svc(
                            502,
                            "Bad Gateway".to_string(),
                            "text/plain",
                            &alt_svc,
                            &main_config,
                        ));
                    }

                    let body_len = body_bytes.len() as u64;
                    if let Some(m) = &metrics {
                        m.bandwidth.record_egress(
                            body_len,
                            BandwidthProtocol::Http,
                            EgressDirection::Proxied,
                        );
                        m.bandwidth.record_site_egress(&site_id, body_len);
                    }

                    Ok(builder
                        .body(http_body_util::Full::new(body_bytes).boxed())
                        .unwrap_or_else(|_| {
                            build_response_with_alt_svc(
                                500,
                                reason_phrase(500).to_string(),
                                "text/plain",
                                &alt_svc,
                                &main_config,
                            )
                        }))
                }
                Err(e) => {
                    tracing::warn!("Failed to collect upstream body: {:?}", e);
                    Ok(builder
                        .body(http_body_util::Full::new(Bytes::new()).boxed())
                        .unwrap_or_else(|_| {
                            build_response_with_alt_svc(
                                500,
                                reason_phrase(500).to_string(),
                                "text/plain",
                                &alt_svc,
                                &main_config,
                            )
                        }))
                }
            }
        }
        Err(e) => {
            on_upstream_failure();
            tracing::error!("Upstream streaming error: {}", e);
            let error_body = "Bad Gateway".to_string();
            on_error_egress(error_body.len() as u64);
            Ok(build_response_with_alt_svc(
                502,
                error_body,
                "text/plain",
                &alt_svc,
                &main_config,
            ))
        }
    }
}

const ZERO_COPY_THRESHOLD: u64 = 1024 * 1024;

#[cfg(test)]
mod event_stream_tests {
    use super::is_event_stream;
    use http::{header::CONTENT_TYPE, HeaderMap, HeaderValue};

    #[test]
    fn mime_type_selects_sse_independent_of_framing() {
        let mut headers = HeaderMap::new();
        assert!(!is_event_stream(&headers));
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("Text/Event-Stream; charset=utf-8"),
        );
        assert!(is_event_stream(&headers));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert!(!is_event_stream(&headers));
    }

    #[tokio::test]
    async fn enabled_sse_returns_first_frame_before_eof_without_http1_framing_headers() {
        use super::*;
        use futures::StreamExt;
        use http_body::Frame;
        use http_body_util::StreamBody;
        use std::time::Duration;

        let mut site = synvoid_config::site::SiteConfig::default();
        site.proxy.stream_event_responses = true;
        let target = RouteTarget {
            site_id: "fixture".into(),
            upstream: "http://127.0.0.1:8000".into(),
            site_config: Arc::new(site),
            static_handler: None,
            backend_type: synvoid_proxy::BackendType::Upstream,
            backend_socket: None,
            backend_plugin: None,
            tunnel_peer: None,
            tunnel_port: None,
            serverless_function: None,
            php_location_config: None,
            spin_app_name: None,
        };
        let first = Bytes::from_static(b"data: hello\n\n");
        let body = StreamBody::new(
            futures::stream::iter([Ok::<_, Infallible>(Frame::data(first.clone()))])
                .chain(futures::stream::pending()),
        );
        let upstream = Response::builder()
            .version(http::Version::HTTP_2)
            .header(CONTENT_TYPE, "text/event-stream")
            .body(body)
            .unwrap();
        let mut response = tokio::time::timeout(
            Duration::from_secs(1),
            handle_streaming_upstream_response(
                Ok(upstream),
                target,
                "fixture".into(),
                2,
                AHashSet::new(),
                None,
                None,
                Arc::new(MainConfig::default()),
                None,
                || {},
                || {},
                |_| {},
            ),
        )
        .await
        .expect("SSE response must not await upstream EOF")
        .unwrap();
        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), first);
    }
}
