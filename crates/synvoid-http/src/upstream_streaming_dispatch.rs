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

use crate::reason_phrase;
use crate::response_helpers::{
    apply_security_headers, wire_build_response_with_alt_svc, WireBody, WireBodyError, WireResponse,
};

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
) -> Result<WireResponse, hyper::Error>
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

            let is_opt_in_sse = target.site_config.proxy.stream_event_responses
                && is_event_stream(&resp_parts.headers);
            let status = resp_parts.status.as_u16();
            let filtered_headers =
                filter_response_headers_buf(&resp_parts.headers, &headers_to_filter);
            let mut builder = Response::builder().status(status);
            for (key, value) in filtered_headers.iter() {
                // Keep SSE on the lazy wire path even when the upstream supplies a
                // length. Downstream framing must preserve a midstream failure.
                if is_opt_in_sse && *key == http::header::CONTENT_LENGTH {
                    continue;
                }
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

            let should_zero_copy =
                is_opt_in_sse || body_len > ZERO_COPY_THRESHOLD || (body_len == 0 && is_chunked);
            if should_zero_copy {
                if body_len > 0
                    && max_response_size
                        .map(|max_size| body_len > max_size as u64)
                        .unwrap_or(false)
                {
                    return Ok(wire_build_response_with_alt_svc(
                        502,
                        "Bad Gateway".to_string(),
                        "text/plain",
                        &alt_svc,
                        &main_config,
                    ));
                }

                let body = synvoid_http_client::eggfetch_transport::SyncBody::new(upstream_body);
                let wire_body = if is_opt_in_sse {
                    WireBody::Event(event_stream_wire_body(body, max_response_size))
                } else {
                    WireBody::Plain(crate::response_helpers::swallow_body_errors(body))
                };
                return Ok(builder.body(wire_body).unwrap_or_else(|_| {
                    wire_build_response_with_alt_svc(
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
                        return Ok(wire_build_response_with_alt_svc(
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
                        .body(WireBody::Plain(
                            http_body_util::Full::new(body_bytes).boxed(),
                        ))
                        .unwrap_or_else(|_| {
                            wire_build_response_with_alt_svc(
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
                        .body(WireBody::Plain(
                            http_body_util::Full::new(Bytes::new()).boxed(),
                        ))
                        .unwrap_or_else(|_| {
                            wire_build_response_with_alt_svc(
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

// Keep one frame in flight and drop the upstream body as soon as it fails
// or the limit is exceeded. The error is not a synthetic SSE data event
// and therefore cannot be mistaken for a successful provider event.
fn event_stream_wire_body<B>(body: B, limit: Option<usize>) -> BoxBody<Bytes, WireBodyError>
where
    B: http_body::Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Send + Sync + 'static,
{
    use futures::StreamExt;
    let stream =
        futures::stream::unfold(Some((body.into_data_stream(), limit)), |state| async move {
            let (mut data, remaining) = state?;
            match data.next().await? {
                Ok(bytes) if remaining.is_some_and(|n| bytes.len() > n) => {
                    tracing::warn!("Upstream event stream exceeded response byte limit");
                    Some((Err(WireBodyError::ResponseLimitExceeded), None))
                }
                Ok(bytes) => {
                    let remaining = remaining.map(|n| n - bytes.len());
                    Some((Ok(http_body::Frame::data(bytes)), Some((data, remaining))))
                }
                Err(_) => {
                    tracing::warn!("Upstream event stream interrupted");
                    Some((Err(WireBodyError::UpstreamInterrupted), None))
                }
            }
        });
    BodyExt::boxed(http_body_util::StreamBody::new(stream))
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
    async fn event_stream_tests_keep_upstream_failure_distinct_from_clean_eof() {
        use super::*;
        use http_body::Frame;
        use http_body_util::StreamBody;

        let payload = Bytes::from_static(b"data: hello\n\n");
        let fixture = |fail| {
            let mut frames = vec![Ok(Frame::data(payload.clone()))];
            if fail {
                frames.push(Err("fixture upstream failure"));
            }
            event_stream_wire_body(StreamBody::new(futures::stream::iter(frames)), None)
        };
        let mut failed = fixture(true);
        assert_eq!(
            failed.frame().await.unwrap().unwrap().into_data().unwrap(),
            payload
        );
        assert!(matches!(
            failed.frame().await,
            Some(Err(WireBodyError::UpstreamInterrupted))
        ));
        assert!(failed.frame().await.is_none());
        let mut clean = fixture(false);
        assert!(clean.frame().await.unwrap().is_ok());
        assert!(clean.frame().await.is_none());
    }

    #[tokio::test]
    async fn event_stream_tests_enforce_cumulative_limit_without_forwarding_overage() {
        use super::*;
        use http_body::Frame;
        use http_body_util::StreamBody;
        use std::convert::Infallible;

        let frames = ["abc", "de", "f"]
            .map(|v| Ok::<_, Infallible>(Frame::data(Bytes::from_static(v.as_bytes()))));
        let mut body =
            event_stream_wire_body(StreamBody::new(futures::stream::iter(frames)), Some(5));
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "abc"
        );
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "de"
        );
        assert!(matches!(
            body.frame().await,
            Some(Err(WireBodyError::ResponseLimitExceeded))
        ));
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn downstream_http2_reports_a_reset_after_the_first_event() {
        use super::*;
        use futures::StreamExt;
        use http_body::Frame;
        use http_body_util::{Empty, StreamBody};
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::{convert::Infallible, time::Duration};

        tokio::time::timeout(Duration::from_secs(5), async {
            let (client_io, server_io) = tokio::io::duplex(65536);
            let (trigger, await_failure) = tokio::sync::oneshot::channel();
            let await_failure = Arc::new(tokio::sync::Mutex::new(Some(await_failure)));
            let data = Bytes::from_static(b"data: first\n\n");
            let fixture_data = data.clone();
            let server = tokio::spawn(
                hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(
                    TokioIo::new(server_io),
                    service_fn(move |_| {
                        let await_failure = await_failure.clone();
                        let data = fixture_data.clone();
                        async move {
                            let gate = await_failure.lock().await.take().expect("one request");
                            let frames = futures::stream::iter([Ok(Frame::data(data))]).chain(
                                futures::stream::once(async move {
                                    gate.await.expect("trigger failure after first frame");
                                    Err("fixture transport failure")
                                }),
                            );
                            let upstream = synvoid_http_client::eggfetch_transport::SyncBody::new(
                                Box::pin(StreamBody::new(frames)),
                            );
                            Ok::<_, Infallible>(Response::new(WireBody::Event(
                                event_stream_wire_body(upstream, None),
                            )))
                        }
                    }),
                ),
            );
            let (mut client, conn) = hyper::client::conn::http2::handshake(
                TokioExecutor::new(),
                TokioIo::new(client_io),
            )
            .await
            .unwrap();
            let driver = tokio::spawn(conn);
            let mut response = client
                .send_request(
                    http::Request::builder()
                        .uri("http://fixture.invalid/")
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response
                    .body_mut()
                    .frame()
                    .await
                    .unwrap()
                    .unwrap()
                    .into_data()
                    .unwrap(),
                data
            );
            trigger.send(()).unwrap();
            assert!(matches!(response.body_mut().frame().await, Some(Err(_))));
            driver.abort();
            server.abort();
        })
        .await
        .expect("loopback HTTP/2 stream did not complete");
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
        use std::convert::Infallible;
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
