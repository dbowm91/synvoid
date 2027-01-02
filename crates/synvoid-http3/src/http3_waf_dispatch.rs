use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{header, Response, StatusCode};
use metrics::counter;

use synvoid_metrics::bandwidth::{BandwidthProtocol, BandwidthTracker, EgressDirection};
use synvoid_metrics::{record_stall_timeout, StallPermit};
use synvoid_waf::WafDecision;

use crate::http3_body::{
    build_json_error_response, build_waf_block_response, send_response_with_body,
    Http3RequestStream,
};
use synvoid_http::headers::generate_stealth_timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http3WafDecisionOutcome {
    Continue,
    EarlyReturn,
}

fn build_html_response(status: StatusCode, extra_headers: &[(&str, String)]) -> Response<()> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html")
        .header(header::DATE, generate_stealth_timestamp(5));
    for (name, value) in extra_headers {
        builder = builder.header(*name, value.as_str());
    }
    builder.body(()).unwrap_or_else(|_| {
        tracing::error!("Failed to build HTTP/3 response headers");
        Response::new(())
    })
}

fn record_bandwidth_egress(
    bandwidth: Option<&Arc<BandwidthTracker>>,
    site_id: Option<&str>,
    body_len: u64,
    direction: EgressDirection,
) {
    if let Some(bw) = bandwidth {
        bw.record_egress(body_len, BandwidthProtocol::Http3, direction);
        if let Some(site_id) = site_id {
            bw.record_site_egress(site_id, body_len);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn maybe_handle_http3_waf_decision<W, TarpitFn>(
    decision: WafDecision,
    site_id: Option<&str>,
    request_stream: &mut W,
    bandwidth: Option<&Arc<BandwidthTracker>>,
    stall_timeout: Duration,
    max_stalled_requests: u32,
    generate_tarpit_html: TarpitFn,
) -> Result<Http3WafDecisionOutcome, W::Error>
where
    W: Http3RequestStream,
    TarpitFn: FnOnce(&str) -> String,
{
    // Unified disposition counter on the canonical class vocabulary,
    // mirroring the HTTP/1 dispatch. Non-allow only; bounded labels.
    // Note: HTTP/3 Stall-then-timeout ultimately continues, but the Stall
    // enforcement itself is still observed here.
    let class = decision.class();
    if class.is_terminal() {
        counter!("synvoid.http3.enforcement_class_total", "class" => class.as_str()).increment(1);
    }
    match decision {
        WafDecision::Pass => Ok(Http3WafDecisionOutcome::Continue),
        WafDecision::Stall => {
            counter!("synvoid.http3.requests.stalled").increment(1);
            let permit = match StallPermit::try_new(max_stalled_requests) {
                Some(p) => p,
                None => {
                    counter!("synvoid.http3.requests.stall_capped").increment(1);
                    tracing::warn!(
                        max_stalled = max_stalled_requests,
                        "HTTP/3 stall rejected due to concurrency cap"
                    );
                    let body = r#"{"error":"Too many requests"}"#;
                    let body_len = body.len() as u64;
                    record_bandwidth_egress(bandwidth, site_id, body_len, EgressDirection::Blocked);
                    let response = build_json_error_response(StatusCode::TOO_MANY_REQUESTS);
                    send_response_with_body(request_stream, response, Bytes::from(body)).await?;
                    request_stream.finish().await?;
                    return Ok(Http3WafDecisionOutcome::EarlyReturn);
                }
            };
            tokio::time::sleep(stall_timeout).await;
            drop(permit);
            record_stall_timeout();
            tracing::debug!("Stall timeout reached");
            Ok(Http3WafDecisionOutcome::Continue)
        }
        WafDecision::Drop => {
            counter!("synvoid.http3.blackhole_drop").increment(1);
            Ok(Http3WafDecisionOutcome::EarlyReturn)
        }
        WafDecision::Block(status, _) => {
            counter!("synvoid.http3.requests.blocked").increment(1);
            let (response, body) = build_waf_block_response(status);
            record_bandwidth_egress(
                bandwidth,
                site_id,
                body.len() as u64,
                EgressDirection::Blocked,
            );
            send_response_with_body(request_stream, response, body).await?;
            request_stream.finish().await?;
            Ok(Http3WafDecisionOutcome::EarlyReturn)
        }
        WafDecision::Challenge(_type, html) => {
            counter!("synvoid.http3.requests.challenged").increment(1);
            let body_len = html.len() as u64;
            record_bandwidth_egress(bandwidth, site_id, body_len, EgressDirection::Challenged);
            let response = build_html_response(StatusCode::OK, &[]);
            send_response_with_body(request_stream, response, Bytes::from(html)).await?;
            request_stream.finish().await?;
            Ok(Http3WafDecisionOutcome::EarlyReturn)
        }
        WafDecision::ChallengeWithCookie {
            challenge_type: _,
            html,
            session_cookie_name,
            session_cookie_value,
            session_cookie_max_age,
        } => {
            counter!("synvoid.http3.requests.challenged").increment(1);
            let body_len = html.len() as u64;
            record_bandwidth_egress(bandwidth, site_id, body_len, EgressDirection::Challenged);
            let cookie = format!(
                "{}={}; path=/; max-age={}; Secure; SameSite=Strict; HttpOnly",
                session_cookie_name, session_cookie_value, session_cookie_max_age
            );
            let response = build_html_response(StatusCode::OK, &[("Set-Cookie", cookie)]);
            send_response_with_body(request_stream, response, Bytes::from(html)).await?;
            request_stream.finish().await?;
            Ok(Http3WafDecisionOutcome::EarlyReturn)
        }
        WafDecision::Tarpit(tar_path) => {
            counter!("synvoid.http3.requests.tarpitted").increment(1);
            let html = generate_tarpit_html(&tar_path);
            let body_len = html.len() as u64;
            record_bandwidth_egress(bandwidth, site_id, body_len, EgressDirection::Blocked);
            let response = build_html_response(StatusCode::OK, &[]);
            send_response_with_body(request_stream, response, Bytes::from(html)).await?;
            request_stream.finish().await?;
            Ok(Http3WafDecisionOutcome::EarlyReturn)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockRequestStream {
        response_sent: AtomicBool,
        data_sent: AtomicBool,
        finished: AtomicBool,
        response: Option<Response<()>>,
        body: Option<Bytes>,
    }

    impl MockRequestStream {
        fn new() -> Self {
            Self {
                response_sent: AtomicBool::new(false),
                data_sent: AtomicBool::new(false),
                finished: AtomicBool::new(false),
                response: None,
                body: None,
            }
        }
    }

    #[async_trait::async_trait]
    impl Http3RequestStream for MockRequestStream {
        type Error = Infallible;

        async fn recv_data(&mut self) -> Result<Option<Bytes>, Infallible> {
            Ok(None)
        }
        async fn send_response(&mut self, response: Response<()>) -> Result<(), Infallible> {
            self.response = Some(response);
            self.response_sent.store(true, Ordering::Relaxed);
            Ok(())
        }
        async fn send_data(&mut self, body: Bytes) -> Result<(), Infallible> {
            self.body = Some(body);
            self.data_sent.store(true, Ordering::Relaxed);
            Ok(())
        }
        async fn finish(&mut self) -> Result<(), Infallible> {
            self.finished.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    #[tokio::test]
    async fn http3_block_response_is_generic_and_not_cacheable() {
        for (status, expected, reason) in [
            (403, StatusCode::FORBIDDEN, "Forbidden"),
            (404, StatusCode::NOT_FOUND, "Not Found"),
            (429, StatusCode::TOO_MANY_REQUESTS, "Too Many Requests"),
            (0, StatusCode::FORBIDDEN, "Forbidden"),
        ] {
            let mut stream = MockRequestStream::new();
            let outcome = maybe_handle_http3_waf_decision(
                WafDecision::Block(status, "private policy note".to_owned()),
                Some("fixture.test"),
                &mut stream,
                None,
                Duration::ZERO,
                1,
                |_| panic!("hard block must not render a tarpit"),
            )
            .await
            .unwrap();

            assert_eq!(outcome, Http3WafDecisionOutcome::EarlyReturn);
            let response = stream.response.unwrap();
            assert_eq!(response.status(), expected);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                response.headers()[header::X_CONTENT_TYPE_OPTIONS],
                "nosniff"
            );
            let body: serde_json::Value = serde_json::from_slice(&stream.body.unwrap()).unwrap();
            assert_eq!(body, serde_json::json!({"error": reason}));
            assert!(stream.finished.load(Ordering::Relaxed));
        }
    }

    #[tokio::test]
    async fn http3_stall_allows_when_below_limit() {
        let mut stream = MockRequestStream::new();

        let result = maybe_handle_http3_waf_decision(
            WafDecision::Stall,
            Some("test.example.com"),
            &mut stream,
            None,
            Duration::from_millis(10),
            u32::MAX,
            |_path| "tarpit".to_string(),
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), Http3WafDecisionOutcome::Continue);
    }

    #[tokio::test]
    async fn http3_stall_returns_429_when_limit_reached() {
        // Acquire permits up to the limit
        let mut permits = Vec::new();
        for _ in 0..100 {
            permits.push(StallPermit::try_new(u32::MAX).unwrap());
        }
        let mut stream = MockRequestStream::new();

        let result = maybe_handle_http3_waf_decision(
            WafDecision::Stall,
            Some("test.example.com"),
            &mut stream,
            None,
            Duration::from_millis(10),
            100,
            |_path| "tarpit".to_string(),
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), Http3WafDecisionOutcome::EarlyReturn);
        assert!(stream.response_sent.load(Ordering::Relaxed));
        assert!(stream.data_sent.load(Ordering::Relaxed));
        assert!(stream.finished.load(Ordering::Relaxed));
        drop(permits);
    }

    #[tokio::test]
    async fn http3_stall_releases_permit_after_completion() {
        let mut stream = MockRequestStream::new();

        let result = maybe_handle_http3_waf_decision(
            WafDecision::Stall,
            Some("test.example.com"),
            &mut stream,
            None,
            Duration::from_millis(10),
            u32::MAX,
            |_path| "tarpit".to_string(),
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), Http3WafDecisionOutcome::Continue);
    }

    #[tokio::test]
    async fn http3_stall_uses_configured_stall_limit() {
        // Acquire permits up to the limit
        let mut permits = Vec::new();
        for _ in 0..2 {
            permits.push(StallPermit::try_new(u32::MAX).unwrap());
        }
        let mut stream = MockRequestStream::new();

        let result = maybe_handle_http3_waf_decision(
            WafDecision::Stall,
            Some("test.example.com"),
            &mut stream,
            None,
            Duration::from_millis(10),
            2,
            |_path| "tarpit".to_string(),
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), Http3WafDecisionOutcome::EarlyReturn);
        assert!(stream.response_sent.load(Ordering::Relaxed));
        drop(permits);
    }

    #[tokio::test]
    async fn http3_stall_pass_continues_immediately() {
        let mut stream = MockRequestStream::new();

        let result = maybe_handle_http3_waf_decision(
            WafDecision::Pass,
            Some("test.example.com"),
            &mut stream,
            None,
            Duration::from_millis(10),
            100,
            |_path| "tarpit".to_string(),
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), Http3WafDecisionOutcome::Continue);
        assert!(!stream.response_sent.load(Ordering::Relaxed));
    }

    #[test]
    fn stall_permit_try_new_succeeds_below_limit() {
        let _permit = StallPermit::try_new(u32::MAX);
        assert!(
            _permit.is_some(),
            "try_new(u32::MAX) should always succeed unless counter is at u32::MAX"
        );
    }

    #[test]
    fn stall_permit_try_new_fails_at_limit() {
        // Hold a permit to guarantee the active count is >= 1.
        let guard = StallPermit::try_new(u32::MAX).unwrap();
        // try_new(1) must fail because the active count is >= 1 == limit.
        assert!(
            StallPermit::try_new(1).is_none(),
            "try_new(1) must fail when active count >= 1"
        );
        drop(guard);
    }

    #[test]
    fn stall_permit_drops_release_counter() {
        let before = synvoid_metrics::get_active_stalled_requests();
        let permit = StallPermit::try_new(u32::MAX).unwrap();
        let after_acquire = synvoid_metrics::get_active_stalled_requests();
        assert!(
            after_acquire > before,
            "counter must increase after acquiring a permit: before={before}, after_acquire={after_acquire}"
        );
        drop(permit);
        let after_drop = synvoid_metrics::get_active_stalled_requests();
        assert!(
            after_drop < after_acquire,
            "counter must decrease after dropping a permit: after_acquire={after_acquire}, after_drop={after_drop}"
        );
    }
}
