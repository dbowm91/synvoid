use bytes::Bytes;
use futures::StreamExt;
use http::Response;
use http_body_util::combinators::BoxBody;
use http_body_util::BodyExt;
use http_body_util::Full;
use std::convert::Infallible;

use synvoid_config::site::SiteSecurityHeadersConfig;

use crate::headers::{
    compute_websocket_accept_key, generate_stealth_timestamp, inject_security_headers,
};

pub type BoxBodyResponse = Response<BoxBody<Bytes, Infallible>>;

/// A failure after response headers arrive. Keep error strings free of upstream
/// URLs, credentials and payloads: adapters may use them for diagnostics.
#[derive(Debug)]
pub enum WireBodyError {
    UpstreamInterrupted,
    ResponseLimitExceeded,
}

impl std::fmt::Display for WireBodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UpstreamInterrupted => "upstream event stream interrupted",
            Self::ResponseLimitExceeded => "upstream event stream exceeded its response size limit",
        })
    }
}

impl std::error::Error for WireBodyError {}

/// Adapt existing infallible bodies without allocating another box. Only
/// the explicitly enabled event-stream lane produces a fallible body.
pub enum WireBody {
    Plain(BoxBody<Bytes, Infallible>),
    Event(BoxBody<Bytes, WireBodyError>),
}

impl http_body::Body for WireBody {
    type Data = Bytes;
    type Error = WireBodyError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        use std::pin::Pin;
        match self.get_mut() {
            Self::Plain(body) => Pin::new(body)
                .poll_frame(cx)
                .map(|frame| frame.map(|result| result.map_err(|never| match never {}))),
            Self::Event(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Plain(body) => body.is_end_stream(),
            Self::Event(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            Self::Plain(body) => body.size_hint(),
            Self::Event(body) => body.size_hint(),
        }
    }
}

pub type WireResponse = Response<WireBody>;

pub fn into_wire_response(response: BoxBodyResponse) -> WireResponse {
    response.map(WireBody::Plain)
}

pub fn wire_build_response_with_alt_svc(
    status: u16,
    body: String,
    content_type: &str,
    alt_svc: &Option<String>,
    config: &synvoid_config::MainConfig,
) -> WireResponse {
    into_wire_response(crate::response_builder::build_response_with_alt_svc(
        status,
        body,
        content_type,
        alt_svc,
        config,
    ))
}

/// Enforce the single-value invariant for `date`/`server` on Canonical H1
/// responses (Phase 75): a relayed upstream value plus a site-generated one
/// must not both reach the wire (duplicate `Date` is a spec violation and
/// the direct-H1 final boundary fail-closes it to 500). The LAST occurrence
/// wins so explicit site policy stays authoritative over relayed values.
/// Single values pass through untouched.
pub fn dedupe_single_value_response_headers<B>(resp: Response<B>) -> Response<B> {
    let (mut parts, body) = resp.into_parts();
    for name in ["date", "server"] {
        if let Some(last) = parts.headers.get_all(name).iter().next_back().cloned() {
            parts.headers.remove(name);
            parts.headers.insert(name, last);
        }
    }
    Response::from_parts(parts, body)
}

/// Convert a body to an infallible body without panicking when the upstream
/// connection fails after the response has started.
pub fn swallow_body_errors<B>(body: B) -> BoxBody<Bytes, Infallible>
where
    B: http_body::Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: std::fmt::Debug + Send + Sync + 'static,
{
    let stream = futures::stream::unfold(body.into_data_stream(), |mut body| async move {
        match body.next().await {
            Some(Ok(bytes)) => Some((Ok(http_body::Frame::data(bytes)), body)),
            Some(Err(error)) => {
                tracing::warn!("Upstream body stream error: {:?}", error);
                None
            }
            None => None,
        }
    });
    http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(stream))
}

pub fn apply_security_headers(
    builder: http::response::Builder,
    security_headers: &SiteSecurityHeadersConfig,
    global_security_headers: bool,
) -> http::response::Builder {
    apply_security_headers_for_origin(builder, security_headers, global_security_headers, None)
}

/// Origin-aware security-header application (audit findings S2 and S5).
///
/// [`SiteSecurityHeadersConfig::resolved_enabled`] is the single owner of the
/// decision: a site that sets `enabled` wins in both directions, and
/// `global_security_headers` is only the default for sites that leave it
/// unset. The request `Origin` is needed because CORS grants are decided per
/// request. Callers without an origin use [`apply_security_headers`], which
/// passes `None` and therefore emits no CORS grant.
pub fn apply_security_headers_for_origin(
    builder: http::response::Builder,
    security_headers: &SiteSecurityHeadersConfig,
    global_security_headers: bool,
    request_origin: Option<&str>,
) -> http::response::Builder {
    let mut builder = builder;
    if security_headers.resolved_enabled(global_security_headers) {
        builder = inject_security_headers(builder, security_headers, request_origin);
    }
    if security_headers.date_header.unwrap_or(true) {
        let jitter = security_headers.date_jitter_seconds.unwrap_or(5);
        builder = builder.header("Date", generate_stealth_timestamp(jitter));
    }
    if let Some(ref token) = security_headers.server_token {
        builder = builder.header("Server", token.as_str());
    }
    builder
}

pub fn build_websocket_response(headers: &http::HeaderMap) -> BoxBodyResponse {
    let ws_key = headers
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let ws_protocols = headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok());

    let accept_key = compute_websocket_accept_key(ws_key);

    let mut builder = Response::builder()
        .status(101)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Accept", accept_key);

    if let Some(protocols) = ws_protocols {
        builder = builder.header("Sec-WebSocket-Protocol", protocols);
    }

    let boxed: BoxBody<Bytes, Infallible> = Full::new(Bytes::new()).boxed();
    builder
        .body(boxed)
        .unwrap_or_else(|_| crate::fallback_error_boxed())
}

pub fn format_secure_http_only_cookie(name: &str, value: &str, max_age_secs: u64) -> String {
    format_http_only_cookie(name, value, max_age_secs, true)
}

/// Format a challenge cookie with a `Secure` attribute only for TLS requests.
pub(crate) fn format_http_only_cookie(
    name: &str,
    value: &str,
    max_age_secs: u64,
    is_tls: bool,
) -> String {
    let secure = if is_tls { "; Secure" } else { "" };
    format!(
        "{}={}; path=/; max-age={}{}; SameSite=Strict; HttpOnly",
        name, value, max_age_secs, secure
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_config::site::{SiteCookieConfig, SiteCorsConfig, SiteSecurityHeadersConfig};

    fn default_security_config() -> SiteSecurityHeadersConfig {
        SiteSecurityHeadersConfig {
            enabled: None,
            strict_transport_security: None,
            content_security_policy: None,
            x_frame_options: None,
            x_content_type_options: None,
            x_xss_protection: None,
            referrer_policy: None,
            permissions_policy: None,
            cache_control: None,
            expect_ct: None,
            x_permitted_cross_domain_policies: None,
            x_download_options: None,
            content_type: None,
            more_clear_headers: vec![],
            cors: SiteCorsConfig::default(),
            cookie: SiteCookieConfig::default(),
            date_header: None,
            date_jitter_seconds: None,
            server_token: None,
            rewrite_upstream_cookies: false,
        }
    }

    #[test]
    fn test_apply_security_headers_hsts() {
        let config = SiteSecurityHeadersConfig {
            enabled: Some(true),
            strict_transport_security: Some("max-age=31536000".to_string()),
            ..default_security_config()
        };
        let builder = http::Response::builder();
        let resp = apply_security_headers(builder, &config, false)
            .body(())
            .unwrap();
        assert_eq!(
            resp.headers().get("strict-transport-security").unwrap(),
            "max-age=31536000"
        );
    }

    #[test]
    fn test_build_websocket_response() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "sec-websocket-key",
            "dGhlIHNhbXBsZSBub25jZQ==".parse().unwrap(),
        );
        let resp = build_websocket_response(&headers);
        assert_eq!(resp.status(), 101);
        assert_eq!(resp.headers().get("upgrade").unwrap(), "websocket");
    }

    #[test]
    fn test_format_secure_http_only_cookie() {
        let cookie = format_secure_http_only_cookie("sid", "abc", 60);
        assert!(cookie.contains("sid=abc"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("HttpOnly"));
    }

    #[test]
    fn pow_cookie_is_secure_only_over_tls() {
        let plaintext = format_http_only_cookie("pow", "proof", 60, false);
        let tls = format_http_only_cookie("pow", "proof", 60, true);

        assert!(!plaintext.contains("Secure"), "{plaintext}");
        assert!(tls.contains("Secure"), "{tls}");
        for cookie in [plaintext, tls] {
            assert!(cookie.contains("SameSite=Strict"), "{cookie}");
            assert!(cookie.contains("HttpOnly"), "{cookie}");
        }
    }

    #[test]
    fn test_dedupe_keeps_last_date_and_server() {
        use http_body_util::BodyExt as _;
        let resp = http::Response::builder()
            .status(200)
            .header("date", "Sun, 06 Nov 1994 08:49:37 GMT")
            .header("server", "upstream")
            .body(http_body_util::Empty::<Bytes>::new().boxed())
            .unwrap();
        let mut resp = resp;
        resp.headers_mut()
            .append("date", "Mon, 07 Nov 1994 08:49:37 GMT".parse().unwrap());
        resp.headers_mut().append("server", "site".parse().unwrap());
        resp.headers_mut().append("x-keep", "1".parse().unwrap());
        resp.headers_mut().append("x-keep", "2".parse().unwrap());
        let deduped = dedupe_single_value_response_headers(resp);
        let date: Vec<_> = deduped.headers().get_all("date").iter().collect();
        assert_eq!(date.len(), 1);
        assert_eq!(date[0], "Mon, 07 Nov 1994 08:49:37 GMT");
        let server: Vec<_> = deduped.headers().get_all("server").iter().collect();
        assert_eq!(server.len(), 1);
        assert_eq!(server[0], "site");
        // Unrelated duplicates are untouched.
        assert_eq!(deduped.headers().get_all("x-keep").iter().count(), 2);
    }

    #[test]
    fn test_dedupe_leaves_single_values_alone() {
        use http_body_util::BodyExt as _;
        let resp = http::Response::builder()
            .status(200)
            .header("date", "Sun, 06 Nov 1994 08:49:37 GMT")
            .header("x-keep", "1")
            .body(http_body_util::Empty::<Bytes>::new().boxed())
            .unwrap();
        let deduped = dedupe_single_value_response_headers(resp);
        assert_eq!(deduped.status(), 200);
        assert_eq!(deduped.headers().get_all("date").iter().count(), 1);
        assert_eq!(deduped.headers().get("x-keep").unwrap(), "1");
    }
}
