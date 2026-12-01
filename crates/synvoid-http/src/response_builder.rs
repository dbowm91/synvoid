use bytes::Bytes;
use http::Response;
use http_body_util::BodyExt;
use http_body_util::Full;

use synvoid_config::site::SiteSecurityHeadersConfig;
use synvoid_config::MainConfig;

pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "An Error Occurred",
    }
}

pub fn error_body(status: u16) -> &'static [u8] {
    match status {
        400 => b"Bad Request",
        401 => b"Unauthorized",
        403 => b"Forbidden",
        404 => b"Not Found",
        405 => b"Method Not Allowed",
        408 => b"Request Timeout",
        413 => b"Payload Too Large",
        414 => b"URI Too Long",
        429 => b"Too Many Requests",
        431 => b"Request Header Fields Too Large",
        500 => b"Internal Server Error",
        501 => b"Not Implemented",
        502 => b"Bad Gateway",
        503 => b"Service Unavailable",
        504 => b"Gateway Timeout",
        _ => b"An Error Occurred",
    }
}

pub fn error_response_bytes(status: u16) -> Response<Bytes> {
    Response::builder()
        .status(status)
        .body(Bytes::from_static(error_body(status)))
        .unwrap_or_else(|_| Response::new(Bytes::new()))
}

pub fn error_response_full(status: u16) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::from_static(error_body(status))))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

pub fn error_response_boxed(
    status: u16,
) -> Response<http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>> {
    use http_body_util::BodyExt;
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::from_static(error_body(status))).boxed())
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

pub fn fallback_error_bytes() -> Response<Bytes> {
    error_response_bytes(500)
}

pub fn fallback_error_full() -> Response<Full<Bytes>> {
    error_response_full(500)
}

pub fn fallback_error_boxed(
) -> Response<http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>> {
    error_response_boxed(500)
}

pub fn internal_server_error_bytes() -> Response<Bytes> {
    error_response_bytes(500)
}

pub fn internal_server_error_full() -> Response<Full<Bytes>> {
    error_response_full(500)
}

pub fn service_unavailable_full() -> Response<Full<Bytes>> {
    error_response_full(503)
}

pub fn bad_gateway_bytes() -> Response<Bytes> {
    error_response_bytes(502)
}

pub fn bad_gateway_full() -> Response<Full<Bytes>> {
    error_response_full(502)
}

/// Apply the redirect/error header set, with the site's resolved `enabled`
/// as the single owner of the decision (audit finding S5).
fn apply_site_header_set(
    mut builder: http::response::Builder,
    site_headers: Option<&SiteSecurityHeadersConfig>,
    global_security_headers: bool,
) -> http::response::Builder {
    let enabled = site_headers
        .map(|site| site.resolved_enabled(global_security_headers))
        .unwrap_or(global_security_headers);
    if !enabled {
        return builder;
    }

    match site_headers {
        Some(site) => {
            // Site values win; the baseline trio fills only the gaps, so a
            // redirect keeps the policy it had before this change while a
            // site that sets a value still overrides it.
            builder = crate::headers::inject_security_headers(builder, site, None);
            if site.cache_control.is_none() {
                builder = builder.header("Cache-Control", "no-store, no-cache, must-revalidate");
            }
            if site.x_content_type_options.is_none() {
                builder = builder.header("X-Content-Type-Options", "nosniff");
            }
            if site.x_frame_options.is_none() {
                builder = builder.header("X-Frame-Options", "DENY");
            }
        }
        None => {
            builder = builder
                .header("Cache-Control", "no-store, no-cache, must-revalidate")
                .header("X-Content-Type-Options", "nosniff")
                .header("X-Frame-Options", "DENY");
        }
    }
    builder
}

pub fn build_response_with_alt_svc(
    status: u16,
    body: String,
    content_type: &str,
    alt_svc: &Option<String>,
    main_config: &MainConfig,
) -> Response<BoxBody> {
    build_response_with_alt_svc_site(status, body, content_type, alt_svc, main_config, None)
}

/// Site-aware variant of [`build_response_with_alt_svc`] (audit finding S5).
///
/// The site's resolved `enabled` decides whether headers are emitted, so a
/// redirect or error page carries the same policy as a proxied response.
pub fn build_response_with_alt_svc_site(
    status: u16,
    body: String,
    content_type: &str,
    alt_svc: &Option<String>,
    main_config: &MainConfig,
    site_headers: Option<&SiteSecurityHeadersConfig>,
) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .header("Content-Length", body.len());

    if let Some(alt_svc) = alt_svc {
        builder = builder.header("Alt-Svc", alt_svc.as_str());
    }

    builder = apply_site_header_set(
        builder,
        site_headers,
        main_config.security.global_security_headers,
    );

    builder = builder.header("Date", crate::headers::generate_stealth_timestamp(5));

    builder
        .body(Full::new(Bytes::from(body)).boxed())
        .unwrap_or_else(|_| crate::fallback_error_boxed())
}

pub fn build_response_with_cookie(
    status: u16,
    body: String,
    content_type: &str,
    cookie: &str,
    alt_svc: &Option<String>,
    main_config: &MainConfig,
) -> Response<BoxBody> {
    build_response_with_cookie_site(
        status,
        body,
        content_type,
        cookie,
        alt_svc,
        main_config,
        None,
    )
}

/// Site-aware variant of [`build_response_with_cookie`] (audit finding S5).
pub fn build_response_with_cookie_site(
    status: u16,
    body: String,
    content_type: &str,
    cookie: &str,
    alt_svc: &Option<String>,
    main_config: &MainConfig,
    site_headers: Option<&SiteSecurityHeadersConfig>,
) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .header("Content-Length", body.len())
        .header("Set-Cookie", cookie);

    if let Some(alt_svc) = alt_svc {
        builder = builder.header("Alt-Svc", alt_svc.as_str());
    }

    builder = apply_site_header_set(
        builder,
        site_headers,
        main_config.security.global_security_headers,
    );

    builder = builder.header("Date", crate::headers::generate_stealth_timestamp(5));

    builder
        .body(Full::new(Bytes::from(body)).boxed())
        .unwrap_or_else(|_| crate::fallback_error_boxed())
}

/// A redirect that carries the same security headers as a proxied response
/// (audit finding S5).
pub fn build_redirect_response(
    status: u16,
    location: &str,
    site_headers: Option<&SiteSecurityHeadersConfig>,
    main_config: &MainConfig,
) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(status)
        .header("Location", location)
        .header("Content-Length", 0);

    builder = apply_site_header_set(
        builder,
        site_headers,
        main_config.security.global_security_headers,
    );

    builder = builder.header("Date", crate::headers::generate_stealth_timestamp(5));

    builder
        .body(Full::new(Bytes::new()).boxed())
        .unwrap_or_else(|_| crate::fallback_error_boxed())
}

pub fn build_json_response(
    status: u16,
    body: String,
    alt_svc: &Option<String>,
    main_config: &MainConfig,
) -> Response<BoxBody> {
    build_response_with_alt_svc(status, body, "application/json", alt_svc, main_config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reason_phrase_known_codes() {
        assert_eq!(reason_phrase(200), "OK");
        assert_eq!(reason_phrase(400), "Bad Request");
        assert_eq!(reason_phrase(401), "Unauthorized");
        assert_eq!(reason_phrase(403), "Forbidden");
        assert_eq!(reason_phrase(404), "Not Found");
        assert_eq!(reason_phrase(405), "Method Not Allowed");
        assert_eq!(reason_phrase(408), "Request Timeout");
        assert_eq!(reason_phrase(413), "Payload Too Large");
        assert_eq!(reason_phrase(414), "URI Too Long");
        assert_eq!(reason_phrase(429), "Too Many Requests");
        assert_eq!(reason_phrase(431), "Request Header Fields Too Large");
        assert_eq!(reason_phrase(500), "Internal Server Error");
        assert_eq!(reason_phrase(501), "Not Implemented");
        assert_eq!(reason_phrase(502), "Bad Gateway");
        assert_eq!(reason_phrase(503), "Service Unavailable");
        assert_eq!(reason_phrase(504), "Gateway Timeout");
    }

    #[test]
    fn test_reason_phrase_unknown_code() {
        assert_eq!(reason_phrase(999), "An Error Occurred");
        assert_eq!(reason_phrase(0), "An Error Occurred");
    }

    #[test]
    fn test_error_body_matches_reason_phrase() {
        for code in [
            400, 401, 403, 404, 405, 408, 413, 414, 429, 431, 500, 501, 502, 503, 504,
        ] {
            assert_eq!(error_body(code), reason_phrase(code).as_bytes());
        }
    }

    #[test]
    fn test_error_response_bytes_status() {
        let resp = error_response_bytes(500);
        assert_eq!(resp.status(), 500);
        assert_eq!(resp.body(), &Bytes::from_static(b"Internal Server Error"));
    }

    #[test]
    fn test_error_response_full_status() {
        let resp = error_response_full(503);
        assert_eq!(resp.status(), 503);
    }

    #[test]
    fn test_error_response_boxed_status() {
        let resp = error_response_boxed(502);
        assert_eq!(resp.status(), 502);
    }

    #[test]
    fn test_fallback_responses_are_500() {
        let resp = fallback_error_bytes();
        assert_eq!(resp.status(), 500);

        let resp = fallback_error_full();
        assert_eq!(resp.status(), 500);

        let resp = fallback_error_boxed();
        assert_eq!(resp.status(), 500);

        let resp = internal_server_error_bytes();
        assert_eq!(resp.status(), 500);

        let resp = internal_server_error_full();
        assert_eq!(resp.status(), 500);
    }

    #[test]
    fn test_service_unavailable() {
        let resp = service_unavailable_full();
        assert_eq!(resp.status(), 503);
    }

    #[test]
    fn test_bad_gateway() {
        let resp = bad_gateway_bytes();
        assert_eq!(resp.status(), 502);

        let resp = bad_gateway_full();
        assert_eq!(resp.status(), 502);
    }

    fn make_test_config() -> MainConfig {
        MainConfig::default()
    }

    #[test]
    fn test_build_response_with_alt_svc_basic() {
        let config = make_test_config();
        let resp =
            build_response_with_alt_svc(200, "test body".to_string(), "text/plain", &None, &config);
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get("Content-Type"),
            Some(&http::header::HeaderValue::from_static("text/plain"))
        );
    }

    #[test]
    fn test_build_response_with_alt_svc_with_alt_svc_header() {
        let config = make_test_config();
        let resp = build_response_with_alt_svc(
            200,
            "test body".to_string(),
            "text/plain",
            &Some("h2=\":8080\"".to_string()),
            &config,
        );
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get("Alt-Svc"),
            Some(&http::header::HeaderValue::from_static("h2=\":8080\""))
        );
    }

    #[test]
    fn test_build_response_with_cookie() {
        let config = make_test_config();
        let resp = build_response_with_cookie(
            200,
            "test body".to_string(),
            "text/plain",
            "session=abc123",
            &None,
            &config,
        );
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get("Set-Cookie"),
            Some(&http::header::HeaderValue::from_static("session=abc123"))
        );
    }

    #[test]
    fn test_build_json_response() {
        let config = make_test_config();
        let resp = build_json_response(200, r#"{"key":"value"}"#.to_string(), &None, &config);
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get("Content-Type"),
            Some(&http::header::HeaderValue::from_static("application/json"))
        );
    }

    #[test]
    fn site_headers_apply_to_redirects() {
        let mut config = make_test_config();
        config.security.global_security_headers = false;

        let site_on = SiteSecurityHeadersConfig {
            enabled: Some(true),
            ..Default::default()
        };
        let resp =
            build_redirect_response(302, "https://example.com/next", Some(&site_on), &config);
        assert_eq!(resp.status(), 302);
        assert_eq!(
            resp.headers().get("location").unwrap(),
            "https://example.com/next"
        );
        assert_eq!(
            resp.headers().get("x-frame-options").unwrap(),
            "DENY",
            "a site that turns headers on beats the global flag"
        );
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );

        let site_off = SiteSecurityHeadersConfig {
            enabled: Some(false),
            ..Default::default()
        };
        config.security.global_security_headers = true;
        let resp =
            build_redirect_response(302, "https://example.com/next", Some(&site_off), &config);
        assert!(
            resp.headers().get("x-frame-options").is_none(),
            "an explicit site false wins over the global flag"
        );
        assert!(
            resp.headers().get("cache-control").is_none(),
            "no header survives an explicit site disable"
        );

        // Without a site the global flag still decides, as before.
        let resp = build_redirect_response(302, "https://example.com/next", None, &config);
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    }
}
