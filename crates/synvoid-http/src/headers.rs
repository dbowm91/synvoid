use chrono::Utc;
use rand::Rng;
use synvoid_config::site::{SiteCorsConfig, SiteSecurityHeadersConfig};

/// The `Access-Control-Allow-Origin` decision for one request (audit
/// finding S2).
///
/// A configured origin is an allowlist entry, never a blind echo: the header
/// is emitted only when the request's own `Origin` matches it.
#[derive(Debug, PartialEq, Eq)]
pub enum CorsOriginDecision<'a> {
    /// Echo this exact request origin.
    Echo(&'a str),
    /// `*` is configured and `allow_wildcard_cors` permits it.
    Wildcard,
    /// No CORS grant: no `Access-Control-Allow-Origin` at all.
    None,
}

/// The host of an origin, or `None` when it is not `scheme://host[:port]`.
fn origin_host(origin: &str) -> Option<&str> {
    let authority = origin.split_once("://").map(|(_, rest)| rest)?;
    let authority = authority.split('/').next().unwrap_or(authority);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(bracketed) = authority.strip_prefix('[') {
        return bracketed.split_once(']').map(|(host, _)| host);
    }
    Some(authority.split(':').next().unwrap_or(authority))
}

/// `*.suffix` matches exactly one label: `a.example.com` yes,
/// `a.b.example.com` no (audit finding S2).
fn wildcard_suffix_matches(configured: &str, origin: &str) -> bool {
    let Some(suffix) = configured.strip_prefix("*.") else {
        return false;
    };
    let Some(host) = origin_host(origin) else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
    if suffix.is_empty() {
        return false;
    }
    match host
        .strip_suffix(&suffix)
        .and_then(|prefix| prefix.strip_suffix('.'))
    {
        Some(label) => !label.is_empty() && !label.contains('.'),
        None => false,
    }
}

/// Decide the CORS grant for `request_origin` against the configured
/// allowlist (audit finding S2).
pub fn cors_origin_decision<'req>(
    config: &SiteCorsConfig,
    request_origin: Option<&'req str>,
) -> CorsOriginDecision<'req> {
    let Some(origin) = request_origin
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
    else {
        return CorsOriginDecision::None;
    };

    for candidate in config.configured_origins() {
        let candidate = candidate.trim();
        if candidate.is_empty() {
            continue;
        }
        if candidate == "*" {
            if config.allow_wildcard_cors {
                tracing::warn!("Site CORS allow_origin='*' is insecure - only use for development. Specify exact origins.");
                return CorsOriginDecision::Wildcard;
            }
            tracing::error!("Site CORS allow_origin='*' is rejected for security. Set allow_wildcard_cors = true to permit (development only).");
            continue;
        }
        if candidate.eq_ignore_ascii_case(origin) || wildcard_suffix_matches(candidate, origin) {
            return CorsOriginDecision::Echo(origin);
        }
    }

    CorsOriginDecision::None
}

pub fn inject_security_headers(
    builder: http::response::Builder,
    config: &SiteSecurityHeadersConfig,
    request_origin: Option<&str>,
) -> http::response::Builder {
    let mut builder = builder;

    if let Some(ref hsts) = config.strict_transport_security {
        builder = builder.header("Strict-Transport-Security", hsts);
    }

    if let Some(ref csp) = config.content_security_policy {
        builder = builder.header("Content-Security-Policy", csp);
    }

    if let Some(ref xfo) = config.x_frame_options {
        builder = builder.header("X-Frame-Options", xfo);
    }

    if let Some(ref xcto) = config.x_content_type_options {
        builder = builder.header("X-Content-Type-Options", xcto);
    }

    if let Some(ref xxss) = config.x_xss_protection {
        builder = builder.header("X-XSS-Protection", xxss);
    }

    if let Some(ref rp) = config.referrer_policy {
        builder = builder.header("Referrer-Policy", rp);
    }

    if let Some(ref pp) = config.permissions_policy {
        builder = builder.header("Permissions-Policy", pp);
    }

    if let Some(ref cc) = config.cache_control {
        builder = builder.header("Cache-Control", cc);
    }

    if let Some(ref ect) = config.expect_ct {
        builder = builder.header("Expect-CT", ect);
    }

    if let Some(ref pcdp) = config.x_permitted_cross_domain_policies {
        builder = builder.header("X-Permitted-Cross-Domain-Policies", pcdp);
    }

    if let Some(ref xdo) = config.x_download_options {
        builder = builder.header("X-Download-Options", xdo);
    }

    if let Some(ref ct) = config.content_type {
        builder = builder.header("Content-Type", ct);
    }

    if config.cors.enabled.unwrap_or(false) {
        builder = inject_cors_headers(builder, &config.cors, request_origin);
    }

    builder
}

pub fn inject_cors_headers(
    builder: http::response::Builder,
    config: &SiteCorsConfig,
    request_origin: Option<&str>,
) -> http::response::Builder {
    let mut builder = builder;

    // The response may depend on `Origin`, so a shared cache must key on it
    // even when no grant is emitted (audit finding S2).
    builder = builder.header("Vary", "Origin");

    let granted = match cors_origin_decision(config, request_origin) {
        CorsOriginDecision::Echo(origin) => {
            builder = builder.header("Access-Control-Allow-Origin", origin);
            true
        }
        CorsOriginDecision::Wildcard => {
            builder = builder.header("Access-Control-Allow-Origin", "*");
            true
        }
        CorsOriginDecision::None => false,
    };
    if !granted {
        return builder;
    }

    if let Some(ref methods) = config.allow_methods {
        builder = builder.header("Access-Control-Allow-Methods", methods.join(", "));
    }

    if let Some(ref headers) = config.allow_headers {
        builder = builder.header("Access-Control-Allow-Headers", headers.join(", "));
    }

    if config.allow_credentials.unwrap_or(false) {
        builder = builder.header("Access-Control-Allow-Credentials", "true");
    }

    if let Some(max_age) = config.max_age {
        builder = builder.header("Access-Control-Max-Age", max_age.to_string());
    }

    if let Some(ref headers) = config.expose_headers {
        builder = builder.header("Access-Control-Expose-Headers", headers.join(", "));
    }

    builder
}

pub fn is_websocket_upgrade(headers: &http::HeaderMap) -> bool {
    let has_upgrade = headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    let has_connection_upgrade = headers
        .get("connection")
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(',')
                .any(|directive| directive.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false);

    has_upgrade && has_connection_upgrade
}

pub fn compute_websocket_accept_key(key: &str) -> String {
    use sha1::{Digest, Sha1};

    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let combined = format!("{}{}", key, GUID);
    let mut hasher = Sha1::new();
    hasher.update(combined.as_bytes());
    let result = hasher.finalize();
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, result)
}

pub fn generate_stealth_timestamp(jitter_seconds: u32) -> String {
    let offset = if jitter_seconds > 0 {
        let mut rng = rand::rng();
        let secs = rng.random_range(-(jitter_seconds as i64)..=jitter_seconds as i64);
        Utc::now() + chrono::Duration::seconds(secs)
    } else {
        Utc::now()
    };
    offset.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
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
    fn test_inject_security_headers_hsts() {
        let config = SiteSecurityHeadersConfig {
            strict_transport_security: Some("max-age=31536000".to_string()),
            ..default_security_config()
        };
        let builder = http::Response::builder();
        let resp = inject_security_headers(builder, &config, None)
            .body(())
            .unwrap();
        assert_eq!(
            resp.headers().get("strict-transport-security").unwrap(),
            "max-age=31536000"
        );
    }

    #[test]
    fn test_inject_security_headers_csp() {
        let config = SiteSecurityHeadersConfig {
            content_security_policy: Some("default-src 'self'".to_string()),
            ..default_security_config()
        };
        let builder = http::Response::builder();
        let resp = inject_security_headers(builder, &config, None)
            .body(())
            .unwrap();
        assert_eq!(
            resp.headers().get("content-security-policy").unwrap(),
            "default-src 'self'"
        );
    }

    #[test]
    fn test_inject_security_headers_multiple() {
        let config = SiteSecurityHeadersConfig {
            x_frame_options: Some("DENY".to_string()),
            x_content_type_options: Some("nosniff".to_string()),
            referrer_policy: Some("no-referrer".to_string()),
            ..default_security_config()
        };
        let builder = http::Response::builder();
        let resp = inject_security_headers(builder, &config, None)
            .body(())
            .unwrap();
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
    }

    #[test]
    fn test_inject_security_headers_none_config() {
        let config = default_security_config();
        let builder = http::Response::builder();
        let resp = inject_security_headers(builder, &config, None)
            .body(())
            .unwrap();
        assert!(resp.headers().is_empty());
    }

    #[test]
    fn test_is_websocket_upgrade_positive() {
        let mut headers = http::HeaderMap::new();
        headers.insert("upgrade", "websocket".parse().unwrap());
        headers.insert("connection", "Upgrade".parse().unwrap());
        assert!(is_websocket_upgrade(&headers));
    }

    #[test]
    fn test_is_websocket_upgrade_missing_upgrade() {
        let mut headers = http::HeaderMap::new();
        headers.insert("connection", "Upgrade".parse().unwrap());
        assert!(!is_websocket_upgrade(&headers));
    }

    #[test]
    fn test_is_websocket_upgrade_missing_connection() {
        let mut headers = http::HeaderMap::new();
        headers.insert("upgrade", "websocket".parse().unwrap());
        assert!(!is_websocket_upgrade(&headers));
    }

    #[test]
    fn test_is_websocket_upgrade_wrong_value() {
        let mut headers = http::HeaderMap::new();
        headers.insert("upgrade", "h2c".parse().unwrap());
        headers.insert("connection", "Upgrade".parse().unwrap());
        assert!(!is_websocket_upgrade(&headers));
    }

    #[test]
    fn test_is_websocket_upgrade_case_insensitive() {
        let mut headers = http::HeaderMap::new();
        headers.insert("upgrade", "WebSocket".parse().unwrap());
        headers.insert("connection", "keep-alive, Upgrade".parse().unwrap());
        assert!(is_websocket_upgrade(&headers));
    }

    #[test]
    fn test_compute_websocket_accept_key_known_value() {
        // RFC 6455 Section 4.2.2 test vector
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let expected = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert_eq!(compute_websocket_accept_key(key), expected);
    }

    #[test]
    fn test_compute_websocket_accept_key_deterministic() {
        let key = "test-key-12345";
        let result1 = compute_websocket_accept_key(key);
        let result2 = compute_websocket_accept_key(key);
        assert_eq!(result1, result2);
    }

    #[test]
    fn test_generate_stealth_timestamp_format() {
        let ts = generate_stealth_timestamp(0);
        // Should match RFC 7231 date format
        assert!(ts.contains("GMT"));
        assert!(ts.len() > 20);
    }

    #[test]
    fn test_generate_stealth_timestamp_with_jitter() {
        let ts1 = generate_stealth_timestamp(10);
        let ts2 = generate_stealth_timestamp(10);
        // Both should be valid timestamps
        assert!(ts1.contains("GMT"));
        assert!(ts2.contains("GMT"));
    }

    fn cors_config(origins: &[&str]) -> SiteCorsConfig {
        SiteCorsConfig {
            enabled: Some(true),
            allow_origins: Some(origins.iter().map(|origin| (*origin).to_string()).collect()),
            ..SiteCorsConfig::default()
        }
    }

    fn cors_response(config: &SiteCorsConfig, origin: Option<&'static str>) -> http::Response<()> {
        inject_cors_headers(http::Response::builder(), config, origin)
            .body(())
            .unwrap()
    }

    #[test]
    fn cors_echoes_only_a_matching_origin_and_sets_vary() {
        let config = cors_config(&["https://app.example.com"]);

        let matched = cors_response(&config, Some("https://app.example.com"));
        assert_eq!(
            matched
                .headers()
                .get("access-control-allow-origin")
                .unwrap(),
            "https://app.example.com"
        );
        assert_eq!(matched.headers().get("vary").unwrap(), "Origin");

        let missed = cors_response(&config, Some("https://evil.example.net"));
        assert!(
            missed
                .headers()
                .get("access-control-allow-origin")
                .is_none(),
            "a disallowed Origin gets no grant"
        );
        assert_eq!(
            missed.headers().get("vary").unwrap(),
            "Origin",
            "the cache key must still vary by Origin"
        );

        let absent = cors_response(&config, None);
        assert!(absent
            .headers()
            .get("access-control-allow-origin")
            .is_none());
        assert_eq!(absent.headers().get("vary").unwrap(), "Origin");
    }

    #[test]
    fn cors_wildcard_suffix_matches_one_label() {
        let config = cors_config(&["*.example.com"]);

        for origin in ["https://a.example.com", "http://a.example.com:8443"] {
            let resp = cors_response(&config, Some(origin));
            assert_eq!(
                resp.headers().get("access-control-allow-origin").unwrap(),
                origin,
                "{origin} is one label below the suffix"
            );
        }

        for origin in [
            "https://a.b.example.com",
            "https://example.com",
            "https://notexample.com",
        ] {
            let resp = cors_response(&config, Some(origin));
            assert!(
                resp.headers().get("access-control-allow-origin").is_none(),
                "{origin} must not match *.example.com"
            );
        }
    }
}
