use std::net::IpAddr;

use http::HeaderMap;
use synvoid_config::listener::canonical_authority;
use synvoid_waf::request_sanitization::RequestSanitizer;

/// Early request hooks owned by the WAF composition root.
///
/// Post-Phase 19 this trait carries only the trust-token check. The former
/// always-`Pass` `check_early` stage was removed: block-store admission lives
/// in the worker composition root and every request proceeds directly to full
/// preparation. See `architecture/waf_ownership_convergence.md`.
pub trait EarlyWafHooks {
    fn verify_trust_token(&self, client_ip: IpAddr, token: &str) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternalEndpointAction {
    None,
    Drain,
    DrainStatus,
    Health,
    Ready,
}

const INTERNAL_DRAIN_PATH: &str = "/__internal__/drain";
const INTERNAL_DRAIN_STATUS_PATH: &str = "/__internal__/drain-status";
const INTERNAL_HEALTH_PATH: &str = "/__internal__/health";
const INTERNAL_READY_PATH: &str = "/__internal__/ready";
const HTTP01_CHALLENGE_PREFIX: &str = "/.well-known/synvoid-challenge/";

/// Request metadata extracted exactly once per request (Phase 02).
///
/// `host` is the canonical host (lowercase, no port, no IPv6 brackets, no
/// trailing dot), so routing never re-reads the raw header and never has to
/// clean it again. The port travels beside it for logs and redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestMetadata {
    pub method: http::Method,
    pub path: String,
    pub host: String,
    pub host_port: Option<u16>,
    pub user_agent: Option<String>,
    pub cookies: Option<String>,
}

pub fn extract_request_metadata(parts: &http::request::Parts) -> RequestMetadata {
    let method = parts.method.clone();
    let path = parts
        .uri
        .path_and_query()
        .map(|pq| pq.to_string())
        .unwrap_or_else(|| "/".to_string());
    let raw_authority = parts
        .headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| parts.uri.authority().map(|a| a.to_string()))
        .unwrap_or_default();
    // Framing rejects an authority that fails to canonicalize; extracting
    // first must still produce a bounded value for the rejection log.
    let (host, host_port) = match canonical_authority(&raw_authority) {
        Some(authority) => (authority.host, authority.port),
        None => (raw_authority.to_ascii_lowercase(), None),
    };
    let user_agent = parts
        .headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let cookies = parts
        .headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    RequestMetadata {
        method,
        path,
        host,
        host_port,
        user_agent,
        cookies,
    }
}

pub fn classify_internal_endpoint(
    path: &str,
    client_ip: IpAddr,
    has_drain_state: bool,
) -> InternalEndpointAction {
    if has_drain_state {
        let is_localhost = matches!(client_ip, IpAddr::V4(ip) if ip.is_loopback())
            || matches!(client_ip, IpAddr::V6(ip) if ip.is_loopback());

        if is_localhost {
            if path == INTERNAL_DRAIN_PATH {
                return InternalEndpointAction::Drain;
            }
            if path == INTERNAL_DRAIN_STATUS_PATH {
                return InternalEndpointAction::DrainStatus;
            }
        }

        if path == INTERNAL_HEALTH_PATH {
            return InternalEndpointAction::Health;
        }
        if path == INTERNAL_READY_PATH {
            return InternalEndpointAction::Ready;
        }
    } else if path == INTERNAL_HEALTH_PATH {
        return InternalEndpointAction::Health;
    } else if path == INTERNAL_READY_PATH {
        return InternalEndpointAction::Ready;
    }

    InternalEndpointAction::None
}

pub fn should_handle_key_exchange_path(path: &str) -> bool {
    path.starts_with("/key-") || path == "/health"
}

pub fn parse_http01_challenge_token(path: &str) -> Option<&str> {
    let token = path.strip_prefix(HTTP01_CHALLENGE_PREFIX)?;
    if token.is_empty() || token.contains('/') {
        return None;
    }
    Some(token)
}

pub fn extract_trust_token(cookies: Option<&str>) -> Option<&str> {
    let cookies_str = cookies?;
    cookies_str.split(';').find_map(|s| {
        let s = s.trim();
        s.strip_prefix("sv_trust=")
    })
}

pub fn should_skip_waf_from_trust_cookie<W: EarlyWafHooks>(
    waf: &W,
    client_ip: IpAddr,
    cookies: Option<&str>,
) -> bool {
    if let Some(token) = extract_trust_token(cookies) {
        return waf.verify_trust_token(client_ip, token);
    }
    false
}

/// Post-Phase 19 the always-`Pass` early stage is gone: every request proceeds
/// directly to full preparation. This helper is retained only so existing
/// import paths keep compiling; it always reports `Pass` and must not gain
/// new callers.
pub fn early_waf_decision<W: EarlyWafHooks>(
    _waf: &W,
    _client_ip: IpAddr,
    _path: &str,
    _cookies: Option<&str>,
    _skip_waf: bool,
) -> synvoid_waf::WafDecision {
    synvoid_waf::WafDecision::Pass
}

pub fn sanitize_and_resolve_client_ip(
    headers: &mut HeaderMap,
    trusted_proxies: &[String],
    client_ip: IpAddr,
) -> IpAddr {
    let sanitizer = RequestSanitizer::new_from_slice(trusted_proxies, true);
    sanitizer.sanitize_request_headers(headers, client_ip);
    sanitizer
        .get_real_ip(headers, client_ip)
        .unwrap_or(client_ip)
}

pub fn resolve_client_ip(
    headers: &HeaderMap,
    trusted_proxies: &[String],
    client_ip: IpAddr,
) -> IpAddr {
    let sanitizer = RequestSanitizer::new_from_slice(trusted_proxies, true);
    sanitizer
        .get_real_ip(headers, client_ip)
        .unwrap_or(client_ip)
}

/// Zero-copy variant that accepts pre-parsed `TrustedProxy` slices.
/// Composition roots should call `RequestSanitizer::parse_trusted_proxies` once
/// at startup and pass the resulting slice here to avoid per-request CIDR parsing.
pub fn sanitize_and_resolve_client_ip_with_parsed(
    headers: &mut HeaderMap,
    trusted_proxies: &[synvoid_waf::request_sanitization::TrustedProxy],
    client_ip: IpAddr,
) -> IpAddr {
    let sanitizer = RequestSanitizer::new_from_parsed(trusted_proxies.to_vec(), true);
    sanitizer.sanitize_request_headers(headers, client_ip);
    sanitizer
        .get_real_ip(headers, client_ip)
        .unwrap_or(client_ip)
}

pub fn resolve_client_ip_with_parsed(
    headers: &HeaderMap,
    trusted_proxies: &[synvoid_waf::request_sanitization::TrustedProxy],
    client_ip: IpAddr,
) -> IpAddr {
    let sanitizer = RequestSanitizer::new_from_parsed(trusted_proxies.to_vec(), true);
    sanitizer
        .get_real_ip(headers, client_ip)
        .unwrap_or(client_ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn classify_internal_endpoint_requires_loopback_for_drain() {
        let action = classify_internal_endpoint(
            "/__internal__/drain",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            true,
        );
        assert_eq!(action, InternalEndpointAction::None);

        let action = classify_internal_endpoint(
            "/__internal__/drain",
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            true,
        );
        assert_eq!(action, InternalEndpointAction::Drain);
    }

    #[test]
    fn classify_internal_endpoint_health_ready_behavior() {
        let health_with_drain = classify_internal_endpoint(
            "/__internal__/health",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            true,
        );
        assert_eq!(health_with_drain, InternalEndpointAction::Health);

        let ready_with_drain = classify_internal_endpoint(
            "/__internal__/ready",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            true,
        );
        assert_eq!(ready_with_drain, InternalEndpointAction::Ready);

        let health_without_drain = classify_internal_endpoint(
            "/__internal__/health",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            false,
        );
        assert_eq!(health_without_drain, InternalEndpointAction::Health);

        let ready_without_drain = classify_internal_endpoint(
            "/__internal__/ready",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            false,
        );
        assert_eq!(ready_without_drain, InternalEndpointAction::Ready);
    }

    #[test]
    fn should_handle_key_exchange_path_behavior() {
        assert!(should_handle_key_exchange_path("/key-test"));
        assert!(should_handle_key_exchange_path("/health"));
        assert!(!should_handle_key_exchange_path("/ready"));
    }

    #[test]
    fn extract_trust_token_behavior() {
        assert_eq!(
            extract_trust_token(Some("foo=bar; sv_trust=abc123; a=b")),
            Some("abc123")
        );
        assert_eq!(extract_trust_token(Some("foo=bar")), None);
        assert_eq!(extract_trust_token(None), None);
    }

    fn metadata_for(host: Option<&str>, uri: &str) -> RequestMetadata {
        let mut builder = http::Request::builder().uri(uri);
        if let Some(host) = host {
            builder = builder.header(http::header::HOST, host);
        }
        let (parts, _body) = builder.body(()).unwrap().into_parts();
        extract_request_metadata(&parts)
    }

    #[test]
    fn metadata_host_is_canonical_and_keeps_the_port_beside_it() {
        let metadata = metadata_for(Some("Example.COM.:8443"), "/path");
        assert_eq!(metadata.host, "example.com");
        assert_eq!(metadata.host_port, Some(8443));
        assert_eq!(metadata.path, "/path");
        assert_eq!(metadata.method, http::Method::GET);

        let metadata = metadata_for(Some("[::1]:8443"), "/");
        assert_eq!(metadata.host, "::1");
        assert_eq!(metadata.host_port, Some(8443));
    }

    #[test]
    fn metadata_falls_back_to_the_absolute_form_authority() {
        let metadata = metadata_for(None, "http://Example.com:8080/login");
        assert_eq!(metadata.host, "example.com");
        assert_eq!(metadata.host_port, Some(8080));
    }

    #[test]
    fn metadata_host_is_empty_without_any_authority() {
        let metadata = metadata_for(None, "/");
        assert_eq!(metadata.host, "");
        assert_eq!(metadata.host_port, None);
    }

    #[test]
    fn parse_http01_challenge_token_behavior() {
        assert_eq!(
            parse_http01_challenge_token("/.well-known/synvoid-challenge/token123"),
            Some("token123")
        );
        assert_eq!(
            parse_http01_challenge_token("/.well-known/synvoid-challenge/"),
            None
        );
        assert_eq!(
            parse_http01_challenge_token("/.well-known/synvoid-challenge/a/b"),
            None
        );
    }
}
