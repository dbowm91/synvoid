//! Shared upstream response cache on the canonical buffered dispatch path.

use bytes::Bytes;
use http::header::HOST;
use http::{HeaderMap, Method};

use synvoid_http_client::HttpResponse;
use synvoid_metrics::{record_proxy_cache_hit, record_proxy_cache_miss};
use synvoid_proxy::{
    build_cached_response, filter_cacheable_headers, get_cache_max_age_static,
    is_safe_for_shared_cache, should_bypass_shared_cache, ForwardedProtocol, SiteProxyCacheHandle,
};

fn scheme_from_protocol(proto: ForwardedProtocol) -> &'static str {
    match proto {
        ForwardedProtocol::Https => "https",
        ForwardedProtocol::Http => "http",
    }
}

fn is_cacheable_method(handle: &SiteProxyCacheHandle, method: &Method) -> bool {
    handle
        .cache
        .settings()
        .methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method.as_str()))
}

pub fn should_consult_proxy_cache(
    handle: Option<&SiteProxyCacheHandle>,
    method: &Method,
    request_headers: &HeaderMap,
    stream_event_responses: bool,
    quictunnel_upstream: bool,
) -> bool {
    if quictunnel_upstream || stream_event_responses {
        return false;
    }
    let Some(handle) = handle else {
        return false;
    };
    handle.cache.is_enabled()
        && is_cacheable_method(handle, method)
        && !should_bypass_shared_cache(request_headers)
}

/// Try a shared-cache lookup. Returns `Some(HttpResponse)` on hit.
pub async fn try_proxy_cache_hit(
    handle: &SiteProxyCacheHandle,
    method: &Method,
    path: &str,
    site_id: &str,
    request_headers: &HeaderMap,
    forwarded_protocol: ForwardedProtocol,
) -> Option<HttpResponse> {
    let host = request_headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let uri = http::Uri::try_from(path).unwrap_or_else(|_| http::Uri::from_static("/"));
    let scheme = scheme_from_protocol(forwarded_protocol);
    let cache_key = handle
        .key_builder
        .build(scheme, method, host, &uri, request_headers, site_id);

    let cached = handle.cache.get(&cache_key).await?;
    handle.cache.record_cache_hit();
    record_proxy_cache_hit();
    let response = build_cached_response(&cached);
    Some(HttpResponse {
        status: response.status(),
        headers: response.headers().clone(),
        body: response.body().clone(),
    })
}

/// Store an upstream response when cache policy allows.
pub fn maybe_store_proxy_cache(
    handle: &SiteProxyCacheHandle,
    method: &Method,
    path: &str,
    site_id: &str,
    request_headers: &HeaderMap,
    forwarded_protocol: ForwardedProtocol,
    upstream: &HttpResponse,
) {
    let settings = handle.cache.settings();
    if !settings.valid_status.contains(&upstream.status.as_u16()) {
        return;
    }
    if !is_safe_for_shared_cache(&upstream.headers, &settings.vary_by) {
        return;
    }
    let host = request_headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let uri = http::Uri::try_from(path).unwrap_or_else(|_| http::Uri::from_static("/"));
    let scheme = scheme_from_protocol(forwarded_protocol);
    let cache_key = handle
        .key_builder
        .build(scheme, method, host, &uri, request_headers, site_id);
    let allowed_headers = settings.allowed_headers.clone();
    let filtered = filter_cacheable_headers(&upstream.headers, &allowed_headers);
    let max_age = get_cache_max_age_static(&filtered);
    let body: Bytes = upstream.body.clone();
    if let Err(e) =
        handle
            .cache
            .insert(cache_key, body, upstream.status.as_u16(), filtered, max_age)
    {
        tracing::warn!("Failed to store proxy cache entry: {}", e);
    }
}

pub fn record_proxy_cache_lookup_miss() {
    record_proxy_cache_miss();
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_config::site::ProxyCacheConfig;
    use synvoid_proxy::build_site_proxy_cache;

    #[tokio::test]
    async fn store_then_hit_records_metrics() {
        let hits_before = synvoid_metrics::get_proxy_cache_hits();
        let misses_before = synvoid_metrics::get_proxy_cache_misses();
        let cc = ProxyCacheConfig {
            enable: Some(true),
            path: Some(
                std::env::temp_dir()
                    .join("synvoid-http-cache-roundtrip")
                    .display()
                    .to_string(),
            ),
            memory_max: Some("2M".to_string()),
            disk_max: Some("4M".to_string()),
            valid_status: vec![200],
            ..Default::default()
        };
        let handle = build_site_proxy_cache(&cc).expect("enabled cache");
        let method = Method::GET;
        let path = "/cache-me";
        let site_id = "lab";
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "localhost".parse().unwrap());

        let upstream = HttpResponse {
            status: http::StatusCode::OK,
            headers: {
                let mut h = HeaderMap::new();
                h.insert("cache-control", "max-age=60".parse().unwrap());
                h
            },
            body: Bytes::from_static(b"cached-payload"),
        };
        maybe_store_proxy_cache(
            &handle,
            &method,
            path,
            site_id,
            &headers,
            ForwardedProtocol::Http,
            &upstream,
        );

        assert!(try_proxy_cache_hit(
            &handle,
            &method,
            path,
            site_id,
            &headers,
            ForwardedProtocol::Http,
        )
        .await
        .is_some());
        assert!(synvoid_metrics::get_proxy_cache_hits() > hits_before);
        record_proxy_cache_lookup_miss();
        assert!(synvoid_metrics::get_proxy_cache_misses() > misses_before);
    }

    #[test]
    fn stream_event_sites_skip_cache_consult() {
        let cc = ProxyCacheConfig {
            enable: Some(true),
            path: Some("/tmp/synvoid-http-cache-skip".into()),
            ..Default::default()
        };
        let handle = build_site_proxy_cache(&cc).expect("enabled cache");
        assert!(!should_consult_proxy_cache(
            Some(&handle),
            &Method::GET,
            &HeaderMap::new(),
            true,
            false,
        ));
    }
}
