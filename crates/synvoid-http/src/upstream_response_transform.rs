use bytes::Bytes;
use http::HeaderMap;
use std::future::Future;
use std::sync::Arc;

use synvoid_config::site::SiteImageRightsConfig;
use synvoid_ipc::CpuTaskPolicy;
#[cfg(feature = "mesh")]
use synvoid_mesh::mesh::transport::MeshTransportManager;
use synvoid_proxy::{RouteTarget, Router};

pub struct TransformedUpstreamResponse {
    pub body: Bytes,
    pub body_len: u64,
    pub headers: HeaderMap,
}

#[allow(clippy::too_many_arguments)]
pub async fn transform_upstream_response<MarkImageRightsFn, MarkImageRightsFut>(
    target: RouteTarget,
    router: Arc<Router>,
    path: String,
    site_id: String,
    mut headers: HeaderMap,
    body: Bytes,
    status: u16,
    content_type: Option<String>,
    last_modified: Option<String>,
    accept_encoding: Option<String>,
    #[cfg(feature = "mesh")] mesh_transport: Option<Arc<MeshTransportManager>>,
    mark_image_rights: MarkImageRightsFn,
) -> TransformedUpstreamResponse
where
    MarkImageRightsFn:
        Fn(Bytes, String, Option<String>, Option<SiteImageRightsConfig>) -> MarkImageRightsFut,
    MarkImageRightsFut: Future<Output = Bytes>,
{
    let upstream_body_len = body.len() as u64;
    let (mut body, mut body_len) =
        if let Some(plugin_names) = &target.site_config.proxy.wasm_plugins {
            if let Some(client) = router.async_minifier_client() {
                let policy = CpuTaskPolicy::FailOpenWithLog;
                match client
                    .request_wasm_transform(
                        &site_id,
                        plugin_names,
                        status,
                        body.to_vec(),
                        std::collections::HashMap::new(),
                        policy,
                        30000,
                    )
                    .await
                {
                    Ok((_resp_status, transformed_body)) => {
                        let transformed_len = transformed_body.len() as u64;
                        (Bytes::from(transformed_body), transformed_len)
                    }
                    Err(e) => {
                        tracing::error!("WASM response transform offload error: {}", e);
                        let original_len = body.len() as u64;
                        (body, original_len)
                    }
                }
            } else {
                let original_len = body.len() as u64;
                (body, original_len)
            }
        } else {
            let original_len = body.len() as u64;
            (body, original_len)
        };
    body_len = body_len.max(upstream_body_len);

    #[cfg(feature = "mesh")]
    if let Some(ref mt) = mesh_transport {
        let (minification, image_protection, image_rights_config, compression) = tokio::join!(
            mt.get_minification_for_site(&site_id),
            mt.get_image_protection_for_site(&site_id),
            mt.get_image_rights_config_for_site(&site_id),
            mt.get_compression_for_site(&site_id),
        );

        let config = crate::response_transform::ResponseTransformConfig::from_mesh_config(
            minification.as_ref(),
            image_protection.as_ref(),
            compression.as_ref(),
        );

        if let Some(ref min_settings) = config.minification {
            body = crate::response_transform::apply_minification(
                body,
                content_type.as_deref(),
                min_settings,
            );
            body_len = body.len() as u64;
        }

        if let Some(ref img_settings) = config.image_rights {
            let mut is_image = content_type
                .as_ref()
                .map(|ct| ct.starts_with("image/"))
                .unwrap_or(false);
            if !is_image {
                is_image = crate::response_transform::path_looks_like_image(&path);
            }

            if is_image
                && body_len >= img_settings.min_size
                && !crate::response_transform::is_whitelisted_path(
                    img_settings.whitelist_patterns,
                    &path,
                )
            {
                body = mark_image_rights(
                    body,
                    site_id.clone(),
                    last_modified.clone(),
                    image_rights_config.clone(),
                )
                .await;
                body_len = body.len() as u64;
            }
        }

        if let Some(ref comp_settings) = config.compression {
            let (compressed_body, encoding) = crate::response_transform::apply_compression(
                body.clone(),
                accept_encoding.as_deref(),
                comp_settings,
            );

            if let Some(enc) = encoding {
                body = compressed_body;
                body_len = body.len() as u64;
                headers.remove("content-encoding");
                if let Ok(name) = "content-encoding".parse::<http::header::HeaderName>() {
                    if let Ok(val) = enc.parse::<http::HeaderValue>() {
                        headers.insert(name, val);
                    }
                }
            }
        }

        return TransformedUpstreamResponse {
            body,
            body_len,
            headers,
        };
    }

    let static_config = &target.site_config.r#static;
    let image_rights_config = &target.site_config.image_rights;
    let config = crate::response_transform::ResponseTransformConfig::from_static_config(
        static_config,
        image_rights_config,
    );

    if let Some(ref min_settings) = config.minification {
        body = crate::response_transform::apply_minification(
            body,
            content_type.as_deref(),
            min_settings,
        );
        body_len = body.len() as u64;
    }

    if let Some(ref img_settings) = config.image_rights {
        let mut is_image = content_type
            .as_ref()
            .map(|ct| ct.starts_with("image/"))
            .unwrap_or(false);
        if !is_image {
            is_image = crate::response_transform::path_looks_like_image(&path);
        }

        if is_image
            && body_len >= img_settings.min_size
            && !crate::response_transform::is_whitelisted_path(
                img_settings.whitelist_patterns,
                &path,
            )
        {
            body = mark_image_rights(
                body,
                site_id.clone(),
                last_modified.clone(),
                Some(image_rights_config.clone()),
            )
            .await;
            body_len = body.len() as u64;
        }
    }

    if let Some(ref comp_settings) = config.compression {
        let (compressed_body, encoding) = crate::response_transform::apply_compression(
            body.clone(),
            accept_encoding.as_deref(),
            comp_settings,
        );

        if let Some(enc) = encoding {
            body = compressed_body;
            body_len = body.len() as u64;
            headers.remove("content-encoding");
            if let Ok(name) = "content-encoding".parse::<http::header::HeaderName>() {
                if let Ok(val) = enc.parse::<http::HeaderValue>() {
                    headers.insert(name, val);
                }
            }
        }
    }

    TransformedUpstreamResponse {
        body,
        body_len,
        headers,
    }
}

/// Harden upstream `Set-Cookie` headers when the site opts in (audit
/// finding S6a).
///
/// Applied to the response *after* the upstream body and headers have been
/// filtered, so it only ever sees cookies the origin actually sent. For each
/// cookie:
///
/// - `Secure` is added when the request arrived over TLS and the attribute
///   is absent;
/// - `HttpOnly` and `SameSite=Lax` are added when absent;
/// - a `Domain` attribute that is neither the request host nor a parent of it
///   is dropped, because a foreign `Domain` lets one site set a cookie for
///   another.
///
/// Returns the number of `Set-Cookie` headers that changed.
pub fn rewrite_upstream_cookies(
    headers: &mut http::HeaderMap,
    request_host: &str,
    is_tls: bool,
) -> usize {
    let Some(host) = request_host_name(request_host) else {
        return 0;
    };
    if !headers.contains_key(http::header::SET_COOKIE) {
        return 0;
    }

    let cookies: Vec<String> = headers
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_string)
        .collect();
    if cookies.is_empty() {
        return 0;
    }

    headers.remove(http::header::SET_COOKIE);
    let mut changed = 0;
    for cookie in cookies {
        let (rewritten, did_change) = rewrite_one_cookie(&cookie, &host, is_tls);
        if did_change {
            changed += 1;
        }
        if let Ok(value) = http::HeaderValue::from_str(&rewritten) {
            headers.append(http::header::SET_COOKIE, value);
        }
    }
    changed
}

/// Gate for [`rewrite_upstream_cookies`]: the default is off, so this is the
/// function the request path calls.
pub fn rewrite_upstream_cookies_if_enabled(
    headers: &mut http::HeaderMap,
    request_host: &str,
    is_tls: bool,
    enabled: bool,
) -> usize {
    if !enabled {
        return 0;
    }
    rewrite_upstream_cookies(headers, request_host, is_tls)
}

/// The lowercase host of a `Host` header value, without the port.
fn request_host_name(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let host = match value.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => value,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// Whether a `Domain` attribute is the request host or a parent of it.
fn domain_is_acceptable(domain: &str, host: &str) -> bool {
    let domain = domain
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty() {
        return false;
    }
    host == domain || host.ends_with(&format!(".{}", domain))
}

fn rewrite_one_cookie(cookie: &str, host: &str, is_tls: bool) -> (String, bool) {
    let mut parts = cookie.split(';');
    let Some(pair) = parts.next() else {
        return (cookie.to_string(), false);
    };
    let mut segments: Vec<String> = vec![pair.trim_end().to_string()];
    let mut has_secure = false;
    let mut has_httponly = false;
    let mut has_samesite = false;
    let mut changed = false;

    for raw in parts {
        let attribute = raw.trim();
        if attribute.is_empty() {
            continue;
        }
        let (name, value) = match attribute.split_once('=') {
            Some((name, value)) => (name.trim(), Some(value.trim())),
            None => (attribute, None),
        };
        if name.eq_ignore_ascii_case("secure") {
            has_secure = true;
            segments.push(attribute.to_string());
        } else if name.eq_ignore_ascii_case("httponly") {
            has_httponly = true;
            segments.push(attribute.to_string());
        } else if name.eq_ignore_ascii_case("samesite") {
            has_samesite = true;
            segments.push(attribute.to_string());
        } else if name.eq_ignore_ascii_case("domain") {
            if value.is_some_and(|domain| domain_is_acceptable(domain, host)) {
                segments.push(attribute.to_string());
            } else {
                changed = true;
            }
        } else {
            segments.push(attribute.to_string());
        }
    }

    if is_tls && !has_secure {
        segments.push("Secure".to_string());
        changed = true;
    }
    if !has_httponly {
        segments.push("HttpOnly".to_string());
        changed = true;
    }
    if !has_samesite {
        segments.push("SameSite=Lax".to_string());
        changed = true;
    }

    (segments.join("; "), changed)
}

#[cfg(test)]
mod cookie_rewrite_tests {
    use super::*;

    fn headers_with(cookie: &str) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::SET_COOKIE,
            http::HeaderValue::from_str(cookie).expect("valid cookie"),
        );
        headers
    }

    fn cookie_value(headers: &http::HeaderMap) -> String {
        headers
            .get(http::header::SET_COOKIE)
            .expect("cookie present")
            .to_str()
            .expect("ascii")
            .to_string()
    }

    #[test]
    fn upstream_cookie_rewrite_adds_flags_only_when_enabled() {
        let original = "sid=abc; Domain=evil.test; Path=/";

        // Off: the operator did not opt in, so the upstream header is exactly
        // what the origin sent.
        let mut disabled = headers_with(original);
        assert_eq!(
            rewrite_upstream_cookies_if_enabled(&mut disabled, "app.example.com", true, false),
            0
        );
        assert_eq!(cookie_value(&disabled), original);

        // On over TLS: every hardening flag is added and the foreign Domain is
        // dropped.
        let mut enabled = headers_with(original);
        assert_eq!(
            rewrite_upstream_cookies_if_enabled(&mut enabled, "app.example.com", true, true),
            1
        );
        let cookie = cookie_value(&enabled);
        assert!(cookie.contains("Secure"), "{cookie}");
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Lax"), "{cookie}");
        assert!(!cookie.contains("Domain=evil.test"), "{cookie}");
        assert!(cookie.contains("Path=/"), "{cookie}");

        // A parent Domain is legitimate and survives; plaintext requests get
        // no Secure.
        let mut parent = headers_with("sid=abc; Domain=.example.com");
        rewrite_upstream_cookies(&mut parent, "app.example.com:8443", false);
        let cookie = cookie_value(&parent);
        assert!(cookie.contains("Domain=.example.com"), "{cookie}");
        assert!(!cookie.contains("Secure"), "{cookie}");
        assert!(cookie.contains("HttpOnly"), "{cookie}");

        // Existing attributes are not duplicated and an explicit SameSite wins.
        let mut explicit = headers_with("sid=abc; Secure; HttpOnly; SameSite=Strict");
        rewrite_upstream_cookies(&mut explicit, "app.example.com", true);
        let cookie = cookie_value(&explicit);
        assert_eq!(cookie.matches("Secure").count(), 1, "{cookie}");
        assert_eq!(cookie.matches("HttpOnly").count(), 1, "{cookie}");
        assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    }
}
