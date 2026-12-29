//! Policy for when the FastCGI streaming execution path may be used on the proxy.

use synvoid_config::site::{FastCgiConfig, SiteConfig};

use crate::response_transform::ResponseTransformConfig;

/// Site config requests streaming FastCGI responses.
pub fn fastcgi_streaming_configured(fcgi: &FastCgiConfig) -> bool {
    fcgi.wants_streaming_responses()
}

/// Inline response transforms that require a fully buffered body block streaming.
pub fn fastcgi_streaming_blocked_by_response_transforms(site: &SiteConfig) -> bool {
    if site.proxy.wasm_plugins.is_some() {
        return true;
    }
    let transform = ResponseTransformConfig::from_static_config(&site.r#static, &site.image_rights);
    transform.minification.is_some() || transform.image_rights.is_some()
}

/// Whether the proxy should call `execute_stream` for this FastCGI/PHP backend request.
pub fn should_stream_fastcgi_response(fcgi: &FastCgiConfig, site: &SiteConfig) -> bool {
    fastcgi_streaming_configured(fcgi) && !fastcgi_streaming_blocked_by_response_transforms(site)
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_config::site::{
        SiteImageRightsConfig, SiteInfo, SiteProxyConfig, SiteStaticConfig,
    };

    fn site_with_minify(enabled: bool) -> SiteConfig {
        SiteConfig {
            site: SiteInfo::default(),
            proxy: SiteProxyConfig::default(),
            r#static: SiteStaticConfig {
                enable_minification: Some(enabled),
                ..Default::default()
            },
            image_rights: SiteImageRightsConfig::default(),
            ..Default::default()
        }
    }

    #[test]
    fn streaming_requires_explicit_config() {
        let fcgi = FastCgiConfig::default();
        let site = site_with_minify(false);
        assert!(!should_stream_fastcgi_response(&fcgi, &site));
    }

    #[test]
    fn streaming_opt_in_without_blocking_transforms() {
        let fcgi = FastCgiConfig {
            stream_responses: Some(true),
            ..Default::default()
        };
        let site = site_with_minify(false);
        assert!(should_stream_fastcgi_response(&fcgi, &site));
    }

    #[test]
    fn minification_blocks_streaming() {
        let fcgi = FastCgiConfig {
            stream_responses: Some(true),
            ..Default::default()
        };
        let site = site_with_minify(true);
        assert!(!should_stream_fastcgi_response(&fcgi, &site));
    }
}
