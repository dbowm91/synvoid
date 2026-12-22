//! Per-site upstream response cache handles for the canonical worker path.

use std::sync::Arc;

use synvoid_config::site::ProxyCacheConfig;
use synvoid_proxy_cache::{CacheKeyBuilder, ProxyCache, ProxyCacheSettings};

pub struct SiteProxyCacheHandle {
    pub cache: Arc<ProxyCache>,
    pub key_builder: CacheKeyBuilder,
}

pub fn proxy_cache_settings_from_config(cc: &ProxyCacheConfig) -> ProxyCacheSettings {
    ProxyCacheSettings::from_config(
        cc.enable,
        cc.path.clone(),
        cc.max_size.clone(),
        cc.inactive,
        cc.use_temp_file,
        cc.valid_status.clone(),
        cc.methods.clone(),
        cc.use_stale.clone(),
        cc.min_uses,
        cc.key.clone(),
        cc.vary_by.clone(),
        cc.memory_max.clone(),
        cc.disk_max.clone(),
        cc.stale_while_revalidate,
        cc.stale_if_error,
        None,
        cc.allowed_headers.clone(),
    )
}

pub fn build_site_proxy_cache(cc: &ProxyCacheConfig) -> Option<SiteProxyCacheHandle> {
    let settings = proxy_cache_settings_from_config(cc);
    if !settings.enabled {
        return None;
    }
    let cache = Arc::new(ProxyCache::new(settings.clone()));
    let key_builder = CacheKeyBuilder::new(settings.key_pattern.clone(), settings.vary_by.clone());
    Some(SiteProxyCacheHandle {
        cache,
        key_builder,
    })
}

pub fn proxy_cache_enabled(cc: Option<&ProxyCacheConfig>) -> bool {
    cc.and_then(|c| c.enable)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_config_builds_none() {
        let cc = ProxyCacheConfig {
            enable: Some(false),
            ..ProxyCacheConfig::default()
        };
        assert!(build_site_proxy_cache(&cc).is_none());
    }

    #[test]
    fn enabled_config_builds_handle() {
        let cc = ProxyCacheConfig {
            enable: Some(true),
            path: Some("/tmp/synvoid-proxy-cache-test".to_string()),
            memory_max: Some("1M".to_string()),
            disk_max: Some("4M".to_string()),
            ..ProxyCacheConfig::default()
        };
        assert!(build_site_proxy_cache(&cc).is_some());
    }
}