//! Live PURGE dispatch clears every site cache for the host on this worker.

use std::collections::HashMap;
use std::sync::Arc;

use synvoid_config::site::SiteConfig;
use synvoid_config::MainConfig;
use synvoid_http::cache_purge_dispatch::execute_live_cache_purge;
use synvoid_proxy::{local_proxy_cache_purge_hub, Router, UpstreamClientRegistry};

#[test]
fn live_purge_dispatch_clears_more_than_one_site_for_host() {
    let main = MainConfig::default();
    let mut sites = HashMap::new();
    let mut site_a = SiteConfig::default();
    site_a.site.domains = vec!["site-a.example".into(), "live-purge.example".into()];
    let mut site_b = SiteConfig::default();
    site_b.site.domains = vec!["site-b.example".into(), "live-purge.example".into()];
    sites.insert("site-a.example".into(), site_a);
    sites.insert("site-b.example".into(), site_b);

    let hub = local_proxy_cache_purge_hub();
    hub.set_router(Arc::new(Router::new(&main, sites)));
    let http_reg = Arc::new(UpstreamClientRegistry::new());
    let https_reg = Arc::new(UpstreamClientRegistry::new());
    hub.register_registry(http_reg.clone());
    hub.register_registry(https_reg.clone());

    let cc = synvoid_config::site::ProxyCacheConfig {
        enable: Some(true),
        path: Some("/tmp/synvoid-http-live-purge".into()),
        memory_max: Some("512K".into()),
        ..Default::default()
    };
    for reg in [&http_reg, &https_reg] {
        assert!(reg.site_proxy_cache("site-a.example", Some(&cc)).is_some());
        assert!(reg.site_proxy_cache("site-b.example", Some(&cc)).is_some());
    }

    let removed = execute_live_cache_purge("live-purge.example", "*", false);
    assert_eq!(
        removed, 4,
        "live dispatch must purge both site caches on HTTP and HTTPS registries"
    );
}
