//! Host-scoped proxy cache purge across every site cache on this worker.

use std::sync::{Arc, OnceLock, RwLock, Weak};

use crate::client_registry::UpstreamClientRegistry;
use crate::router::Router;

/// Optional hook to announce a purge to mesh peers (best-effort, advisory).
pub trait CachePurgePeerNotifier: Send + Sync {
    fn announce_purge(&self, host: &str, path: &str);
}

/// Worker-local coordinator: every HTTP/HTTPS (and optional HTTP/3) lane registry
/// registers here so one purge clears all lanes and every site claiming the host.
pub struct LocalProxyCachePurgeHub {
    registries: RwLock<Vec<Weak<UpstreamClientRegistry>>>,
    router: RwLock<Option<Arc<Router>>>,
    mesh_notifier: RwLock<Option<Arc<dyn CachePurgePeerNotifier>>>,
}

impl LocalProxyCachePurgeHub {
    pub fn new() -> Self {
        Self {
            registries: RwLock::new(Vec::new()),
            router: RwLock::new(None),
            mesh_notifier: RwLock::new(None),
        }
    }

    pub fn set_router(&self, router: Arc<Router>) {
        *self.router.write().unwrap() = Some(router);
    }

    pub fn set_mesh_notifier(&self, notifier: Option<Arc<dyn CachePurgePeerNotifier>>) {
        *self.mesh_notifier.write().unwrap() = notifier;
    }

    pub fn register_registry(&self, registry: Arc<UpstreamClientRegistry>) {
        let mut guard = self.registries.write().unwrap();
        guard.retain(|weak| weak.strong_count() > 0);
        if guard.iter().any(|weak| {
            weak.upgrade()
                .is_some_and(|existing| Arc::ptr_eq(&existing, &registry))
        }) {
            return;
        }
        guard.push(Arc::downgrade(&registry));
    }

    /// Purge on this worker. When `announce_mesh` is true, publishes at most one notice after
    /// all registries are purged.
    pub fn purge_host_on_worker(&self, host: &str, path: &str, announce_mesh: bool) -> usize {
        let router = match self.router.read().unwrap().clone() {
            Some(r) => r,
            None => return 0,
        };
        let registries: Vec<Arc<UpstreamClientRegistry>> = self
            .registries
            .read()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        let mut total = 0usize;
        for registry in &registries {
            total = total.saturating_add(purge_proxy_caches_for_host(
                registry, &router, host, path, None,
            ));
        }
        if total > 0 && announce_mesh {
            let canonical = Router::canonical_or_lowercase_host(host);
            if let Some(notifier) = self.mesh_notifier.read().unwrap().clone() {
                notifier.announce_purge(&canonical, path);
            }
        }
        total
    }
}

impl Default for LocalProxyCachePurgeHub {
    fn default() -> Self {
        Self::new()
    }
}

static LOCAL_PURGE_HUB: OnceLock<Arc<LocalProxyCachePurgeHub>> = OnceLock::new();

pub fn local_proxy_cache_purge_hub() -> Arc<LocalProxyCachePurgeHub> {
    LOCAL_PURGE_HUB
        .get_or_init(|| Arc::new(LocalProxyCachePurgeHub::new()))
        .clone()
}

/// Purge proxy cache entries for every site whose domains claim `host`.
pub fn purge_proxy_caches_for_host(
    registry: &UpstreamClientRegistry,
    router: &Router,
    host: &str,
    path: &str,
    peer_notifier: Option<&dyn CachePurgePeerNotifier>,
) -> usize {
    let canonical = Router::canonical_or_lowercase_host(host);
    let site_ids = router.site_ids_claiming_host(&canonical);
    let mut total = 0usize;
    for site_id in site_ids {
        total = total.saturating_add(registry.purge_site_proxy_cache(&site_id, path));
    }
    if total > 0 {
        if let Some(notifier) = peer_notifier {
            notifier.announce_purge(&canonical, path);
        } else if let Some(notifier) = registry.mesh_purge_notifier() {
            notifier.announce_purge(&canonical, path);
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use synvoid_config::site::SiteConfig;
    use synvoid_config::MainConfig;

    use crate::Router;

    struct RecordingNotifier {
        hosts: std::sync::Mutex<Vec<String>>,
    }

    impl CachePurgePeerNotifier for RecordingNotifier {
        fn announce_purge(&self, host: &str, _path: &str) {
            self.hosts.lock().unwrap().push(host.to_string());
        }
    }

    fn proxy_cache_config(path: &str) -> synvoid_config::site::ProxyCacheConfig {
        synvoid_config::site::ProxyCacheConfig {
            enable: Some(true),
            path: Some(path.into()),
            memory_max: Some("512K".into()),
            ..Default::default()
        }
    }

    #[test]
    fn purge_invokes_notifier_when_entries_removed() {
        let main = MainConfig::default();
        let mut sites = HashMap::new();
        let mut site = SiteConfig::default();
        site.site.domains = vec!["purge.example".into()];
        sites.insert("purge.example".into(), site);
        let router = Router::new(&main, sites);
        let registry = UpstreamClientRegistry::new();
        let cc = proxy_cache_config("/tmp/synvoid-purge-test-cache");
        assert!(registry
            .site_proxy_cache("purge.example", Some(&cc))
            .is_some());

        let notifier = RecordingNotifier {
            hosts: std::sync::Mutex::new(Vec::new()),
        };
        let removed =
            purge_proxy_caches_for_host(&registry, &router, "purge.example", "*", Some(&notifier));
        assert_eq!(removed, 1);
        assert_eq!(
            notifier.hosts.lock().unwrap().as_slice(),
            &["purge.example".to_string()]
        );
    }

    #[test]
    fn live_purge_clears_multiple_sites_and_registries_for_one_host() {
        let main = MainConfig::default();
        let mut sites = HashMap::new();
        let mut site_a = SiteConfig::default();
        site_a.site.domains = vec!["site-a.example".into(), "shared.example".into()];
        let mut site_b = SiteConfig::default();
        site_b.site.domains = vec!["site-b.example".into(), "shared.example".into()];
        sites.insert("site-a.example".into(), site_a);
        sites.insert("site-b.example".into(), site_b);
        let router = Arc::new(Router::new(&main, sites));

        let hub = LocalProxyCachePurgeHub::new();
        hub.set_router(router);
        let reg_http = Arc::new(UpstreamClientRegistry::new());
        let reg_https = Arc::new(UpstreamClientRegistry::new());
        hub.register_registry(reg_http.clone());
        hub.register_registry(reg_https.clone());

        let cc = proxy_cache_config("/tmp/synvoid-live-purge-multi");
        assert!(reg_http
            .site_proxy_cache("site-a.example", Some(&cc))
            .is_some());
        assert!(reg_http
            .site_proxy_cache("site-b.example", Some(&cc))
            .is_some());
        assert!(reg_https
            .site_proxy_cache("site-a.example", Some(&cc))
            .is_some());
        assert!(reg_https
            .site_proxy_cache("site-b.example", Some(&cc))
            .is_some());

        let removed = hub.purge_host_on_worker("shared.example", "*", false);
        assert_eq!(removed, 4, "two site caches on each of two lane registries");
    }
}
