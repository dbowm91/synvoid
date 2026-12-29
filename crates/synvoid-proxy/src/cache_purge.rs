//! Host-scoped proxy cache purge across every site cache on this worker.

use crate::client_registry::UpstreamClientRegistry;
use crate::router::Router;

/// Optional hook to announce a purge to mesh peers (best-effort, advisory).
pub trait CachePurgePeerNotifier: Send + Sync {
    fn announce_purge(&self, host: &str, path: &str);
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

    #[test]
    fn purge_invokes_notifier_when_entries_removed() {
        let main = MainConfig::default();
        let mut sites = HashMap::new();
        let mut site = SiteConfig::default();
        site.site.domains = vec!["purge.example".into()];
        sites.insert("purge.example".into(), site);
        let router = Router::new(&main, sites);
        let registry = UpstreamClientRegistry::new();
        let cc = synvoid_config::site::ProxyCacheConfig {
            enable: Some(true),
            path: Some("/tmp/synvoid-purge-test-cache".into()),
            memory_max: Some("512K".into()),
            ..Default::default()
        };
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
}
