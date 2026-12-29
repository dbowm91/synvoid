//! Mesh advisory publication for local upstream health and cache purge.

#[cfg(feature = "mesh")]
use std::collections::HashMap;
#[cfg(feature = "mesh")]
use std::sync::Arc;
#[cfg(feature = "mesh")]
use std::time::Duration;

#[cfg(feature = "mesh")]
use synvoid_mesh::dht::record_store::RecordStoreManager;
#[cfg(feature = "mesh")]
use synvoid_mesh::dht::{CachePurgeNotice, DhtKey, NodeHealth};
#[cfg(feature = "mesh")]
use synvoid_proxy::CachePurgePeerNotifier;

#[cfg(feature = "mesh")]
pub struct DhtCachePurgeNotifier {
    record_store: Arc<RecordStoreManager>,
    node_id: String,
}

#[cfg(feature = "mesh")]
impl DhtCachePurgeNotifier {
    pub fn new(record_store: Arc<RecordStoreManager>, node_id: String) -> Self {
        Self {
            record_store,
            node_id,
        }
    }
}

#[cfg(feature = "mesh")]
impl CachePurgePeerNotifier for DhtCachePurgeNotifier {
    fn announce_purge(&self, host: &str, path: &str) {
        let notice = CachePurgeNotice {
            host: host.to_string(),
            path: path.to_string(),
            issued_at: synvoid_utils::safe_unix_timestamp(),
            origin_node_id: self.node_id.clone(),
        };
        let Ok(bytes) = postcard::to_allocvec(&notice) else {
            return;
        };
        let key = format!("cache_purge_notice:{}", host);
        self.record_store.store_and_announce(key, bytes, 60);
    }
}

#[cfg(feature = "mesh")]
pub fn publish_node_upstream_health(
    record_store: &RecordStoreManager,
    node_id: &str,
    cpu_percent: f32,
    memory_bytes: u64,
    unhealthy_fraction: f32,
) {
    let memory_usage = (memory_bytes as f32 / (1024.0 * 1024.0 * 1024.0)).min(1.0);
    let health = NodeHealth::new(
        node_id.to_string(),
        cpu_percent,
        memory_usage,
        0,
        unhealthy_fraction,
    );
    let Ok(bytes) = postcard::to_allocvec(&health) else {
        return;
    };
    let key = DhtKey::node_health(node_id).as_str().to_string();
    record_store.store_and_announce(key, bytes, 60);
}

#[cfg(feature = "mesh")]
static SHARED_MESH_PURGE_NOTIFIER: std::sync::OnceLock<Arc<dyn CachePurgePeerNotifier>> =
    std::sync::OnceLock::new();

#[cfg(feature = "mesh")]
static MESH_PURGE_APPLY_LOOP: std::sync::OnceLock<()> = std::sync::OnceLock::new();

#[cfg(feature = "mesh")]
pub fn install_shared_mesh_purge_notifier(notifier: Arc<dyn CachePurgePeerNotifier>) {
    let _ = SHARED_MESH_PURGE_NOTIFIER.set(notifier);
}

#[cfg(feature = "mesh")]
pub fn shared_mesh_purge_notifier() -> Option<Arc<dyn CachePurgePeerNotifier>> {
    SHARED_MESH_PURGE_NOTIFIER.get().cloned()
}

/// Advisory-only: apply fresh peer purge notices to local lane caches (never re-announces).
#[cfg(feature = "mesh")]
pub(crate) fn apply_mesh_cache_purge_notices(
    record_store: &RecordStoreManager,
    last_applied: &mut HashMap<String, u64>,
) {
    let now = synvoid_utils::safe_unix_timestamp();
    const PREFIX: &str = "cache_purge_notice:";
    const MAX_NOTICE_AGE_SECS: u64 = 120;

    for record in record_store.get_by_prefix(PREFIX, 128) {
        let Ok(notice) = postcard::from_bytes::<CachePurgeNotice>(&record.value) else {
            continue;
        };
        if notice.host.is_empty() {
            continue;
        }
        if record.ttl_seconds > 0 && now > record.timestamp.saturating_add(record.ttl_seconds) {
            continue;
        }
        if notice.issued_at.saturating_add(MAX_NOTICE_AGE_SECS) < now {
            continue;
        }
        let prior = last_applied.get(&notice.host).copied().unwrap_or(0);
        if notice.issued_at <= prior {
            continue;
        }
        let path = if notice.path.is_empty() {
            "*"
        } else {
            notice.path.as_str()
        };
        let removed = synvoid_proxy::local_proxy_cache_purge_hub().purge_host_on_worker(
            &notice.host,
            path,
            false,
        );
        if removed > 0 {
            last_applied.insert(notice.host.clone(), notice.issued_at);
        }
    }
}

#[cfg(feature = "mesh")]
pub(crate) fn register_mesh_cache_purge_apply_loop(
    registry: &mut crate::worker::task_registry::WorkerTaskRegistry,
    record_store: Arc<RecordStoreManager>,
) {
    if MESH_PURGE_APPLY_LOOP.set(()).is_err() {
        return;
    }
    let shutdown = registry.child_token();
    registry.spawn_cancellable_background("mesh_cache_purge_apply", async move {
        let mut last_applied: HashMap<String, u64> = HashMap::new();
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut shutdown = shutdown;
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    apply_mesh_cache_purge_notices(&record_store, &mut last_applied);
                }
            }
        }
    });
}

#[cfg(feature = "mesh")]
pub fn try_install_mesh_purge_notifier_from_services(
    services: &super::services::DataPlaneServices,
) {
    let Some(record_store) = services.record_store.clone() else {
        return;
    };
    let Some(node_id) = mesh_origin_node_id(services.mesh_transport_manager.as_ref()) else {
        return;
    };
    if SHARED_MESH_PURGE_NOTIFIER.get().is_none() {
        let notifier: Arc<dyn CachePurgePeerNotifier> =
            Arc::new(DhtCachePurgeNotifier::new(record_store.clone(), node_id));
        let _ = SHARED_MESH_PURGE_NOTIFIER.set(Arc::clone(&notifier));
        synvoid_proxy::local_proxy_cache_purge_hub().set_mesh_notifier(Some(notifier));
    }
}

#[cfg(feature = "mesh")]
pub fn mesh_origin_node_id(
    transport: Option<&Arc<synvoid_mesh::transports::MeshTransportManager>>,
) -> Option<String> {
    transport
        .and_then(|tm| tm.get_quic_transport())
        .map(|quic| quic.get_inner().get_node_id())
}

#[cfg(all(test, feature = "mesh"))]
mod tests {
    use super::*;
    use synvoid_mesh::config::{MeshConfig, MeshNodeRole};
    use synvoid_mesh::dht::{DhtAccessControl, RecordStoreConfig};

    #[test]
    fn mesh_apply_purges_local_caches_from_advisory_notice() {
        let mesh_config = MeshConfig::default();
        let access_control = DhtAccessControl::new(&mesh_config);
        let store = Arc::new(RecordStoreManager::new(
            RecordStoreConfig::default(),
            "test-node".into(),
            MeshNodeRole::EDGE,
            None,
            access_control,
            None,
        ));
        let main = synvoid_config::MainConfig::default();
        let mut sites = std::collections::HashMap::new();
        let mut site_a = synvoid_config::site::SiteConfig::default();
        site_a.site.domains = vec!["site-a.example".into(), "mesh-purge.example".into()];
        let mut site_b = synvoid_config::site::SiteConfig::default();
        site_b.site.domains = vec!["site-b.example".into(), "mesh-purge.example".into()];
        sites.insert("site-a.example".into(), site_a);
        sites.insert("site-b.example".into(), site_b);
        let router = Arc::new(synvoid_proxy::Router::new(&main, sites));
        let hub = synvoid_proxy::local_proxy_cache_purge_hub();
        hub.set_router(router);
        let registry = Arc::new(synvoid_proxy::UpstreamClientRegistry::new());
        hub.register_registry(registry.clone());
        let cc = synvoid_config::site::ProxyCacheConfig {
            enable: Some(true),
            path: Some("/tmp/synvoid-mesh-apply-purge".into()),
            memory_max: Some("512K".into()),
            ..Default::default()
        };
        assert!(registry
            .site_proxy_cache("site-a.example", Some(&cc))
            .is_some());
        assert!(registry
            .site_proxy_cache("site-b.example", Some(&cc))
            .is_some());

        let notice = CachePurgeNotice {
            host: "mesh-purge.example".into(),
            path: "*".into(),
            issued_at: synvoid_utils::safe_unix_timestamp(),
            origin_node_id: "peer-1".into(),
        };
        let bytes = postcard::to_allocvec(&notice).unwrap();
        store.store_and_announce("cache_purge_notice:mesh-purge.example".into(), bytes, 60);

        let mut last = HashMap::new();
        apply_mesh_cache_purge_notices(&store, &mut last);
        assert_eq!(last.get("mesh-purge.example"), Some(&notice.issued_at));
    }
}
