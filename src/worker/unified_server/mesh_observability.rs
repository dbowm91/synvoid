//! Mesh advisory publication for local upstream health and cache purge.

#[cfg(feature = "mesh")]
use std::sync::Arc;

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
pub fn install_shared_mesh_purge_notifier(notifier: Arc<dyn CachePurgePeerNotifier>) {
    let _ = SHARED_MESH_PURGE_NOTIFIER.set(notifier);
}

#[cfg(feature = "mesh")]
pub fn shared_mesh_purge_notifier() -> Option<Arc<dyn CachePurgePeerNotifier>> {
    SHARED_MESH_PURGE_NOTIFIER.get().cloned()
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
    if SHARED_MESH_PURGE_NOTIFIER.get().is_some() {
        return;
    }
    let notifier = Arc::new(DhtCachePurgeNotifier::new(record_store, node_id));
    let _ = SHARED_MESH_PURGE_NOTIFIER.set(notifier);
}

#[cfg(feature = "mesh")]
pub fn mesh_origin_node_id(
    transport: Option<&Arc<synvoid_mesh::transports::MeshTransportManager>>,
) -> Option<String> {
    transport
        .and_then(|tm| tm.get_quic_transport())
        .map(|quic| quic.get_inner().get_node_id())
}
