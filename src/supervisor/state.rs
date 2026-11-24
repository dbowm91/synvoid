use std::sync::Arc;
use tokio::sync::{broadcast, RwLock};

use crate::waf::{
    ProbeTracker, RuleFeedManagerForWaf, SuspiciousWordTracker, ThreatLevelManager,
    UpstreamErrorTracker,
};

#[cfg(feature = "mesh")]
use crate::waf::YaraRulesManager;
use synvoid_block_store::BlockStore;
use synvoid_config::ConfigManager;
use synvoid_ipc::Message;
#[cfg(feature = "mesh")]
use synvoid_mesh::threat_intel::ThreatIntelligenceManager;

#[derive(Clone)]
pub struct SupervisorState {
    pub config: Arc<RwLock<ConfigManager>>,
    pub shutdown_tx: broadcast::Sender<()>,
    pub start_time: std::time::Instant,
    pub probe_tracker: Option<Arc<ProbeTracker>>,
    pub suspicious_word_tracker: Option<Arc<SuspiciousWordTracker>>,
    pub upstream_error_tracker: Option<Arc<UpstreamErrorTracker>>,
    pub threat_level_manager: Option<Arc<ThreatLevelManager>>,
    pub rule_feed_manager: Option<Arc<RuleFeedManagerForWaf>>,
    #[cfg(feature = "mesh")]
    pub threat_intel_manager: Option<Arc<ThreatIntelligenceManager>>,
    #[cfg(feature = "mesh")]
    pub yara_rules: Option<Arc<YaraRulesManager>>,
    /// Mesh-approved YARA generations pushed to live worker IPC connections.
    ///
    /// `ProcessManager` retains the latest generation and fans out to any
    /// registered *sync* IPC handle; a live worker connection is an async
    /// stream owned by `supervisor::ipc`, which drains this channel per
    /// connection. Subscribing is per connection, so a worker that reconnects
    /// gets the retained generation from the startup handshake instead.
    pub yara_rule_updates: broadcast::Sender<Message>,
    pub block_store: Arc<BlockStore>,
    #[cfg(feature = "mesh")]
    pub mesh_transport_manager: Option<Arc<crate::mesh::transports::MeshTransportManager>>,
    #[cfg(feature = "mesh")]
    pub org_key_manager: Option<Arc<crate::mesh::org_key_manager::OrgKeyManager>>,
}

#[derive(Clone, Default)]
pub struct SupervisorStateTrackers {
    pub probe_tracker: Option<Arc<ProbeTracker>>,
    pub suspicious_word_tracker: Option<Arc<SuspiciousWordTracker>>,
    pub upstream_error_tracker: Option<Arc<UpstreamErrorTracker>>,
    pub threat_level_manager: Option<Arc<ThreatLevelManager>>,
    pub rule_feed_manager: Option<Arc<RuleFeedManagerForWaf>>,
    #[cfg(feature = "mesh")]
    pub threat_intel_manager: Option<Arc<ThreatIntelligenceManager>>,
    #[cfg(feature = "mesh")]
    pub yara_rules: Option<Arc<YaraRulesManager>>,
    #[cfg(feature = "mesh")]
    pub mesh_transport_manager: Option<Arc<crate::mesh::transports::MeshTransportManager>>,
}

impl SupervisorState {
    pub fn new(
        config: Arc<RwLock<ConfigManager>>,
        trackers: SupervisorStateTrackers,
        block_store: Arc<BlockStore>,
    ) -> Self {
        let (shutdown_tx, _) = broadcast::channel(1);
        // Small capacity: a lagging connection is sent the newest generation,
        // never a backlog (the full source text is bounded by one IPC frame).
        let (yara_rule_updates, _) = broadcast::channel(4);

        Self {
            config,
            shutdown_tx,
            start_time: std::time::Instant::now(),
            probe_tracker: trackers.probe_tracker,
            suspicious_word_tracker: trackers.suspicious_word_tracker,
            upstream_error_tracker: trackers.upstream_error_tracker,
            threat_level_manager: trackers.threat_level_manager,
            rule_feed_manager: trackers.rule_feed_manager,
            #[cfg(feature = "mesh")]
            threat_intel_manager: trackers.threat_intel_manager,
            #[cfg(feature = "mesh")]
            yara_rules: trackers.yara_rules,
            yara_rule_updates,
            block_store,
            #[cfg(feature = "mesh")]
            mesh_transport_manager: trackers.mesh_transport_manager,
            #[cfg(feature = "mesh")]
            org_key_manager: None,
        }
    }

    pub fn subscribe_shutdown(&self) -> broadcast::Receiver<()> {
        self.shutdown_tx.subscribe()
    }

    pub async fn shutdown(&self) {
        if self.shutdown_tx.send(()).is_err() {
            tracing::warn!("supervisor shutdown signal sent with no active receivers");
        }
    }
}
