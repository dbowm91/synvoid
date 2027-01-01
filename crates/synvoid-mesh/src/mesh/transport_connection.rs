#![allow(dead_code)]
// SAFETY_REASON: Reserved for future mesh connection handling

use crate::transport::{MeshTransport, MeshTransportError, MAX_MESSAGE_SIZE};
use crate::transport_types::{
    MeshPeerRegistry, ReplayStateRegistry, DEFAULT_REPLAY_STATE_RETENTION,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use tokio::sync::watch;

use crate::config::{MeshConfig, MeshPeerConfig};
use crate::protocol::MeshMessage;
use crate::topology::{MeshTopology, PeerStatus};

impl MeshTransport {
    pub(crate) fn clone_for_maintenance(&self) -> MeshTransport {
        MeshTransport {
            application: crate::transport::MeshApplicationCapabilities {
                backend_pool: None,
                ..self.application.clone()
            },
            config: self.config.clone(),
            topology: self.topology.clone(),
            cert_manager: self.cert_manager.clone(),
            runtime: self.runtime.clone(),
            running: self.running.clone(),
            shutdown_tx: self.shutdown_tx.clone(),
            peers: self.peers.clone(),
            replay_states: self.replay_states.clone(),
            connection_times: self.connection_times.clone(),
            pending: crate::transport::MeshPendingRequests {
                query_dedup: self.pending.query_dedup.clone(),
                pending_queries: self.pending.pending_queries.clone(),
                pending_dht_queries: self.pending.pending_dht_queries.clone(),
                pending_serverless_invocations: self.pending.pending_serverless_invocations.clone(),
                pending_consistent_read_responses: self
                    .pending
                    .pending_consistent_read_responses
                    .clone(),
                pending_snapshot_responses: self.pending.pending_snapshot_responses.clone(),
                pending_snapshot_transfers: self.pending.pending_snapshot_transfers.clone(),
            },
            auth_failures: self.auth_failures.clone(),
            peer_message_times: self.peer_message_times.clone(),
            snapshot_request_times: self.snapshot_request_times.clone(),
            global_rate_limiter: self.global_rate_limiter.clone(),
            org_manager: self.org_manager.clone(),
            org_key_manager: self.org_key_manager.clone(),
            tier_key_store: self.tier_key_store.clone(),
            tier_key_encryption: self.tier_key_encryption.clone(),
            origin_ed25519_signer: self.origin_ed25519_signer.clone(),
            mesh_signer: self.mesh_signer.clone(),
            record_store: self.record_store.clone(),
            routing_manager: self.routing_manager.clone(),
            seen_messages: Arc::new(RwLock::new(
                lru_time_cache::LruCache::with_expiry_duration_and_capacity(
                    Duration::from_secs(300),
                    10000,
                ),
            )),
            honeypot_control_seen: self.honeypot_control_seen.clone(),
            honeypot_control_audit: self.honeypot_control_audit.clone(),
            stake_manager: self.stake_manager.clone(),
            mlkem_session_manager: self.mlkem_session_manager.clone(),
            #[cfg(feature = "dns")]
            dns_resolver: self.dns_resolver.clone(),
            #[cfg(feature = "dns")]
            dns_registry: self.dns_registry.clone(),
            #[cfg(feature = "dns")]
            dns_zones: self.dns_zones.clone(),
            site_config_sync_tx: self.site_config_sync_tx.clone(),
            verification_manager: self.verification_manager.clone(),
            site_config_applied_versions: self.site_config_applied_versions.clone(),
            site_config_next_versions: self.site_config_next_versions.clone(),
            last_startup_report: self.last_startup_report.clone(),
            revocation_list: self.revocation_list.clone(),
            #[cfg(feature = "dns")]
            ownership_challenge_store: self.ownership_challenge_store.clone(),
            raft_instance: self.raft_instance.clone(),
            pending_membership_changes: self.pending_membership_changes.clone(),
            edge_replica_manager: self.edge_replica_manager.clone(),
            raft_proposal_replay_cache: self.raft_proposal_replay_cache.clone(),
            lifecycle: crate::transport::MeshTransportLifecycle {
                task_group: self.lifecycle.task_group.clone(),
                lifecycle_state: self.lifecycle.lifecycle_state.clone(),
                shutdown_started: self.lifecycle.shutdown_started.clone(),
                mesh_exit_tx: self.lifecycle.mesh_exit_tx.clone(),
                peer_sessions: self.lifecycle.peer_sessions.clone(),
                startup_failure_hook: self.lifecycle.startup_failure_hook.clone(),
                lifecycle_op: tokio::sync::Mutex::new(()),
                id_generator: self.lifecycle.id_generator.clone(),
                running_projection: self.lifecycle.running_projection.clone(),
                accept_loop_report: self.lifecycle.accept_loop_report.clone(),
                failed_startup_residue: self.lifecycle.failed_startup_residue.clone(),
                auxiliary_tasks: self.lifecycle.auxiliary_tasks.clone(),
                auxiliary_submission_lock: self.lifecycle.auxiliary_submission_lock.clone(),
                startup_generation: self.lifecycle.startup_generation.clone(),
                session_generation: self.lifecycle.session_generation.clone(),
                session_exit_tx: self.lifecycle.session_exit_tx.clone(),
                session_reaper_shutdown: self.lifecycle.session_reaper_shutdown.clone(),
                auxiliary_exit_tx: self.lifecycle.auxiliary_exit_tx.clone(),
                aggregate_handler_drained: self.lifecycle.aggregate_handler_drained.clone(),
                aggregate_handler_aborted: self.lifecycle.aggregate_handler_aborted.clone(),
                aggregate_handler_failed: self.lifecycle.aggregate_handler_failed.clone(),
                auxiliary_test_hooks: self.lifecycle.auxiliary_test_hooks.clone(),
            },
        }
    }

    pub(crate) async fn datagram_listener_loop(
        peers: Arc<MeshPeerRegistry>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        tracing::info!("Datagram listener stopped");
                        break;
                    }
                }
                _ = async {
                    // Owned snapshot: awaiting inside a borrowed DashMap
                    // iterator would hold a shard lock across the await.
                    for peer in peers.snapshot() {
                        if let Ok(data) = peer.connection.read_datagram().await {
                            tracing::debug!(
                                "Received datagram from {}: {} bytes",
                                peer.node_id,
                                data.len()
                            );
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                } => {}
            }
        }
    }

    pub(crate) async fn mesh_maintenance_loop(
        config: Arc<MeshConfig>,
        topology: Arc<MeshTopology>,
        peers: Arc<MeshPeerRegistry>,
        replay_states: Arc<ReplayStateRegistry>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let announce_interval_secs = config.connection.announce_interval_secs;
        let keepalive_interval_secs = config.connection.keepalive_interval_secs;

        let mut announce_interval =
            tokio::time::interval(Duration::from_secs(announce_interval_secs));
        let mut keepalive_interval =
            tokio::time::interval(Duration::from_secs(keepalive_interval_secs));
        let mut cleanup_interval = tokio::time::interval(Duration::from_secs(60));

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        tracing::info!("Mesh maintenance loop shutting down");
                        break;
                    }
                }
                _ = announce_interval.tick() => {
                    Self::handle_announcements(&topology, &peers).await;
                }
                _ = keepalive_interval.tick() => {
                    Self::send_keepalives(&peers).await;
                }
                _ = cleanup_interval.tick() => {
                    Self::cleanup_stale_connections(&peers, &topology, &replay_states).await;
                    replay_states.sweep();
                    Self::cleanup_blocked_upstreams(&topology).await;
                    if let Some(partition) = topology.check_network_partition().await {
                        match partition {
                            crate::topology::NetworkPartitionState::Isolated { .. } => {
                                tracing::warn!("Network partition detected: isolated from all peers");
                            }
                            crate::topology::NetworkPartitionState::DisconnectedFromGlobal { .. } => {
                                tracing::warn!("Network partition detected: disconnected from global nodes");
                            }
                            crate::topology::NetworkPartitionState::Degraded { .. } => {
                                tracing::warn!("Network partition detected: degraded peer connectivity");
                            }
                        }
                    }
                }
            }
        }
    }

    pub(crate) async fn cleanup_blocked_upstreams(topology: &Arc<MeshTopology>) {
        topology.cleanup_expired_blocks().await;
    }

    pub(crate) async fn dht_bootstrap_from_seeds(
        &self,
        routing_manager: Arc<crate::dht::routing::DhtRoutingManager>,
    ) -> Result<(), MeshTransportError> {
        // Precondition: routing table must be initialized before bootstrap.
        if !routing_manager.is_initialized().await {
            return Err(MeshTransportError::StartupFailed(
                "DHT bootstrap attempted before routing initialization".into(),
            ));
        }

        let seeds = routing_manager.get_seeds_from_config();

        if seeds.is_empty() {
            tracing::debug!("No seed nodes configured for DHT bootstrap");
            return Ok(());
        }

        tracing::info!("Starting DHT bootstrap from {} seed nodes", seeds.len());

        for seed in &seeds {
            let is_connected = self.peers.get(&seed.node_id).is_some();

            if is_connected {
                routing_manager
                    .add_peer(
                        seed.node_id.clone(),
                        seed.address.clone(),
                        seed.port,
                        crate::config::MeshNodeRole::GLOBAL,
                        None,
                        true,
                        seed.geo.clone(),
                        None,
                        None,
                    )
                    .await;

                let local_id = *routing_manager.local_node_id_hash();
                let request_id = format!("dht-bootstrap-{}", uuid::Uuid::new_v4());

                let find_node = MeshMessage::FindNode {
                    request_id: request_id.into(),
                    target_node_id: local_id.as_bytes().to_vec(),
                    requester_node_id: routing_manager.local_node_id().into(),
                    timestamp: synvoid_utils::safe_unix_timestamp(),
                };

                if let Err(e) = self.send_datagram_to_peer(&seed.node_id, &find_node).await {
                    tracing::warn!(
                        "Failed to send FindNode to DHT seed {}: {}",
                        seed.node_id,
                        e
                    );
                } else {
                    tracing::debug!("Sent DHT FindNode to seed {}", seed.node_id);
                }
            } else {
                tracing::debug!(
                    "Seed {} not connected yet, will bootstrap when connected",
                    seed.node_id
                );
            }
        }

        let peer_count = routing_manager.total_peers().await;
        tracing::info!(
            "DHT bootstrap complete: {} peers in routing table",
            peer_count
        );

        Ok(())
    }

    pub(crate) async fn dht_on_peer_connected(
        &self,
        peer_node_id: &str,
        peer_address: &str,
        peer_role: crate::config::MeshNodeRole,
    ) {
        if let Some(ref rm) = self.routing_manager {
            if rm.is_enabled() {
                if !rm.is_initialized().await {
                    tracing::warn!(
                        peer = %peer_node_id,
                        "DHT peer insert skipped at runtime: routing table not initialized"
                    );
                } else {
                    rm.add_peer(
                        peer_node_id.to_string(),
                        peer_address.to_string(),
                        443,
                        peer_role,
                        None,
                        false,
                        None,
                        None,
                        None,
                    )
                    .await;

                    let _local_id = *rm.local_node_id_hash();
                    let request_id = format!("dht-ping-{}", uuid::Uuid::new_v4());

                    let ping = MeshMessage::Ping {
                        request_id: request_id.into(),
                        node_id: rm.local_node_id().into(),
                        timestamp: synvoid_utils::safe_unix_timestamp(),
                    };

                    if let Err(e) = self.send_datagram_to_peer(peer_node_id, &ping).await {
                        tracing::debug!("Failed to send DHT Ping to {}: {}", peer_node_id, e);
                    }
                }
            }
        }

        self.discover_serverless_functions();

        if self.application.serverless_manager.read().is_some() {
            self.announce_serverless();
        }

        if let Some(ref yara_rules) = self.application.yara_rules {
            if let Some(sync_msg) = yara_rules.request_sync_from_global() {
                if let Err(e) = self.send_datagram_to_peer(peer_node_id, &sync_msg).await {
                    tracing::debug!(
                        "Failed to send YARA sync request to {}: {}",
                        peer_node_id,
                        e
                    );
                }
            }
        }

        if let Some(ref threat_intel) = self.application.threat_intel {
            let sync_msg = threat_intel.create_sync_request();
            if let Err(e) = self.send_datagram_to_peer(peer_node_id, &sync_msg).await {
                tracing::debug!(
                    "Failed to send threat sync request to {}: {}",
                    peer_node_id,
                    e
                );
            }
        }

        {
            // Phase 5: Look up persisted cursor for incremental catchup.
            let since_sequence = if let Some(ref ti) = self.application.threat_intel {
                let bs = ti.get_block_store();
                let cursor = bs.get_blocklist_peer_cursor(peer_node_id, &self.config.node_id());
                cursor.and_then(|c| c.last_sequence)
            } else {
                None
            };
            let catchup_request = MeshMessage::BlocklistCatchupRequest {
                requesting_node: self.config.node_id().into(),
                since_sequence,
                since_timestamp: None,
                max_events: 500,
            };
            if since_sequence.is_some() {
                tracing::debug!(
                    "Using persisted peer cursor for blocklist catchup with {}: since_seq={:?}",
                    peer_node_id,
                    since_sequence
                );
            }
            if let Err(e) = self
                .send_datagram_to_peer(peer_node_id, &catchup_request)
                .await
            {
                tracing::debug!(
                    "Failed to send blocklist catchup request to {}: {}",
                    peer_node_id,
                    e
                );
            } else {
                tracing::debug!(
                    "Sent blocklist catchup request to newly connected peer {}",
                    peer_node_id
                );
            }
        }
    }

    /// Checked variant of `dht_on_peer_connected` for startup paths.
    /// Returns an error if the DHT routing table is not initialized,
    /// preventing silent loss of configured-peer routing inserts
    /// (Iteration 88, Part A — Phase 2).
    pub(crate) async fn dht_on_peer_connected_checked(
        &self,
        peer_node_id: &str,
        peer_address: &str,
        peer_role: crate::config::MeshNodeRole,
    ) -> Result<(), MeshTransportError> {
        if let Some(ref rm) = self.routing_manager {
            if rm.is_enabled() {
                rm.add_peer_checked(
                    peer_node_id.to_string(),
                    peer_address.to_string(),
                    443,
                    peer_role,
                    None,
                    false,
                    None,
                    None,
                    None,
                )
                .await
                .map_err(|e| {
                    MeshTransportError::StartupFailed(format!(
                        "failed to add connected peer {peer_node_id} to DHT: {e}"
                    ))
                })?;

                let _local_id = *rm.local_node_id_hash();
                let request_id = format!("dht-ping-{}", uuid::Uuid::new_v4());
                let ping = MeshMessage::Ping {
                    request_id: request_id.into(),
                    node_id: rm.local_node_id().into(),
                    timestamp: synvoid_utils::safe_unix_timestamp(),
                };
                if let Err(e) = self.send_datagram_to_peer(peer_node_id, &ping).await {
                    tracing::debug!("Failed to send DHT Ping to {}: {}", peer_node_id, e);
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn request_seed_list(
        &self,
        global_node_id: &str,
    ) -> Result<(), MeshTransportError> {
        let request = MeshMessage::SeedListRequest {
            node_id: self.config.node_id().into(),
            request_full_mesh: true,
        };

        self.send_message_to_peer(global_node_id, &request).await?;
        tracing::debug!("Requested seed list from global node: {}", global_node_id);
        Ok(())
    }

    pub(crate) async fn handle_seed_list_response(
        &self,
        global_nodes: Vec<crate::protocol::MeshPeerInfo>,
        edge_nodes: Vec<crate::protocol::MeshPeerInfo>,
        genesis_org_id: Option<crate::protocol::ArcStr>,
    ) {
        tracing::info!(
            "Received seed list: {} global, {} edge nodes",
            global_nodes.len(),
            edge_nodes.len()
        );

        if let Some(ref org_id) = genesis_org_id {
            tracing::info!("Received genesis_org_id from seed: {}", org_id);
            let mut org_mgr = self.org_manager.write();
            org_mgr.set_genesis_org_id(org_id.to_string());
            tracing::info!("Set genesis_org_id to: {}", org_id);
        }

        self.topology.add_seeded_nodes(global_nodes.clone()).await;

        let edge_count = edge_nodes.len();
        for node in edge_nodes {
            if self.topology.get_peer(&node.node_id).await.is_none() {
                self.topology.add_peer(node, PeerStatus::Connecting).await;
            }
        }

        let global_count = global_nodes.len();
        tracing::info!(
            "Seeded topology with {} global nodes and {} edge nodes",
            global_count,
            edge_count
        );

        if let Some(ref record_store) = self.record_store {
            if !self.topology.is_global()
                && self
                    .config
                    .dht
                    .as_ref()
                    .map(|d| d.warm_up_on_connect)
                    .unwrap_or(true)
            {
                if let Some(request) = record_store.create_snapshot_request() {
                    if let Some(first_global) = global_nodes.first() {
                        tracing::info!(
                            "Requesting DHT cache warm-up from global node: {}",
                            first_global.node_id
                        );
                        if let Err(e) = self
                            .send_datagram_to_peer(&first_global.node_id, &request)
                            .await
                        {
                            tracing::warn!(
                                "Failed to request DHT snapshot from {}: {}",
                                first_global.node_id,
                                e
                            );
                        }
                    }
                }
            }
        }
    }

    pub(crate) async fn connect_to_peers(
        &self,
        stage: &mut crate::lifecycle::MeshStartupStage,
    ) -> Result<(), MeshTransportError> {
        for peer_config in &self.config.peers {
            match self.connect_to_peer(peer_config, Some(stage)).await {
                Ok(_) => {
                    tracing::info!("Connected to peer: {}", peer_config.address);
                }
                Err(e) => {
                    tracing::warn!("Failed to connect to peer {}: {}", peer_config.address, e);
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn handle_announcements(topology: &MeshTopology, peers: &MeshPeerRegistry) {
        let _owners = topology.get_upstream_owners().await;

        for peer in peers.snapshot() {
            if !peer.role.is_global() {
                tracing::trace!("Would announce upstreams to peer {}", peer.node_id);
            }
        }
    }

    pub(crate) async fn send_keepalives(peers: &MeshPeerRegistry) {
        for peer in peers.snapshot() {
            let result = async {
                let (mut send_stream, mut recv_stream) =
                    peer.connection.open_bi().await.map_err(|e| {
                        MeshTransportError::SendFailed(format!("Failed to open stream: {:?}", e))
                    })?;

                let msg = MeshMessage::KeepAlive;
                let encoded = msg.encode()?;
                let len = (encoded.len() as u32).to_be_bytes();
                send_stream.write_all(&len).await?;
                send_stream.write_all(&encoded).await?;

                let mut len_buf = [0u8; 4];
                recv_stream.read_exact(&mut len_buf).await?;
                let len = u32::from_be_bytes(len_buf) as usize;
                if len > MAX_MESSAGE_SIZE {
                    return Err(MeshTransportError::ReceiveFailed(format!(
                        "Keepalive response too large: {} bytes (max {})",
                        len, MAX_MESSAGE_SIZE
                    )));
                }
                let mut response_buf = vec![0u8; len];
                recv_stream.read_exact(&mut response_buf).await?;

                Ok::<_, MeshTransportError>(())
            }
            .await;

            match result {
                Ok(_) => {
                    tracing::trace!("Keepalive OK from {}", peer.node_id);
                }
                Err(e) => {
                    tracing::warn!("Keepalive failed to {}: {}", peer.node_id, e);
                }
            }
        }
    }

    pub(crate) async fn cleanup_stale_connections(
        peers: &MeshPeerRegistry,
        topology: &MeshTopology,
        replay_states: &ReplayStateRegistry,
    ) {
        let stale_threshold = Duration::from_secs(120);
        let now = Instant::now();

        let stale: Vec<String> = peers
            .iter()
            .filter(|peer| now.saturating_duration_since(peer.last_seen()) > stale_threshold)
            .map(|peer| peer.session_id.clone())
            .collect();

        for session_id in stale {
            // A stale session may already have been replaced. Only the removal
            // that actually wins may claim the node went away.
            let Some(peer) = peers.remove_if_current(&session_id) else {
                continue;
            };

            tracing::warn!("Removing stale peer connection: {}", peer.node_id);
            topology.record_connection_failure(&peer.node_id).await;
            topology
                .update_peer_status(&peer.node_id, PeerStatus::Disconnected)
                .await;
            replay_states.retain_after_close(&peer.node_id, DEFAULT_REPLAY_STATE_RETENTION);
        }

        topology
            .cleanup_expired_queries(Duration::from_secs(10))
            .await;
        topology.cleanup_expired_cache().await;
    }

    pub(crate) async fn maintain_connections(&self) {
        if let Some(ref stake_mgr) = self.stake_manager {
            if stake_mgr.get_config().strict_mode {
                if let Some(ref threat_intel) = self.application.threat_intel {
                    let rep_mgr = threat_intel.get_reputation_manager();
                    stake_mgr.sync_from_reputation(&rep_mgr);
                }
            }
        }

        let min_connections = self.config.connection.min_peer_connections;
        let max_connections = self.config.connection.max_peer_connections;

        let current_count = self.peers.len();

        if current_count >= min_connections.max(1) {
            tracing::debug!(
                "Connection pool sufficient: {}/{}",
                current_count,
                min_connections
            );
            return;
        }

        if current_count == 0 && !self.config.seeds.is_empty() {
            for seed in self.config.get_verified_seeds() {
                let peer_config = MeshPeerConfig {
                    address: seed.address.clone(),
                    auth_token: None,
                };
                match self.connect_to_peer(&peer_config, None).await {
                    Ok(_) => {
                        tracing::info!("Reconnected to seed {}", seed.address);
                        break;
                    }
                    Err(e) => {
                        tracing::debug!("Seed reconnect to {} failed: {}", seed.address, e);
                    }
                }
            }
            if !self.peers.is_empty() {
                return;
            }
        }

        if self.peers.is_empty() && !self.config.peers.is_empty() {
            for peer_config in &self.config.peers {
                match self.connect_to_peer(peer_config, None).await {
                    Ok(_) => {
                        tracing::info!("Reconnected to configured peer {}", peer_config.address);
                        break;
                    }
                    Err(e) => {
                        tracing::debug!(
                            "Configured peer reconnect to {} failed: {}",
                            peer_config.address,
                            e
                        );
                    }
                }
            }
            if !self.peers.is_empty() {
                return;
            }
        }

        let targets = self.topology.get_prioritized_connection_targets().await;

        for (node_id, priority) in targets {
            if self.peers.len() >= max_connections {
                break;
            }

            if self.is_connected_to(&node_id) {
                continue;
            }

            tracing::info!(
                "Attempting to connect to prioritized peer: {} ( {:?})",
                node_id,
                priority
            );

            let address = self
                .topology
                .get_peer(&node_id)
                .await
                .map(|p| p.address.clone())
                .unwrap_or_else(|| node_id.clone());

            let peer_config = MeshPeerConfig {
                address,
                auth_token: None,
            };

            match self.connect_to_peer(&peer_config, None).await {
                Ok(_) => {
                    tracing::info!("Connected to prioritized peer: {}", node_id);
                }
                Err(e) => {
                    tracing::warn!("Failed to connect to {}: {}", node_id, e);
                }
            }
        }
    }

    pub(crate) async fn perform_auto_slash(&self) {
        let Some(ref stake_mgr) = self.stake_manager else {
            return;
        };

        if !stake_mgr.get_config().slashing_enabled {
            return;
        }

        let connected_peers: std::collections::HashSet<_> =
            self.peers.node_ids().into_iter().collect();

        let auth_failures: Vec<String> = {
            let failures = self.auth_failures.read();
            let now = Instant::now();
            let threshold = Duration::from_secs(3600);

            failures
                .iter()
                .filter(|(node_id, times)| {
                    connected_peers.contains(*node_id) && {
                        let recent: Vec<_> = times
                            .iter()
                            .filter(|t| now.duration_since(**t) < threshold)
                            .collect();
                        recent.len() >= 5
                    }
                })
                .map(|(id, _)| id.clone())
                .collect()
        };

        for node_id in auth_failures {
            tracing::warn!(
                "Auto-slasher: Node {} detected with repeated auth failures",
                node_id
            );
            stake_mgr.slash_node(
                &node_id,
                crate::dht::stake::SlashReason::RepeatedMisbehavior,
                "auto-slash",
            );
        }

        if let Some(ref threat_intel) = self.application.threat_intel {
            let rep_mgr = threat_intel.get_reputation_manager();
            let peer_ids = rep_mgr.get_all_peer_ids();

            for node_id in peer_ids {
                if !connected_peers.contains(&node_id) {
                    continue;
                }
                if let Some(rep) = rep_mgr.get_peer_reputation(&node_id) {
                    if rep.false_positive_reports > 10 {
                        tracing::warn!(
                            "Auto-slasher: Node {} has {} false positive reports",
                            node_id,
                            rep.false_positive_reports
                        );
                        stake_mgr.slash_node(
                            &node_id,
                            crate::dht::stake::SlashReason::RepeatedMisbehavior,
                            "auto-slash",
                        );
                    }
                }
            }
        }
    }

    pub(crate) fn is_connected_to(&self, node_id: &str) -> bool {
        self.peers.get(node_id).is_some()
    }
}
