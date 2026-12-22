#![allow(dead_code)]
// SAFETY_REASON: Reserved for future routing protocol handling

use crate::transport::{MeshTransport, MeshTransportError, MAX_MESSAGE_SIZE};
use std::time::{Duration, Instant};

use quinn::SendStream;
use rand::Rng;

use crate::protocol::{MeshMessage, ProviderInfo, RouteQueryResult};
use crate::topology::MeshTopology;

impl MeshTransport {
    fn sign_route_response(
        &self,
        query_id: &str,
        upstream_id: &str,
        provider_node_id: &str,
        hops: u32,
        timestamp: u64,
    ) -> Vec<u8> {
        let sign_data = format!(
            "{}:{}:{}:{}:{}",
            query_id, upstream_id, provider_node_id, hops, timestamp
        );
        if let Some(ref signer) = self.mesh_signer {
            signer.sign(sign_data.as_bytes()).to_vec()
        } else {
            Vec::new()
        }
    }

    pub(crate) async fn send_route_query_datagram(
        &self,
        peer_id: &str,
        query_id: &str,
        upstream_id: &str,
    ) -> Result<(), MeshTransportError> {
        let sequence = self.config.routing.query_sequence.next();
        let timestamp = MeshMessage::generate_timestamp();
        let nonce = MeshMessage::generate_nonce();
        let query = MeshMessage::RouteQuery {
            query_id: query_id.into(),
            upstream_id: upstream_id.into(),
            max_hops: self.config.routing.max_hops,
            initiator: self.config.node_id().into(),
            sequence,
            timestamp,
            nonce,
        };

        self.send_datagram_to_peer(peer_id, &query).await
    }

    pub(crate) async fn send_route_query_stream(
        &self,
        peer_id: &str,
        query_id: &str,
        upstream_id: &str,
    ) -> Result<(), MeshTransportError> {
        let peer = self
            .peers
            .get(peer_id)
            .ok_or_else(|| MeshTransportError::PeerNotFound(peer_id.to_string()))?;

        let sequence = self.config.routing.query_sequence.next();
        let timestamp = MeshMessage::generate_timestamp();
        let nonce = MeshMessage::generate_nonce();
        let query = MeshMessage::RouteQuery {
            query_id: query_id.into(),
            upstream_id: upstream_id.into(),
            max_hops: self.config.routing.max_hops,
            initiator: self.config.node_id().into(),
            sequence,
            timestamp,
            nonce,
        };

        let timeout = Duration::from_millis(self.config.routing.query_timeout_ms);
        let reply = tokio::time::timeout(timeout, async {
            let (mut send_stream, mut recv_stream) =
                peer.connection.open_bi().await.map_err(|e| {
                    MeshTransportError::SendFailed(format!("Failed to open stream: {e:?}"))
                })?;

            let encoded = query
                .encode()
                .map_err(|e| MeshTransportError::SendFailed(format!("{e:?}")))?;
            send_stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .await
                .map_err(|e| MeshTransportError::SendFailed(format!("{e:?}")))?;
            send_stream
                .write_all(&encoded)
                .await
                .map_err(|e| MeshTransportError::SendFailed(format!("{e:?}")))?;
            send_stream
                .finish()
                .map_err(|e| MeshTransportError::SendFailed(format!("{e:?}")))?;

            // The origin answers on this same bidirectional stream, not on a
            // fresh inbound stream or datagram.
            let mut header = [0; 4];
            recv_stream
                .read_exact(&mut header)
                .await
                .map_err(|e| MeshTransportError::ReceiveFailed(e.to_string()))?;
            let len = u32::from_be_bytes(header) as usize;
            if len == 0 || len > MAX_MESSAGE_SIZE {
                return Err(MeshTransportError::ReceiveFailed(
                    "Invalid route response length".to_string(),
                ));
            }
            let mut reply = vec![0; len];
            recv_stream
                .read_exact(&mut reply)
                .await
                .map_err(|e| MeshTransportError::ReceiveFailed(e.to_string()))?;
            MeshMessage::decode(&reply).ok_or_else(|| {
                MeshTransportError::ReceiveFailed("Invalid route response".to_string())
            })
        })
        .await
        .map_err(|_| MeshTransportError::Timeout)??;

        match reply {
            MeshMessage::RouteResponse {
                query_id: response_query,
                upstream_id: response_service,
                provider_node_id,
                hops,
                ttl_secs,
                timestamp,
                signature,
                upstream_url,
                waf_policy,
                priority_tier,
                tier_claim,
                org_id,
                mesh_name,
                ..
            } if response_query.as_ref() == query_id
                && response_service.as_ref() == upstream_id =>
            {
                self.handle_route_response(
                    query_id,
                    upstream_id,
                    &provider_node_id,
                    u32::from(hops),
                    ttl_secs,
                    timestamp,
                    signature,
                    upstream_url,
                    waf_policy,
                    priority_tier,
                    tier_claim,
                    org_id,
                    mesh_name,
                )
                .await;
                Ok(())
            }
            MeshMessage::RouteNotFound {
                query_id: response_query,
                upstream_id: response_service,
            } if response_query.as_ref() == query_id
                && response_service.as_ref() == upstream_id =>
            {
                // Another peer may still have a route. Don't complete or remove the shared query.
                Ok(())
            }
            _ => Err(MeshTransportError::ReceiveFailed(
                "Route response did not match the request".to_string(),
            )),
        }
    }

    /// Peering authorization for route disclosure.
    ///
    /// Route hints are advisory, but a denied peer must still learn neither a
    /// provider nor an upstream URL. Both the authenticated immediate sender
    /// and the declared initiator must be allowed when they differ, so a peer
    /// cannot borrow another node's identity to disclose a restricted service.
    /// Unknown services return `true`: they are not this node's to disclose and
    /// the node that owns them enforces its own policy.
    async fn route_disclosure_allowed(
        &self,
        topology: &MeshTopology,
        upstream_id: &str,
        requester: &str,
        initiator: &str,
    ) -> bool {
        use crate::mesh::topology::LocalUpstreamAuthorization;

        match topology
            .authorize_local_upstream(upstream_id, requester)
            .await
        {
            LocalUpstreamAuthorization::UnknownService => true,
            LocalUpstreamAuthorization::Allowed(_) => {
                if initiator == requester {
                    return true;
                }
                matches!(
                    topology
                        .authorize_local_upstream(upstream_id, initiator)
                        .await,
                    LocalUpstreamAuthorization::Allowed(_)
                )
            }
            LocalUpstreamAuthorization::PeerNotAuthorized
            | LocalUpstreamAuthorization::ServiceNotAllowed => false,
        }
    }

    async fn write_route_not_found(
        &self,
        send_stream: &mut SendStream,
        query_id: &str,
        upstream_id: &str,
    ) -> Result<(), MeshTransportError> {
        let response = MeshMessage::RouteNotFound {
            query_id: query_id.into(),
            upstream_id: upstream_id.into(),
        };
        let encoded = response
            .encode()
            .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
        let len = (encoded.len() as u32).to_be_bytes();
        send_stream
            .write_all(&len)
            .await
            .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
        send_stream
            .write_all(&encoded)
            .await
            .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
        Ok(())
    }

    pub(crate) async fn handle_route_query_datagram(
        &self,
        from_peer: &str,
        query_id: &str,
        upstream_id: &str,
        max_hops: u8,
        initiator: &str,
    ) {
        const MAX_INITIAL_HOPS: u8 = 10;

        tracing::debug!(
            "Received route query datagram: {} -> {} from {}",
            query_id,
            upstream_id,
            from_peer
        );

        if max_hops > MAX_INITIAL_HOPS {
            tracing::warn!(
                "RouteQuery rejected: max_hops {} exceeds limit {} (possible attack from {})",
                max_hops,
                MAX_INITIAL_HOPS,
                from_peer
            );
            return;
        }

        if initiator != from_peer {
            let initiator_exists = self.topology.get_peer(initiator).await.is_some();
            let initiator_in_connections = self.peers.get(initiator).is_some();

            if !initiator_exists && !initiator_in_connections {
                tracing::warn!(
                    "RouteQuery rejected: initiator {} not known (from {})",
                    initiator,
                    from_peer
                );
                return;
            }
        }

        let query_key = format!("{}:{}", initiator, query_id);
        if self.is_message_seen(&query_key) {
            tracing::debug!("Duplicate route query ignored: {}", query_key);
            return;
        }
        self.mark_message_seen(&query_key);

        if self.is_global_rate_limit_exceeded() {
            tracing::warn!("Route query rate limited: {}", query_key);
            let not_found = MeshMessage::RouteNotFound {
                query_id: query_id.into(),
                upstream_id: upstream_id.into(),
            };
            let _ = self.send_datagram_to_peer(from_peer, &not_found).await;
            return;
        }

        if !self
            .route_disclosure_allowed(&self.topology, upstream_id, from_peer, initiator)
            .await
        {
            tracing::warn!(
                service_id = %upstream_id,
                peer = %from_peer,
                initiator = %initiator,
                "route query rejected: peer not authorized for service"
            );
            let not_found = MeshMessage::RouteNotFound {
                query_id: query_id.into(),
                upstream_id: upstream_id.into(),
            };
            let _ = self.send_datagram_to_peer(from_peer, &not_found).await;
            return;
        }

        if let Some((provider, hops)) = self.topology.get_cached_route(upstream_id).await {
            let sequence = self.config.routing.query_sequence.next();
            let timestamp = MeshMessage::generate_timestamp();
            let nonce = MeshMessage::generate_nonce();
            let local = self.topology.get_upstream_info(upstream_id).await;
            let signature =
                self.sign_route_response(query_id, upstream_id, &provider, hops as u32, timestamp);
            let response = MeshMessage::RouteResponse {
                query_id: query_id.into(),
                upstream_id: upstream_id.into(),
                provider_node_id: provider.clone().into(),
                hops,
                ttl_secs: 300,
                signature,
                sequence,
                timestamp,
                nonce,
                upstream_url: local.as_ref().map(|l| l.upstream_url.clone().into()),
                waf_policy: local.as_ref().and_then(|l| l.waf_policy.clone()),
                priority_tier: local.map(|l| l.priority_tier).unwrap_or(0),
                tier_claim: None,
                org_id: None,
                mesh_name: self.config.mesh_name().map(|s| s.into()),
            };

            if let Err(e) = self.send_datagram_to_peer(from_peer, &response).await {
                tracing::warn!("Failed to send route response to {}: {}", from_peer, e);
            }
            return;
        }

        if self.topology.has_local_upstream(upstream_id).await {
            let sequence = self.config.routing.query_sequence.next();
            let timestamp = MeshMessage::generate_timestamp();
            let nonce = MeshMessage::generate_nonce();
            let local = self.topology.get_upstream_info(upstream_id).await;
            let node_id = self.config.node_id();
            let signature = self.sign_route_response(query_id, upstream_id, &node_id, 0, timestamp);
            let response = MeshMessage::RouteResponse {
                query_id: query_id.into(),
                upstream_id: upstream_id.into(),
                provider_node_id: node_id.into(),
                hops: 0,
                ttl_secs: 300,
                signature,
                sequence,
                timestamp,
                nonce,
                upstream_url: local.as_ref().map(|l| l.upstream_url.clone().into()),
                waf_policy: local.as_ref().and_then(|l| l.waf_policy.clone()),
                priority_tier: local.map(|l| l.priority_tier).unwrap_or(0),
                tier_claim: None,
                org_id: None,
                mesh_name: self.config.mesh_name().map(|s| s.into()),
            };

            if let Err(e) = self.send_datagram_to_peer(from_peer, &response).await {
                tracing::warn!("Failed to send local route response: {} - {}", from_peer, e);
            }
            return;
        }

        if max_hops > 0 {
            const ROUTE_QUERY_FANOUT: usize = 3;

            let peers_to_query: Vec<String> = self
                .peers
                .node_ids()
                .into_iter()
                .filter(|node_id| node_id != from_peer && node_id != initiator)
                .take(ROUTE_QUERY_FANOUT)
                .collect();

            if !peers_to_query.is_empty() {
                for peer_id in peers_to_query {
                    let sequence = self.config.routing.query_sequence.next();
                    let timestamp = MeshMessage::generate_timestamp();
                    let nonce = MeshMessage::generate_nonce();
                    let forward_query = MeshMessage::RouteQuery {
                        query_id: query_id.into(),
                        upstream_id: upstream_id.into(),
                        max_hops: max_hops - 1,
                        initiator: initiator.into(),
                        sequence,
                        timestamp,
                        nonce,
                    };

                    if let Err(e) = self.send_datagram_to_peer(&peer_id, &forward_query).await {
                        tracing::debug!("Failed to forward route query to {}: {}", peer_id, e);
                    }
                }
                return;
            }
        }

        let not_found = MeshMessage::RouteNotFound {
            query_id: query_id.into(),
            upstream_id: upstream_id.into(),
        };

        if let Err(e) = self.send_datagram_to_peer(from_peer, &not_found).await {
            tracing::debug!("Failed to send route not found: {}", e);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_route_response(
        &self,
        query_id: &str,
        upstream_id: &str,
        provider_node_id: &str,
        hops: u32,
        ttl_secs: u32,
        timestamp: u64,
        signature: Vec<u8>,
        upstream_url: Option<crate::protocol::ArcStr>,
        waf_policy: Option<crate::protocol::WafPolicy>,
        priority_tier: u32,
        tier_claim: Option<crate::organization::TierClaim>,
        org_id: Option<crate::protocol::ArcStr>,
        mesh_name: Option<crate::protocol::ArcStr>,
    ) {
        tracing::debug!(
            "Received route response: {} -> {} ({} hops)",
            upstream_id,
            provider_node_id,
            hops
        );

        if !signature.is_empty() {
            let sign_data = format!(
                "{}:{}:{}:{}:{}",
                query_id, upstream_id, provider_node_id, hops, timestamp
            );

            let cert_manager = self.cert_manager.read();
            if let Some(pubkey) = cert_manager.get_global_node_key(provider_node_id) {
                if let Some(ref signer) = self.mesh_signer {
                    if !signer.verify(sign_data.as_bytes(), &signature, &pubkey) {
                        tracing::warn!(
                            "Route response signature verification failed for {} from provider {}",
                            upstream_id,
                            provider_node_id
                        );
                        return;
                    }
                    tracing::trace!(
                        "Route response signature verified for {} from provider {}",
                        upstream_id,
                        provider_node_id
                    );
                }
            } else {
                tracing::warn!(
                    "No public key found for provider {}, cannot verify route response signature",
                    provider_node_id
                );
            }
        }

        self.topology
            .cache_route(
                upstream_id,
                provider_node_id.to_string(),
                hops as u8,
                Duration::from_secs(ttl_secs as u64),
            )
            .await;

        let provider_info = ProviderInfo {
            node_id: provider_node_id.to_string(),
            upstream_url: upstream_url.map(|s| s.to_string()).unwrap_or_default(),
            waf_policy,
            hops: hops as u8,
            ttl: Duration::from_secs(ttl_secs as u64),
            score: 0.5,
            priority_tier,
            tier_claim,
            org_id: org_id.map(|s| s.to_string()),
            mesh_name: mesh_name.map(|s| s.to_string()),
        };

        let mut pending = self.pending.pending_queries.lock().await;
        pending.add_provider(query_id, provider_info);
    }

    pub(crate) async fn complete_pending_query(&self, query_id: &str, upstream_id: &str) {
        let (providers, sender) = {
            let mut pending = self.pending.pending_queries.lock().await;
            let providers = pending
                .collected_providers
                .remove(query_id)
                .unwrap_or_default();
            let sender = pending.pending.remove(query_id);
            (providers, sender)
        };

        if let Some(sender) = sender {
            if providers.is_empty() {
                let _ = sender.send(RouteQueryResult {
                    query_id: query_id.to_string(),
                    upstream_id: upstream_id.to_string(),
                    providers: vec![],
                    discovered_at: Instant::now(),
                });
            } else {
                let _ = sender.send(RouteQueryResult {
                    query_id: query_id.to_string(),
                    upstream_id: upstream_id.to_string(),
                    providers,
                    discovered_at: Instant::now(),
                });
            }
        }
    }

    pub(crate) async fn handle_route_not_found(&self, query_id: &str, upstream_id: &str) {
        tracing::debug!(
            "Route not found for {} from query {}",
            upstream_id,
            query_id
        );

        if let Some(sender) = self.pending.pending_queries.lock().await.take(query_id) {
            let _ = sender.send(RouteQueryResult {
                query_id: query_id.to_string(),
                upstream_id: upstream_id.to_string(),
                providers: vec![],
                discovered_at: Instant::now(),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_route_query(
        &self,
        send_stream: &mut SendStream,
        query_id: String,
        upstream_id: String,
        max_hops: u8,
        initiator: String,
        requester: &str,
        topology: &MeshTopology,
    ) -> Result<(), MeshTransportError> {
        use crate::mesh::topology::LocalUpstreamAuthorization;

        let upstream_id_for_log = upstream_id.clone();
        match topology
            .authorize_local_upstream(&upstream_id, requester)
            .await
        {
            LocalUpstreamAuthorization::Allowed(upstream_info) => {
                if initiator != requester
                    && !matches!(
                        topology
                            .authorize_local_upstream(&upstream_id, &initiator)
                            .await,
                        LocalUpstreamAuthorization::Allowed(_)
                    )
                {
                    tracing::warn!(
                        service_id = %upstream_id,
                        requester = %requester,
                        initiator = %initiator,
                        "route query rejected: initiator not authorized for service"
                    );
                    return self
                        .write_route_not_found(send_stream, &query_id, &upstream_id)
                        .await;
                }

                let sequence = 0;
                let timestamp = MeshMessage::generate_timestamp();
                let nonce = MeshMessage::generate_nonce();
                let hops: u8 = 0;
                let signature = self.sign_route_response(
                    &query_id,
                    &upstream_id,
                    topology.node_id(),
                    hops as u32,
                    timestamp,
                );
                // A forwarded query response omits the operator's upstream URL:
                // only the direct requester sees it, and even then the data
                // path re-authorizes before connecting.
                let disclose_url = initiator == requester;
                let response = MeshMessage::RouteResponse {
                    query_id: query_id.into(),
                    upstream_id: upstream_id.into(),
                    provider_node_id: topology.node_id().into(),
                    hops,
                    ttl_secs: 300,
                    signature,
                    sequence,
                    timestamp,
                    nonce,
                    upstream_url: disclose_url.then(|| upstream_info.upstream_url.clone().into()),
                    waf_policy: disclose_url
                        .then(|| upstream_info.waf_policy.clone())
                        .flatten(),
                    priority_tier: upstream_info.priority_tier,
                    tier_claim: None,
                    org_id: None,
                    mesh_name: self.config.mesh_name().map(|s| s.into()),
                };

                let encoded = response
                    .encode()
                    .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
                let len = (encoded.len() as u32).to_be_bytes();
                send_stream
                    .write_all(&len)
                    .await
                    .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
                send_stream
                    .write_all(&encoded)
                    .await
                    .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;

                tracing::debug!(
                    "Responded to route query for {}: {} (hops: {})",
                    upstream_id_for_log,
                    topology.node_id(),
                    hops
                );
                return Ok(());
            }
            LocalUpstreamAuthorization::PeerNotAuthorized
            | LocalUpstreamAuthorization::ServiceNotAllowed => {
                tracing::warn!(
                    service_id = %upstream_id,
                    requester = %requester,
                    "route query rejected: peer not authorized for service"
                );
                return self
                    .write_route_not_found(send_stream, &query_id, &upstream_id)
                    .await;
            }
            LocalUpstreamAuthorization::UnknownService => {}
        }

        if max_hops > 1 {
            if let Some((provider, hops)) = topology.get_cached_route(&upstream_id).await {
                let sequence = 0;
                let timestamp = MeshMessage::generate_timestamp();
                let nonce = MeshMessage::generate_nonce();
                let hops_for_signature: u32 = (hops + 1).into();
                let total_hops: u8 = hops + 1;
                let signature = self.sign_route_response(
                    &query_id,
                    &upstream_id,
                    &provider,
                    hops_for_signature,
                    timestamp,
                );
                let response = MeshMessage::RouteResponse {
                    query_id: query_id.into(),
                    upstream_id: upstream_id.into(),
                    provider_node_id: provider.into(),
                    hops: total_hops,
                    ttl_secs: 60,
                    signature,
                    sequence,
                    timestamp,
                    nonce,
                    upstream_url: None,
                    waf_policy: None,
                    priority_tier: 0,
                    tier_claim: None,
                    org_id: None,
                    mesh_name: self.config.mesh_name().map(|s| s.into()),
                };

                let encoded = response
                    .encode()
                    .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
                let len = (encoded.len() as u32).to_be_bytes();
                send_stream
                    .write_all(&len)
                    .await
                    .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
                send_stream
                    .write_all(&encoded)
                    .await
                    .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
                return Ok(());
            }
        }

        let not_found = MeshMessage::RouteNotFound {
            query_id: query_id.into(),
            upstream_id: upstream_id.into(),
        };

        let encoded = not_found
            .encode()
            .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
        let len = (encoded.len() as u32).to_be_bytes();
        send_stream
            .write_all(&len)
            .await
            .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;
        send_stream
            .write_all(&encoded)
            .await
            .map_err(|e| MeshTransportError::SendFailed(format!("{:?}", e)))?;

        Ok(())
    }

    pub(crate) async fn wait_for_route_event(
        &self,
        upstream_id: &str,
        _timeout: Duration,
    ) -> Option<RouteQueryResult> {
        // First check if already cached (fast path)
        if let Some(cached) = self.topology.get_cached_route(upstream_id).await {
            return Some(RouteQueryResult {
                query_id: String::new(),
                upstream_id: upstream_id.to_string(),
                providers: vec![ProviderInfo {
                    node_id: cached.0,
                    upstream_url: String::new(),
                    waf_policy: None,
                    hops: cached.1,
                    ttl: Duration::from_secs(300),
                    score: 0.5,
                    priority_tier: 0,
                    tier_claim: None,
                    org_id: None,
                    mesh_name: None,
                }],
                discovered_at: Instant::now(),
            });
        }

        None
    }

    pub(crate) async fn preflight_peer_routes(
        &self,
        peer_id: &str,
    ) -> Result<(), MeshTransportError> {
        // Get frequently used upstreams from topology to request from new peer
        let upstreams_to_query = self.topology.get_frequently_used_upstreams(5).await;

        if upstreams_to_query.is_empty() {
            return Ok(());
        }

        tracing::debug!(
            "Preflight querying {} routes from peer {}",
            upstreams_to_query.len(),
            peer_id
        );

        for upstream_id in upstreams_to_query {
            let query_id = format!(
                "preflight-{}-{}",
                self.config.node_id(),
                uuid::Uuid::new_v4()
            );

            // Create a one-shot channel to receive the response
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.pending
                .pending_queries
                .lock()
                .await
                .register(query_id.clone(), tx);

            if self
                .send_route_query_datagram(peer_id, &query_id, &upstream_id)
                .await
                .is_ok()
            {
                // Wait briefly for response (non-blocking)
                if let Ok(Ok(route_result)) =
                    tokio::time::timeout(Duration::from_millis(100), rx).await
                {
                    // Cache the route (already cached by handle_route_response)
                    if let Some(best) = route_result.best_provider() {
                        tracing::debug!(
                            "Preflight cached route for {} -> {}",
                            upstream_id,
                            best.node_id
                        );
                    }
                }
            }

            self.pending.pending_queries.lock().await.take(&query_id);
        }

        Ok(())
    }

    pub(crate) async fn proactive_cache_warm(&self) {
        if self.peers.is_empty() {
            return;
        }

        // Get the top popular upstreams that aren't already cached
        let popular_upstreams = self.topology.get_frequently_used_upstreams(10).await;

        if popular_upstreams.is_empty() {
            return;
        }

        // Get peers we can query
        let peers: Vec<String> = self.peers.node_ids();

        if peers.is_empty() {
            return;
        }

        // For each popular upstream not in cache, query a peer
        for upstream_id in popular_upstreams {
            // Skip if already cached
            if self.topology.get_cached_route(&upstream_id).await.is_some() {
                continue;
            }

            // Query a random peer for this route
            let peer_idx = if peers.len() > 1 {
                let mut rng = rand::rng();
                rng.random_range(0..peers.len())
            } else {
                0
            };
            let peer_id = &peers[peer_idx];

            let query_id = format!("warm-{}-{}", self.config.node_id(), uuid::Uuid::new_v4());

            if self
                .send_route_query_stream(peer_id, &query_id, &upstream_id)
                .await
                .is_ok()
            {
                tracing::debug!(
                    "Proactive cache warming: received a route-query reply for {} from {}",
                    upstream_id,
                    peer_id
                );
            }
        }
    }
}
