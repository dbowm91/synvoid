use super::*;

impl MeshMessage {
    pub fn generate_timestamp() -> u64 {
        synvoid_utils::safe_unix_timestamp()
    }

    pub fn generate_nonce() -> ArcStr {
        let mut bytes = [0u8; NONCE_SIZE];
        rand::fill(&mut bytes);
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes).into()
    }

    pub fn category(&self) -> MessageCategory {
        match self {
            Self::Hello { .. } | Self::HelloAck { .. } => MessageCategory::Handshake,
            Self::SyncRequest { .. } | Self::SyncResponse { .. } => MessageCategory::Sync,
            Self::RouteQuery { .. }
            | Self::RouteResponse { .. }
            | Self::RouteResponseAck { .. }
            | Self::RouteNotFound { .. }
            | Self::RouteRejected { .. } => MessageCategory::Routing,
            Self::UpstreamUrlRequest { .. }
            | Self::UpstreamUrlResponse { .. }
            | Self::UpstreamUrlDenied { .. }
            | Self::UpstreamAnnounce { .. }
            | Self::UpstreamUpdate { .. }
            | Self::UpstreamBlocked { .. }
            | Self::PeerBlocked { .. }
            | Self::BandwidthReport { .. }
            | Self::RouteUsageReport { .. }
            | Self::UpstreamVerificationQuery { .. }
            | Self::UpstreamVerificationResponse { .. }
            | Self::UpstreamOwnershipChallenge { .. }
            | Self::UpstreamChallengeProof { .. } => MessageCategory::Upstream,
            Self::KeyForward { .. }
            | Self::KeySigned { .. }
            | Self::SessionRotate { .. }
            | Self::SessionRotateAck { .. } => MessageCategory::KeyExchange,
            Self::DhtRecordAnnounce { .. }
            | Self::DhtRecordQuery { .. }
            | Self::DhtRecordResponse { .. }
            | Self::DhtSyncRequest { .. }
            | Self::DhtSyncResponse { .. }
            | Self::DhtSnapshotRequest { .. }
            | Self::DhtSnapshotResponse { .. }
            | Self::DhtAntiEntropyRequest { .. }
            | Self::DhtAntiEntropyResponse { .. }
            | Self::DhtRecordPush { .. }
            | Self::DhtRecordPushAck { .. }
            | Self::FindNode { .. }
            | Self::FindNodeResponse { .. }
            | Self::Ping { .. }
            | Self::Pong { .. } => MessageCategory::Dht,
            Self::LookupRequest { .. }
            | Self::LookupResponse { .. }
            | Self::LookupBatchRequest { .. }
            | Self::LookupBatchResponse { .. } => MessageCategory::Lookup,
            Self::PeerHealthCheck { .. } | Self::PeerHealthResponse { .. } => {
                MessageCategory::Health
            }
            Self::PeerAnnounce { .. }
            | Self::PeerGone { .. }
            | Self::PeerLoadReport { .. }
            | Self::PeerLoadUpdate { .. }
            | Self::TopologySyncRequest { .. }
            | Self::TopologySyncResponse { .. }
            | Self::SeedListRequest { .. }
            | Self::SeedListResponse { .. }
            | Self::MeshAck { .. } => MessageCategory::Peer,
            Self::OrgRegistrationRequest { .. }
            | Self::OrgRegistrationResponse { .. }
            | Self::OrgInvitationRequest { .. }
            | Self::OrgInvitationAccept { .. }
            | Self::OrgInvitationResponse { .. }
            | Self::OrgMemberAnnounce { .. }
            | Self::TierKeyAnnounce { .. }
            | Self::TierKeyRevoke { .. }
            | Self::TierKeyQuery { .. }
            | Self::TierKeyQueryResponse { .. }
            | Self::UnspentTierKeyAnnounce { .. }
            | Self::GlobalNodeAnnounce { .. }
            | Self::GenesisKeyTransition { .. }
            | Self::RevokeGlobalNode { .. }
            | Self::SiteTlsCertSync { .. }
            | Self::SiteTlsCertRequest { .. }
            | Self::SiteTlsCertResponse { .. }
            | Self::OrgKeySignRequest { .. }
            | Self::OrgKeySignResponse { .. } => MessageCategory::Organization,
            Self::ThreatAnnounce { .. }
            | Self::ThreatSyncRequest { .. }
            | Self::ThreatSyncResponse { .. }
            | Self::ThreatAcknowledgement { .. }
            | Self::ReputationUpdate { .. }
            | Self::BehavioralFingerprintAnnounce { .. }
            | Self::BehavioralFingerprintSyncRequest { .. }
            | Self::BehavioralFingerprintSyncResponse { .. } => MessageCategory::ThreatIntel,
            Self::YaraRuleAnnounce { .. }
            | Self::YaraCompiledRuleAnnounce { .. }
            | Self::YaraRuleSyncRequest { .. }
            | Self::YaraRuleSyncResponse { .. }
            | Self::YaraRuleAcknowledgement { .. }
            | Self::YaraRuleSubmission { .. }
            | Self::YaraRuleSubmissionResponse { .. } => MessageCategory::Yara,
            #[cfg(feature = "dns")]
            Self::DnsRegistrationRequest { .. } => MessageCategory::Dns,
            #[cfg(feature = "dns")]
            Self::DnsRegistrationResponse { .. } => MessageCategory::Dns,
            #[cfg(feature = "dns")]
            Self::DnsVerificationUpdate { .. } => MessageCategory::Dns,
            #[cfg(feature = "dns")]
            Self::DnsDomainRegisterRequest { .. } => MessageCategory::Dns,
            #[cfg(feature = "dns")]
            Self::DnsDomainRegisterResponse { .. } => MessageCategory::Dns,
            #[cfg(feature = "dns")]
            Self::DnsDomainDeregisterRequest { .. } => MessageCategory::Dns,
            #[cfg(feature = "dns")]
            Self::DnsDomainRegistered { .. } => MessageCategory::Dns,
            #[cfg(feature = "dns")]
            Self::DnsDomainDeregistered { .. } => MessageCategory::Dns,
            Self::AnycastNodeRegistration { .. } | Self::AnycastHealthUpdate { .. } => {
                MessageCategory::Anycast
            }
            Self::ZoneSyncRequest { .. }
            | Self::ZoneSyncResponse { .. }
            | Self::ZoneSyncAck { .. } => MessageCategory::ZoneSync,
            Self::WasmModuleAnnounce { .. }
            | Self::WasmModuleSyncRequest { .. }
            | Self::WasmModuleSyncResponse { .. } => MessageCategory::Wasm,
            Self::ServerlessFunctionAnnounce(_) => MessageCategory::Serverless,
            Self::ServerlessInvokeRequest(_) => MessageCategory::Serverless,
            Self::ServerlessInvokeResponse(_) => MessageCategory::Serverless,
            Self::SiteConfigSync { .. }
            | Self::SiteConfigAck { .. }
            | Self::NetworkPolicyUpdate { .. }
            | Self::GlobalNodeBlocklistUpdate { .. }
            | Self::AiBotListUpdate { .. }
            | Self::OriginKeyQuery { .. }
            | Self::OriginKeyQueryResponse { .. }
            | Self::NodeShutdown { .. } => MessageCategory::Config,
            Self::KeepAlive { .. }
            | Self::KeepAliveAck { .. }
            | Self::Error { .. }
            | Self::AuthChallenge { .. }
            | Self::AuthResponse { .. } => MessageCategory::System,
            Self::Raft { .. } => MessageCategory::System,
            Self::ReplicaSyncRequest { .. }
            | Self::ReplicaSyncResponse { .. }
            | Self::ConsistentReadRequest { .. }
            | Self::ConsistentReadResponse { .. }
            | Self::NotLeader { .. }
            | Self::RaftCommitNotification { .. }
            | Self::MeshLoadUpdate { .. }
            | Self::JoinRequest { .. }
            | Self::JoinResponse { .. } => MessageCategory::System,
            // Residual Phase 02: a control-plane command. `MessageCategory` in
            // `synvoid-mesh-protocol` has no `Control` variant (that crate is
            // outside this phase's ownership), so it shares the `Config`
            // control-plane category.
            Self::HoneypotControl { .. } => MessageCategory::Config,
            Self::HotThreatGossip { .. }
            | Self::BlocklistEventGossip { .. }
            | Self::BlocklistCatchupRequest { .. }
            | Self::BlocklistCatchupResponse { .. }
            | Self::BlocklistSnapshotRequest { .. }
            | Self::BlocklistSnapshotResponse { .. } => MessageCategory::ThreatIntel,
        }
    }

    pub fn message_id(&self) -> Option<std::borrow::Cow<'_, str>> {
        match self {
            Self::RouteQuery { query_id, .. } => Some(query_id.as_str().into()),
            Self::RouteResponse { query_id, .. } => Some(query_id.as_str().into()),
            Self::LookupRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::LookupBatchRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::TopologySyncRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::SeedListRequest { node_id, .. } => Some(node_id.as_str().into()),
            Self::UpstreamUrlRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::PeerAnnounce { node_id, .. } => Some(node_id.as_str().into()),
            Self::ThreatAnnounce { request_id, .. } => Some(request_id.as_str().into()),
            Self::ThreatSyncRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::YaraRuleAnnounce { request_id, .. } => Some(request_id.as_str().into()),
            Self::YaraCompiledRuleAnnounce { request_id, .. } => Some(request_id.as_str().into()),
            Self::YaraRuleSyncRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::YaraRuleAcknowledgement {
                original_request_id,
                ..
            } => Some(original_request_id.as_str().into()),
            Self::YaraRuleSubmission { request_id, .. } => Some(request_id.as_str().into()),
            Self::YaraRuleSubmissionResponse {
                original_request_id,
                ..
            } => Some(original_request_id.as_str().into()),
            Self::ThreatAcknowledgement {
                original_request_id,
                ..
            } => Some(original_request_id.as_str().into()),
            Self::DhtSnapshotRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::DhtSnapshotResponse { request_id, .. } => Some(request_id.as_str().into()),
            Self::DhtSyncRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::UpstreamVerificationQuery { request_id, .. } => Some(request_id.as_str().into()),
            Self::UpstreamVerificationResponse { request_id, .. } => {
                Some(request_id.as_str().into())
            }
            Self::UpstreamOwnershipChallenge { request_id, .. } => Some(request_id.as_str().into()),
            Self::UpstreamChallengeProof { request_id, .. } => Some(request_id.as_str().into()),
            #[cfg(feature = "dns")]
            Self::DnsRegistrationRequest { request_id, .. } => Some(request_id.as_str().into()),
            #[cfg(feature = "dns")]
            Self::DnsRegistrationResponse { request_id, .. } => Some(request_id.as_str().into()),
            #[cfg(feature = "dns")]
            Self::DnsVerificationUpdate { request_id, .. } => Some(request_id.as_str().into()),
            Self::DhtRecordAnnounce { request_id, .. } => Some(request_id.as_str().into()),
            Self::DhtAntiEntropyRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::DhtAntiEntropyResponse { request_id, .. } => Some(request_id.as_str().into()),
            Self::DhtRecordPush { request_id, .. } => Some(request_id.as_str().into()),
            Self::DhtRecordPushAck { request_id, .. } => Some(request_id.as_str().into()),
            Self::NetworkPolicyUpdate { source_node_id, .. } => {
                Some(source_node_id.as_str().into())
            }
            Self::GlobalNodeBlocklistUpdate { source_node_id, .. } => {
                Some(source_node_id.as_str().into())
            }
            Self::AiBotListUpdate { source_node_id, .. } => Some(source_node_id.as_str().into()),
            Self::SiteConfigSync { request_id, .. } => Some(request_id.as_str().into()),
            Self::SiteConfigAck { request_id, .. } => Some(request_id.as_str().into()),
            Self::HoneypotControl { request_id, .. } => Some(request_id.as_str().into()),
            Self::WasmModuleAnnounce { request_id, .. } => Some(request_id.as_str().into()),
            Self::WasmModuleSyncRequest { request_id, .. } => Some(request_id.as_str().into()),
            Self::UpstreamBlocked {
                mesh_identifier,
                service_id,
                origin_node_id,
                ..
            } => Some(std::borrow::Cow::Owned(format!(
                "block:{}:{}:{}",
                mesh_identifier, service_id, origin_node_id
            ))),
            Self::BlocklistCatchupRequest {
                requesting_node, ..
            } => Some(requesting_node.as_str().into()),
            _ => None,
        }
    }

    pub fn requires_reliable_delivery(&self) -> bool {
        matches!(
            self,
            Self::RouteQuery { .. }
                | Self::UpstreamAnnounce { .. }
                | Self::UpstreamUpdate { .. }
                | Self::LookupRequest { .. }
                | Self::LookupBatchRequest { .. }
                | Self::TopologySyncRequest { .. }
                | Self::SeedListRequest { .. }
                | Self::PeerAnnounce { .. }
                | Self::ThreatAnnounce { .. }
                | Self::ThreatSyncRequest { .. }
                | Self::ThreatAcknowledgement { .. }
                | Self::ReputationUpdate { .. }
                | Self::DhtSnapshotRequest { .. }
                | Self::UpstreamOwnershipChallenge { .. }
                | Self::UpstreamChallengeProof { .. }
                | Self::ConsistentReadRequest { .. }
        )
    }

    pub fn encode(&self) -> Result<Vec<u8>, prost::EncodeError> {
        let pb: proto::MeshMessage = self.into();
        let mut buf = Vec::with_capacity(pb.encoded_len());
        pb.encode(&mut buf)?;
        Ok(buf)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let pb: proto::MeshMessage = proto::MeshMessage::decode(data).ok()?;
        pb.try_into().ok()
    }

    pub fn encode_with_length(&self) -> Result<Vec<u8>, String> {
        let encoded = self.encode().map_err(|e| {
            tracing::error!("Failed to encode mesh message: {}", e);
            e.to_string()
        })?;
        let len = (encoded.len() as u32).to_be_bytes().to_vec();
        Ok(len.into_iter().chain(encoded).collect())
    }

    pub fn decode_with_length(data: &[u8]) -> Option<(Self, usize)> {
        if data.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if data.len() < 4 + len {
            return None;
        }
        let msg = Self::decode(&data[4..4 + len])?;
        Some((msg, 4 + len))
    }

    pub fn encode_compressed(&self) -> Result<Vec<u8>, std::io::Error> {
        let encoded = self
            .encode()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if encoded.len() < COMPRESSION_THRESHOLD {
            return Ok(encoded);
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&encoded)?;
        encoder.finish()
    }

    pub fn decode_compressed(data: &[u8]) -> Option<Self> {
        if data.len() < 2 || data[0] != 0x1f || data[1] != 0x8b {
            return Self::decode(data);
        }
        let mut decoder = GzDecoder::new(data);
        let mut decompressed = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut decompressed).ok()?;
        Self::decode(&decompressed)
    }

    pub fn requires_signature(&self) -> bool {
        matches!(
            self,
            Self::RouteResponse { .. }
                | Self::UpstreamAnnounce { .. }
                | Self::UpstreamUpdate { .. }
                | Self::ThreatAnnounce { .. }
                | Self::ThreatSyncResponse { .. }
                | Self::ReputationUpdate { .. }
        )
    }

    pub fn get_signable_content(&self) -> Option<String> {
        match self {
            Self::RouteResponse {
                query_id,
                upstream_id,
                provider_node_id,
                hops,
                ttl_secs,
                ..
            } => Some(format!(
                "{},{},{},{},{},{}",
                query_id,
                upstream_id,
                provider_node_id,
                hops,
                ttl_secs,
                synvoid_utils::safe_unix_timestamp()
            )),
            Self::UpstreamAnnounce {
                upstream_id,
                action,
                ..
            } => Some(format!("{},{:?}", upstream_id, action)),
            Self::UpstreamUpdate {
                upstream_id, info, ..
            } => Some(format!(
                "{},{},{}",
                upstream_id, info.upstream_id, info.owner_node_id
            )),
            Self::UpstreamUrlResponse {
                request_id,
                upstream_id,
                upstream_url,
                ..
            } => Some(format!("{},{},{}", request_id, upstream_id, upstream_url)),
            Self::ThreatAnnounce {
                request_id,
                source_node_id,
                highest_severity,
                ..
            } => Some(format!(
                "{},{},{:?},{}",
                request_id,
                source_node_id,
                highest_severity,
                synvoid_utils::safe_unix_timestamp()
            )),
            Self::ThreatSyncResponse {
                request_id,
                version,
                indicators,
                ..
            } => Some(format!("{},{},{}", request_id, version, indicators.len())),
            Self::ReputationUpdate {
                node_id,
                reputation_score,
                ..
            } => Some(format!(
                "{},{},{}",
                node_id,
                reputation_score,
                synvoid_utils::safe_unix_timestamp()
            )),
            _ => None,
        }
    }
}
