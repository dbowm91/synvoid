use parking_lot::RwLock;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use utoipa::ToSchema;

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema)]
pub struct NodeIdentityConfig {
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub encryption_passphrase_path: Option<String>,
    #[serde(default)]
    pub is_trusted: bool,
    #[serde(default)]
    pub genesis_org_id: Option<String>,
    #[serde(default)]
    pub genesis_key_base64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema)]
pub struct GlobalNodeConfig {
    #[serde(default)]
    pub known_origin_keys: HashMap<String, String>,
    #[serde(default)]
    pub known_edge_keys: HashMap<String, String>,
    #[serde(default)]
    pub x25519_private_key_base64: Option<String>,
    #[serde(default)]
    pub ed25519_private_key_base64: Option<String>,
    #[serde(default)]
    pub invite_tokens: Vec<String>,
    #[serde(default)]
    pub key_exchange_enabled: bool,
    #[serde(default)]
    pub key_exchange_require_edge_auth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema)]
pub struct GenesisKeyConfig {
    #[serde(default)]
    pub private_key_base64: Option<String>,
    #[serde(default)]
    pub is_first_node: bool,
    #[serde(default)]
    pub authorized_genesis_keys: Vec<String>,
}

impl GenesisKeyConfig {
    pub fn is_genesis_key_authorized(&self, genesis_public_key: &str) -> bool {
        if self.authorized_genesis_keys.is_empty() {
            return false;
        }
        self.authorized_genesis_keys
            .iter()
            .any(|k| k == genesis_public_key)
    }
}

#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvDeserialize,
    RkyvSerialize,
    JsonSchema,
    ToSchema,
)]
pub struct MeshNodeRole(u8);

impl MeshNodeRole {
    pub const GLOBAL: MeshNodeRole = MeshNodeRole(0b010);
    pub const EDGE: MeshNodeRole = MeshNodeRole(0b001);
    pub const ORIGIN: MeshNodeRole = MeshNodeRole(0b100);
    pub const GLOBAL_EDGE: MeshNodeRole = MeshNodeRole(0b011);
    pub const GLOBAL_ORIGIN: MeshNodeRole = MeshNodeRole(0b110);
    pub const EDGE_ORIGIN: MeshNodeRole = MeshNodeRole(0b101);
    pub const ALL: MeshNodeRole = MeshNodeRole(0b111);
    pub const SERVERLESS_ORIGIN: MeshNodeRole = MeshNodeRole(0b1000);

    pub fn is_global(&self) -> bool {
        self.0 & 0b010 != 0
    }

    pub fn is_edge(&self) -> bool {
        self.0 & 0b001 != 0
    }

    pub fn is_origin(&self) -> bool {
        self.0 & 0b100 != 0
    }

    pub fn is_serverless_origin(&self) -> bool {
        self.0 & 0b1000 != 0
    }

    pub fn contains(self, flag: MeshNodeRole) -> bool {
        self.0 & flag.0 == flag.0
    }

    pub fn from_u8(v: u8) -> Self {
        MeshNodeRole(v & 0b1111)
    }

    pub fn to_u8(self) -> u8 {
        self.0
    }

    pub fn bits(&self) -> u8 {
        self.0
    }

    pub fn as_u32(&self) -> u32 {
        self.0 as u32
    }
}

impl std::ops::BitOr for MeshNodeRole {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        MeshNodeRole(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for MeshNodeRole {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl Default for MeshNodeRole {
    fn default() -> Self {
        Self::EDGE
    }
}

impl fmt::Debug for MeshNodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut flags = Vec::new();
        if self.is_global() {
            flags.push("GLOBAL");
        }
        if self.is_edge() {
            flags.push("EDGE");
        }
        if self.is_origin() {
            flags.push("ORIGIN");
        }
        if self.is_serverless_origin() {
            flags.push("SERVERLESS_ORIGIN");
        }
        if flags.is_empty() {
            write!(f, "MeshNodeRole(0b{:04b})", self.0)
        } else {
            write!(f, "MeshNodeRole({})", flags.join(" | "))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct MeshSeedNode {
    pub address: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub network_id: Option<String>,
    #[serde(default)]
    pub global_node_key: Option<String>,
    #[serde(default)]
    pub quic_port: Option<u16>,
    #[serde(default)]
    pub pinned_cert_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct MeshPeerConfig {
    pub address: String,
    /// Retained for config compatibility. No token is sent or checked: peers
    /// authenticate with mutual TLS, the node-id/key binding and the
    /// `peered_wafs` role grant.
    #[serde(default)]
    pub auth_token: Option<String>,
}

/// The role an operator grants a peer in [`MeshUpstreamPeer`].
///
/// This is an allowlist grant, not a wire value: the handshake reads the
/// peer's claimed role, resolves it through this grant, and rejects a claim
/// that does not match. `MeshNodeRole` cannot be used here because it
/// serializes as a numeric bitmask, which would make `role = "origin"`
/// unparseable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum MeshPeerRoleGrant {
    Edge,
    Origin,
    Global,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct MeshUpstreamPeer {
    pub node_id: String,
    #[serde(default)]
    pub allowed: bool,
    /// Role granted to this peer; absent means `edge`.
    #[serde(default)]
    pub role: Option<MeshPeerRoleGrant>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct MeshLocalUpstream {
    pub upstream_url: String,
    #[serde(default)]
    pub geo: Option<String>,
    #[serde(default)]
    pub priority_tier: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema, ToSchema)]
pub struct MeshServicePolicy {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct MeshRoutingConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_hops")]
    pub max_hops: u8,
    #[serde(default = "default_query_timeout_ms")]
    pub query_timeout_ms: u64,
    #[serde(default = "default_retry_attempts")]
    pub retry_attempts: u8,
    #[serde(default = "default_peer_query_count")]
    pub peer_query_count: usize,
    #[serde(default = "default_true")]
    pub allow_all_services: bool,
    #[serde(default)]
    pub allowed_services: Vec<String>,
    #[serde(default = "default_route_query_limit")]
    pub route_queries_per_minute: usize,
    #[serde(default = "default_mesh_messages_per_sec")]
    pub mesh_messages_per_sec: usize,
}

fn default_true() -> bool {
    true
}
fn default_max_hops() -> u8 {
    3
}
fn default_query_timeout_ms() -> u64 {
    5000
}
fn default_retry_attempts() -> u8 {
    2
}
fn default_peer_query_count() -> usize {
    3
}
fn default_route_query_limit() -> usize {
    6000
}
fn default_mesh_messages_per_sec() -> usize {
    10000
}

impl Default for MeshRoutingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_hops: 3,
            query_timeout_ms: 5000,
            retry_attempts: 2,
            peer_query_count: 3,
            allow_all_services: true,
            allowed_services: Vec::new(),
            route_queries_per_minute: 6000,
            mesh_messages_per_sec: 10000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct MeshTlsConfig {
    #[serde(default)]
    pub cert_path: Option<String>,
    #[serde(default)]
    pub key_path: Option<String>,
    #[serde(default)]
    pub ca_path: Option<String>,
    #[serde(default)]
    pub auto_generate_certs: bool,
    #[serde(default)]
    pub ca_mode: bool,
    #[serde(default)]
    pub cert_rotation_interval_secs: Option<u64>,
    #[serde(default = "default_true")]
    pub auto_monitor_expiration: bool,
    #[serde(default)]
    pub crl_path: Option<String>,
    #[serde(default = "default_true")]
    pub enforce_mutual_tls: bool,
    #[serde(default = "default_tls_version")]
    pub min_tls_version: String,
    #[serde(default)]
    pub certificate_pin_public_keys: Vec<String>,
    #[serde(default)]
    pub quic_enable_0rtt: bool,
    /// Mesh TLS policy: `strict` (default), `tofu`, or `permissive`.
    ///
    /// `strict` verifies peer certificates against `ca_path` and requires the
    /// certificate SAN to carry the peer's node id. `permissive` accepts any
    /// peer and is an explicit operator downgrade; it is the only mode in
    /// which auto-generated certificates are used, because a self-signed leaf
    /// cannot satisfy a verified trust store.
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default = "default_true")]
    pub strict_certificate_validation: bool,
}

fn default_tls_version() -> String {
    "1.3".to_string()
}

impl Default for MeshTlsConfig {
    fn default() -> Self {
        Self {
            cert_path: None,
            key_path: None,
            ca_path: None,
            auto_generate_certs: false,
            ca_mode: false,
            cert_rotation_interval_secs: None,
            auto_monitor_expiration: true,
            crl_path: None,
            enforce_mutual_tls: true,
            min_tls_version: "1.3".to_string(),
            certificate_pin_public_keys: Vec::new(),
            quic_enable_0rtt: false,
            mode: None,
            strict_certificate_validation: true,
        }
    }
}

/// Per-service HTTP body policy for mesh forwarding.
///
/// Caps are explicit per service. `None` inherits the connection defaults
/// (`connection.max_peer_http_body_bytes` / `..._response_body_bytes`), which
/// stay at 64 KiB for text/API safety; a service that carries media must raise
/// them deliberately.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct MeshServiceBodyPolicy {
    /// Request body cap. `None` inherits the connection cap.
    #[serde(default)]
    pub max_request_body_bytes: Option<usize>,
    /// Response body cap. `None` inherits the connection cap.
    #[serde(default)]
    pub max_response_body_bytes: Option<usize>,
    /// Stream request/response bodies instead of buffering them whole.
    #[serde(default = "default_true")]
    pub streaming: bool,
    /// Accept `Transfer-Encoding: chunked` request bodies by forwarding them
    /// incrementally. When false, chunked requests are rejected with 501.
    #[serde(default = "default_true")]
    pub allow_chunked: bool,
    /// Allow response transforms. Transformable bodies are buffered only up to
    /// the transform buffer cap; larger bodies stream and bypass transforms.
    #[serde(default = "default_true")]
    pub allow_transforms: bool,
}

impl Default for MeshServiceBodyPolicy {
    fn default() -> Self {
        Self {
            max_request_body_bytes: None,
            max_response_body_bytes: None,
            streaming: true,
            allow_chunked: true,
            allow_transforms: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct MeshUpstreamConfig {
    pub upstream_url: String,
    #[serde(default)]
    pub supported_ports: Option<Vec<u16>>,
    #[serde(default)]
    pub geo: Option<String>,
    #[serde(default)]
    pub peered_wafs: Vec<MeshUpstreamPeer>,
    #[serde(default)]
    pub priority_tier: u32,
    #[serde(default)]
    pub allowed_protocols: Vec<String>,
    #[serde(default)]
    pub body_policy: MeshServiceBodyPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct MeshConnectionConfig {
    #[serde(default = "default_min_peers")]
    pub min_peer_connections: usize,
    #[serde(default = "default_max_peers")]
    pub max_peer_connections: usize,
    #[serde(default = "default_health_check_interval")]
    pub health_check_interval_secs: u64,
    #[serde(default = "default_announce_interval")]
    pub announce_interval_secs: u64,
    #[serde(default = "default_keepalive_interval")]
    pub keepalive_interval_secs: u64,
    /// Maximum number of concurrent per-stream message handlers per peer session.
    #[serde(default = "default_max_concurrent_peer_streams")]
    pub max_concurrent_peer_streams: usize,
    /// Per-stream message handler timeout in seconds.
    #[serde(default = "default_peer_message_timeout_secs")]
    pub peer_message_timeout_secs: u64,
    /// Optional total stream lifetime timeout in seconds (Iteration 76,
    /// Phase 20). When `0` (default), no total bound is applied — the
    /// per-stream framing timeout (`peer_message_timeout_secs`) continues
    /// to bound reads, and explicit session cancellation bounds lifetime
    /// otherwise. When non-zero, the entire stream handler is bounded by
    /// this duration. Set this for environments where malformed peers
    /// must not keep long-lived proxy streams alive past the configured
    /// total bound.
    #[serde(default)]
    pub peer_stream_total_timeout_secs: u64,
    /// Timeout for draining per-stream message handlers during session shutdown.
    #[serde(default = "default_peer_stream_drain_timeout_secs")]
    pub peer_stream_drain_timeout_secs: u64,
    /// Maximum concurrent datagram handler tasks.
    #[serde(default = "default_max_concurrent_datagram_handlers")]
    pub max_concurrent_datagram_handlers: usize,
    /// Maximum HTTP header bytes accepted from a peer during framing.
    #[serde(default = "default_max_peer_http_header_bytes")]
    pub max_peer_http_header_bytes: usize,
    /// Timeout for draining datagram handler tasks on shutdown.
    #[serde(default = "default_datagram_handler_drain_timeout_secs")]
    pub datagram_handler_drain_timeout_secs: u64,
    /// Total deadline for HTTP header framing in seconds.
    #[serde(default = "default_peer_http_header_total_timeout_secs")]
    pub peer_http_header_total_timeout_secs: u64,
    /// Maximum HTTP request body bytes accepted from a peer during framing.
    #[serde(default = "default_max_peer_http_body_bytes")]
    pub max_peer_http_body_bytes: usize,
    /// Total deadline for HTTP body framing in seconds.
    #[serde(default = "default_peer_http_body_total_timeout_secs")]
    pub peer_http_body_total_timeout_secs: u64,
    /// Idle timeout for reading the backend HTTP response.
    #[serde(default = "default_peer_http_backend_idle_timeout_secs")]
    pub peer_http_backend_idle_timeout_secs: u64,
    /// Maximum HTTP response header bytes accepted from a backend during framing.
    #[serde(default = "default_max_peer_http_response_header_bytes")]
    pub max_peer_http_response_header_bytes: usize,
    /// Maximum HTTP response body bytes accepted from a backend during framing.
    #[serde(default = "default_max_peer_http_response_body_bytes")]
    pub max_peer_http_response_body_bytes: usize,
    /// Total deadline for HTTP response header framing in seconds.
    #[serde(default = "default_peer_http_response_header_total_timeout_secs")]
    pub peer_http_response_header_total_timeout_secs: u64,
    /// Total deadline for HTTP response body framing in seconds.
    #[serde(default = "default_peer_http_response_body_total_timeout_secs")]
    pub peer_http_response_body_total_timeout_secs: u64,
    /// Maximum bytes for a chunked response trailer block.
    #[serde(default = "default_max_peer_http_response_trailer_bytes")]
    pub max_peer_http_response_trailer_bytes: usize,
}

fn default_min_peers() -> usize {
    1
}
fn default_max_peers() -> usize {
    20
}
fn default_health_check_interval() -> u64 {
    30
}
fn default_announce_interval() -> u64 {
    30
}
fn default_keepalive_interval() -> u64 {
    10
}

fn default_max_concurrent_peer_streams() -> usize {
    64
}

fn default_peer_message_timeout_secs() -> u64 {
    30
}

fn default_peer_stream_drain_timeout_secs() -> u64 {
    5
}

fn default_max_concurrent_datagram_handlers() -> usize {
    32
}

fn default_max_peer_http_header_bytes() -> usize {
    16384
}

fn default_datagram_handler_drain_timeout_secs() -> u64 {
    5
}

fn default_peer_http_header_total_timeout_secs() -> u64 {
    30
}

fn default_max_peer_http_body_bytes() -> usize {
    65536
}

fn default_peer_http_body_total_timeout_secs() -> u64 {
    60
}

fn default_peer_http_backend_idle_timeout_secs() -> u64 {
    30
}

fn default_max_peer_http_response_header_bytes() -> usize {
    16384
}

fn default_max_peer_http_response_body_bytes() -> usize {
    65536
}

fn default_peer_http_response_header_total_timeout_secs() -> u64 {
    30
}

fn default_peer_http_response_body_total_timeout_secs() -> u64 {
    60
}

fn default_max_peer_http_response_trailer_bytes() -> usize {
    8192
}

impl Default for MeshConnectionConfig {
    fn default() -> Self {
        Self {
            min_peer_connections: 1,
            max_peer_connections: 20,
            health_check_interval_secs: default_health_check_interval(),
            announce_interval_secs: 30,
            keepalive_interval_secs: 10,
            max_concurrent_peer_streams: 64,
            peer_message_timeout_secs: 30,
            peer_stream_total_timeout_secs: 0,
            peer_stream_drain_timeout_secs: 5,
            max_concurrent_datagram_handlers: 32,
            max_peer_http_header_bytes: 16384,
            datagram_handler_drain_timeout_secs: 5,
            peer_http_header_total_timeout_secs: 30,
            max_peer_http_body_bytes: 65536,
            peer_http_body_total_timeout_secs: 60,
            peer_http_backend_idle_timeout_secs: 30,
            max_peer_http_response_header_bytes: 16384,
            max_peer_http_response_body_bytes: 65536,
            peer_http_response_header_total_timeout_secs: 30,
            peer_http_response_body_total_timeout_secs: 60,
            max_peer_http_response_trailer_bytes: 8192,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MeshConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub role: MeshNodeRole,
    #[serde(default)]
    pub network_id: Option<String>,
    #[serde(default)]
    pub mesh_name: Option<String>,
    #[serde(default)]
    pub global_node_key: Option<String>,
    #[serde(default)]
    pub bind_address: Option<String>,
    #[serde(default = "default_mesh_port")]
    pub port: u16,
    #[serde(default)]
    pub quic_port: Option<u16>,
    #[serde(default)]
    pub auto_port: bool,
    #[serde(default)]
    pub seeds: Vec<MeshSeedNode>,
    #[serde(default)]
    pub peers: Vec<MeshPeerConfig>,
    #[serde(default)]
    pub local_upstreams: HashMap<String, MeshUpstreamConfig>,
    #[serde(default)]
    pub service_policy: MeshServicePolicy,
    #[serde(default)]
    pub routing: MeshRoutingConfig,
    #[serde(default)]
    pub tls: MeshTlsConfig,
    #[serde(default)]
    pub connection: MeshConnectionConfig,
    #[serde(default = "default_bandwidth_report_interval")]
    pub bandwidth_report_interval_secs: u64,
    #[serde(default)]
    pub node_identity: NodeIdentityConfig,
    #[serde(default)]
    pub global_node: GlobalNodeConfig,
    #[serde(default)]
    pub genesis_key: Option<GenesisKeyConfig>,
    #[serde(default)]
    pub threat_intel: super::protection::ThreatIntelligenceConfig,
    #[serde(default)]
    pub yara_rules: super::protection::YaraRulesMeshConfig,
    #[serde(default)]
    pub origin_signing_key: Option<String>,
    #[serde(default)]
    pub authority_freshness: AuthorityFreshnessConfig,
    /// Worker-level mesh supervision configuration.
    #[serde(default)]
    pub supervision: MeshSupervisionConfig,
    /// When `true`, operator and agent site writes fan out over mesh site-config
    /// sync to other origins and this process registers the apply receiver.
    /// Default `false`: each POP applies configuration locally (for example via
    /// the agent API on every admin URL). See `docs/SITE_REPLICATION.md`.
    #[serde(default)]
    pub site_config_replication: bool,
    #[serde(skip)]
    pub cached_pow: Arc<RwLock<Option<(u64, std::time::Instant)>>>,
}

fn default_mesh_port() -> u16 {
    50051
}
fn default_bandwidth_report_interval() -> u64 {
    60
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: None,
            role: MeshNodeRole::default(),
            network_id: None,
            mesh_name: None,
            global_node_key: None,
            bind_address: None,
            port: 50051,
            quic_port: None,
            auto_port: false,
            seeds: Vec::new(),
            peers: Vec::new(),
            local_upstreams: HashMap::new(),
            service_policy: MeshServicePolicy::default(),
            routing: MeshRoutingConfig::default(),
            tls: MeshTlsConfig::default(),
            connection: MeshConnectionConfig::default(),
            bandwidth_report_interval_secs: 60,
            node_identity: NodeIdentityConfig::default(),
            global_node: GlobalNodeConfig::default(),
            genesis_key: None,
            threat_intel: super::protection::ThreatIntelligenceConfig::default(),
            yara_rules: super::protection::YaraRulesMeshConfig::default(),
            origin_signing_key: None,
            authority_freshness: AuthorityFreshnessConfig::default(),
            supervision: MeshSupervisionConfig::default(),
            site_config_replication: false,
            cached_pow: Arc::new(RwLock::new(None)),
        }
    }
}

impl MeshConfig {}

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema)]
pub struct MeshImageProtectionConfig {
    pub enabled: Option<bool>,
    pub min_size_bytes: Option<usize>,
    pub whitelist_patterns: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema)]
pub struct MeshCompressionConfig {
    pub enabled: Option<bool>,
    pub gzip_on_the_fly: Option<bool>,
    pub gzip_level: Option<u32>,
    pub gzip_min_size: Option<usize>,
    pub gzip_types: Option<Vec<String>>,
    pub enable_brotli: Option<bool>,
    pub brotli_level: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema)]
pub struct MeshMinificationConfig {
    pub enabled: Option<bool>,
    pub enable_html: Option<bool>,
    pub enable_css: Option<bool>,
    pub enable_js: Option<bool>,
}

/// Configuration for stale authority artifact handling.
///
/// Defines fail-open/fail-closed behavior when Raft-derived authority
/// artifacts become stale relative to expected freshness windows.
/// The `canonical_snapshot_*` fields configure the worker-side freshness
/// policy for IPC-exported snapshots. Invalid configurations (e.g.
/// stale_grace < fresh_max_age) are normalized at conversion time.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AuthorityFreshnessConfig {
    /// Grace period for normal global policy updates before fail-closed.
    /// Default: 3600 (1 hour)
    #[serde(default = "default_global_policy_grace_secs")]
    pub global_policy_grace_secs: u64,
    /// Hard limit for revocation freshness. Default: 300 (5 minutes)
    #[serde(default = "default_revocation_hard_limit_secs")]
    pub revocation_hard_limit_secs: u64,
    /// Hard limit for CA/trust-root epoch staleness. Default: 86400 (24 hours)
    #[serde(default = "default_ca_epoch_hard_limit_secs")]
    pub ca_epoch_hard_limit_secs: u64,
    /// When true, stale threat intel falls back to local rules.
    /// Default: true (fail open local)
    #[serde(default = "default_threat_intel_stale_local")]
    pub threat_intel_stale_local: bool,
    /// When true, peer discovery uses cached peers/bootstrap seeds
    /// when authoritative source is stale. Default: true
    #[serde(default = "default_peer_discovery_degraded")]
    pub peer_discovery_degraded: bool,
    /// TTL for DHT soft-state entries. Default: 300 (5 minutes)
    #[serde(default = "default_dht_soft_state_ttl_secs")]
    pub dht_soft_state_ttl_secs: u64,
    /// Maximum age in milliseconds for a canonical snapshot to be considered fresh.
    /// Default: 60_000 (60 seconds).
    #[serde(default = "default_canonical_snapshot_fresh_max_age_ms")]
    pub canonical_snapshot_fresh_max_age_ms: u64,
    /// Maximum age in milliseconds for a canonical snapshot to be considered
    /// stale-but-grace. Beyond this, the snapshot is expired/unavailable.
    /// Default: 300_000 (5 minutes).
    #[serde(default = "default_canonical_snapshot_stale_grace_max_age_ms")]
    pub canonical_snapshot_stale_grace_max_age_ms: u64,
    /// How stale canonical snapshots are handled.
    /// Valid values: "fail_open_defer", "fail_closed_not_actionable", "allow_stale_with_warning".
    /// Default: "fail_open_defer".
    #[serde(default = "default_canonical_snapshot_stale_mode")]
    pub canonical_snapshot_stale_mode: String,
}

// A derived `Default` produced `""` for `canonical_snapshot_stale_mode`,
// which is not a valid `CanonicalSnapshotStaleMode` on the mesh side. Because
// `[tunnel.mesh.authority_freshness]` itself is `#[serde(default)]`, an
// operator who omitted the table (the documented Basic Mesh Setup) serialised
// the empty string into `realize_mesh_runtime_config` and the whole mesh
// subsystem refused to start. Mirror the serde defaults here so the struct's
// `Default` can never contradict the field defaults.
impl Default for AuthorityFreshnessConfig {
    fn default() -> Self {
        Self {
            global_policy_grace_secs: default_global_policy_grace_secs(),
            revocation_hard_limit_secs: default_revocation_hard_limit_secs(),
            ca_epoch_hard_limit_secs: default_ca_epoch_hard_limit_secs(),
            threat_intel_stale_local: default_threat_intel_stale_local(),
            peer_discovery_degraded: default_peer_discovery_degraded(),
            dht_soft_state_ttl_secs: default_dht_soft_state_ttl_secs(),
            canonical_snapshot_fresh_max_age_ms: default_canonical_snapshot_fresh_max_age_ms(),
            canonical_snapshot_stale_grace_max_age_ms:
                default_canonical_snapshot_stale_grace_max_age_ms(),
            canonical_snapshot_stale_mode: default_canonical_snapshot_stale_mode(),
        }
    }
}

fn default_global_policy_grace_secs() -> u64 {
    3600
}
fn default_revocation_hard_limit_secs() -> u64 {
    300
}
fn default_ca_epoch_hard_limit_secs() -> u64 {
    86400
}
fn default_threat_intel_stale_local() -> bool {
    true
}
fn default_peer_discovery_degraded() -> bool {
    true
}
fn default_dht_soft_state_ttl_secs() -> u64 {
    300
}
fn default_canonical_snapshot_fresh_max_age_ms() -> u64 {
    60_000
}
fn default_canonical_snapshot_stale_grace_max_age_ms() -> u64 {
    300_000
}
fn default_canonical_snapshot_stale_mode() -> String {
    "fail_open_defer".to_string()
}

/// Worker-level mesh supervision configuration.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct MeshSupervisionConfig {
    /// Whether mesh participation is required for this worker role.
    #[serde(default = "default_supervision_required")]
    pub required: bool,
    /// Whether mesh restart is enabled.
    #[serde(default)]
    pub restart_enabled: bool,
    /// Maximum number of restart attempts within the restart window.
    #[serde(default = "default_restart_limit")]
    pub restart_limit: u32,
    /// Time window for counting restart attempts (seconds).
    #[serde(default = "default_restart_window_secs")]
    pub restart_window_secs: u64,
    /// Initial backoff duration for restart attempts (seconds).
    #[serde(default = "default_restart_backoff_initial_secs")]
    pub restart_backoff_initial_secs: u64,
    /// Maximum backoff duration for restart attempts (seconds).
    #[serde(default = "default_restart_backoff_max_secs")]
    pub restart_backoff_max_secs: u64,
    /// Whether degraded mesh still satisfies readiness.
    #[serde(default)]
    pub allow_degraded_readiness: bool,
}

fn default_supervision_required() -> bool {
    true
}
fn default_restart_limit() -> u32 {
    3
}
fn default_restart_window_secs() -> u64 {
    300
}
fn default_restart_backoff_initial_secs() -> u64 {
    5
}
fn default_restart_backoff_max_secs() -> u64 {
    60
}

impl Default for MeshSupervisionConfig {
    fn default() -> Self {
        Self {
            required: default_supervision_required(),
            restart_enabled: false,
            restart_limit: default_restart_limit(),
            restart_window_secs: default_restart_window_secs(),
            restart_backoff_initial_secs: default_restart_backoff_initial_secs(),
            restart_backoff_max_secs: default_restart_backoff_max_secs(),
            allow_degraded_readiness: false,
        }
    }
}

impl MeshSupervisionConfig {
    /// Authoritative fail-closed validation (Phase 41).
    ///
    /// Mesh restart is not implemented. `restart_enabled = true` is rejected
    /// here so startup fails before task construction (previously rejected
    /// only at worker composition time). While restart is disabled, any
    /// non-default restart tuning is also rejected: it would otherwise imply
    /// a capability the binary does not execute.
    pub fn validate(&self) -> Result<(), crate::validation::ConfigValidationError> {
        use crate::validation::ConfigValidationError;
        if self.restart_enabled {
            return Err(ConfigValidationError {
                field: "mesh.supervision.restart_enabled".to_string(),
                message: "restart_enabled = true is not supported; mesh restart is not implemented. Set restart_enabled = false."
                    .to_string(),
            });
        }
        // Staged-future contract: restart fields exist for a future restart
        // capability, but non-default tuning while restart is disabled is
        // operator-misleading and therefore rejected.
        if self.restart_limit != default_restart_limit() {
            return Err(ConfigValidationError {
                field: "mesh.supervision.restart_limit".to_string(),
                message: format!(
                    "restart_limit must be default ({}) while restart is disabled",
                    default_restart_limit()
                ),
            });
        }
        if self.restart_window_secs != default_restart_window_secs() {
            return Err(ConfigValidationError {
                field: "mesh.supervision.restart_window_secs".to_string(),
                message: format!(
                    "restart_window_secs must be default ({}) while restart is disabled",
                    default_restart_window_secs()
                ),
            });
        }
        if self.restart_backoff_initial_secs != default_restart_backoff_initial_secs() {
            return Err(ConfigValidationError {
                field: "mesh.supervision.restart_backoff_initial_secs".to_string(),
                message: format!(
                    "restart_backoff_initial_secs must be default ({}) while restart is disabled",
                    default_restart_backoff_initial_secs()
                ),
            });
        }
        if self.restart_backoff_max_secs != default_restart_backoff_max_secs() {
            return Err(ConfigValidationError {
                field: "mesh.supervision.restart_backoff_max_secs".to_string(),
                message: format!(
                    "restart_backoff_max_secs must be default ({}) while restart is disabled",
                    default_restart_backoff_max_secs()
                ),
            });
        }
        Ok(())
    }
}

impl MeshConfig {
    /// Validate mesh config when it reaches runtime (Phase 41).
    ///
    /// Disabled mesh (`enabled = false`) still validates supervision and
    /// health-check configuration so staged tuning cannot hide behind a
    /// disabled flag.
    pub fn validate(&self) -> Result<(), crate::validation::ConfigValidationError> {
        use crate::validation::ConfigValidationError;
        self.supervision.validate()?;
        if self.connection.health_check_interval_secs == 0 {
            return Err(ConfigValidationError {
                field: "mesh.connection.health_check_interval_secs".to_string(),
                message: "health check interval must be greater than zero".to_string(),
            });
        }
        if self.site_config_replication && !self.enabled {
            return Err(ConfigValidationError {
                field: "mesh.site_config_replication".to_string(),
                message: "site_config_replication requires mesh.enabled = true".to_string(),
            });
        }
        if let Some(ref mode) = self.tls.mode {
            if !matches!(mode.as_str(), "strict" | "tofu" | "permissive") {
                return Err(ConfigValidationError {
                    field: "tunnel.mesh.tls.mode".to_string(),
                    message: format!(
                        "unknown mesh TLS mode '{mode}'; expected strict, tofu, or permissive"
                    ),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_config_replication_default_is_false() {
        assert!(!MeshConfig::default().site_config_replication);
    }

    #[test]
    fn mesh_supervision_config_defaults() {
        let config: MeshSupervisionConfig = serde_json::from_str("{}").unwrap();
        assert!(config.required);
        assert!(!config.restart_enabled);
        assert_eq!(config.restart_limit, 3);
        assert_eq!(config.restart_window_secs, 300);
        assert_eq!(config.restart_backoff_initial_secs, 5);
        assert_eq!(config.restart_backoff_max_secs, 60);
        assert!(!config.allow_degraded_readiness);
    }

    #[test]
    fn mesh_supervision_config_custom() {
        let json = r#"{
            "required": false,
            "restart_enabled": true,
            "restart_limit": 5,
            "restart_window_secs": 600,
            "restart_backoff_initial_secs": 10,
            "restart_backoff_max_secs": 120,
            "allow_degraded_readiness": true
        }"#;
        let config: MeshSupervisionConfig = serde_json::from_str(json).unwrap();
        assert!(!config.required);
        assert!(config.restart_enabled);
        assert_eq!(config.restart_limit, 5);
        assert_eq!(config.restart_window_secs, 600);
        assert_eq!(config.restart_backoff_initial_secs, 10);
        assert_eq!(config.restart_backoff_max_secs, 120);
        assert!(config.allow_degraded_readiness);
    }

    #[test]
    fn mesh_config_has_supervision_field() {
        let config: MeshConfig =
            serde_json::from_str(r#"{"supervision": {"required": false}}"#).unwrap();
        assert!(!config.supervision.required);
    }

    #[test]
    fn supervision_validate_rejects_restart_enabled() {
        let mut cfg = MeshSupervisionConfig::default();
        assert!(cfg.validate().is_ok());
        cfg.restart_enabled = true;
        let err = cfg.validate().unwrap_err();
        assert!(err.field.contains("restart_enabled"));
    }

    #[test]
    fn supervision_validate_rejects_nondefault_tuning_while_disabled() {
        let cfg = MeshSupervisionConfig {
            restart_limit: 5,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = MeshSupervisionConfig {
            restart_window_secs: 600,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = MeshSupervisionConfig {
            restart_backoff_initial_secs: 10,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = MeshSupervisionConfig {
            restart_backoff_max_secs: 120,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }
}
