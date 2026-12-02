//! Per-tenant handshake policy (audit finding M3, designs B and C).
//!
//! A certificate resolver chooses *a certificate*; the client verifier and the
//! protocol floor are fields of `rustls::ServerConfig`. Per-site client auth
//! therefore requires selecting a `ServerConfig`, not a certificate, so this
//! module builds one deduplicated `ServerConfig` per distinct policy and
//! resolves the policy by listener, then by SNI, then the process default.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rustls::ServerConfig;

use crate::cert_resolver::CertResolver;
use crate::config::InternalClientAuthConfig;
use crate::config::InternalTlsConfig;

/// Distinct `ServerConfig` allocations built by the last startup, reported by
/// `/health` as `tenancy.server_configs` (M3 design D).
///
/// Report-only: it is set by [`TenantServerConfigs::build`] and never read on a
/// request or handshake path.
static SERVER_CONFIG_COUNT: AtomicUsize = AtomicUsize::new(0);

/// The deduplicated `ServerConfig` count observed at startup.
pub fn server_config_count() -> usize {
    SERVER_CONFIG_COUNT.load(Ordering::Relaxed)
}

/// Protocol floor selected by a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsFloor {
    Tls12,
    Tls13,
}

impl TlsFloor {
    pub fn as_str(self) -> &'static str {
        match self {
            TlsFloor::Tls12 => "tls12",
            TlsFloor::Tls13 => "tls13",
        }
    }
}

/// One client-certificate policy.
///
/// `require = false` asks for a certificate and accepts an anonymous client;
/// `require = true` refuses the handshake when none is presented.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientAuthPolicy {
    pub enabled: bool,
    pub ca_cert_path: Option<PathBuf>,
    pub require: bool,
}

impl Default for ClientAuthPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            ca_cert_path: None,
            require: true,
        }
    }
}

impl ClientAuthPolicy {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn from_config(config: &InternalClientAuthConfig) -> Self {
        Self {
            enabled: config.enabled,
            ca_cert_path: config.ca_cert_path.clone(),
            require: config.require,
        }
    }
}

/// Everything that shapes a `ServerConfig`. Two equal policies share one
/// allocation, which is what makes the `/health` `server_configs` count the
/// number of distinct policies rather than the number of sites.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct HandshakePolicy {
    pub client_auth: ClientAuthPolicy,
    /// `None` keeps the global `tls_1_3_only` / `enable_tls_12_fallback` range.
    pub floor: Option<TlsFloor>,
}

impl HandshakePolicy {
    /// The policy implied by the global `[tls]` section.
    pub fn from_global_config(config: &InternalTlsConfig) -> Self {
        Self {
            client_auth: ClientAuthPolicy::from_config(&config.client_auth),
            floor: None,
        }
    }

    /// Whether this policy is the process default, i.e. allocates nothing new.
    pub fn is_inherited(&self) -> bool {
        !self.client_auth.enabled && self.floor.is_none()
    }
}

/// The policies to materialize at startup.
#[derive(Debug, Clone, Default)]
pub struct TenantConfigPlan {
    /// The process-wide policy; usually `is_inherited()`.
    pub global: HandshakePolicy,
    /// `(listener id, policy)`. An inherited policy is skipped.
    pub listeners: Vec<(String, HandshakePolicy)>,
    /// `(site id, canonical SNI names, policy)`. An inherited policy is skipped.
    pub sites: Vec<(String, Vec<String>, HandshakePolicy)>,
}

/// One `Arc<ServerConfig>` per distinct policy, resolvable by listener and by
/// SNI.
pub struct TenantServerConfigs {
    global: Arc<ServerConfig>,
    by_policy: HashMap<HandshakePolicy, Arc<ServerConfig>>,
    by_sni: HashMap<String, Arc<ServerConfig>>,
    by_sni_owner: HashMap<String, String>,
    by_listener: HashMap<String, Arc<ServerConfig>>,
}

impl std::fmt::Debug for TenantServerConfigs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantServerConfigs")
            .field("server_configs", &self.by_policy.len())
            .field("sni_keys", &self.by_sni.len())
            .field("listener_keys", &self.by_listener.len())
            .finish()
    }
}

/// Canonical form of an SNI name for map lookup.
pub fn canonical_sni(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The TLS facts a completed handshake actually negotiated (corrective phase
/// 02, audit finding C2).
///
/// This is the single source for both transport views: the H1 lane renders it
/// as `eggserve_primitives::TlsInfo` and the request path receives it as
/// `synvoid_http::request_preparation::ConnectionTlsFacts`. Both previously
/// asserted `server_name: None` / `client_authenticated: false` regardless of
/// the session, which made a `require = true` site's protection invisible to
/// the request layer.
///
/// Nothing here comes from configuration: `server_name` is the SNI the client
/// actually sent (never the routed `Host`), and `client_authenticated` is true
/// only when rustls retained a peer chain after verifying it against the
/// client verifier of the `ServerConfig` that accepted the handshake.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandshakeFacts {
    /// Negotiated protocol version label, e.g. `TLSv1.3`.
    pub protocol_version: Option<String>,
    /// The SNI the client sent, if any.
    pub server_name: Option<String>,
    /// Negotiated ALPN identifier, e.g. `h2` or `http/1.1`.
    pub alpn: Option<String>,
    /// A client certificate was presented and verified.
    pub client_authenticated: bool,
    /// A verified peer certificate chain is present.
    pub peer_certificates_present: bool,
}

impl HandshakeFacts {
    /// Snapshot the negotiated facts from a completed server connection.
    ///
    /// Must be called after the handshake completes. Before that every field
    /// is `None`/`false`, which callers must treat as "no TLS facts" rather
    /// than as a negative answer about the peer.
    pub fn from_server_connection(connection: &rustls::ServerConnection) -> Self {
        let peer_certificates = connection.peer_certificates();
        Self {
            protocol_version: connection.protocol_version().map(protocol_version_label),
            server_name: connection.server_name().map(str::to_string),
            alpn: connection
                .alpn_protocol()
                .map(|protocol| String::from_utf8_lossy(protocol).into_owned()),
            // rustls aborts the handshake when a presented chain fails the
            // configured verifier, so a retained chain is a verified chain.
            client_authenticated: peer_certificates.is_some(),
            peer_certificates_present: peer_certificates.is_some(),
        }
    }
}

fn protocol_version_label(version: rustls::ProtocolVersion) -> String {
    match version {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        other => format!("{other:?}"),
    }
}

impl TenantServerConfigs {
    /// Build the deduplicated config map.
    ///
    /// Every failure names the owner that declared the policy and, for a CA
    /// problem, the path: design B forbids silently falling back to "no client
    /// auth" when the CA cannot be read.
    pub fn build(
        resolver: &CertResolver,
        alpn: &[&[u8]],
        plan: &TenantConfigPlan,
    ) -> Result<Self, String> {
        fn config_for(
            policy: &HandshakePolicy,
            owner: &str,
            resolver: &CertResolver,
            alpn: &[&[u8]],
            cache: &mut HashMap<HandshakePolicy, Arc<ServerConfig>>,
        ) -> Result<Arc<ServerConfig>, String> {
            if let Some(existing) = cache.get(policy) {
                return Ok(existing.clone());
            }
            if policy.client_auth.enabled {
                match policy.client_auth.ca_cert_path.as_deref() {
                    None => {
                        return Err(format!(
                            "{owner}: client auth is enabled but ca_cert_path is not set"
                        ));
                    }
                    Some(path) => {
                        if let Err(error) = std::fs::metadata(path) {
                            return Err(format!(
                                "{owner}: ca_cert_path {path:?} cannot be read: {error}"
                            ));
                        }
                    }
                }
            }
            let config = resolver
                .build_server_config_for(alpn, policy)
                .map_err(|error| format!("{owner}: {error}"))?;
            cache.insert(policy.clone(), config.clone());
            Ok(config)
        }

        let mut cache: HashMap<HandshakePolicy, Arc<ServerConfig>> = HashMap::new();
        let global = config_for(&plan.global, "global [tls]", resolver, alpn, &mut cache)?;

        let mut by_listener = HashMap::new();
        for (listener_id, policy) in &plan.listeners {
            if policy.is_inherited() {
                continue;
            }
            let owner = format!("listener `{listener_id}`");
            let config = config_for(policy, &owner, resolver, alpn, &mut cache)?;
            by_listener.insert(listener_id.clone(), config);
        }

        let mut by_sni: HashMap<String, Arc<ServerConfig>> = HashMap::new();
        let mut by_sni_owner: HashMap<String, String> = HashMap::new();
        for (site_id, domains, policy) in &plan.sites {
            if policy.is_inherited() {
                continue;
            }
            let owner = format!("site `{site_id}`");
            let config = config_for(policy, &owner, resolver, alpn, &mut cache)?;
            for domain in domains {
                let name = canonical_sni(domain);
                if !name.is_empty() {
                    by_sni.insert(name.clone(), config.clone());
                    by_sni_owner.insert(name, site_id.clone());
                }
            }
        }

        SERVER_CONFIG_COUNT.store(cache.len(), Ordering::Relaxed);
        Ok(Self {
            global,
            by_policy: cache,
            by_sni,
            by_sni_owner,
            by_listener,
        })
    }

    /// A map holding only the global config: the pre-M3 allocation.
    pub fn global_only(global: Arc<ServerConfig>) -> Self {
        let mut by_policy = HashMap::new();
        by_policy.insert(HandshakePolicy::default(), global.clone());
        SERVER_CONFIG_COUNT.store(1, Ordering::Relaxed);
        Self {
            global,
            by_policy,
            by_sni: HashMap::new(),
            by_sni_owner: HashMap::new(),
            by_listener: HashMap::new(),
        }
    }

    /// The process default.
    pub fn global(&self) -> Arc<ServerConfig> {
        self.global.clone()
    }

    /// Whether any site or listener overrides the default.
    ///
    /// When this is false the acceptor keeps its single pre-built
    /// `TlsAcceptor` and never peeks a ClientHello, so existing deployments
    /// pay nothing for the feature.
    pub fn is_multiplexed(&self) -> bool {
        !self.by_sni.is_empty() || !self.by_listener.is_empty()
    }

    /// Number of distinct `ServerConfig` allocations.
    pub fn distinct_count(&self) -> usize {
        self.by_policy.len()
    }

    /// Choose the config: listener override, then site override for the SNI,
    /// then the global default.
    pub fn select(&self, listener: Option<&str>, sni: Option<&str>) -> Arc<ServerConfig> {
        if let Some(listener) = listener {
            if let Some(config) = self.by_listener.get(listener) {
                return config.clone();
            }
        }
        if let Some(sni) = sni {
            let name = canonical_sni(sni);
            if let Some(config) = self.by_sni.get(&name) {
                return config.clone();
            }
        }
        self.global.clone()
    }

    /// The site that owns an SNI name, for metric attribution.
    pub fn site_for_sni(&self, sni: &str) -> Option<&str> {
        self.by_sni_owner
            .get(&canonical_sni(sni))
            .map(String::as_str)
    }

    /// Whether `config` was built from a policy that demands a certificate.
    ///
    /// Used to attribute a handshake failure to client authentication for
    /// `synvoid_tls_client_auth_failures_total`.
    pub fn requires_client_auth(&self, config: &Arc<ServerConfig>) -> bool {
        self.by_policy.iter().any(|(policy, candidate)| {
            policy.client_auth.enabled
                && policy.client_auth.require
                && Arc::ptr_eq(candidate, config)
        })
    }
}
