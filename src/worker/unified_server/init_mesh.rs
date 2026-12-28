// Mesh, threat-intel, and YARA initialization for the unified worker.
//
// Returns a `MeshInit` of optional resources wired by the orchestrator.
// Canonical trust snapshots come from the Supervisor via IPC; background tasks
// are registered with `WorkerTaskRegistry` by the composition root after mesh
// startup succeeds.

use std::sync::Arc;

use tokio::sync::RwLock;

#[cfg(feature = "mesh")]
use synvoid_mesh::threat_intel::ThreatIntelligenceManager;
#[cfg(feature = "mesh")]
use synvoid_mesh::transports::MeshTransportManager;

use crate::server::UnifiedServer;
use synvoid_config::ConfigManager;

/// Bundled resources produced by the mesh initialization phase.
///
/// Workers receive a `CanonicalTrustSnapshot` from the Supervisor via IPC; the
/// snapshot implements `CanonicalTrustReader` for the threat-intel policy context.
/// Background tasks are not spawned here: the composition root registers them in
/// the `WorkerTaskRegistry` after mesh startup succeeds.
pub struct MeshInit {
    #[cfg(feature = "mesh")]
    pub transport_manager: Option<Arc<MeshTransportManager>>,
    #[cfg(feature = "mesh")]
    pub threat_intel: Option<Arc<ThreatIntelligenceManager>>,
    #[cfg(feature = "mesh")]
    pub mesh_signer: Option<Arc<crate::mesh::protocol::MeshMessageSigner>>,
    /// Canonical trust snapshot from Supervisor, if available.
    #[cfg(feature = "mesh")]
    pub canonical_snapshot: Option<synvoid_mesh::canonical::CanonicalTrustSnapshot>,
    /// DNS verification registries that need verification loops spawned.
    /// Each entry is a (registry, is_global) pair.
    #[cfg(all(feature = "mesh", feature = "dns"))]
    pub dns_verification_registries: Vec<(Arc<crate::dns::mesh_sync::MeshDnsRegistry>, bool)>,
    /// Components for the YARA broadcast loop: (mpsc_receiver, mesh_transport, semaphore).
    #[cfg(all(feature = "mesh", feature = "dns"))]
    pub yara_broadcast: Option<(
        tokio::sync::mpsc::Receiver<crate::mesh::protocol::MeshMessage>,
        Arc<crate::mesh::transport::MeshTransport>,
        Arc<tokio::sync::Semaphore>,
    )>,
    /// Topology for background tasks.
    #[cfg(feature = "mesh")]
    pub topology: Option<Arc<crate::mesh::topology::MeshTopology>>,
    /// Worker-local mesh egress handle for `BackendType::Mesh` sites.
    ///
    /// Carries the service ID to the selected origin over QUIC. Installed on
    /// the unified server after mesh startup so every listener can dispatch.
    #[cfg(feature = "mesh")]
    pub mesh_proxy: Option<Arc<crate::mesh::proxy::MeshProxy>>,
}

impl MeshInit {
    pub fn disabled() -> Self {
        Self {
            #[cfg(feature = "mesh")]
            transport_manager: None,
            #[cfg(feature = "mesh")]
            threat_intel: None,
            #[cfg(feature = "mesh")]
            mesh_signer: None,
            #[cfg(feature = "mesh")]
            canonical_snapshot: None,
            #[cfg(all(feature = "mesh", feature = "dns"))]
            dns_verification_registries: Vec::new(),
            #[cfg(all(feature = "mesh", feature = "dns"))]
            yara_broadcast: None,
            #[cfg(feature = "mesh")]
            topology: None,
            #[cfg(feature = "mesh")]
            mesh_proxy: None,
        }
    }
}

/// Validate that MeshInit contents are consistent with the supervision policy.
///
/// Returns `Ok(())` when invariants hold, or `Err(WorkerShutdownCause)` describing
/// the specific violation. This should be called early during worker startup
/// before any resources are consumed.
#[cfg(feature = "mesh")]
pub fn validate_mesh_runtime_inputs(
    mesh_init: &MeshInit,
    policy: Option<&crate::worker::mesh_supervision::MeshSupervisionPolicy>,
) -> Result<(), crate::worker::task_registry::WorkerShutdownCause> {
    use crate::worker::task_registry::WorkerShutdownCause;

    #[cfg(feature = "mesh")]
    {
        let has_transport = mesh_init
            .transport_manager
            .as_ref()
            .and_then(|tm| tm.get_quic_transport())
            .is_some();
        let has_policy = policy.is_some();
        let has_topology = mesh_init.topology.is_some();
        #[cfg(all(feature = "mesh", feature = "dns"))]
        let has_dns = !mesh_init.dns_verification_registries.is_empty();
        #[cfg(all(feature = "mesh", feature = "dns"))]
        let has_yara = mesh_init.yara_broadcast.is_some();

        match (has_transport, has_policy) {
            (true, false) => {
                return Err(WorkerShutdownCause::MeshConfigurationInvariant(
                    "mesh transport present but no supervision policy".into(),
                ));
            }
            (false, true) => {
                return Err(WorkerShutdownCause::MeshConfigurationInvariant(
                    "mesh supervision policy present but no transport".into(),
                ));
            }
            _ => {}
        }

        if !has_transport && !has_policy {
            let mut violations = Vec::new();
            if has_topology {
                violations.push("topology");
            }
            #[cfg(all(feature = "mesh", feature = "dns"))]
            if has_dns {
                violations.push("dns_verification_registries");
            }
            #[cfg(all(feature = "mesh", feature = "dns"))]
            if has_yara {
                violations.push("yara_broadcast");
            }
            if !violations.is_empty() {
                return Err(WorkerShutdownCause::MeshConfigurationInvariant(format!(
                    "disabled mesh has unexpected resources: {}",
                    violations.join(", ")
                )));
            }
        }
    }

    Ok(())
}

/// Initialize the mesh + threat-intel subsystem. Returns
/// `(Option<Arc<MeshTransportManager>>, Option<Arc<ThreatIntelligenceManager>>,
/// Option<Arc<MeshMessageSigner>>)`. When the `mesh` feature is disabled, all
/// three are `None`.
///
/// This is a direct extraction of the mesh init block from
/// `run_unified_server_worker`; the only behavioral change is that the
/// original code path was inside a giant async fn, while this is a
/// standalone function.
pub async fn init_mesh_and_threat_intel(
    shared_config: &Arc<RwLock<ConfigManager>>,
    _config_path: &std::path::Path,
    unified_server: &Arc<UnifiedServer>,
) -> MeshInit {
    #[cfg(feature = "mesh")]
    {
        let mesh_config_external = {
            let config = shared_config.read().await;
            config.main.tunnel.mesh.clone()
        };

        let mesh_config: Option<crate::mesh::config::MeshConfig> = match mesh_config_external {
            Some(config) => match crate::supervisor::mesh::realize_mesh_runtime_config(&config) {
                Ok(config) => Some(config),
                Err(error) => {
                    tracing::error!(%error, "Invalid mesh config — refusing to start mesh subsystem");
                    return MeshInit::disabled();
                }
            },
            None => None,
        };

        let Some(ref mesh_config) = mesh_config else {
            tracing::info!("Mesh config absent — returning MeshInit::disabled()");
            return MeshInit::disabled();
        };

        if !mesh_config.enabled {
            tracing::info!("Mesh disabled by configuration — returning MeshInit::disabled()");
            return MeshInit::disabled();
        }

        // The Supervisor owns the mesh control plane and canonical trust state;
        // workers receive intelligence via IPC. The canonical trust snapshot
        // arrives later via `CanonicalTrustSnapshotUpdate`.
        let node_id = mesh_config.node_id();
        // The realized identity is derived from the signing key, not taken
        // from `[tunnel.mesh] node_id`. Peers must allowlist this exact value
        // in their `peered_wafs`, so make it observable at startup.
        tracing::info!(
            node_id = %node_id,
            role = ?mesh_config.role,
            mesh_port = mesh_config.port,
            "Mesh node identity realized"
        );
        let mesh_config_arc = Arc::new(mesh_config.clone());

        let topology = Arc::new(crate::mesh::topology::MeshTopology::new(
            mesh_config_arc.clone(),
        ));
        // Background tasks are NOT started here. The topology
        // is returned in MeshInit so the composition root can start them
        // after mesh startup and register them in WorkerTaskRegistry.

        let routing_manager = if mesh_config
            .dht
            .as_ref()
            .map(|d| d.routing_enabled)
            .unwrap_or(false)
        {
            let manager = Arc::new(crate::mesh::dht::routing::DhtRoutingManager::new(
                mesh_config_arc.clone(),
            ));
            // Background tasks are NOT started here. The manager
            // is returned in MeshInit so the composition root can start them
            // after mesh startup and register them in WorkerTaskRegistry.
            Some(manager)
        } else {
            None
        };

        let verification_pool =
            Arc::new(crate::mesh::crypto_verification::CryptoVerificationPool::default());

        // `create_record_store` consumes the routing manager, but the DNS registry
        // needs its own handle, so clone the `Arc` before the move.
        #[cfg(all(feature = "mesh", feature = "dns"))]
        let dns_routing_manager = routing_manager.clone();

        let record_store = crate::mesh::backend::create_record_store(
            mesh_config,
            routing_manager,
            Some(verification_pool.clone()),
        );

        let transport_manager = Arc::new(MeshTransportManager::new(
            mesh_config_arc.clone(),
            topology.clone(),
            record_store.clone(),
        ));

        let proxy = Arc::new(crate::mesh::proxy::MeshProxy::new(
            mesh_config_arc.clone(),
            topology.clone(),
            None,
        ));
        let _ = &proxy;

        // The signer is the node identity itself. Its verifying key is the
        // published `public_key` peers bind in the handshake, so a message
        // signature verifies against the identity that was authenticated.
        // There is no subkey derivation and no fallback: without a 32-byte
        // seed the mesh must not start with an unsigned (or differently keyed)
        // signer.
        let signer_seed = match mesh_config.signing_seed() {
            Ok(seed) => seed,
            Err(error) => {
                tracing::error!(
                    "Mesh signer unavailable: {error}. Refusing to start the mesh with an unbound \
                     signing identity."
                );
                return MeshInit::disabled();
            }
        };

        let Some(block_store) = unified_server.get_block_store() else {
            tracing::warn!("BlockStore not initialized, skipping threat intelligence setup");
            return MeshInit {
                transport_manager: None,
                threat_intel: None,
                mesh_signer: None,
                canonical_snapshot: None,
                #[cfg(all(feature = "mesh", feature = "dns"))]
                dns_verification_registries: Vec::new(),
                #[cfg(all(feature = "mesh", feature = "dns"))]
                yara_broadcast: None,
                #[cfg(feature = "mesh")]
                topology: None,
                #[cfg(feature = "mesh")]
                mesh_proxy: None,
            };
        };

        let mesh_threat_intel = mesh_config.threat_intel.clone();

        let threat_config = crate::mesh::config::ThreatIntelligenceConfig {
            enabled: mesh_threat_intel.enabled,
            push_enabled: mesh_threat_intel.push_enabled,
            sync_enabled: mesh_threat_intel.sync_enabled,
            sync_interval_secs: mesh_threat_intel.sync_interval_secs,
            threat_sync_interval_secs: mesh_threat_intel.threat_sync_interval_secs,
            push_severity_threshold: mesh_threat_intel.push_severity_threshold,
            min_ttl_seconds: mesh_threat_intel.min_ttl_seconds,
            max_indicators_per_message: mesh_threat_intel.max_indicators_per_message,
            hub_only_mode: mesh_threat_intel.hub_only_mode,
            reputation_config: mesh_threat_intel.reputation_config.clone(),
            fanout_factor: mesh_threat_intel.fanout_factor,
            re_announce_interval_secs: mesh_threat_intel.re_announce_interval_secs,
            trusted_signers: mesh_threat_intel.trusted_signers.clone(),
            behavioral_enabled: mesh_threat_intel.behavioral_enabled,
            min_samples_for_fingerprint: mesh_threat_intel.min_samples_for_fingerprint,
            fingerprint_ttl_secs: mesh_threat_intel.fingerprint_ttl_secs,
            high_severity_threshold: mesh_threat_intel.high_severity_threshold,
        };

        let signer_for_threat = crate::mesh::protocol::MeshMessageSigner::from_secret(signer_seed)
            .with_verification_pool(verification_pool.clone());

        let threat_intel = Arc::new(ThreatIntelligenceManager::from_external_config(
            threat_config.clone(),
            block_store.clone(),
            node_id.clone(),
            mesh_config.role,
            Some(Arc::new(signer_for_threat)),
        ));

        // Background task components are returned for the composition root to
        // spawn and register; this function contains no bare `tokio::spawn()`.
        // The mesh registry derives edge geo labels from its own capability,
        // built once here from the same `[geoip]` configuration.
        #[cfg(all(feature = "mesh", feature = "dns"))]
        let country_lookup = {
            let config = shared_config.read().await;
            crate::geo::country_lookup_from_config(&config.main.geoip, &[])
        };

        #[cfg(all(feature = "mesh", feature = "dns"))]
        let mut dns_verification_registries: Vec<(
            Arc<crate::dns::mesh_sync::MeshDnsRegistry>,
            bool,
        )> = Vec::new();
        // Default values for components populated inside #[cfg(feature = "dns")].
        #[cfg(all(feature = "mesh", feature = "dns"))]
        let yara_broadcast: Option<(
            tokio::sync::mpsc::Receiver<crate::mesh::protocol::MeshMessage>,
            Arc<crate::mesh::transport::MeshTransport>,
            Arc<tokio::sync::Semaphore>,
        )>;

        #[cfg(feature = "dns")]
        {
            let backend_pool = Arc::new(crate::mesh::backend::MeshBackendPool::new(
                proxy.clone(),
                topology.clone(),
            ));
            let signer_for_mesh =
                crate::mesh::protocol::MeshMessageSigner::from_secret(signer_seed)
                    .with_verification_pool(verification_pool.clone());

            {
                let config = shared_config.read().await;
                let dns_cfg = config.main.dns.clone();

                if !dns_cfg.enabled {
                    if mesh_config.role.is_global() {
                        tracing::warn!(
                            "Global node has dns.enabled = false — global nodes are required \
                             to serve DNS. DNS-dependent mesh features (verification, \
                             zone signing) will be unavailable."
                        );
                    }
                } else if !mesh_config.role.is_global() {
                    tracing::debug!(
                        "Edge node - DNS resolver not created (verification only on global nodes)"
                    );

                    let registry_config = crate::dns::mesh_sync::MeshDnsRegistryConfig {
                        verification_timeout_secs: dns_cfg.mesh.verification_timeout_secs,
                        verification_retry_interval_secs: dns_cfg
                            .mesh
                            .verification_retry_interval_secs,
                        require_cert_chain_verification: dns_cfg
                            .mesh
                            .require_cert_chain_verification,
                        authorized_domains: dns_cfg.mesh.authorized_domains.clone(),
                        ..Default::default()
                    };

                    // Inject the DHT advisory surface rather than hardcoding `None`,
                    // which left every `if let Some(ref dht_store)` branch dead.
                    let registry = crate::dns::mesh_sync::MeshDnsRegistry::with_config(
                        mesh_config.node_id(),
                        false,
                        registry_config,
                    );
                    let registry =
                        crate::worker::unified_server::mesh_dht_capability::attach_dht_capabilities(
                            registry,
                            record_store.clone(),
                            dns_routing_manager.clone(),
                        );
                    let registry = match country_lookup.clone() {
                        Some(lookup) => registry.with_country_lookup(lookup),
                        None => registry,
                    };
                    // Return registry for composition
                    // root to spawn and register in WorkerTaskRegistry.
                    dns_verification_registries.push((Arc::new(registry), false));
                } else {
                    let upstream_servers: Vec<std::net::IpAddr> = dns_cfg
                        .mesh
                        .upstream_dns_servers
                        .iter()
                        .filter_map(|s| s.parse().ok())
                        .collect();

                    if upstream_servers.is_empty() {
                        tracing::warn!(
                            "No valid upstream DNS servers configured, DNS verification will not work"
                        );
                    } else {
                        match crate::dns::HickoryResolver::with_upstream_servers(
                            &upstream_servers,
                            dns_cfg.recursive.query_timeout_secs,
                        ) {
                            Ok(resolver) => {
                                tracing::info!(
                                    "Global node DNS resolver initialized with upstream servers: {:?}",
                                    upstream_servers
                                );

                                let registry_config =
                                    crate::dns::mesh_sync::MeshDnsRegistryConfig {
                                        verification_timeout_secs: dns_cfg
                                            .mesh
                                            .verification_timeout_secs,
                                        verification_retry_interval_secs: dns_cfg
                                            .mesh
                                            .verification_retry_interval_secs,
                                        require_cert_chain_verification: dns_cfg
                                            .mesh
                                            .require_cert_chain_verification,
                                        authorized_domains: dns_cfg.mesh.authorized_domains.clone(),
                                        ..Default::default()
                                    };

                                let registry = crate::dns::mesh_sync::MeshDnsRegistry::with_config(
                                    mesh_config.node_id(),
                                    true,
                                    registry_config,
                                )
                                .with_dns_resolver(resolver);
                                let registry =
                                    crate::worker::unified_server::mesh_dht_capability::attach_dht_capabilities(
                                        registry,
                                        record_store.clone(),
                                        dns_routing_manager.clone(),
                                    );
                                let registry = match country_lookup.clone() {
                                    Some(lookup) => registry.with_country_lookup(lookup),
                                    None => registry,
                                };
                                let registry = Arc::new(registry);
                                // Start periodic DHT sync so `origin_nodes` receives
                                // DHT-derived entries as well as live ones.
                                registry.start_periodic_dht_sync(dns_cfg.mesh.sync_interval_secs);

                                // Bind the global registry so `resolve_from_mesh` can
                                // answer from a DHT-wide view; an edge-local registry
                                // has no resolver and would contribute nothing.
                                if let Some(dns_server) = unified_server.get_dns_server() {
                                    if dns_server.set_mesh_registry(registry.clone()) {
                                        tracing::info!(
                                            "Mesh DNS registry bound to DNS server (global)"
                                        );
                                    }
                                } else {
                                    tracing::warn!(
                                        "Mesh DNS registry not bound: DNS server unavailable"
                                    );
                                }

                                // Return registry for composition
                                // root to spawn and register in WorkerTaskRegistry.
                                dns_verification_registries.push((registry, true));
                            }
                            Err(e) => {
                                tracing::error!("Failed to create DNS resolver: {}", e);
                            }
                        }
                    }
                }
            }

            if let Err(e) = crate::mesh::backend::initialize_mesh_transports(
                mesh_config,
                transport_manager.clone(),
                backend_pool,
                Some(threat_intel.clone()),
                Some(Arc::new(signer_for_mesh)),
                true,
            )
            .await
            {
                tracing::warn!("Mesh transport initialization failed: {}", e);
            }
        }

        #[cfg(not(feature = "dns"))]
        {
            if mesh_config.role.is_global() {
                tracing::warn!(
                    "Global node compiled without dns feature — DNS serving is unavailable. \
                     Global nodes are required to serve DNS."
                );
            }
            let backend_pool = Arc::new(crate::mesh::backend::MeshBackendPool::new(
                proxy.clone(),
                topology.clone(),
            ));
            let signer_for_mesh =
                crate::mesh::protocol::MeshMessageSigner::from_secret(signer_seed)
                    .with_verification_pool(verification_pool.clone());
            if let Err(e) = crate::mesh::backend::initialize_mesh_transports(
                &mesh_config,
                transport_manager.clone(),
                backend_pool,
                Some(threat_intel.clone()),
                Some(Arc::new(signer_for_mesh)),
                true,
            )
            .await
            {
                tracing::warn!("Mesh transport initialization failed: {}", e);
            }
        }

        #[cfg(feature = "dns")]
        {
            yara_broadcast = {
                let (mesh_broadcast_tx, mesh_broadcast_rx) =
                    tokio::sync::mpsc::channel::<crate::mesh::protocol::MeshMessage>(128);

                threat_intel.set_mesh_sender(mesh_broadcast_tx.clone());

                if let Some(quic_transport) = transport_manager.get_quic_transport() {
                    let mesh_transport = quic_transport.get_inner();
                    let broadcast_semaphore = Arc::new(tokio::sync::Semaphore::new(10));
                    // Return broadcast components for composition
                    // root to spawn and register in WorkerTaskRegistry.
                    Some((mesh_broadcast_rx, mesh_transport, broadcast_semaphore))
                } else {
                    None
                }
            };

            if mesh_config.role.is_global()
                && mesh_config.global_node.key_exchange_enabled
                && mesh_config.origin_signing_key.is_some()
            {
                transport_manager.update_key_exchange_endpoint().await;
            }

            if mesh_config.role == crate::mesh::config::MeshNodeRole::EDGE
                && mesh_config.global_node.key_exchange_enabled
                && mesh_config.global_node.key_exchange_require_edge_auth
            {
                if let Some(ref global_node_key) = mesh_config.global_node_key {
                    transport_manager.announce_edge_key(&mesh_config.node_id(), global_node_key);
                }
            }

            {
                let capabilities = crate::mesh::protocol::MeshCapabilities::from_config(
                    mesh_config,
                    mesh_config.role,
                );
                if !capabilities.supported_services.is_empty() {
                    transport_manager.announce_capabilities(
                        &mesh_config.node_id(),
                        &capabilities.supported_services,
                    );
                }
            }

            threat_intel.start_background_tasks();

            // Request-path threat lookups are wired through
            // DataPlaneServicesBuilder so they can use the policy-strict
            // ThreatIntelLookup adapter carried in RequestServices. The old
            // WAF singleton setter is intentionally left unwired.

            if let Some(record_store) = transport_manager.get_record_store() {
                struct MeshDhtAdapter(Arc<crate::mesh::dht::RecordStoreManager>);

                impl synvoid_plugin_runtime::mesh_callbacks::MeshDhtProvider for MeshDhtAdapter {
                    fn get_record(&self, key: &str) -> Option<Vec<u8>> {
                        self.0.get_record(key).map(|r| r.value)
                    }
                    fn check_threat(&self, ip: &str) -> bool {
                        let key = format!("threat_indicator:{}:IpBlock", ip);
                        self.0.get_record(&key).is_some()
                    }
                    fn store_event(&self, topic: &str, data: &[u8]) {
                        let key = format!("event:{}", topic);
                        let value = data.to_vec();
                        self.0.store_and_announce(key, value, 300);
                    }
                }

                synvoid_plugin_runtime::mesh_callbacks::set_mesh_provider(std::sync::Arc::new(
                    MeshDhtAdapter(record_store),
                ));
                tracing::debug!("Mesh DHT provider registered for WASM plugin runtime");
            } else {
                tracing::warn!("Mesh DHT provider not registered — no record store available");
            }
        }

        // Mesh multi-upstream forwarding: route_request/proxy_http_request need
        // the QUIC transport. It exists only after transport initialization, so
        // bind the worker-local egress handle here, before the server starts.
        match transport_manager.get_quic_transport() {
            Some(quic_transport) => {
                proxy.set_transport(quic_transport.get_inner());
                tracing::debug!("Mesh egress handle bound to the worker QUIC transport");
            }
            None => {
                tracing::warn!(
                    "Mesh egress handle has no QUIC transport; BackendType::Mesh requests will fail closed"
                );
            }
        }

        tracing::info!("Mesh and threat intelligence initialized in UnifiedServer Worker");

        let is_global = mesh_config_arc.role.is_global();
        if is_global
            && mesh_config_arc.global_node.key_exchange_enabled
            && mesh_config_arc.origin_signing_key.is_some()
        {
            tracing::info!(
                "Key exchange endpoints enabled on global node at /key-request-origin, /key-confirm, /health"
            );
        } else if is_global && !mesh_config_arc.global_node.key_exchange_enabled {
            tracing::info!(
                "Key exchange server disabled on global node (key_exchange_enabled=false)"
            );
        }

        MeshInit {
            transport_manager: Some(transport_manager),
            threat_intel: Some(threat_intel),
            mesh_signer: Some(Arc::new(
                crate::mesh::protocol::MeshMessageSigner::from_secret(signer_seed),
            )),
            canonical_snapshot: None,
            #[cfg(all(feature = "mesh", feature = "dns"))]
            dns_verification_registries,
            #[cfg(all(feature = "mesh", feature = "dns"))]
            yara_broadcast,
            #[cfg(feature = "mesh")]
            topology: Some(topology),
            #[cfg(feature = "mesh")]
            mesh_proxy: Some(proxy),
        }
    }

    #[cfg(not(feature = "mesh"))]
    {
        let _ = (shared_config, _config_path, unified_server);
        MeshInit {}
    }
}

/// Build a "dummy" threat-intel manager used when mesh is not configured.
/// This is a direct extraction of the original code path.
#[cfg(feature = "mesh")]
pub async fn build_dummy_threat_intel(
    config_path: &std::path::Path,
) -> Arc<ThreatIntelligenceManager> {
    let threat_persistence_path = config_path.parent().map(|p| p.join("threat_intel.json"));
    if let Some(ref path) = threat_persistence_path {
        Arc::new(ThreatIntelligenceManager::new_for_standalone(
            crate::mesh::threat_intel::ThreatIntelligenceConfig::default().to_internal(),
            Arc::new(crate::block_store::BlockStore::new(
                true,
                None,
                crate::config::DenyListLimitsConfig::default(),
            )),
            "dummy".to_string(),
            crate::mesh::config::MeshNodeRole::EDGE,
            None,
            path.clone(),
        ))
    } else {
        Arc::new(ThreatIntelligenceManager::new(
            crate::mesh::threat_intel::ThreatIntelligenceConfig::default().to_internal(),
            Arc::new(crate::block_store::BlockStore::new(
                true,
                None,
                crate::config::DenyListLimitsConfig::default(),
            )),
            "dummy".to_string(),
            crate::mesh::config::MeshNodeRole::EDGE,
            None,
        ))
    }
}

#[cfg(feature = "mesh")]
pub fn wire_serverless_to_mesh(
    unified_server: &crate::server::UnifiedServer,
    transport_manager: Option<&Arc<MeshTransportManager>>,
) {
    if let Some(sm) = unified_server.get_serverless_manager() {
        if let Some(tm) = transport_manager {
            if let Some(rs) = tm.get_record_store() {
                struct RecordStoreAdapter(Arc<crate::mesh::dht::RecordStoreManager>);
                impl synvoid_serverless::mesh_integration::MeshDhtProvider for RecordStoreAdapter {
                    fn store_function(&self, name: &str, data: Vec<u8>, ttl: u64) {
                        self.0
                            .store_and_announce(format!("function:{}", name), data, ttl);
                    }
                    fn get_record(&self, key: &str) -> Option<Vec<u8>> {
                        self.0.get_record(key).map(|r| r.value)
                    }
                }
                synvoid_serverless::mesh_integration::set_mesh_dht(Arc::new(RecordStoreAdapter(
                    rs,
                )));
                tracing::info!("Serverless manager wired to DHT record store");
            }
            if let Some(quic) = tm.get_quic_transport() {
                struct TransportAdapter(Arc<crate::mesh::transport::MeshTransport>);
                impl synvoid_serverless::mesh_integration::MeshTransportProvider for TransportAdapter {
                    fn announce_serverless(&self) {
                        self.0.announce_serverless();
                    }
                    fn node_id(&self) -> String {
                        self.0.get_node_id()
                    }
                }
                synvoid_serverless::mesh_integration::set_mesh_transport(Arc::new(
                    TransportAdapter(quic.get_inner()),
                ));
                tracing::info!("Serverless manager wired to mesh transport");
            }
            if let Some(quic) = tm.get_quic_transport() {
                let inner = quic.get_inner();
                inner.set_serverless_manager(sm.clone());
                tracing::info!("Mesh transport wired to serverless manager for origin mode");
            }
        }
    }
}

#[cfg(feature = "mesh")]
pub fn wire_port_honeypot_to_mesh(
    port_honeypot_runner: &Option<Arc<crate::honeypot_port::PortHoneypotRunner>>,
    threat_intel_manager: &Option<Arc<ThreatIntelligenceManager>>,
    has_mesh_transport: bool,
    origin_node_id: Option<String>,
) {
    if let Some(runner) = port_honeypot_runner {
        if let Some(threat_intel) = threat_intel_manager {
            struct HoneypotThreatPublisherAdapter(Arc<ThreatIntelligenceManager>);
            impl synvoid_honeypot::HoneypotThreatPublisher for HoneypotThreatPublisherAdapter {
                fn publish_mesh_observation(
                    &self,
                    observation: synvoid_honeypot::HoneypotMeshObservation,
                ) {
                    let threat_type = match observation.indicator_type {
                        synvoid_honeypot::IndicatorType::SourceIp => {
                            synvoid_mesh::protocol::ThreatType::IpBlock
                        }
                        _ => synvoid_mesh::protocol::ThreatType::SuspiciousActivity,
                    };
                    let severity = match observation.severity {
                        synvoid_honeypot::SeverityLevel::Critical => {
                            synvoid_mesh::protocol::ThreatSeverity::Critical
                        }
                        synvoid_honeypot::SeverityLevel::High => {
                            synvoid_mesh::protocol::ThreatSeverity::High
                        }
                        synvoid_honeypot::SeverityLevel::Medium => {
                            synvoid_mesh::protocol::ThreatSeverity::Medium
                        }
                        synvoid_honeypot::SeverityLevel::Low => {
                            synvoid_mesh::protocol::ThreatSeverity::Low
                        }
                    };
                    self.0.announce_honeypot_indicator(
                        observation.ip,
                        threat_type,
                        severity,
                        observation.to_mesh_reason_json(),
                        observation.ttl_seconds,
                        &observation.site_scope,
                    );
                }
            }
            let publisher: Arc<dyn synvoid_honeypot::HoneypotThreatPublisher> =
                Arc::new(HoneypotThreatPublisherAdapter(threat_intel.clone()));
            Arc::clone(runner).start_mesh_threat_publishing(publisher, 30, origin_node_id);
            if has_mesh_transport {
                tracing::info!("Port honeypot threat publishing wired to mesh network");
            } else {
                tracing::info!("Port honeypot threat publishing in standalone mode");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_mesh_init_has_no_transport_manager() {
        let init = MeshInit::disabled();
        #[cfg(feature = "mesh")]
        assert!(init.transport_manager.is_none());
    }

    #[test]
    fn disabled_mesh_init_has_no_threat_intel() {
        let init = MeshInit::disabled();
        #[cfg(feature = "mesh")]
        assert!(init.threat_intel.is_none());
    }

    #[test]
    fn disabled_mesh_init_has_no_mesh_signer() {
        let init = MeshInit::disabled();
        #[cfg(feature = "mesh")]
        assert!(init.mesh_signer.is_none());
    }

    #[test]
    fn disabled_mesh_init_has_no_canonical_snapshot() {
        let init = MeshInit::disabled();
        #[cfg(feature = "mesh")]
        assert!(init.canonical_snapshot.is_none());
    }

    #[test]
    fn disabled_mesh_init_has_empty_dns_verification_registries() {
        let init = MeshInit::disabled();
        #[cfg(all(feature = "mesh", feature = "dns"))]
        assert!(init.dns_verification_registries.is_empty());
    }

    #[test]
    fn disabled_mesh_init_has_no_yara_broadcast() {
        let init = MeshInit::disabled();
        #[cfg(all(feature = "mesh", feature = "dns"))]
        assert!(init.yara_broadcast.is_none());
    }

    #[test]
    fn disabled_mesh_init_has_no_topology() {
        let init = MeshInit::disabled();
        #[cfg(feature = "mesh")]
        assert!(init.topology.is_none());
    }

    #[test]
    #[cfg(feature = "mesh")]
    fn disabled_mesh_init_status_remains_disabled() {
        let status = crate::worker::mesh_supervision::WorkerMeshStatus::default();
        assert_eq!(
            status.phase,
            crate::worker::mesh_supervision::WorkerMeshPhase::Disabled
        );
    }

    #[test]
    #[cfg(feature = "mesh")]
    fn disabled_mesh_never_creates_required_fallback_policy() {
        let config = synvoid_config::MeshSupervisionConfig::default();
        let policy = crate::worker::mesh_supervision::build_mesh_supervision_policy(false, &config);
        assert!(policy.unwrap().is_none());
    }

    #[test]
    #[cfg(feature = "mesh")]
    fn disabled_mesh_ready_without_policy() {
        let policy: Option<crate::worker::mesh_supervision::MeshSupervisionPolicy> = None;
        let ready = match &policy {
            None => true,
            Some(p) => !p.required,
        };
        assert!(ready);
    }
}
