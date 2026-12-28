//! Common test context and DnsServer setup helpers.
//!
//! These functions build `QueryContext` values with sensible defaults
//! (all optional fields `None`).  Tests that need non-default context
//! fields (cache, DNSSEC, update handler, etc.) should construct
//! `QueryContext` directly and may still use [`super::zone::build_test_zone`]
//! for zone creation.
//!
//! No global state is mutated.  All values are returned explicitly.
#![allow(dead_code)]
use std::sync::Arc;

use parking_lot::RwLock;
use synvoid_dns::edns::EcsFilterConfig;
use synvoid_dns::server::{QueryContext, ShardedZoneStore};
use synvoid_dns::zone_trie::ZoneTrie;

/// Set up the default zone store, zone trie, and ECS config for testing.
///
/// Returns `(zones, zone_trie, ecs_config)` where:
/// - `zones` is an `Arc<ShardedZoneStore>` containing the default
///   [`super::zone::build_test_zone`] zone keyed by `"test.local"`.
/// - `zone_trie` is an `Arc<RwLock<ZoneTrie>>` with `"test.local"` inserted.
/// - `ecs_config` is `EcsFilterConfig::default()`.
///
/// Callers keep the returned Arcs alive for the test duration; they
/// must outlive any `QueryContext` built from them.
pub fn setup() -> (
    Arc<ShardedZoneStore>,
    Arc<RwLock<ZoneTrie>>,
    EcsFilterConfig,
) {
    let zone = super::zone::build_test_zone();
    let zones = Arc::new(ShardedZoneStore::new());
    zones.insert("test.local".to_string(), zone);
    let mut trie = ZoneTrie::new();
    trie.insert("test.local");
    let zone_trie = Arc::new(RwLock::new(trie));
    let ecs_config = EcsFilterConfig::default();
    (zones, zone_trie, ecs_config)
}

/// Build a `QueryContext` with all optional fields set to `None`.
///
/// Matches the common integration-test shape; override `cache`,
/// `update_handler`, `notify_handler`, `zone_transfer`, `dnssec`, or
/// `ecs_filter_config` as needed.
///
/// # Lifetime
///
/// Borrows `zones`, `zone_trie`, and `ecs_filter_config`, which must outlive it.
pub fn make_ctx<'a>(
    zones: &'a Arc<ShardedZoneStore>,
    zone_trie: &'a Arc<RwLock<ZoneTrie>>,
    ecs_filter_config: &'a EcsFilterConfig,
) -> QueryContext<'a> {
    QueryContext {
        zones,
        zone_trie,
        geoip_lookup: None,
        min_geo_ttl: 0,
        negative_cache_ttl: 300,
        cache: None,
        dnssec: None,
        signer_name: None,
        query_validator: None,
        firewall: None,
        connection_limits: None,
        max_idle_time: None,
        zone_transfer: None,
        ecs_filter_config,
        rate_limiter: None,
        rrl_enabled: false,
        update_handler: None,
        notify_handler: None,
        query_coalescer: None,
        dns64_translator: None,
        acme_dns_challenges: None,
        cookie_server: None,
        #[cfg(feature = "mesh")]
        mesh_registry: None,
    }
}

/// Create a DNS runtime configuration for `127.0.0.1` on `port`.
///
/// Defaults match a default server with caching enabled; set
/// `config.settings.cache_enabled = false` for cold-server tests.
pub fn make_config(port: u16) -> synvoid_dns::runtime_config::AuthoritativeRuntimeConfig {
    let mut config = crate::support::runtime_config::authoritative_runtime();
    config.bind_address = format!("127.0.0.1:{port}").parse().expect("bind address");
    config
}
