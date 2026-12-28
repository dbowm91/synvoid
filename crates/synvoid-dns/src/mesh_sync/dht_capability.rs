//! DNS-owned capabilities for reading mesh DHT advertisements.
//!
//! Trait signatures use DNS-owned projections; providers own record construction and authenticity checks.
//! DHT data is advisory only, never policy authority or a resolution fallback (see `architecture/distributed_state_contract.md`).

use async_trait::async_trait;

/// A mesh peer returned by a global-node routing lookup.
///
/// DNS needs only the identity; the provider decides what "closest" means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhtGlobalPeer {
    pub node_id: String,
}

/// A DNS-owned projection of an anycast node advertisement.
#[derive(Debug, Clone)]
pub struct AdvertisedAnycastNode {
    pub node_id: String,
    pub anycast_ips: Vec<String>,
    pub geo: Option<String>,
    pub capacity: u32,
    pub healthy: bool,
    pub dns_zones: Vec<String>,
    pub registered_at: u64,
}

/// A DNS-owned projection of a signed origin-domain advertisement.
///
/// DNS checks that `publisher_id` matches `origin_node_id` separately from provider authenticity.
#[derive(Debug, Clone)]
pub struct AdvertisedDomainRegistration {
    pub domain: String,
    pub origin_node_id: String,
    pub ip_addresses: Vec<String>,
    pub publisher_id: String,
    pub signature: Vec<u8>,
    pub created_at: u64,
    pub ttl_seconds: u64,
}

/// DNS-readable fields of an anycast advertisement, without mesh-specific types.
#[derive(Debug, Clone)]
pub struct AdvertisedAnycastRecord {
    pub key: String,
    pub value: Vec<u8>,
    pub publisher_id: String,
    pub signature: Vec<u8>,
    pub created_at: u64,
    pub ttl_seconds: u64,
    pub source_node_id: String,
    /// Absent when the advertisement is unsigned, which is itself meaningful:
    /// an unsigned advertisement is not authenticated. Carried as the
    /// provider's own string encoding rather than re-encoded to bytes, so the
    /// projection loses nothing on the way to verification.
    pub signer_public_key: Option<String>,
}

/// Read and write access to mesh-advertised DNS state.
///
/// Provider acceptance decisions are returned unchanged; DNS does not re-derive provider admission rules.
pub trait DhtRecordStore: Send + Sync {
    /// Every origin-domain advertisement the DHT currently holds.
    fn all_dns_domain_registrations(&self) -> Vec<AdvertisedDomainRegistration>;

    /// Every unverified anycast advertisement; callers must check authenticity before trusting it.
    fn all_anycast_advertisements(&self) -> Vec<AdvertisedAnycastRecord>;

    /// Advertised anycast nodes for one zone.
    fn anycast_nodes_for_zone(&self, zone: &str) -> Vec<AdvertisedAnycastNode>;

    /// Whether an advertisement is authentic.
    ///
    /// Returns `false` for an unsigned advertisement, and `false` when the
    /// provider has no verifier available — the caller must treat both as
    /// "not authenticated" rather than inferring trust from absence.
    fn is_anycast_advertisement_authentic(&self, advertisement: &AdvertisedAnycastRecord) -> bool;

    /// Whether a domain registration is authentic.
    ///
    /// Unsigned registrations and registrations without a provider verifier return `false`.
    fn is_domain_registration_authentic(&self, registration: &AdvertisedDomainRegistration)
        -> bool;

    /// Whether the peer has a verified claim authorizing this domain.
    ///
    /// Defaults to `false`; authenticity alone does not grant authorization.
    fn has_domain_authorization_claim(&self, _registration: &AdvertisedDomainRegistration) -> bool {
        false
    }

    fn store_dns_domain_registration(
        &self,
        domain: String,
        origin_node_id: String,
        ip_addresses: Vec<String>,
        ttl_seconds: u64,
    ) -> bool;

    fn store_anycast_node(
        &self,
        node_id: String,
        anycast_ips: Vec<String>,
        geo: Option<String>,
        capacity: u32,
        healthy: bool,
        dns_zones: Vec<String>,
    ) -> bool;

    fn remove_anycast_node(&self, node_id: &str) -> bool;
}

/// Locate global nodes without exposing mesh routing internals.
#[async_trait]
pub trait DhtGlobalLocator: Send + Sync {
    async fn find_closest_global(&self, count: usize) -> Vec<DhtGlobalPeer>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Both capabilities must remain usable as trait objects.
    #[test]
    fn both_capabilities_are_usable_as_trait_objects() {
        let store: Arc<dyn DhtRecordStore> = Arc::new(EmptyStore);

        assert!(store.all_dns_domain_registrations().is_empty());
        assert!(store.all_anycast_advertisements().is_empty());
        assert!(store.anycast_nodes_for_zone("example.com").is_empty());
        assert!(!store.is_anycast_advertisement_authentic(&unauthenticated()));
        assert!(!store.is_domain_registration_authentic(&unauthenticated_registration()));
    }

    /// The async locator must remain dyn-safe for `Arc<dyn DhtGlobalLocator>`.
    #[tokio::test]
    async fn locator_is_dyn_safe_through_an_async_trait_object() {
        let locator: Arc<dyn DhtGlobalLocator> = Arc::new(EmptyLocator);
        assert!(locator.find_closest_global(4).await.is_empty());
    }

    struct EmptyStore;

    impl DhtRecordStore for EmptyStore {
        fn all_dns_domain_registrations(&self) -> Vec<AdvertisedDomainRegistration> {
            Vec::new()
        }
        fn all_anycast_advertisements(&self) -> Vec<AdvertisedAnycastRecord> {
            Vec::new()
        }
        fn anycast_nodes_for_zone(&self, _zone: &str) -> Vec<AdvertisedAnycastNode> {
            Vec::new()
        }
        fn is_anycast_advertisement_authentic(
            &self,
            _advertisement: &AdvertisedAnycastRecord,
        ) -> bool {
            false
        }
        fn is_domain_registration_authentic(
            &self,
            _registration: &AdvertisedDomainRegistration,
        ) -> bool {
            false
        }
        fn store_dns_domain_registration(
            &self,
            _domain: String,
            _origin_node_id: String,
            _ip_addresses: Vec<String>,
            _ttl_seconds: u64,
        ) -> bool {
            false
        }
        fn store_anycast_node(
            &self,
            _node_id: String,
            _anycast_ips: Vec<String>,
            _geo: Option<String>,
            _capacity: u32,
            _healthy: bool,
            _dns_zones: Vec<String>,
        ) -> bool {
            false
        }
        fn remove_anycast_node(&self, _node_id: &str) -> bool {
            false
        }
    }

    struct EmptyLocator;

    #[async_trait]
    impl DhtGlobalLocator for EmptyLocator {
        async fn find_closest_global(&self, _count: usize) -> Vec<DhtGlobalPeer> {
            Vec::new()
        }
    }

    /// An unsigned advertisement carries no signer key, and the capability must
    /// treat that as "not authenticated" rather than "nothing to check".
    fn unauthenticated() -> AdvertisedAnycastRecord {
        AdvertisedAnycastRecord {
            key: "anycast_node:edge-1".to_string(),
            value: b"{}".to_vec(),
            publisher_id: "edge-1".to_string(),
            signature: Vec::new(),
            created_at: 1,
            ttl_seconds: 600,
            source_node_id: "edge-1".to_string(),
            signer_public_key: None,
        }
    }

    /// The domain-registration shape carries the same signature material; a
    /// store with no verifier must answer `false`, never infer trust.
    fn unauthenticated_registration() -> AdvertisedDomainRegistration {
        AdvertisedDomainRegistration {
            domain: "example.com".to_string(),
            origin_node_id: "origin-1".to_string(),
            ip_addresses: vec!["203.0.113.10".to_string()],
            publisher_id: "origin-1".to_string(),
            signature: Vec::new(),
            created_at: 1,
            ttl_seconds: 600,
        }
    }
}
