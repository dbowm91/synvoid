//! Composition-owned adapters implementing the DNS country-lookup capability
//! over `synvoid-geoip`.
//!
//! `synvoid-dns` declares `CountryLookup` and knows nothing about GeoIP; this
//! is the only place mapping the provider result into the DNS-owned type.
//! `CountryLookup::asn` returns `Option<u32>` because the firewall compares
//! the number and never reads the organization string. The adapter does not
//! repeat the provider's second country lookup: both traversals decode the
//! same ISO code, so calling the provider as-is is the cheapest correct choice.

use std::net::IpAddr;
use std::sync::Arc;

use synvoid_dns::geo::{CountryInfo, CountryLookup};

/// Adapts a `GeoIpManager` to the DNS-owned `CountryLookup`.
#[derive(Clone)]
pub struct GeoIpCountryLookup {
    manager: Arc<synvoid_geoip::GeoIpManager>,
}

impl GeoIpCountryLookup {
    pub fn new(manager: Arc<synvoid_geoip::GeoIpManager>) -> Self {
        Self { manager }
    }

    /// The wrapped provider, for root code that still needs the concrete type.
    pub fn manager(&self) -> &Arc<synvoid_geoip::GeoIpManager> {
        &self.manager
    }

    /// Whether a database is actually loaded.
    ///
    /// "A provider exists" and "a provider can answer" are different states;
    /// operators debugging a fail-closed geo rule need to tell them apart, and
    /// the capability's `None` only means "no answer for this address".
    pub fn database_loaded(&self) -> bool {
        self.manager.status().database_loaded
    }
}

impl CountryLookup for GeoIpCountryLookup {
    fn country_info(&self, ip: IpAddr) -> Option<CountryInfo> {
        self.manager.get_country_info(ip).map(|info| CountryInfo {
            code: info.code,
            name: info.name,
            subdivision: info.subdivision,
            city: info.city,
        })
    }

    fn asn(&self, ip: IpAddr) -> Option<u32> {
        self.manager.get_asn_info(ip).map(|asn| asn.asn)
    }
}

/// Wrap a provider handle for the DNS geo rules and mesh steering.
///
/// A `None` manager stays `None`: a geo rule fails closed when it cannot be
/// evaluated, so a disabled GeoIP section must not become a present-but-silent
/// provider that turns a fail-closed block into an allow.
pub fn as_country_lookup(
    manager: Option<Arc<synvoid_geoip::GeoIpManager>>,
) -> Option<Arc<dyn CountryLookup>> {
    manager.map(|manager| Arc::new(GeoIpCountryLookup::new(manager)) as Arc<dyn CountryLookup>)
}

/// Build the DNS country-lookup capability from persisted configuration.
///
/// Returns `None` when `[geoip]` is disabled. That is distinct from "enabled
/// but cannot answer", which is load-bearing for fail-closed geo rules.
///
/// It does not refuse startup when `[geoip]` is enabled but no database is
/// usable: `GeoIpManager::new` never reports a load failure, so composition
/// cannot tell "no path" from "typo" from "corrupt", and `DnsFirewallConfig`
/// currently has no declarable rules. `database_loaded()` lets an operator
/// tell the states apart.
pub fn country_lookup_from_config(
    config: &synvoid_config::geoip::GeoIpConfig,
    site_configs: &[synvoid_config::site::SiteGeoipConfig],
) -> Option<Arc<dyn CountryLookup>> {
    if !config.enabled {
        return None;
    }

    let manager = Arc::new(synvoid_geoip::GeoIpManager::new(
        config.clone(),
        site_configs,
        None,
    )?);

    // Built as the concrete adapter first, because `database_loaded` is an
    // inherent method: it is not part of the DNS-owned `CountryLookup`
    // capability, which must stay exactly two methods wide.
    let lookup = GeoIpCountryLookup::new(manager);
    if !lookup.database_loaded() {
        // Loud, but not fatal. See the doc comment: the provider cannot
        // distinguish the failure modes, and no DNS geo rule can be declared
        // today, so refusing to start would reject valid configurations.
        tracing::warn!(
            "geoip enabled but no database is loaded; DNS GeoLocation rules \
             cannot be evaluated and a restrictive rule will fail closed"
        );
    }

    Some(Arc::new(lookup) as Arc<dyn CountryLookup>)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use synvoid_config::geoip::GeoIpConfig;

    fn manager_without_database() -> Arc<synvoid_geoip::GeoIpManager> {
        let config = GeoIpConfig {
            enabled: true,
            database_path: None,
            update_enabled: false,
            edition_ids: Vec::new(),
            ..Default::default()
        };
        Arc::new(
            synvoid_geoip::GeoIpManager::new(config, &[], None).expect("enabled yields a manager"),
        )
    }

    fn ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))
    }

    /// A disabled GeoIP section must not produce a capability, because a
    /// fail-closed geo rule and a provider that answers "no" are opposite
    #[test]
    fn a_disabled_section_yields_no_capability() {
        let config = GeoIpConfig {
            enabled: false,
            ..Default::default()
        };
        assert!(synvoid_geoip::GeoIpManager::new(config, &[], None).is_none());
        assert!(as_country_lookup(None).is_none());
    }

    /// The wrapper must pass the provider's `None` through rather than
    #[test]
    fn a_provider_without_a_database_answers_none() {
        let lookup = as_country_lookup(Some(manager_without_database())).expect("wrapped");
        assert!(lookup.country_info(ip()).is_none());
        assert!(lookup.asn(ip()).is_none());
    }

    /// operator can distinguish "no provider" from "provider that cannot answer".
    #[test]
    fn the_adapter_reports_whether_a_database_is_loaded() {
        let manager = manager_without_database();
        let adapter = GeoIpCountryLookup::new(Arc::clone(&manager));
        assert!(!adapter.database_loaded());
        assert!(Arc::ptr_eq(adapter.manager(), &manager));
    }

    /// A disabled section must produce no capability: a disabled provider and
    /// would turn a fail-closed block into a silent allow.
    #[test]
    fn a_disabled_section_yields_no_capability_from_the_config_path() {
        let config = GeoIpConfig {
            enabled: false,
            database_path: Some("/nonexistent/GeoLite2-City.mmdb".to_string()),
            ..Default::default()
        };

        assert!(
            country_lookup_from_config(&config, &[]).is_none(),
            "a disabled section must not construct a provider even when a path is set"
        );
    }

    #[test]
    fn an_enabled_section_without_a_database_still_constructs_a_provider() {
        let config = GeoIpConfig {
            enabled: true,
            database_path: None,
            update_enabled: false,
            edition_ids: Vec::new(),
            ..Default::default()
        };

        let lookup =
            country_lookup_from_config(&config, &[]).expect("an enabled section constructs");

        assert!(
            lookup.country_info(ip()).is_none(),
            "a database-less provider must answer `None`, never a country"
        );
    }

    /// provider cannot make — it is the reason the phase warns instead of
    #[test]
    fn a_typo_in_the_database_path_is_indistinguishable_from_no_path() {
        let typo = GeoIpConfig {
            enabled: true,
            database_path: Some("/var/lib/synvoid/geoip/GeoLite2-City.mmdb".to_string()),
            update_enabled: false,
            edition_ids: Vec::new(),
            ..Default::default()
        };
        let absent = GeoIpConfig {
            database_path: None,
            ..typo.clone()
        };

        let from_typo = country_lookup_from_config(&typo, &[]).expect("constructs");
        let from_absent = country_lookup_from_config(&absent, &[]).expect("constructs");

        assert!(from_typo.country_info(ip()).is_none());
        assert!(from_absent.country_info(ip()).is_none());
        // Both are "present but cannot answer". A future fix that separates these
    }
}
