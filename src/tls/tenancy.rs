//! Composition: the site table becomes a per-tenant handshake plan.
//!
//! Audit finding M3, designs B and C. synvoid-tls already knows how to turn a
//! TenantConfigPlan into one deduplicated ServerConfig per distinct policy;
//! this module is the only place that reads a site's [tls] table and decides
//! its HandshakePolicy. Keeping the translation here (rather than in the TLS
//! crate) leaves synvoid-tls free of synvoid-config types.
//!
//! A site that declares nothing is *absent* from the plan, so the handshake
//! path keeps the process-wide ServerConfig pointer and an existing deployment
//! allocates nothing new.

use std::collections::HashMap;

use synvoid_tls::ClientAuthPolicy;
use synvoid_tls::HandshakePolicy;
use synvoid_tls::InternalTlsConfig;
use synvoid_tls::TenantConfigPlan;
use synvoid_tls::TlsFloor;

use crate::config::site::SiteConfig;

/// Translate the site table into the policies a TLS listener must materialize.
///
/// - a site whose [tls] table is inherited (no client auth, no min_version) is
///   skipped, which is how "allocate nothing new" is expressed;
/// - the SNI names are the canonical vhost keys, so the apex and www spelling
///   of one site share one policy instead of the last one winning;
/// - min_version maps to a protocol floor only when the site declares one;
///   otherwise the global tls_1_3_only / enable_tls_12_fallback range stands.
///
/// A site with client auth enabled and no readable CA is not detected here:
/// TenantServerConfigs::build owns that check so it can fail startup naming the
/// site and the path.
pub fn tenant_config_plan(
    global: &InternalTlsConfig,
    sites: &HashMap<String, SiteConfig>,
) -> TenantConfigPlan {
    let mut plan = TenantConfigPlan {
        global: HandshakePolicy::from_global_config(global),
        // Corrective phase 02 (audit finding C3): the listener tier is
        // deliberately empty and stays that way. `[[http.listeners]] tls` is a
        // bool, not a table, so a listener-level client-auth policy is not
        // expressible; the only tiers that exist are the global default and
        // the per-site override keyed by SNI. `docs/CONFIGURATION.md` now says
        // so instead of showing an example that cannot parse. Adding the tier
        // is a public schema change and out of scope for this phase.
        listeners: Vec::new(),
        sites: Vec::new(),
    };

    // Deterministic order: HashMap iteration is not stable, and an unreadable
    // CA names the first offending site. Sorted ids make that reproducible.
    let mut site_ids: Vec<&String> = sites.keys().collect();
    site_ids.sort();

    for site_id in site_ids {
        let site = &sites[site_id];
        if site.tls.is_inherited() {
            continue;
        }
        let policy = HandshakePolicy {
            client_auth: ClientAuthPolicy {
                enabled: site.tls.client_auth.enabled,
                ca_cert_path: site
                    .tls
                    .client_auth
                    .ca_cert_path
                    .as_deref()
                    .map(std::path::PathBuf::from),
                require: site.tls.client_auth.require,
            },
            floor: site
                .tls
                .resolved_min_version()
                .map(|version| match version {
                    crate::config::tls::TlsMinVersion::Tls12 => TlsFloor::Tls12,
                    crate::config::tls::TlsMinVersion::Tls13 => TlsFloor::Tls13,
                }),
        };
        let names = synvoid_config::listener::canonical_domain_keys(&site.site.domains).exact;
        plan.sites.push((site_id.clone(), names, policy));
    }

    plan
}

#[cfg(test)]
mod tenancy_plan_tests {
    use super::*;
    use crate::config::site::{SiteConfig, SiteInfo};
    use synvoid_tls::ClientAuthPolicy;

    fn site(domains: &[&str]) -> SiteConfig {
        SiteConfig {
            site: SiteInfo {
                domains: domains.iter().map(|name| (*name).to_string()).collect(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn sites(entries: &[(&str, SiteConfig)]) -> HashMap<String, SiteConfig> {
        entries
            .iter()
            .map(|(id, site)| ((*id).to_string(), site.clone()))
            .collect()
    }

    /// A site that declares nothing keeps the global pointer: it must not
    /// appear in the plan at all.
    #[test]
    fn inherited_sites_are_skipped() {
        let global = InternalTlsConfig::default();
        let plan = tenant_config_plan(
            &global,
            &sites(&[("blog", site(&["blog.example.com"])), ("shop", site(&[]))]),
        );
        assert!(plan.sites.is_empty(), "{:?}", plan.sites);
        assert!(plan.global.is_inherited());
        assert_eq!(plan.global, HandshakePolicy::from_global_config(&global));
    }

    /// Apex and www are one policy, keyed by the canonical vhost keys, and the
    /// floor is copied from min_version only when declared.
    #[test]
    fn apex_and_www_share_one_policy() {
        let mut blog = site(&["example.com"]);
        blog.tls.min_version = Some("tls12".to_string());

        let mut shop = site(&["shop.example.com"]);
        shop.tls.client_auth.enabled = true;
        shop.tls.client_auth.ca_cert_path = Some("/etc/synvoid/tenant-ca.pem".to_string());

        let plan = tenant_config_plan(
            &InternalTlsConfig::default(),
            &sites(&[("blog", blog), ("shop", shop)]),
        );

        let (site_id, names, policy) = &plan.sites[0];
        assert_eq!(site_id, "blog");
        assert_eq!(
            names,
            &vec!["example.com".to_string(), "www.example.com".to_string()]
        );
        assert_eq!(policy.floor, Some(TlsFloor::Tls12));
        assert_eq!(policy.client_auth, ClientAuthPolicy::disabled());

        let (site_id, names, policy) = &plan.sites[1];
        assert_eq!(site_id, "shop");
        assert_eq!(
            names,
            &vec![
                "shop.example.com".to_string(),
                "www.shop.example.com".to_string(),
            ]
        );
        assert_eq!(
            policy.floor, None,
            "no floor declaration inherits the global range"
        );
        assert_eq!(
            policy.client_auth,
            ClientAuthPolicy {
                enabled: true,
                ca_cert_path: Some(std::path::PathBuf::from("/etc/synvoid/tenant-ca.pem")),
                require: true,
            }
        );
    }

    /// A site that only sets min_version is an override, not an inherited site,
    /// and a tls13 floor maps to the TLS 1.3 floor.
    #[test]
    fn floor_only_site_is_a_policy_of_its_own() {
        let mut blog = site(&["example.com"]);
        blog.tls.min_version = Some("tls13".to_string());
        let plan = tenant_config_plan(&InternalTlsConfig::default(), &sites(&[("blog", blog)]));
        assert_eq!(plan.sites.len(), 1);
        assert_eq!(plan.sites[0].2.floor, Some(TlsFloor::Tls13));
        assert!(!plan.sites[0].2.is_inherited());
    }
}
