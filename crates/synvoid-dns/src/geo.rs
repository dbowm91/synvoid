//! DNS-owned country and ASN lookup capabilities for the firewall and mesh steering.
//!
//! Composition implements these traits and owns the database; DNS-owned result types keep
//! provider types out of the request path.

use std::net::IpAddr;

/// Country and ASN lookup capability used by DNS policy.
///
/// `None` means the provider cannot answer. Implementations must not log queried addresses;
/// an absent provider is represented by `Option<Arc<dyn CountryLookup>>` at the call site.
pub trait CountryLookup: Send + Sync {
    /// Country, name, and optional region/city for an address.
    fn country_info(&self, ip: IpAddr) -> Option<CountryInfo>;

    /// Autonomous system number for an address.
    fn asn(&self, ip: IpAddr) -> Option<u32>;
}

/// A DNS-owned country result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryInfo {
    /// ISO 3166-1 alpha-2 country code, as the provider reports it.
    pub code: String,
    /// Human-readable country name.
    pub name: String,
    /// First-level subdivision, when the database carries one.
    pub subdivision: Option<String>,
    /// City, when the database carries one.
    pub city: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    struct Always {
        country: &'static str,
        answer: bool,
    }

    impl CountryLookup for Always {
        fn country_info(&self, _ip: IpAddr) -> Option<CountryInfo> {
            self.answer.then(|| CountryInfo {
                code: self.country.to_string(),
                name: "Testland".to_string(),
                subdivision: None,
                city: None,
            })
        }

        fn asn(&self, _ip: IpAddr) -> Option<u32> {
            self.answer.then_some(64500)
        }
    }

    fn ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))
    }

    /// The trait must be usable as `Arc<dyn CountryLookup>`, which is the shape
    /// every DNS call site uses. If it stopped being dyn compatible this fails
    /// here rather than at each field.
    #[test]
    fn the_capability_is_usable_as_a_trait_object() {
        let lookup: Arc<dyn CountryLookup> = Arc::new(Always {
            country: "RU",
            answer: true,
        });
        assert_eq!(
            lookup.country_info(ip()).map(|c| c.code),
            Some("RU".to_string())
        );
        assert_eq!(lookup.asn(ip()), Some(64500));
    }

    /// A provider without a loaded database returns `None` for both methods.
    #[test]
    fn a_provider_that_cannot_answer_returns_none() {
        let lookup: Arc<dyn CountryLookup> = Arc::new(Always {
            country: "RU",
            answer: false,
        });
        assert!(lookup.country_info(ip()).is_none());
        assert!(lookup.asn(ip()).is_none());
    }
}
