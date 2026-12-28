//! Root composition for the DNS country-lookup capability.
//!
//! `synvoid-geoip` is a provider crate, not a DNS concern. The DNS crate asks
//! the DNS-owned `CountryLookup` capability what country and ASN an address
//! has, and this module adapts the concrete provider to it.
//!
//! GeoIP status reporting, database management, and country block/allow sets
//! stay on the concrete `GeoIpManager` in `src/server/` and `src/admin/`; only
//! the DNS seam is inverted.

#[cfg(feature = "dns")]
pub mod dns_provider;

#[cfg(feature = "dns")]
pub use dns_provider::{as_country_lookup, country_lookup_from_config, GeoIpCountryLookup};
