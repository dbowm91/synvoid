//! TLS certificate management, ACME protocol, and SNI handling.

/// Hybrid post-quantum TLS key exchange is unconditional in this crate: `Cargo.toml`
/// always enables rustls `prefer-post-quantum`. Operator surfaces use this for
/// reporting; it is not tied to the root `post-quantum` marker feature.
pub const HYBRID_PQ_KEY_EXCHANGE_COMPILED_IN: bool = true;

pub mod acme;
#[cfg(feature = "dns")]
pub mod acme_dns;
pub mod cert_resolver;
pub mod config;
pub mod sni_peek;
pub mod tenant;

pub use acme::{AcmeError, AcmeManager};
#[cfg(feature = "dns")]
pub use acme_dns::AcmeDnsChallenge;
pub use cert_resolver::{load_cert_from_pem, watch_for_cert_changes, CertResolver};
pub use config::{
    InternalAcmeChallengeType, InternalAcmeConfig, InternalClientAuthConfig, InternalTlsConfig,
};
pub use sni_peek::{compute_ja4, extract_sni, ClientHelloInfo, SniError, SniPeekResult};
pub use tenant::{
    ClientAuthPolicy, HandshakePolicy, TenantConfigPlan, TenantServerConfigs, TlsFloor,
};
