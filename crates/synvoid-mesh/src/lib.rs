//! Mesh networking subsystem for SynVoid.
//!
//! Provides peer-to-peer connectivity, DHT-based service discovery,
//! encrypted transport (QUIC), multi-tenant organization
//! management, and distributed DNS with DNSSEC support.

pub mod mesh;
pub mod stubs;

#[cfg(feature = "test-utils")]
pub mod test_support;

pub use mesh::*;
