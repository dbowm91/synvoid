//! Authoritative and recursive DNS server with DNSSEC, encrypted transports, and RFC 2136 updates.

#[path = "mod.rs"]
mod dns;

pub use dns::*;

/// DNS-owned restricted-IP policy. This is a security boundary; see the module docs before changing ranges.
pub mod net_policy;

/// DNS-owned Unix time helpers.
pub mod time;

/// DNS-owned connection lifecycle state.
pub mod lifecycle;

pub mod health;

#[cfg(feature = "mesh")]
pub mod anycast_sync;
#[cfg(feature = "mesh")]
pub mod mesh_dnssec;
#[cfg(feature = "mesh")]
pub mod mesh_sync;
