//! # SynVoid — Multi-Process Web Application Firewall
//!
//! SynVoid is a high-performance WAF with a multi-process architecture:
//! a Supervisor control plane and a Worker handling HTTP requests over Unix
//! domain sockets.
//!
//! Key modules: [`waf`], [`proxy`], [`config`], [`supervisor`], [`mesh`],
//! [`tls`], and feature-gated [`dns`]. Feature flags: `dns`, `mesh`,
//! `socket-handoff`, `post-quantum`, and `wireguard`.

#![allow(
    elided_lifetimes_in_paths,
    mismatched_lifetime_syntaxes,
    clippy::too_many_arguments,
    clippy::field_reassign_with_default,
    clippy::unwrap_or_default,
    clippy::collapsible_if,
    clippy::unnecessary_map_or,
    clippy::redundant_locals,
    clippy::never_loop,
    clippy::question_mark,
    clippy::missing_safety_doc,
    clippy::unnecessary_cast
)]

// Root-owned application/runtime composition modules. See
// architecture/root_module_ledger.md and
// architecture/facade_disposition_matrix.md.
pub mod admin;
pub mod commands;
pub mod common;
pub mod drain;
// Composition for the DNS country-lookup capability: adapts `synvoid-geoip`
// to the DNS-owned `CountryLookup`; DNS depends only on the capability.
pub mod geo;
pub mod http;
pub mod log_controller;
pub mod platform;
pub mod plugin;
pub mod sandbox;
pub mod server;
pub mod startup;
pub mod supervisor;
pub mod tarpit;
pub mod tcp;
pub mod tls;
pub mod udp;
pub mod utils;
pub mod waf;
pub mod worker;

// Compatibility facades over dedicated crates. New domain code imports the
// dedicated crate directly (see architecture/facade_disposition_matrix.md);
// root paths remain intentional aliases for composition, bins, and tests.
// Documented adapters stay here: `config` compat submodules,
// `proxy::ProxyServer`, and `http_client::quic_tunnel_dispatch`.
pub mod app_server;
pub mod block_store;
pub mod buffer {
    pub use synvoid_utils::buffer::pool;
    pub use synvoid_utils::buffer::pool::{BufferPool, PooledBuf};
}
pub mod config;
pub mod fastcgi;
pub use synvoid_geoip as geoip;
pub mod honeypot_port;
pub mod http3;
pub mod http_client;
pub mod listener;
pub mod location_matcher;
#[cfg(feature = "mesh")]
pub mod mesh;
pub mod metrics;
pub mod mime;
pub mod process;
pub mod protocol;
pub mod proxy;
pub mod router;
pub mod router_adapter;
pub use synvoid_utils::serialization;
pub mod serverless;
pub mod spin;
pub mod static_files;
pub mod streaming;
pub mod theme;
pub mod tunnel;
pub use synvoid_upstream as upstream;
pub mod vpn_client;

#[cfg(feature = "icmp-filter")]
pub mod icmp_filter;

#[cfg(feature = "dns")]
pub mod dns;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

pub use config::ConfigManager;
pub use utils::{errors, urlencoding_decode, DrainFlag, OptionExt, ResultExt, RunningFlag};
pub use waf::{WafCore, WafCoreConfig};
