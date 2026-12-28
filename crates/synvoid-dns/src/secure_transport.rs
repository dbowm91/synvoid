//! DNS-owned capabilities for encrypted listeners and ACME DNS-01 challenges.
//!
//! Composition implements these traits over concrete providers, keeping provider
//! types and private certificate material outside the DNS crate. The transport
//! error remains an operator-readable `String`, matching listener startup errors.

use std::sync::Arc;

/// Supplies rustls configuration whose shared certificate state reflects reloads
/// without rebuilding an already-created DoT, DoH, or DoQ listener.
///
/// Implementations retain private-key custody; key material never enters DNS.
pub trait SecureTransportConfig: Send + Sync {
    /// Build a server configuration, or fail with an operator-readable message.
    fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, String>;
}

/// Reads a pending ACME DNS-01 challenge value (RFC 8555 §8.4).
///
/// `None` means "no challenge is pending for this domain", which is the normal
/// answer for the overwhelming majority of queries. Callers must not treat it
/// as an error.
pub trait AcmeTxtChallenges: Send + Sync {
    /// The TXT value to serve for `_acme-challenge.{domain}`, if one is pending.
    fn txt_value(&self, domain: &str) -> Option<String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both traits are object safe and usable as `Arc<dyn Trait>`, which is the
    /// shape every call site uses. If either stopped being dyn compatible this
    /// would fail to compile here rather than at every field.
    #[test]
    fn both_capabilities_are_usable_as_trait_objects() {
        let transport: Arc<dyn SecureTransportConfig> = Arc::new(Unbuildable);
        let acme: Arc<dyn AcmeTxtChallenges> = Arc::new(Empty);

        assert!(transport.server_config().is_err());
        assert_eq!(acme.txt_value("example.com"), None);
    }

    struct Unbuildable;

    impl SecureTransportConfig for Unbuildable {
        fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, String> {
            Err("no certificates configured".to_string())
        }
    }

    struct Empty;

    impl AcmeTxtChallenges for Empty {
        fn txt_value(&self, _domain: &str) -> Option<String> {
            None
        }
    }
}
