//! DNSSEC key-management re-exports. Key handles never expose private bytes; signing stays within the keystore API.

pub use synvoid_dnssec_keystore::{
    DnsSecKeyManager, DnsSecKeyStatus, DnssecKeystore, KeyInfo, KeyMetadata, KeyRotationConfig,
    KeyRotationResult, RolloverState, SealedSigningKey, ZoneSigningKey,
};
