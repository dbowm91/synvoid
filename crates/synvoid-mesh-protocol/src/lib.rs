//! Low-capability mesh wire, identity, and signature vocabulary. This crate
//! owns stable wire types and deterministic verification primitives, not
//! runtime services.
//!
//! Replay protection is process-local and bounded; callers must constrain
//! untrusted nonce strings. It is not durable across restarts.
//!
//! Wire enums, field order, framing, and version constants are protocol
//! surface. Representation changes require compatibility review and golden
//! vectors; a crate version change alone does not authorize wire changes.

pub mod constants;
pub mod framing;
pub mod hybrid;
pub mod replay;
pub mod signer;
pub mod threat;
pub mod time;
pub mod wire;

pub use constants::{
    is_compatible_message_version, COMPRESSION_THRESHOLD, MAX_REPLAY_CACHE_SIZE,
    MAX_WIRE_MESSAGE_SIZE, MESH_MESSAGE_VERSION, NONCE_SIZE, PRIORITY_TIER_ENTERPRISE,
    PRIORITY_TIER_FREE, PRIORITY_TIER_PAID, PRIORITY_TIER_PREMIUM, REPLAY_WINDOW_SECS,
};
pub use framing::{decode_with_length_prefix, encode_with_length_prefix, FrameError};
pub use hybrid::{
    HybridSignature, HybridSignatureError, ED25519_SIGNATURE_SIZE, ML_DSA_SIGNATURE_SIZE,
};
pub use replay::{ReplayProtection, ReplayResult};
pub use signer::{ProtocolSigner, SignatureError};
pub use threat::ThreatIndicator;
pub use wire::{
    AckStatus, AnnounceAction, GlobalNodeAction, HealthStatus, LookupType, MessageCategory,
    ProtocolError, ThreatSeverity, ThreatType, WasmModuleType,
};
