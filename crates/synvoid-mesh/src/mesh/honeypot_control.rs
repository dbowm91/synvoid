//! Residual Phase 02: signed peer control of a worker's port honeypot.
//!
//! A `HoneypotControl` datagram is accepted only from an authenticated,
//! **registered** peer whose handshake role contains
//! [`MeshNodeRole::GLOBAL`]. The message is signed over a domain-separated,
//! length-prefixed payload and replay-checked; the receiver applies it through
//! a late-bound [`HoneypotControlSink`] so `synvoid-mesh` never depends on
//! `synvoid-honeypot`.
//!
//! `source_role` and `signer_public_key` are attacker-controlled wire metadata.
//! Authorization and verification resolve the identity from
//! [`MeshTransport`]'s authenticated peer registry; the claimed fields are
//! only used for audit and a mismatch log.
//!
//! Worker-local semantics: the command applies in the worker that handled the
//! datagram, through that worker's controller and `PortManager`. There is no
//! IPC fan-out; a node with several workers applies the (idempotent) command
//! once per worker that has a mesh transport.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};

use crate::config::MeshNodeRole;
use crate::protocol::{MeshMessageSigner, REPLAY_WINDOW_SECS};
use crate::transport::MeshTransport;

/// Domain separator for the signed payload. Changing it invalidates every
/// previously issued command and is a wire break.
pub const HONEYPOT_CONTROL_DOMAIN: &str = "honeypot-control-v1";

/// Maximum accepted length of a pause reason.
pub const MAX_HONEYPOT_CONTROL_REASON_BYTES: usize = 256;

/// Maximum accepted pause duration (24 hours), mirroring the admin control
/// surface's bound.
pub const MAX_HONEYPOT_CONTROL_PAUSE_SECS: u32 = 86_400;

/// How many accepted/rejected commands are retained for audit inspection.
pub const HONEYPOT_CONTROL_AUDIT_CAPACITY: usize = 64;

/// Capacity of the per-receiver request-id dedupe cache.
pub const HONEYPOT_CONTROL_REPLAY_CAPACITY: usize = 4096;

/// Retention of a deduped request id. Longer than the replay window so a
/// signed command cannot be applied twice by waiting for cache expiry first.
pub const HONEYPOT_CONTROL_REPLAY_TTL: Duration = Duration::from_secs(600);

/// Command carried by [`super::MeshMessage::HoneypotControl`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u32)]
pub enum HoneypotControlCommand {
    Enable = 0,
    Disable = 1,
    Pause = 2,
    Resume = 3,
}

impl HoneypotControlCommand {
    /// Decode the wire value. Unknown values are a protocol error, never a
    /// silent default: a command that cannot be understood must not be
    /// applied.
    pub fn from_wire(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Enable),
            1 => Some(Self::Disable),
            2 => Some(Self::Pause),
            3 => Some(Self::Resume),
            _ => None,
        }
    }

    pub fn as_wire(self) -> u32 {
        self as u32
    }

    /// Stable label used by audit records and controller status.
    pub fn label(self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Pause => "pause",
            Self::Resume => "resume",
        }
    }
}

/// Application-facing command handed to a [`HoneypotControlSink`].
///
/// Every field has already been authenticated: `source_node_id` is the
/// authenticated peer, not the message's claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneypotControlCommandWire {
    pub request_id: String,
    pub command: HoneypotControlCommand,
    pub reason: Option<String>,
    pub duration_secs: Option<u32>,
    pub source_node_id: String,
    pub timestamp: u64,
}

/// Application seam for honeypot control.
///
/// Implemented by the composition root, which owns the honeypot controller and
/// its `PortManager`. The mesh crate deliberately does not know what a
/// honeypot is beyond this trait.
#[async_trait::async_trait]
pub trait HoneypotControlSink: Send + Sync {
    async fn apply(
        &self,
        command: HoneypotControlCommandWire,
    ) -> Result<(), HoneypotControlSinkError>;
}

/// Typed failure returned by a sink.
///
/// `Unavailable` is distinct from a rejected command: there is no honeypot
/// runtime to act on, so the receiver must not report a false success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoneypotControlSinkError {
    /// No honeypot runtime is bound (disabled or failed initialization).
    Unavailable,
    /// The receiver did not opt in via `[honeypot_port].mesh_control_enabled`.
    Disabled,
    /// The command itself is invalid for the current request.
    Rejected(String),
    /// The controller reported a failure while applying the command.
    Failed(String),
}

impl HoneypotControlSinkError {
    /// Map a sink failure onto the receiver's audit vocabulary.
    pub fn to_reject(&self) -> HoneypotControlReject {
        match self {
            Self::Unavailable => HoneypotControlReject::Unavailable,
            Self::Disabled => HoneypotControlReject::Disabled,
            Self::Rejected(detail) => HoneypotControlReject::InvalidCommand(detail.clone()),
            Self::Failed(detail) => HoneypotControlReject::ApplyFailed(detail.clone()),
        }
    }
}

/// Why a control datagram was not applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoneypotControlReject {
    /// The receiver's config gate is off.
    Disabled,
    /// No authenticated session is registered for the sending peer.
    UnknownPeer,
    /// The registered peer's role does not contain `GLOBAL`.
    UnauthorizedRole,
    /// The message claims a source node other than the authenticated peer.
    SourceMismatch,
    /// The signature field is empty.
    Unsigned,
    /// The signature does not verify against the peer's registered key.
    InvalidSignature,
    /// The timestamp is outside [`REPLAY_WINDOW_SECS`].
    TimestampOutOfWindow,
    /// The `(peer, request_id)` pair was already seen.
    DuplicateRequestId,
    /// The command or its bounds are invalid.
    InvalidCommand(String),
    /// No sink is bound, or the honeypot is disabled/failed.
    Unavailable,
    /// The sink reported a failure while applying.
    ApplyFailed(String),
}

impl HoneypotControlReject {
    /// Stable, distinct reason string for audit records and tests.
    pub fn reason(&self) -> String {
        match self {
            Self::Disabled => "mesh_control_disabled".to_string(),
            Self::UnknownPeer => "unknown_peer".to_string(),
            Self::UnauthorizedRole => "unauthorized_role".to_string(),
            Self::SourceMismatch => "source_mismatch".to_string(),
            Self::Unsigned => "unsigned".to_string(),
            Self::InvalidSignature => "invalid_signature".to_string(),
            Self::TimestampOutOfWindow => "timestamp_out_of_window".to_string(),
            Self::DuplicateRequestId => "duplicate_request_id".to_string(),
            Self::InvalidCommand(detail) => format!("invalid_command:{detail}"),
            Self::Unavailable => "unavailable".to_string(),
            Self::ApplyFailed(detail) => format!("apply_failed:{detail}"),
        }
    }
}

/// Result of handling one control message.
///
/// The stream path turns this into a [`crate::protocol::AckStatus`]; the
/// datagram path only uses it for logging. The audit log carries the exact
/// reason either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HoneypotControlOutcome {
    Applied,
    Rejected(HoneypotControlReject),
}

impl HoneypotControlOutcome {
    pub(crate) fn ack_status(&self) -> crate::protocol::AckStatus {
        use crate::protocol::AckStatus;
        match self {
            Self::Applied => AckStatus::Success,
            Self::Rejected(
                HoneypotControlReject::UnknownPeer
                | HoneypotControlReject::UnauthorizedRole
                | HoneypotControlReject::SourceMismatch
                | HoneypotControlReject::Unsigned
                | HoneypotControlReject::InvalidSignature,
            ) => AckStatus::Unauthorized,
            Self::Rejected(
                HoneypotControlReject::TimestampOutOfWindow
                | HoneypotControlReject::DuplicateRequestId
                | HoneypotControlReject::InvalidCommand(_),
            ) => AckStatus::InvalidMessage,
            Self::Rejected(
                HoneypotControlReject::Disabled
                | HoneypotControlReject::Unavailable
                | HoneypotControlReject::ApplyFailed(_),
            ) => AckStatus::InternalError,
        }
    }
}

/// One auditable control decision.
///
/// Both `peer_node_id` (authenticated) and `claimed_source_node_id` (wire) are
/// retained so a spoofed claim is visible after the fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneypotControlAuditRecord {
    pub request_id: String,
    pub peer_node_id: String,
    pub claimed_source_node_id: String,
    pub command: Option<HoneypotControlCommand>,
    pub accepted: bool,
    pub reason: String,
    pub timestamp: u64,
}

/// Canonical bytes covered by a `HoneypotControl` signature.
///
/// Layout (all integers big-endian, every variable-length field prefixed with
/// a `u32` byte length so `"a:b"` cannot be reinterpreted):
///
/// ```text
/// len("honeypot-control-v1") | "honeypot-control-v1"
/// len(request_id)            | request_id
/// command (u32)
/// reason_present (u8 0|1)    | [len(reason) | reason]
/// duration_present (u8 0|1)  | [duration_secs (u32)]
/// timestamp (u64)
/// len(source_node_id)        | source_node_id
/// ```
pub fn signing_payload(
    request_id: &str,
    command: HoneypotControlCommand,
    reason: Option<&str>,
    duration_secs: Option<u32>,
    timestamp: u64,
    source_node_id: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        HONEYPOT_CONTROL_DOMAIN.len()
            + request_id.len()
            + source_node_id.len()
            + reason.map(|r| r.len()).unwrap_or(0)
            + 48,
    );
    push_len_prefixed(&mut out, HONEYPOT_CONTROL_DOMAIN.as_bytes());
    push_len_prefixed(&mut out, request_id.as_bytes());
    out.extend_from_slice(&command.as_wire().to_be_bytes());
    match reason {
        Some(reason) => {
            out.push(1);
            push_len_prefixed(&mut out, reason.as_bytes());
        }
        None => out.push(0),
    }
    match duration_secs {
        Some(duration) => {
            out.push(1);
            out.extend_from_slice(&duration.to_be_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&timestamp.to_be_bytes());
    push_len_prefixed(&mut out, source_node_id.as_bytes());
    out
}

fn push_len_prefixed(out: &mut Vec<u8>, field: &[u8]) {
    // A mesh datagram is bounded by `MAX_WIRE_MESSAGE_SIZE`, so a field never
    // approaches the u32 prefix limit; fail closed rather than truncate if a
    // caller ever builds the payload from unframed input.
    let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

/// Reject a command whose fields are malformed or out of bounds, before any
/// state changes. `Enable`/`Disable`/`Resume` carry no parameters.
pub fn validate_command(
    command: HoneypotControlCommand,
    reason: Option<&str>,
    duration_secs: Option<u32>,
) -> Result<(), String> {
    match command {
        HoneypotControlCommand::Pause => {
            if let Some(reason) = reason {
                if reason.trim().is_empty() {
                    return Err("reason must not be empty".to_string());
                }
                if reason.len() > MAX_HONEYPOT_CONTROL_REASON_BYTES {
                    return Err(format!(
                        "reason is {} bytes; the maximum is {}",
                        reason.len(),
                        MAX_HONEYPOT_CONTROL_REASON_BYTES
                    ));
                }
            }
            if let Some(duration) = duration_secs {
                if !(1..=MAX_HONEYPOT_CONTROL_PAUSE_SECS).contains(&duration) {
                    return Err(format!(
                        "duration_secs must be between 1 and {}",
                        MAX_HONEYPOT_CONTROL_PAUSE_SECS
                    ));
                }
            }
            Ok(())
        }
        HoneypotControlCommand::Enable
        | HoneypotControlCommand::Disable
        | HoneypotControlCommand::Resume => {
            if reason.is_some() {
                return Err("reason is only valid for pause".to_string());
            }
            if duration_secs.is_some() {
                return Err("duration_secs is only valid for pause".to_string());
            }
            Ok(())
        }
    }
}

/// Decide whether a control message may be applied.
///
/// The role and key come from the authenticated peer registry; nothing in the
/// message is trusted. Kept free of transport state so every rejection path is
/// unit-testable without a live session.
pub(crate) fn authorize_honeypot_control(
    peer_id: &str,
    registered: Option<(MeshNodeRole, &[u8])>,
    claimed_source_node_id: &str,
    signature: &[u8],
    payload: &[u8],
    timestamp: u64,
    now: u64,
) -> Result<(), HoneypotControlReject> {
    let Some((role, public_key)) = registered else {
        return Err(HoneypotControlReject::UnknownPeer);
    };
    if !role.contains(MeshNodeRole::GLOBAL) {
        return Err(HoneypotControlReject::UnauthorizedRole);
    }
    if claimed_source_node_id != peer_id {
        return Err(HoneypotControlReject::SourceMismatch);
    }
    if signature.is_empty() {
        return Err(HoneypotControlReject::Unsigned);
    }
    if public_key.is_empty()
        || !MeshMessageSigner::verify_with_public_key(payload, signature, public_key)
    {
        return Err(HoneypotControlReject::InvalidSignature);
    }
    if timestamp.saturating_sub(now) > REPLAY_WINDOW_SECS
        || now.saturating_sub(timestamp) > REPLAY_WINDOW_SECS
    {
        return Err(HoneypotControlReject::TimestampOutOfWindow);
    }
    Ok(())
}

impl MeshTransport {
    /// Install (or clear) the late-bound honeypot control sink.
    ///
    /// The composition root builds the honeypot runtime after the transport,
    /// so the sink is a slot rather than a constructor argument. A `None` sink
    /// is a truthful `Unavailable`: it never panics and never applies a
    /// command to a disabled or failed honeypot.
    pub fn set_honeypot_control_sink(&self, sink: Option<Arc<dyn HoneypotControlSink>>) {
        *self.application.honeypot_control.write() = sink;
    }

    /// Whether a sink is currently bound (observability/tests).
    pub fn has_honeypot_control_sink(&self) -> bool {
        self.application.honeypot_control.read().is_some()
    }

    /// Snapshot of the bounded control audit log, oldest first.
    pub fn honeypot_control_audit(&self) -> Vec<HoneypotControlAuditRecord> {
        self.honeypot_control_audit.lock().iter().cloned().collect()
    }

    /// Drop retained audit records (tests use this between assertions).
    pub fn clear_honeypot_control_audit(&self) {
        self.honeypot_control_audit.lock().clear();
    }

    fn record_honeypot_control_audit(&self, record: HoneypotControlAuditRecord) {
        if record.accepted {
            tracing::info!(
                peer = %record.peer_node_id,
                request_id = %record.request_id,
                command = ?record.command,
                "Applied mesh honeypot control"
            );
        } else {
            tracing::warn!(
                peer = %record.peer_node_id,
                claimed_source = %record.claimed_source_node_id,
                request_id = %record.request_id,
                command = ?record.command,
                reason = %record.reason,
                "Rejected mesh honeypot control"
            );
        }

        let mut audit = self.honeypot_control_audit.lock();
        if audit.len() >= HONEYPOT_CONTROL_AUDIT_CAPACITY {
            audit.pop_front();
        }
        audit.push_back(record);
    }

    fn is_honeypot_control_duplicate(&self, peer_id: &str, request_id: &str) -> bool {
        self.honeypot_control_seen
            .lock()
            .contains_key(&honeypot_control_replay_key(peer_id, request_id))
    }

    fn mark_honeypot_control_seen(&self, peer_id: &str, request_id: &str) {
        self.honeypot_control_seen.lock().insert(
            honeypot_control_replay_key(peer_id, request_id),
            Instant::now(),
        );
    }

    /// Handle one authenticated `HoneypotControl` message.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_honeypot_control(
        &self,
        peer_id: &str,
        request_id: crate::protocol::ArcStr,
        command: HoneypotControlCommand,
        reason: Option<crate::protocol::ArcStr>,
        duration_secs: Option<u32>,
        timestamp: u64,
        source_node_id: crate::protocol::ArcStr,
        source_role: MeshNodeRole,
        signature: Vec<u8>,
        signer_public_key: Option<crate::protocol::ArcStr>,
    ) -> HoneypotControlOutcome {
        let now = synvoid_utils::safe_unix_timestamp();
        let reason_ref = reason.as_deref();
        let payload = signing_payload(
            &request_id,
            command,
            reason_ref,
            duration_secs,
            timestamp,
            &source_node_id,
        );

        // Resolve identity from the authenticated registry. The message's
        // `source_role` and `signer_public_key` are never inputs here.
        let registered = self
            .peers
            .get(peer_id)
            .map(|peer| (peer.role, peer.public_key.clone()));
        if let Some((role, _)) = registered.as_ref() {
            if *role != source_role || signer_public_key.as_deref().is_some() {
                tracing::trace!(
                    peer = %peer_id,
                    claimed_role = ?source_role,
                    registered_role = ?role,
                    "Ignoring advisory honeypot-control identity fields"
                );
            }
        }
        let registered_view = registered
            .as_ref()
            .map(|(role, key)| (*role, key.as_slice()));

        if let Err(reject) = authorize_honeypot_control(
            peer_id,
            registered_view,
            &source_node_id,
            &signature,
            &payload,
            timestamp,
            now,
        ) {
            self.record_honeypot_control_audit(HoneypotControlAuditRecord {
                request_id: request_id.to_string(),
                peer_node_id: peer_id.to_string(),
                claimed_source_node_id: source_node_id.to_string(),
                command: Some(command),
                accepted: false,
                reason: reject.reason(),
                timestamp,
            });
            return HoneypotControlOutcome::Rejected(reject);
        }

        if let Err(detail) = validate_command(command, reason_ref, duration_secs) {
            let reject = HoneypotControlReject::InvalidCommand(detail);
            self.record_honeypot_control_audit(HoneypotControlAuditRecord {
                request_id: request_id.to_string(),
                peer_node_id: peer_id.to_string(),
                claimed_source_node_id: source_node_id.to_string(),
                command: Some(command),
                accepted: false,
                reason: reject.reason(),
                timestamp,
            });
            return HoneypotControlOutcome::Rejected(reject);
        }

        // At-most-once: a request id is consumed before the sink is awaited,
        // so two concurrent copies of one signed command cannot both apply.
        if self.is_honeypot_control_duplicate(peer_id, &request_id) {
            let reject = HoneypotControlReject::DuplicateRequestId;
            self.record_honeypot_control_audit(HoneypotControlAuditRecord {
                request_id: request_id.to_string(),
                peer_node_id: peer_id.to_string(),
                claimed_source_node_id: source_node_id.to_string(),
                command: Some(command),
                accepted: false,
                reason: reject.reason(),
                timestamp,
            });
            return HoneypotControlOutcome::Rejected(reject);
        }
        self.mark_honeypot_control_seen(peer_id, &request_id);

        let sink = self.application.honeypot_control.read().clone();
        let Some(sink) = sink else {
            let reject = HoneypotControlReject::Unavailable;
            self.record_honeypot_control_audit(HoneypotControlAuditRecord {
                request_id: request_id.to_string(),
                peer_node_id: peer_id.to_string(),
                claimed_source_node_id: source_node_id.to_string(),
                command: Some(command),
                accepted: false,
                reason: reject.reason(),
                timestamp,
            });
            return HoneypotControlOutcome::Rejected(reject);
        };

        let wire = HoneypotControlCommandWire {
            request_id: request_id.to_string(),
            command,
            reason: reason_ref.map(|value| value.to_string()),
            duration_secs,
            source_node_id: source_node_id.to_string(),
            timestamp,
        };

        match sink.apply(wire).await {
            Ok(()) => {
                self.record_honeypot_control_audit(HoneypotControlAuditRecord {
                    request_id: request_id.to_string(),
                    peer_node_id: peer_id.to_string(),
                    claimed_source_node_id: source_node_id.to_string(),
                    command: Some(command),
                    accepted: true,
                    reason: String::new(),
                    timestamp,
                });
                HoneypotControlOutcome::Applied
            }
            Err(error) => {
                let reject = error.to_reject();
                self.record_honeypot_control_audit(HoneypotControlAuditRecord {
                    request_id: request_id.to_string(),
                    peer_node_id: peer_id.to_string(),
                    claimed_source_node_id: source_node_id.to_string(),
                    command: Some(command),
                    accepted: false,
                    reason: reject.reason(),
                    timestamp,
                });
                HoneypotControlOutcome::Rejected(reject)
            }
        }
    }
}

fn honeypot_control_replay_key(peer_id: &str, request_id: &str) -> String {
    format!("{peer_id}:{request_id}")
}

/// Build the bounded dedupe cache used by [`MeshTransport`].
pub(crate) fn new_honeypot_control_replay_cache(
) -> Arc<Mutex<lru_time_cache::LruCache<String, Instant>>> {
    Arc::new(Mutex::new(
        lru_time_cache::LruCache::with_expiry_duration_and_capacity(
            HONEYPOT_CONTROL_REPLAY_TTL,
            HONEYPOT_CONTROL_REPLAY_CAPACITY,
        ),
    ))
}

/// Build the bounded audit log used by [`MeshTransport`].
pub(crate) fn new_honeypot_control_audit_log() -> Arc<Mutex<VecDeque<HoneypotControlAuditRecord>>> {
    Arc::new(Mutex::new(VecDeque::with_capacity(
        HONEYPOT_CONTROL_AUDIT_CAPACITY,
    )))
}

/// Shared capability slot for the late-bound sink.
pub(crate) fn new_honeypot_control_slot() -> Arc<RwLock<Option<Arc<dyn HoneypotControlSink>>>> {
    Arc::new(RwLock::new(None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_payload_is_unambiguous() {
        let a = signing_payload(
            "a:b",
            HoneypotControlCommand::Pause,
            Some("c"),
            Some(1),
            7,
            "node-a",
        );
        let b = signing_payload(
            "a",
            HoneypotControlCommand::Pause,
            Some("b:c"),
            Some(1),
            7,
            "node-a",
        );
        assert_ne!(a, b, "field boundaries must be length-prefixed");

        let none = signing_payload("r", HoneypotControlCommand::Pause, None, None, 7, "node-a");
        let empty = signing_payload(
            "r",
            HoneypotControlCommand::Pause,
            Some(""),
            None,
            7,
            "node-a",
        );
        assert_ne!(none, empty, "absent and empty optional fields differ");
    }

    #[test]
    fn every_command_has_a_distinct_wire_value_and_label() {
        let commands = [
            HoneypotControlCommand::Enable,
            HoneypotControlCommand::Disable,
            HoneypotControlCommand::Pause,
            HoneypotControlCommand::Resume,
        ];
        let mut values = std::collections::HashSet::new();
        let mut labels = std::collections::HashSet::new();
        for command in commands {
            assert_eq!(
                HoneypotControlCommand::from_wire(command.as_wire()),
                Some(command)
            );
            assert!(values.insert(command.as_wire()));
            assert!(labels.insert(command.label()));
        }
        assert_eq!(HoneypotControlCommand::from_wire(4), None);
    }

    #[test]
    fn authorize_rejects_unknown_edge_and_tampered_messages() {
        let signer = MeshMessageSigner::new([9u8; 32]);
        let payload = signing_payload(
            "req-1",
            HoneypotControlCommand::Pause,
            Some("maintenance"),
            Some(30),
            1_700_000_000,
            "node-global",
        );
        let signature = signer.sign(&payload);
        let key = signer.get_public_key_bytes();
        let now = 1_700_000_000;

        assert_eq!(
            authorize_honeypot_control(
                "node-global",
                None,
                "node-global",
                &signature,
                &payload,
                now,
                now
            ),
            Err(HoneypotControlReject::UnknownPeer)
        );
        assert_eq!(
            authorize_honeypot_control(
                "node-global",
                Some((MeshNodeRole::EDGE, &key)),
                "node-global",
                &signature,
                &payload,
                now,
                now
            ),
            Err(HoneypotControlReject::UnauthorizedRole)
        );
        assert_eq!(
            authorize_honeypot_control(
                "node-global",
                Some((MeshNodeRole::GLOBAL, &key)),
                "node-other",
                &signature,
                &payload,
                now,
                now
            ),
            Err(HoneypotControlReject::SourceMismatch)
        );
        assert_eq!(
            authorize_honeypot_control(
                "node-global",
                Some((MeshNodeRole::GLOBAL, &key)),
                "node-global",
                &[],
                &payload,
                now,
                now
            ),
            Err(HoneypotControlReject::Unsigned)
        );
        let mut tampered = payload.clone();
        tampered.push(0);
        assert_eq!(
            authorize_honeypot_control(
                "node-global",
                Some((MeshNodeRole::GLOBAL, &key)),
                "node-global",
                &signature,
                &tampered,
                now,
                now
            ),
            Err(HoneypotControlReject::InvalidSignature)
        );
        assert_eq!(
            authorize_honeypot_control(
                "node-global",
                Some((MeshNodeRole::GLOBAL, &key)),
                "node-global",
                &signature,
                &payload,
                now - (REPLAY_WINDOW_SECS + 1),
                now
            ),
            Err(HoneypotControlReject::TimestampOutOfWindow)
        );
        assert_eq!(
            authorize_honeypot_control(
                "node-global",
                Some((MeshNodeRole::GLOBAL, &key)),
                "node-global",
                &signature,
                &payload,
                now,
                now
            ),
            Ok(())
        );
    }

    #[test]
    fn outcomes_map_to_ack_status() {
        use crate::protocol::AckStatus;
        assert_eq!(
            HoneypotControlOutcome::Applied.ack_status(),
            AckStatus::Success
        );
        assert_eq!(
            HoneypotControlOutcome::Rejected(HoneypotControlReject::UnauthorizedRole).ack_status(),
            AckStatus::Unauthorized
        );
        assert_eq!(
            HoneypotControlOutcome::Rejected(HoneypotControlReject::DuplicateRequestId)
                .ack_status(),
            AckStatus::InvalidMessage
        );
        assert_eq!(
            HoneypotControlOutcome::Rejected(HoneypotControlReject::Unavailable).ack_status(),
            AckStatus::InternalError
        );
    }

    #[test]
    fn reject_reasons_are_distinct() {
        let rejects = [
            HoneypotControlReject::Disabled,
            HoneypotControlReject::UnknownPeer,
            HoneypotControlReject::UnauthorizedRole,
            HoneypotControlReject::SourceMismatch,
            HoneypotControlReject::Unsigned,
            HoneypotControlReject::InvalidSignature,
            HoneypotControlReject::TimestampOutOfWindow,
            HoneypotControlReject::DuplicateRequestId,
            HoneypotControlReject::InvalidCommand("x".into()),
            HoneypotControlReject::Unavailable,
            HoneypotControlReject::ApplyFailed("x".into()),
        ];
        let mut seen = std::collections::HashSet::new();
        for reject in rejects {
            assert!(
                seen.insert(reject.reason()),
                "duplicate reason for {reject:?}"
            );
        }
    }

    #[test]
    fn command_bounds_are_enforced() {
        assert!(validate_command(HoneypotControlCommand::Pause, None, None).is_ok());
        assert!(validate_command(
            HoneypotControlCommand::Pause,
            Some("maintenance"),
            Some(MAX_HONEYPOT_CONTROL_PAUSE_SECS)
        )
        .is_ok());
        assert!(validate_command(HoneypotControlCommand::Pause, Some("   "), None).is_err());
        assert!(validate_command(
            HoneypotControlCommand::Pause,
            Some(&"x".repeat(MAX_HONEYPOT_CONTROL_REASON_BYTES + 1)),
            None
        )
        .is_err());
        assert!(validate_command(HoneypotControlCommand::Pause, None, Some(0)).is_err());
        assert!(validate_command(
            HoneypotControlCommand::Pause,
            None,
            Some(MAX_HONEYPOT_CONTROL_PAUSE_SECS + 1)
        )
        .is_err());
        assert!(validate_command(HoneypotControlCommand::Enable, Some("why"), None).is_err());
        assert!(validate_command(HoneypotControlCommand::Resume, None, Some(5)).is_err());
    }

    #[test]
    fn sink_errors_map_to_distinct_rejects() {
        assert_eq!(
            HoneypotControlSinkError::Unavailable.to_reject(),
            HoneypotControlReject::Unavailable
        );
        assert_eq!(
            HoneypotControlSinkError::Disabled.to_reject(),
            HoneypotControlReject::Disabled
        );
        assert!(matches!(
            HoneypotControlSinkError::Rejected("bad".into()).to_reject(),
            HoneypotControlReject::InvalidCommand(_)
        ));
        assert!(matches!(
            HoneypotControlSinkError::Failed("boom".into()).to_reject(),
            HoneypotControlReject::ApplyFailed(_)
        ));
    }

    #[test]
    fn replay_cache_is_bounded() {
        let cache = new_honeypot_control_replay_cache();
        for index in 0..(HONEYPOT_CONTROL_REPLAY_CAPACITY + 16) {
            cache.lock().insert(format!("node:{index}"), Instant::now());
        }
        assert!(cache.lock().len() <= HONEYPOT_CONTROL_REPLAY_CAPACITY);
    }

    #[test]
    fn global_edge_composites_are_authorized() {
        let signer = MeshMessageSigner::new([3u8; 32]);
        let payload = signing_payload("req", HoneypotControlCommand::Resume, None, None, 5, "n");
        let signature = signer.sign(&payload);
        let key = signer.get_public_key_bytes();
        assert!(authorize_honeypot_control(
            "n",
            Some((MeshNodeRole::GLOBAL_EDGE, &key)),
            "n",
            &signature,
            &payload,
            5,
            5
        )
        .is_ok());
        assert_eq!(
            authorize_honeypot_control(
                "n",
                Some((MeshNodeRole::ORIGIN, &key)),
                "n",
                &signature,
                &payload,
                5,
                5
            ),
            Err(HoneypotControlReject::UnauthorizedRole)
        );
    }
}
