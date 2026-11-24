//! Residual Phase 02: signed honeypot control over the two-node mesh harness.
//!
//! The fixture assembles a GLOBAL sender and an EDGE receiver over loopback
//! QUIC with strict mutual TLS. The receiver installs a recording sink, so a
//! command that reaches the application layer is observable without a
//! `synvoid-honeypot` dependency in this crate.
//!
//! Authorization is resolved from the receiver's authenticated peer registry:
//! `source_role` and `signer_public_key` are advisory and must never change a
//! decision. Every rejection is asserted through the receiver's bounded audit
//! log.

mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use support::fixture::{global_edge_pair, FixtureNode, GlobalEdgePair};
use synvoid_mesh::backend::{initialize_mesh_transports, MeshBackendPool};
use synvoid_mesh::config::{MeshConfig, MeshNodeRole};
use synvoid_mesh::protocol::{
    AckStatus, MeshMessage, MeshMessageSigner, MessageCategory, REPLAY_WINDOW_SECS,
};
use synvoid_mesh::proxy::MeshProxy;
use synvoid_mesh::topology::MeshTopology;
use synvoid_mesh::transport::MeshTransport;
use synvoid_mesh::transports::manager::MeshTransportManager;
use synvoid_mesh::transports::quic::QuicMeshTransport;
use synvoid_mesh::{
    honeypot_control_signing_payload, HoneypotControlAuditRecord, HoneypotControlCommand,
    HoneypotControlCommandWire, HoneypotControlSink, HoneypotControlSinkError,
};

const POLL_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// A node whose transport stack is assembled and started.
struct StartedNode {
    node_id: String,
    port: u16,
    quic: Arc<QuicMeshTransport>,
    signer: Arc<MeshMessageSigner>,
    stopped: AtomicBool,
}

impl StartedNode {
    fn transport(&self) -> Arc<MeshTransport> {
        self.quic.get_inner()
    }

    async fn stop(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            self.transport().stop().await;
        }
    }
}

impl Drop for StartedNode {
    fn drop(&mut self) {
        if self.stopped.load(Ordering::SeqCst) {
            return;
        }
        let transport = self.transport();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { transport.stop().await });
        }
    }
}

fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

async fn start_node(config: MeshConfig) -> StartedNode {
    ensure_crypto_provider();
    // The session binds the identity key, so the test signer must be the same
    // identity. Production passes `signing_seed()` for exactly this reason.
    let signer = Arc::new(MeshMessageSigner::new(
        config.signing_seed().expect("fixture identity seed"),
    ));
    let cfg = Arc::new(config);
    let topology = Arc::new(MeshTopology::new(cfg.clone()));
    let manager = Arc::new(MeshTransportManager::new(
        cfg.clone(),
        topology.clone(),
        None,
    ));
    let proxy = Arc::new(MeshProxy::new(cfg.clone(), topology.clone(), None));
    let pool = Arc::new(MeshBackendPool::new(proxy, topology.clone()));

    initialize_mesh_transports(
        &cfg,
        manager.clone(),
        pool,
        None,
        Some(signer.clone()),
        true,
    )
    .await
    .expect("mesh transports initialize");

    let quic = manager
        .get_quic_transport()
        .expect("initialization must register the QUIC transport");
    quic.get_inner()
        .start_with_policy(synvoid_mesh::lifecycle::MeshStartupPolicy::default())
        .await
        .expect("mesh transport must start");

    let port = quic
        .get_inner()
        .get_actual_quic_port()
        .await
        .expect("a started transport must report its bound port");

    StartedNode {
        node_id: cfg.node_id(),
        port,
        quic,
        signer,
        stopped: AtomicBool::new(false),
    }
}

fn point_dialer_at_receiver(config: &mut MeshConfig, port: u16, receiver_id: &str) {
    let seed = config.seeds.first_mut().expect("dialer seed");
    seed.address = format!("127.0.0.1:{port}");
    seed.node_id = Some(receiver_id.to_string());
    seed.public_key = None;
}

async fn wait_for_registered_peer(from: &StartedNode, peer_id: &str) {
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        if from
            .transport()
            .connected_peer_ids()
            .iter()
            .any(|id| id == peer_id)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{} did not register a session for {}; registered: {:?}",
            from.node_id,
            peer_id,
            from.transport().connected_peer_ids()
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn assert_transport_inputs(node: &FixtureNode) {
    for path in [&node.cert_path, &node.key_path, &node.ca_path] {
        assert!(path.is_file(), "missing transport input {}", path.display());
    }
}

/// Starts the edge, then the global dialing into it.
async fn start_pair() -> (StartedNode, StartedNode) {
    let GlobalEdgePair { global, edge } = global_edge_pair();
    assert_transport_inputs(&global);
    assert_transport_inputs(&edge);

    let edge_id = edge.node_id.clone();
    let edge = start_node(edge.config).await;

    let mut global_config = global.config;
    point_dialer_at_receiver(&mut global_config, edge.port, &edge_id);
    let global = start_node(global_config).await;

    wait_for_registered_peer(&global, &edge.node_id).await;
    wait_for_registered_peer(&edge, &global.node_id).await;

    (global, edge)
}

/// Sink that records every command the transport applies.
struct RecordingSink {
    applied: tokio::sync::Mutex<Vec<HoneypotControlCommandWire>>,
    result: Result<(), HoneypotControlSinkError>,
}

impl RecordingSink {
    fn accepting() -> Arc<Self> {
        Arc::new(Self {
            applied: tokio::sync::Mutex::new(Vec::new()),
            result: Ok(()),
        })
    }

    fn refusing(error: HoneypotControlSinkError) -> Arc<Self> {
        Arc::new(Self {
            applied: tokio::sync::Mutex::new(Vec::new()),
            result: Err(error),
        })
    }

    async fn applied(&self) -> Vec<HoneypotControlCommandWire> {
        self.applied.lock().await.clone()
    }
}

#[async_trait]
impl HoneypotControlSink for RecordingSink {
    async fn apply(
        &self,
        command: HoneypotControlCommandWire,
    ) -> Result<(), HoneypotControlSinkError> {
        self.applied.lock().await.push(command);
        self.result.clone()
    }
}

struct ControlMessage {
    message: MeshMessage,
    request_id: String,
}

#[allow(clippy::too_many_arguments)]
fn signed_control(
    signer: &MeshMessageSigner,
    command: HoneypotControlCommand,
    reason: Option<&str>,
    duration_secs: Option<u32>,
    timestamp: u64,
    source_node_id: &str,
    source_role: MeshNodeRole,
    signer_public_key: Option<&str>,
) -> ControlMessage {
    let request_id = MeshMessage::generate_nonce().to_string();
    let payload = honeypot_control_signing_payload(
        &request_id,
        command,
        reason,
        duration_secs,
        timestamp,
        source_node_id,
    );
    let signature = signer.sign(&payload);
    ControlMessage {
        message: MeshMessage::HoneypotControl {
            request_id: request_id.clone().into(),
            command,
            reason: reason.map(Into::into),
            duration_secs,
            timestamp,
            source_node_id: source_node_id.into(),
            source_role,
            signature,
            signer_public_key: signer_public_key.map(Into::into),
        },
        request_id,
    }
}

/// Sends the control message on an acknowledged stream and returns the ack
/// status. The stream path is the live dispatch path; the receiver writes the
/// ack after it has recorded its audit decision.
async fn send(from: &StartedNode, to: &StartedNode, control: &ControlMessage) -> AckStatus {
    let response = from
        .transport()
        .send_message_to_peer_with_response(&to.node_id, &control.message)
        .await
        .expect("control stream sends on the live session");
    match MeshMessage::decode(&response).expect("ack decodes") {
        MeshMessage::MeshAck {
            original_message_id,
            status,
            ..
        } => {
            assert_eq!(
                &*original_message_id, control.request_id,
                "ack must answer this request"
            );
            status
        }
        other => panic!("expected MeshAck, got {other:?}"),
    }
}

async fn wait_for_audit(node: &StartedNode, request_id: &str) -> HoneypotControlAuditRecord {
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        if let Some(record) = node
            .transport()
            .honeypot_control_audit()
            .into_iter()
            .find(|record| record.request_id == request_id)
        {
            return record;
        }
        assert!(
            Instant::now() < deadline,
            "no audit record for {request_id} within {POLL_TIMEOUT:?}; audit: {:?}",
            node.transport().honeypot_control_audit()
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn now() -> u64 {
    synvoid_mesh::safe_unix_timestamp()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn global_pause_and_resume_apply_on_the_edge() {
    let (global, edge) = start_pair().await;
    let sink = RecordingSink::accepting();
    edge.transport()
        .set_honeypot_control_sink(Some(sink.clone()));

    // Pause.
    let pause = signed_control(
        &global.signer,
        HoneypotControlCommand::Pause,
        Some("mesh incident"),
        Some(120),
        now(),
        &global.node_id,
        MeshNodeRole::GLOBAL,
        Some(&global.signer.get_public_key()),
    );
    assert_eq!(send(&global, &edge, &pause).await, AckStatus::Success);
    let audit = wait_for_audit(&edge, &pause.request_id).await;
    assert!(audit.accepted, "pause rejected: {}", audit.reason);
    assert_eq!(audit.peer_node_id, global.node_id);
    assert_eq!(audit.claimed_source_node_id, global.node_id);

    let applied = sink.applied().await;
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].command, HoneypotControlCommand::Pause);
    assert_eq!(applied[0].reason.as_deref(), Some("mesh incident"));
    assert_eq!(applied[0].duration_secs, Some(120));
    assert_eq!(applied[0].source_node_id, global.node_id);

    // Resume.
    let resume = signed_control(
        &global.signer,
        HoneypotControlCommand::Resume,
        None,
        None,
        now(),
        &global.node_id,
        MeshNodeRole::GLOBAL,
        None,
    );
    assert_eq!(send(&global, &edge, &resume).await, AckStatus::Success);
    let audit = wait_for_audit(&edge, &resume.request_id).await;
    assert!(audit.accepted, "resume rejected: {}", audit.reason);

    let applied = sink.applied().await;
    assert_eq!(applied.len(), 2);
    assert_eq!(applied[1].command, HoneypotControlCommand::Resume);

    edge.stop().await;
    global.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advisory_role_and_key_are_ignored_but_edge_senders_are_rejected() {
    let (global, edge) = start_pair().await;
    let edge_sink = RecordingSink::accepting();
    edge.transport()
        .set_honeypot_control_sink(Some(edge_sink.clone()));
    let global_sink = RecordingSink::accepting();
    global
        .transport()
        .set_honeypot_control_sink(Some(global_sink.clone()));

    // The global's registry role authorizes it even though the message claims
    // EDGE and carries an unrelated public key. Both fields are advisory.
    let spoofed_fields = signed_control(
        &global.signer,
        HoneypotControlCommand::Pause,
        Some("advisory fields"),
        None,
        now(),
        &global.node_id,
        MeshNodeRole::EDGE,
        Some("QURWSVNPUlktS0VZ"),
    );
    assert_eq!(
        send(&global, &edge, &spoofed_fields).await,
        AckStatus::Success
    );
    let audit = wait_for_audit(&edge, &spoofed_fields.request_id).await;
    assert!(
        audit.accepted,
        "advisory fields must not change authorization: {}",
        audit.reason
    );

    // The reverse direction is authorized by the global's registry role for
    // the edge, which is EDGE. A spoofed GLOBAL claim changes nothing.
    let edge_to_global = signed_control(
        &edge.signer,
        HoneypotControlCommand::Pause,
        Some("not authorized"),
        None,
        now(),
        &edge.node_id,
        MeshNodeRole::GLOBAL,
        Some(&edge.signer.get_public_key()),
    );
    assert_eq!(
        send(&edge, &global, &edge_to_global).await,
        AckStatus::Unauthorized
    );
    let audit = wait_for_audit(&global, &edge_to_global.request_id).await;
    assert!(!audit.accepted);
    assert_eq!(audit.reason, "unauthorized_role");
    assert!(
        global_sink.applied().await.is_empty(),
        "an edge command must not reach the global sink"
    );

    edge.stop().await;
    global.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_source_bad_signature_and_stale_timestamp_are_rejected() {
    let (global, edge) = start_pair().await;
    let sink = RecordingSink::accepting();
    edge.transport()
        .set_honeypot_control_sink(Some(sink.clone()));

    // The authenticated peer is the global, but the message claims another
    // registered id: identity is resolved from the registry, not the wire.
    let wrong_source = signed_control(
        &global.signer,
        HoneypotControlCommand::Pause,
        Some("spoof"),
        None,
        now(),
        "node-does-not-exist",
        MeshNodeRole::GLOBAL,
        None,
    );
    assert_eq!(
        send(&global, &edge, &wrong_source).await,
        AckStatus::Unauthorized
    );
    let audit = wait_for_audit(&edge, &wrong_source.request_id).await;
    assert!(!audit.accepted);
    assert_eq!(audit.reason, "source_mismatch");

    // Valid signature bytes over a different payload is an invalid signature.
    let mut tampered = signed_control(
        &global.signer,
        HoneypotControlCommand::Pause,
        Some("original"),
        None,
        now(),
        &global.node_id,
        MeshNodeRole::GLOBAL,
        None,
    );
    if let MeshMessage::HoneypotControl { signature, .. } = &mut tampered.message {
        signature[0] ^= 0xFF;
    }
    assert_eq!(
        send(&global, &edge, &tampered).await,
        AckStatus::Unauthorized
    );
    let audit = wait_for_audit(&edge, &tampered.request_id).await;
    assert!(!audit.accepted);
    assert_eq!(audit.reason, "invalid_signature");

    // Correctly signed but outside the replay window.
    let stale = signed_control(
        &global.signer,
        HoneypotControlCommand::Pause,
        Some("stale"),
        None,
        now() - (REPLAY_WINDOW_SECS + 120),
        &global.node_id,
        MeshNodeRole::GLOBAL,
        None,
    );
    assert_eq!(
        send(&global, &edge, &stale).await,
        AckStatus::InvalidMessage
    );
    let audit = wait_for_audit(&edge, &stale.request_id).await;
    assert!(!audit.accepted);
    assert_eq!(audit.reason, "timestamp_out_of_window");

    assert!(
        sink.applied().await.is_empty(),
        "no rejected command may reach the sink"
    );

    edge.stop().await;
    global.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_request_id_is_applied_once() {
    let (global, edge) = start_pair().await;
    let sink = RecordingSink::accepting();
    edge.transport()
        .set_honeypot_control_sink(Some(sink.clone()));

    let control = signed_control(
        &global.signer,
        HoneypotControlCommand::Pause,
        Some("once"),
        None,
        now(),
        &global.node_id,
        MeshNodeRole::GLOBAL,
        None,
    );
    assert_eq!(send(&global, &edge, &control).await, AckStatus::Success);
    let first = wait_for_audit(&edge, &control.request_id).await;
    assert!(first.accepted, "first delivery rejected: {}", first.reason);
    assert_eq!(sink.applied().await.len(), 1);

    assert_eq!(
        send(&global, &edge, &control).await,
        AckStatus::InvalidMessage
    );
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        let rejected = edge
            .transport()
            .honeypot_control_audit()
            .into_iter()
            .filter(|record| record.request_id == control.request_id)
            .any(|record| !record.accepted && record.reason == "duplicate_request_id");
        if rejected {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "duplicate was not audited; audit: {:?}",
            edge.transport().honeypot_control_audit()
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    assert_eq!(
        sink.applied().await.len(),
        1,
        "a replayed request id must apply at most once"
    );

    edge.stop().await;
    global.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_gate_and_empty_slot_are_typed_and_audited() {
    let (global, edge) = start_pair().await;

    let disabled_sink = RecordingSink::refusing(HoneypotControlSinkError::Disabled);
    edge.transport()
        .set_honeypot_control_sink(Some(disabled_sink.clone()));
    let disabled = signed_control(
        &global.signer,
        HoneypotControlCommand::Pause,
        Some("gate"),
        None,
        now(),
        &global.node_id,
        MeshNodeRole::GLOBAL,
        None,
    );
    assert_eq!(
        send(&global, &edge, &disabled).await,
        AckStatus::InternalError
    );
    let audit = wait_for_audit(&edge, &disabled.request_id).await;
    assert!(!audit.accepted);
    assert_eq!(audit.reason, "mesh_control_disabled");

    // No sink means no honeypot runtime: a truthful Unavailable, not success.
    edge.transport().set_honeypot_control_sink(None);
    let unavailable = signed_control(
        &global.signer,
        HoneypotControlCommand::Resume,
        None,
        None,
        now(),
        &global.node_id,
        MeshNodeRole::GLOBAL,
        None,
    );
    assert_eq!(
        send(&global, &edge, &unavailable).await,
        AckStatus::InternalError
    );
    let audit = wait_for_audit(&edge, &unavailable.request_id).await;
    assert!(!audit.accepted);
    assert_eq!(audit.reason, "unavailable");
    assert!(disabled_sink.applied().await.len() == 1);

    edge.stop().await;
    global.stop().await;
}

#[test]
fn golden_round_trip_pins_every_field_and_the_oneof_number() {
    let signature = vec![0xAB; 64];
    let message = MeshMessage::HoneypotControl {
        request_id: "req-golden-1".into(),
        command: HoneypotControlCommand::Pause,
        reason: Some("maintenance window".into()),
        duration_secs: Some(3600),
        timestamp: 1_700_000_123,
        source_node_id: "node-golden".into(),
        source_role: MeshNodeRole::GLOBAL,
        signature: signature.clone(),
        signer_public_key: Some("QURWSVNPUlktS0VZ".into()),
    };

    assert_eq!(message.category(), MessageCategory::Config);
    assert_eq!(
        message.message_id().as_deref(),
        Some("req-golden-1"),
        "message id is the request id"
    );

    let encoded = message.encode().expect("encodes");
    // oneof field 184, wire type 2: (184 << 3) | 2 = 1474 -> C2 0B.
    assert!(
        encoded.windows(2).any(|window| window == [0xC2, 0x0B]),
        "encoded message must carry payload field 184"
    );

    let decoded = MeshMessage::decode(&encoded).expect("decodes");
    match decoded {
        MeshMessage::HoneypotControl {
            request_id,
            command,
            reason,
            duration_secs,
            timestamp,
            source_node_id,
            source_role,
            signature: decoded_signature,
            signer_public_key,
        } => {
            assert_eq!(&*request_id, "req-golden-1");
            assert_eq!(command, HoneypotControlCommand::Pause);
            assert_eq!(reason.as_deref(), Some("maintenance window"));
            assert_eq!(duration_secs, Some(3600));
            assert_eq!(timestamp, 1_700_000_123);
            assert_eq!(&*source_node_id, "node-golden");
            assert_eq!(source_role, MeshNodeRole::GLOBAL);
            assert_eq!(decoded_signature, signature);
            assert_eq!(signer_public_key.as_deref(), Some("QURWSVNPUlktS0VZ"));
        }
        other => panic!("expected HoneypotControl, got {other:?}"),
    }

    // Every enum value survives the wire.
    for command in [
        HoneypotControlCommand::Enable,
        HoneypotControlCommand::Disable,
        HoneypotControlCommand::Pause,
        HoneypotControlCommand::Resume,
    ] {
        let message = MeshMessage::HoneypotControl {
            request_id: "req".into(),
            command,
            reason: None,
            duration_secs: None,
            timestamp: 1,
            source_node_id: "n".into(),
            source_role: MeshNodeRole::EDGE,
            signature: Vec::new(),
            signer_public_key: None,
        };
        match MeshMessage::decode(&message.encode().unwrap()).unwrap() {
            MeshMessage::HoneypotControl {
                command: decoded, ..
            } => assert_eq!(decoded, command),
            other => panic!("expected HoneypotControl, got {other:?}"),
        }
    }
}
