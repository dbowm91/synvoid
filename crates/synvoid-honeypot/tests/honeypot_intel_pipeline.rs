//! Intel pipeline: observation → score → sink dispatch (loopback only).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use synvoid_honeypot::intel_pipeline::{
    dispatch_intel, HoneypotIntelProcessor, HoneypotIntelSink, IntelDispatchContext,
    IntelEvaluationContext, IpHitAggregator, PortHoneypotIntelOutcome,
};
use synvoid_honeypot::protocol::Confidence;
use synvoid_honeypot::storage::HoneypotRecord;
use synvoid_honeypot::threat_intel::{PortHoneypotHitSummary, ScoringConfig, SignalClass};

struct RecordingSink {
    hits: AtomicUsize,
    blocks: AtomicUsize,
    mesh: AtomicUsize,
}

impl RecordingSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            hits: AtomicUsize::new(0),
            blocks: AtomicUsize::new(0),
            mesh: AtomicUsize::new(0),
        })
    }
}

impl HoneypotIntelSink for RecordingSink {
    fn on_intel_outcome(&self, outcome: &PortHoneypotIntelOutcome) {
        if outcome.telemetry.counts_as_attack {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        if outcome.enforce_local_block {
            self.blocks.fetch_add(1, Ordering::Relaxed);
        }
        if outcome.publish_mesh {
            self.mesh.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn sql_probe_record() -> HoneypotRecord {
    HoneypotRecord {
        id: 0,
        timestamp: 1_700_000_010,
        remote_ip: "198.51.100.9".to_string(),
        remote_port: 51234,
        local_port: 10080,
        protocol: "tcp".to_string(),
        service: "http".to_string(),
        confidence: Confidence::High,
        payload: b"GET /login?id=1 UNION SELECT password FROM users".to_vec(),
        payload_hex: String::new(),
        detected_pattern: None,
        bytes_received: 40,
        bytes_sent: 0,
        duration_ms: 5,
        connection_info: "198.51.100.9:51234".to_string(),
        payload_truncated: false,
        payload_hash: Some("deadbeef".to_string()),
        payload_length: Some(40),
    }
}

#[test]
fn repeated_sql_probes_escalate_to_mesh_publish() {
    let aggregator = IpHitAggregator::new(3600);
    let scoring = ScoringConfig::default();
    let recording = RecordingSink::new();
    let sink_trait: Arc<dyn HoneypotIntelSink> = recording.clone();
    let record = sql_probe_record();

    for _ in 0..scoring.min_events_for_mesh {
        let dispatch = IntelDispatchContext {
            scoring: &scoring,
            aggregator: &aggregator,
            site_scope: "global",
            origin_node_id: Some("node-test"),
            threat_intel_enabled: true,
            mesh_publication_enabled: true,
            telemetry_sink: None,
            intel_sink: Some(&sink_trait),
        };
        dispatch_intel(&record, &dispatch);
    }

    assert!(
        recording.hits.load(Ordering::Relaxed) >= scoring.min_events_for_mesh as usize,
        "attacks should feed telemetry"
    );
    assert!(
        recording.blocks.load(Ordering::Relaxed) >= 1,
        "high-confidence exploit should enqueue local block policy"
    );
    assert!(
        recording.mesh.load(Ordering::Relaxed) >= 1,
        "repeat evidence should become mesh-shareable"
    );
}

#[test]
fn processor_classifies_credential_attempt_on_redis_auth() {
    let record = HoneypotRecord {
        service: "redis".to_string(),
        payload: b"AUTH bogus-token\r\n".to_vec(),
        ..sql_probe_record()
    };
    assert_eq!(
        HoneypotIntelProcessor::infer_signal_class(&record),
        SignalClass::CredentialAttempt
    );
    let eval_ctx = IntelEvaluationContext {
        scoring: &ScoringConfig::default(),
        event_count: 2,
        distinct_ports: 1,
        attack_patterns: 0,
        site_scope: "global",
        origin_node_id: None,
        mesh_enabled: true,
    };
    let outcome = HoneypotIntelProcessor::evaluate(&record, &eval_ctx).expect("outcome");
    assert!(outcome.telemetry.counts_as_attack);
    let _summary: PortHoneypotHitSummary = outcome.telemetry;
}
