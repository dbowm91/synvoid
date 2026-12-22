//! Port honeypot observation → scored intel → local enforcement and mesh publication.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use parking_lot::Mutex;

use crate::storage::HoneypotRecord;
use crate::threat_intel::{
    HoneypotIntelExtractor, HoneypotMeshObservation, HoneypotSignalScore, HoneypotTelemetrySink,
    IndicatorActionClass, IndicatorType, PortHoneypotHitSummary, ScoringConfig, SignalClass,
};

/// Rolling per-source stats used when scoring a new connection (bounded memory).
#[derive(Debug, Default)]
pub struct IpHitAggregator {
    window_secs: u64,
    inner: Mutex<HashMap<String, IpHitWindow>>,
}

#[derive(Debug, Default, Clone)]
struct IpHitWindow {
    event_count: u32,
    ports: HashSet<u16>,
    attack_pattern_hits: u32,
    last_timestamp: i64,
}

impl IpHitAggregator {
    pub fn new(window_secs: u64) -> Self {
        Self {
            window_secs,
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn observe(&self, record: &HoneypotRecord) -> (u32, u32, u32) {
        let attack_patterns = std::str::from_utf8(&record.payload)
            .ok()
            .map(HoneypotIntelExtractor::detect_attack_types)
            .map(|v| v.len() as u32)
            .unwrap_or(0);

        let mut map = self.inner.lock();
        if map.len() > 16_384 {
            map.retain(|_, window| {
                record.timestamp.saturating_sub(window.last_timestamp) <= self.window_secs as i64
            });
        }

        let entry = map.entry(record.remote_ip.clone()).or_default();
        if record.timestamp.saturating_sub(entry.last_timestamp) > self.window_secs as i64 {
            *entry = IpHitWindow::default();
        }
        entry.event_count = entry.event_count.saturating_add(1);
        entry.ports.insert(record.local_port);
        entry.attack_pattern_hits = entry
            .attack_pattern_hits
            .saturating_add(attack_patterns);
        entry.last_timestamp = record.timestamp;

        (
            entry.event_count,
            entry.ports.len() as u32,
            entry.attack_pattern_hits,
        )
    }
}

/// Scored, actionable intel derived from one honeypot connection record.
#[derive(Debug, Clone)]
pub struct PortHoneypotIntelOutcome {
    pub remote_ip: IpAddr,
    pub signal_class: SignalClass,
    pub score: HoneypotSignalScore,
    pub attack_vectors: Vec<String>,
    pub mesh_observation: Option<HoneypotMeshObservation>,
    pub enforce_local_block: bool,
    pub enforce_local_rate_limit: bool,
    pub publish_mesh: bool,
    pub dedupe_key: Option<String>,
    pub telemetry: PortHoneypotHitSummary,
}

/// Application hook: apply intel locally and/or publish to mesh (composition-owned).
pub trait HoneypotIntelSink: Send + Sync {
    fn on_intel_outcome(&self, outcome: &PortHoneypotIntelOutcome);
}

impl HoneypotIntelSink for Arc<dyn HoneypotIntelSink> {
    fn on_intel_outcome(&self, outcome: &PortHoneypotIntelOutcome) {
        (**self).on_intel_outcome(outcome);
    }
}

pub struct HoneypotIntelProcessor;

/// Inputs for scoring one connection record.
pub struct IntelEvaluationContext<'a> {
    pub scoring: &'a ScoringConfig,
    pub event_count: u32,
    pub distinct_ports: u32,
    pub attack_patterns: u32,
    pub site_scope: &'a str,
    pub origin_node_id: Option<&'a str>,
    pub mesh_enabled: bool,
}

/// Runtime hooks and knobs for per-hit intel fan-out.
pub struct IntelDispatchContext<'a> {
    pub scoring: &'a ScoringConfig,
    pub aggregator: &'a IpHitAggregator,
    pub site_scope: &'a str,
    pub origin_node_id: Option<&'a str>,
    pub threat_intel_enabled: bool,
    pub mesh_publication_enabled: bool,
    pub telemetry_sink: Option<&'a Arc<dyn HoneypotTelemetrySink>>,
    pub intel_sink: Option<&'a Arc<dyn HoneypotIntelSink>>,
}

impl HoneypotIntelProcessor {
    pub fn infer_signal_class(record: &HoneypotRecord) -> SignalClass {
        let attack_vectors = std::str::from_utf8(&record.payload)
            .ok()
            .map(HoneypotIntelExtractor::detect_attack_types)
            .unwrap_or_default();
        if !attack_vectors.is_empty() {
            return SignalClass::ExploitPayload;
        }
        if Self::looks_like_credential_attempt(record) {
            return SignalClass::CredentialAttempt;
        }
        if record
            .detected_pattern
            .as_deref()
            .is_some_and(|p| !p.is_empty())
        {
            return SignalClass::KnownAttackPattern;
        }
        SignalClass::ProtocolProbe
    }

    fn looks_like_credential_attempt(record: &HoneypotRecord) -> bool {
        let service = record.service.to_lowercase();
        let payload = std::str::from_utf8(&record.payload).unwrap_or("");
        let lower = payload.to_lowercase();

        match service.as_str() {
            "redis" => lower.contains("auth"),
            "mysql" | "postgresql" => record.bytes_received > 32,
            "ftp" => lower.starts_with("user ") || lower.starts_with("pass "),
            "ssh" | "telnet" => {
                !lower.contains("ssh-2.0")
                    && (lower.contains("password")
                        || payload
                            .lines()
                            .any(|line| line.len() >= 4 && line.len() <= 128))
            }
            _ => false,
        }
    }

    pub fn evaluate(
        record: &HoneypotRecord,
        ctx: &IntelEvaluationContext<'_>,
    ) -> Option<PortHoneypotIntelOutcome> {
        let remote_ip = record.remote_ip.parse::<IpAddr>().ok()?;
        let signal_class = Self::infer_signal_class(record);
        let attack_vectors = std::str::from_utf8(&record.payload)
            .ok()
            .map(HoneypotIntelExtractor::detect_attack_types)
            .unwrap_or_default();
        let attack_pattern_count = ctx.attack_patterns.max(attack_vectors.len() as u32);

        let score = HoneypotIntelExtractor::score_indicator(
            ctx.scoring,
            record,
            &signal_class,
            ctx.event_count,
            ctx.distinct_ports,
            attack_pattern_count,
        );

        let telemetry = PortHoneypotHitSummary {
            signal_class: signal_class.clone(),
            score: score.score,
            counts_as_attack: matches!(
                signal_class,
                SignalClass::KnownAttackPattern
                    | SignalClass::ExploitPayload
                    | SignalClass::CredentialAttempt
                    | SignalClass::MalwareCorrelation
            ) || score.score >= ctx.scoring.threshold_rate_limit,
        };

        let enforce_local_block = score.score >= ctx.scoring.threshold_local_block;
        let enforce_local_rate_limit = !enforce_local_block
            && score.score >= ctx.scoring.threshold_rate_limit;
        let mesh_eligible = score.action_class.allows_mesh_propagation()
            && ctx.event_count >= ctx.scoring.min_events_for_mesh
            && record.confidence >= ctx.scoring.min_confidence_for_mesh
            && ctx.mesh_enabled;

        let primary_indicator = HoneypotIntelExtractor::extract_indicators(record)
            .into_iter()
            .find(|indicator| {
                matches!(
                    indicator.indicator_type,
                    IndicatorType::AttackVector | IndicatorType::AttackPattern
                )
            })
            .or_else(|| {
                HoneypotIntelExtractor::extract_indicators(record)
                    .into_iter()
                    .find(|indicator| indicator.indicator_type == IndicatorType::SourceIp)
            });

        let (mesh_observation, dedupe_key) = if let Some(indicator) = primary_indicator {
            let dedupe_key = HoneypotIntelExtractor::compute_dedupe_key(
                &indicator.indicator_type,
                &indicator.value,
            );
            let threat_type = match indicator.indicator_type {
                IndicatorType::SourceIp => "ip_block".to_string(),
                _ => "suspicious_activity".to_string(),
            };
            let observation = HoneypotMeshObservation {
                ip: remote_ip,
                indicator_type: indicator.indicator_type,
                severity: indicator.severity,
                threat_type,
                signal_class: signal_class.clone(),
                score: score.score,
                action_class: score.action_class.clone(),
                attack_vectors: attack_vectors.clone(),
                site_scope: ctx.site_scope.to_string(),
                ttl_seconds: Some(ctx.scoring.mesh_ttl_secs),
                origin_node_id: ctx.origin_node_id.map(str::to_string),
            };
            (Some(observation), Some(dedupe_key))
        } else {
            (None, None)
        };

        Some(PortHoneypotIntelOutcome {
            remote_ip,
            signal_class,
            score,
            attack_vectors,
            mesh_observation,
            enforce_local_block,
            enforce_local_rate_limit,
            publish_mesh: mesh_eligible,
            dedupe_key,
            telemetry,
        })
    }
}

/// Fan-out telemetry and intel sinks after a durable record enqueue.
pub fn dispatch_intel(record: &HoneypotRecord, ctx: &IntelDispatchContext<'_>) {
    if !ctx.threat_intel_enabled {
        return;
    }

    let (event_count, distinct_ports, attack_patterns) = ctx.aggregator.observe(record);
    let eval_ctx = IntelEvaluationContext {
        scoring: ctx.scoring,
        event_count,
        distinct_ports,
        attack_patterns,
        site_scope: ctx.site_scope,
        origin_node_id: ctx.origin_node_id,
        mesh_enabled: ctx.mesh_publication_enabled,
    };
    let Some(outcome) = HoneypotIntelProcessor::evaluate(record, &eval_ctx) else {
        return;
    };

    if let Some(sink) = ctx.telemetry_sink {
        if outcome.telemetry.counts_as_attack {
            sink.on_port_hit(&outcome.telemetry);
        }
    }

    if let Some(sink) = ctx.intel_sink {
        sink.on_intel_outcome(&outcome);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Confidence;
    use crate::storage::HoneypotRecord;
    use crate::threat_intel::SeverityLevel;

    fn record(service: &str, payload: &[u8]) -> HoneypotRecord {
        HoneypotRecord {
            id: 0,
            timestamp: 1_700_000_000,
            remote_ip: "203.0.113.50".to_string(),
            remote_port: 40000,
            local_port: 10022,
            protocol: "tcp".to_string(),
            service: service.to_string(),
            confidence: Confidence::High,
            payload: payload.to_vec(),
            payload_hex: hex::encode(payload),
            detected_pattern: None,
            bytes_received: payload.len() as u32,
            bytes_sent: 0,
            duration_ms: 10,
            connection_info: "203.0.113.50:40000".to_string(),
            payload_truncated: false,
            payload_hash: Some("abc".to_string()),
            payload_length: Some(payload.len()),
        }
    }

    #[test]
    fn credential_ssh_password_line_scores_as_block_candidate() {
        let aggregator = IpHitAggregator::new(3600);
        let scoring = ScoringConfig::default();
        let payload = b"ubuntu\r\nletmein\r\nwhoami\r\n";
        let rec = record("ssh", payload);
        let (events, ports, patterns) = aggregator.observe(&rec);
        let eval_ctx = IntelEvaluationContext {
            scoring: &scoring,
            event_count: events,
            distinct_ports: ports,
            attack_patterns: patterns,
            site_scope: "global",
            origin_node_id: Some("node-a"),
            mesh_enabled: true,
        };
        let outcome = HoneypotIntelProcessor::evaluate(&rec, &eval_ctx).expect("outcome");
        assert_eq!(outcome.signal_class, SignalClass::CredentialAttempt);
        assert!(
            outcome.enforce_local_block || outcome.publish_mesh,
            "credential spray should produce actionable intel"
        );
        assert!(
            outcome
                .mesh_observation
                .as_ref()
                .is_some_and(|o| o.severity != SeverityLevel::Low)
        );
    }

    #[test]
    fn mesh_publish_requires_min_events() {
        let scoring = ScoringConfig::default();
        let rec = record("http", b"GET /wp-login.php HTTP/1.1\r\n");
        let eval_ctx = IntelEvaluationContext {
            scoring: &scoring,
            event_count: 1,
            distinct_ports: 1,
            attack_patterns: 1,
            site_scope: "global",
            origin_node_id: None,
            mesh_enabled: true,
        };
        let outcome = HoneypotIntelProcessor::evaluate(&rec, &eval_ctx).expect("outcome");
        assert!(
            !outcome.publish_mesh,
            "single WP probe should not mesh-share until repeat threshold"
        );
        assert!(
            outcome.enforce_local_rate_limit || outcome.enforce_local_block,
            "exploit-class probe should still drive local policy"
        );
    }

    #[test]
    fn mesh_reason_has_no_raw_payload() {
        let scoring = ScoringConfig::default();
        let rec = record(
            "http",
            b"SELECT * FROM users WHERE password='secret'",
        );
        let eval_ctx = IntelEvaluationContext {
            scoring: &scoring,
            event_count: scoring.min_events_for_mesh,
            distinct_ports: 2,
            attack_patterns: 1,
            site_scope: "global",
            origin_node_id: None,
            mesh_enabled: true,
        };
        let outcome = HoneypotIntelProcessor::evaluate(&rec, &eval_ctx).expect("outcome");
        let json = outcome
            .mesh_observation
            .expect("mesh observation")
            .to_mesh_reason_json();
        assert!(!json.contains("secret"));
        assert!(!json.contains("SELECT"));
    }
}