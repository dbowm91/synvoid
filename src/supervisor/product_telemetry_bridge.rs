//! Loopback Prometheus exposition for aggregate WAF / edge traffic counters.
//!
//! Separate from `synvoid.eggbench-telemetry.v2` (`telemetry_bridge.rs`), which
//! ships a fixed Eggbench qualification inventory. Product telemetry reuses the
//! same recorder/listener and aggregates `WorkerMetricsPayload` heartbeats with
//! the same generation-aware monotonic bridging rules.

use std::collections::{HashMap, HashSet};

use metrics_024::counter as counter_macro;
use metrics_exporter_prometheus::PrometheusHandle;
use synvoid_ipc::{UnifiedServerWorkerTelemetrySnapshot, WorkerId, WorkerMetricsPayload};

/// Contract identifier for the product metric inventory (independent of Eggbench v2).
pub const PRODUCT_CONTRACT_ID: &str = "synvoid.product-telemetry.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ProductMetric {
    Requests,
    Blocked,
    Challenged,
    Proxied,
    Errors,
    ProxyCacheHits,
    ProxyCacheMisses,
    StaticCacheHits,
    StaticCacheMisses,
}

impl ProductMetric {
    const fn prometheus_name(self) -> &'static str {
        match self {
            Self::Requests => "synvoid_edge_requests_total",
            Self::Blocked => "synvoid_edge_blocked_total",
            Self::Challenged => "synvoid_edge_challenged_total",
            Self::Proxied => "synvoid_edge_proxied_total",
            Self::Errors => "synvoid_edge_errors_total",
            Self::ProxyCacheHits => "synvoid_edge_proxy_cache_hits_total",
            Self::ProxyCacheMisses => "synvoid_edge_proxy_cache_misses_total",
            Self::StaticCacheHits => "synvoid_edge_static_cache_hits_total",
            Self::StaticCacheMisses => "synvoid_edge_static_cache_misses_total",
        }
    }

    fn worker_value(self, payload: &WorkerMetricsPayload) -> u64 {
        match self {
            Self::Requests => payload.total_requests,
            Self::Blocked => payload.blocked,
            Self::Challenged => payload.challenged,
            Self::Proxied => payload.proxied,
            Self::Errors => payload.errors,
            Self::ProxyCacheHits => payload.proxy_cache_hits,
            Self::ProxyCacheMisses => payload.proxy_cache_misses,
            Self::StaticCacheHits => payload.static_cache_hits,
            Self::StaticCacheMisses => payload.static_cache_misses,
        }
    }
}

pub(crate) const PRODUCT_INVENTORY: &[ProductMetric] = &[
    ProductMetric::Requests,
    ProductMetric::Blocked,
    ProductMetric::Challenged,
    ProductMetric::Proxied,
    ProductMetric::Errors,
    ProductMetric::ProxyCacheHits,
    ProductMetric::ProxyCacheMisses,
    ProductMetric::StaticCacheHits,
    ProductMetric::StaticCacheMisses,
];

/// Bounded WAF block taxonomy (matches `MAX_BLOCKED_TYPE_LABELS` in synvoid-metrics).
pub const BLOCKED_BY_REASON_METRIC: &str = "synvoid_edge_blocked_by_reason_total";
const BLOCKED_REASON_LABEL: &str = "reason";

pub fn register_product_inventory(handle: &PrometheusHandle) {
    for &metric in PRODUCT_INVENTORY {
        counter_macro!(metric.prometheus_name()).absolute(0);
    }
    let _ = handle.render();
}

#[derive(Debug, Default)]
struct WorkerProductState {
    generation: u64,
    last_absolute: HashMap<ProductMetric, u64>,
    last_blocked_by_reason: HashMap<String, u64>,
}

#[derive(Debug, Default)]
struct ProductBridgeState {
    worker_state: HashMap<WorkerId, WorkerProductState>,
    cumulative: HashMap<ProductMetric, u64>,
    cumulative_blocked_by_reason: HashMap<String, u64>,
}

impl ProductBridgeState {
    fn prune_to_live(&mut self, live: &HashSet<WorkerId>) {
        self.worker_state.retain(|id, _| live.contains(id));
    }

    fn apply_worker(&mut self, id: WorkerId, generation: u64, payload: &WorkerMetricsPayload) {
        let generation = generation.max(1);
        let is_first = !self.worker_state.contains_key(&id);
        let stored_generation = self
            .worker_state
            .get(&id)
            .map(|s| s.generation)
            .unwrap_or(0);
        let generation_changed = !is_first && stored_generation != generation;

        let state = self
            .worker_state
            .entry(id)
            .or_insert_with(WorkerProductState::default);
        if is_first {
            state.generation = generation;
        }

        for &metric in PRODUCT_INVENTORY {
            let current = metric.worker_value(payload);
            let previous = if is_first {
                None
            } else {
                state.last_absolute.get(&metric).copied()
            };
            let delta = product_counter_delta(previous, current, generation_changed);
            if delta > 0 {
                *self.cumulative.entry(metric).or_insert(0) = self
                    .cumulative
                    .get(&metric)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(delta);
            }
            state.last_absolute.insert(metric, current);
        }

        for (reason, current) in &payload.blocked_by_type {
            let key = sanitize_reason_label(reason);
            let previous = if is_first {
                None
            } else {
                state.last_blocked_by_reason.get(&key).copied()
            };
            let delta = product_counter_delta(previous, *current, generation_changed);
            if delta > 0 {
                *self
                    .cumulative_blocked_by_reason
                    .entry(key.clone())
                    .or_insert(0) = self
                    .cumulative_blocked_by_reason
                    .get(&key)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(delta);
            }
            state.last_blocked_by_reason.insert(key, *current);
        }

        if generation_changed {
            state.generation = generation;
        }
    }
}

fn sanitize_reason_label(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len());
    for ch in reason.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

fn product_counter_delta(previous: Option<u64>, current: u64, generation_changed: bool) -> u64 {
    match previous {
        None => current,
        Some(prev) if generation_changed || current < prev => current,
        Some(prev) if current > prev => current - prev,
        _ => 0,
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProductTelemetrySnapshot {
    pub requests_total: u64,
    pub blocked_total: u64,
    pub challenged_total: u64,
    pub proxied_total: u64,
    pub errors_total: u64,
    pub proxy_cache_hits_total: u64,
    pub proxy_cache_misses_total: u64,
    pub static_cache_hits_total: u64,
    pub static_cache_misses_total: u64,
    pub blocked_by_reason: HashMap<String, u64>,
}

impl ProductTelemetrySnapshot {
    fn from_cumulative(c: &HashMap<ProductMetric, u64>) -> Self {
        Self {
            requests_total: *c.get(&ProductMetric::Requests).unwrap_or(&0),
            blocked_total: *c.get(&ProductMetric::Blocked).unwrap_or(&0),
            challenged_total: *c.get(&ProductMetric::Challenged).unwrap_or(&0),
            proxied_total: *c.get(&ProductMetric::Proxied).unwrap_or(&0),
            errors_total: *c.get(&ProductMetric::Errors).unwrap_or(&0),
            proxy_cache_hits_total: *c.get(&ProductMetric::ProxyCacheHits).unwrap_or(&0),
            proxy_cache_misses_total: *c.get(&ProductMetric::ProxyCacheMisses).unwrap_or(&0),
            static_cache_hits_total: *c.get(&ProductMetric::StaticCacheHits).unwrap_or(&0),
            static_cache_misses_total: *c.get(&ProductMetric::StaticCacheMisses).unwrap_or(&0),
            blocked_by_reason: HashMap::new(),
        }
    }

    fn with_blocked_reasons(mut self, reasons: &HashMap<String, u64>) -> Self {
        self.blocked_by_reason = reasons.clone();
        self
    }
}

#[derive(Debug, Default)]
pub struct ProductTelemetryAggregator {
    state: ProductBridgeState,
}

impl ProductTelemetryAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn refresh(
        &mut self,
        snapshots: &[UnifiedServerWorkerTelemetrySnapshot],
        handle: &PrometheusHandle,
    ) -> ProductTelemetrySnapshot {
        let live_ids: HashSet<WorkerId> = snapshots.iter().map(|s| s.worker_id).collect();
        self.state.prune_to_live(&live_ids);
        for s in snapshots {
            self.state
                .apply_worker(s.worker_id, s.generation, &s.metrics);
        }
        let snapshot = ProductTelemetrySnapshot::from_cumulative(&self.state.cumulative)
            .with_blocked_reasons(&self.state.cumulative_blocked_by_reason);
        publish_product_snapshot(handle, &snapshot);
        snapshot
    }
}

fn publish_product_snapshot(handle: &PrometheusHandle, snapshot: &ProductTelemetrySnapshot) {
    let _ = handle;
    counter_macro!(ProductMetric::Requests.prometheus_name()).absolute(snapshot.requests_total);
    counter_macro!(ProductMetric::Blocked.prometheus_name()).absolute(snapshot.blocked_total);
    counter_macro!(ProductMetric::Challenged.prometheus_name()).absolute(snapshot.challenged_total);
    counter_macro!(ProductMetric::Proxied.prometheus_name()).absolute(snapshot.proxied_total);
    counter_macro!(ProductMetric::Errors.prometheus_name()).absolute(snapshot.errors_total);
    counter_macro!(ProductMetric::ProxyCacheHits.prometheus_name())
        .absolute(snapshot.proxy_cache_hits_total);
    counter_macro!(ProductMetric::ProxyCacheMisses.prometheus_name())
        .absolute(snapshot.proxy_cache_misses_total);
    counter_macro!(ProductMetric::StaticCacheHits.prometheus_name())
        .absolute(snapshot.static_cache_hits_total);
    counter_macro!(ProductMetric::StaticCacheMisses.prometheus_name())
        .absolute(snapshot.static_cache_misses_total);
    for (reason, value) in &snapshot.blocked_by_reason {
        counter_macro!(
            BLOCKED_BY_REASON_METRIC,
            BLOCKED_REASON_LABEL => reason.clone()
        )
        .absolute(*value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_ipc::WorkerMetricsPayload;

    #[test]
    fn product_metric_names_are_stable() {
        let names: Vec<_> = PRODUCT_INVENTORY
            .iter()
            .map(|m| m.prometheus_name())
            .collect();
        assert_eq!(
            names,
            vec![
                "synvoid_edge_requests_total",
                "synvoid_edge_blocked_total",
                "synvoid_edge_challenged_total",
                "synvoid_edge_proxied_total",
                "synvoid_edge_errors_total",
                "synvoid_edge_proxy_cache_hits_total",
                "synvoid_edge_proxy_cache_misses_total",
                "synvoid_edge_static_cache_hits_total",
                "synvoid_edge_static_cache_misses_total",
            ]
        );
    }

    #[test]
    fn product_bridge_accumulates_worker_deltas_without_recorder() {
        let mut state = ProductBridgeState::default();
        let mut payload = WorkerMetricsPayload::default();
        payload.total_requests = 10;
        payload.blocked = 2;
        state.apply_worker(WorkerId(1), 1, &payload);
        let snap = ProductTelemetrySnapshot::from_cumulative(&state.cumulative);
        assert_eq!(snap.requests_total, 10);
        assert_eq!(snap.blocked_total, 2);

        payload.total_requests = 15;
        payload.blocked = 3;
        state.apply_worker(WorkerId(1), 1, &payload);
        let snap2 = ProductTelemetrySnapshot::from_cumulative(&state.cumulative);
        assert_eq!(snap2.requests_total, 15);
        assert_eq!(snap2.blocked_total, 3);
    }

    #[test]
    fn product_bridge_sums_independent_workers() {
        let mut state = ProductBridgeState::default();
        let mut w1 = WorkerMetricsPayload::default();
        w1.total_requests = 100;
        w1.blocked = 4;
        let mut w2 = WorkerMetricsPayload::default();
        w2.total_requests = 50;
        w2.blocked = 1;
        state.apply_worker(WorkerId(1), 1, &w1);
        state.apply_worker(WorkerId(2), 1, &w2);
        let snap = ProductTelemetrySnapshot::from_cumulative(&state.cumulative);
        assert_eq!(snap.requests_total, 150);
        assert_eq!(snap.blocked_total, 5);
    }

    #[test]
    fn blocked_by_reason_accumulates_per_type() {
        let mut state = ProductBridgeState::default();
        let mut payload = WorkerMetricsPayload::default();
        payload.blocked_by_type.insert("Sqli".to_string(), 4);
        state.apply_worker(WorkerId(2), 1, &payload);
        assert_eq!(state.cumulative_blocked_by_reason.get("Sqli"), Some(&4));
        payload.blocked_by_type.insert("Sqli".to_string(), 7);
        state.apply_worker(WorkerId(2), 1, &payload);
        assert_eq!(state.cumulative_blocked_by_reason.get("Sqli"), Some(&7));
    }
}
