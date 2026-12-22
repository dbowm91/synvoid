use crate::bandwidth::BandwidthTracker;
use crate::payloads::{
    HealthStatus, ServerlessMetrics, SiteMetricsPayload, TimingStatsPayload, WorkerMetricsPayload,
};
use crate::{
    get_all_serverless_metrics, get_proxy_cache_hits, get_proxy_cache_misses,
    get_static_cache_hits, get_static_cache_misses, LATENCY_SAMPLE_SIZE,
};
use dashmap::DashMap;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
const MAX_BLOCKED_TYPE_LABELS: usize = 16;

/// Worker-local cumulative admin API rate-limit rejections. The Prometheus
/// recorder lives in the supervisor, so these process-global atomics (same
/// pattern as the admin metrics-events module) are the observable source of
/// truth: the admin limiter increments them, the unified-server heartbeat
/// bridges them to `:9090`. Kept in this low-level crate so both the admin
/// crate (producer) and worker composition roots (consumer) can share them
/// without crossing the admin/control-plane dependency boundary.
static ADMIN_RATE_LIMITED_MINUTE: AtomicU64 = AtomicU64::new(0);
static ADMIN_RATE_LIMITED_SECOND: AtomicU64 = AtomicU64::new(0);

/// Record one admin rate-limit rejection in the given window.
pub fn record_admin_rate_limited_minute() {
    ADMIN_RATE_LIMITED_MINUTE.fetch_add(1, Ordering::Relaxed);
}

/// Record one admin rate-limit rejection in the given window.
pub fn record_admin_rate_limited_second() {
    ADMIN_RATE_LIMITED_SECOND.fetch_add(1, Ordering::Relaxed);
}

/// Cumulative worker-local admin rate-limit rejections `(minute, second)`.
pub fn admin_rate_limited_totals() -> (u64, u64) {
    (
        ADMIN_RATE_LIMITED_MINUTE.load(Ordering::Relaxed),
        ADMIN_RATE_LIMITED_SECOND.load(Ordering::Relaxed),
    )
}

fn summarize_timing_samples(samples: &[u64]) -> TimingStatsPayload {
    if samples.is_empty() {
        return TimingStatsPayload::default();
    }

    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let sum: u64 = sorted.iter().sum();
    let avg = sum as f64 / sorted.len() as f64;
    let p50 = sorted[sorted.len() / 2] as f64;
    let p95 = sorted[(sorted.len() as f64 * 0.95) as usize] as f64;
    let p99 = sorted[((sorted.len() as f64 * 0.99) as usize).min(sorted.len() - 1)] as f64;

    TimingStatsPayload {
        avg_ms: avg,
        p50_ms: p50,
        p95_ms: p95,
        p99_ms: p99,
    }
}

#[derive(Debug)]
pub struct SiteMetrics {
    pub total_requests: AtomicU64,
    pub blocked: AtomicU64,
    pub challenged: AtomicU64,
    pub proxied: AtomicU64,
    pub errors: AtomicU64,
    pub current_concurrent: AtomicU64,
    pub peak_concurrent: AtomicU64,
    pub total_latency_ms: AtomicU64,
    pub request_count: AtomicU64,
    pub upstream_successes: AtomicU64,
    pub upstream_failures: AtomicU64,
    pub latency_samples: Mutex<Vec<u64>>,
    pub blocked_by_type: DashMap<&'static str, AtomicU64>,
}

impl Clone for SiteMetrics {
    fn clone(&self) -> Self {
        let blocked_by_type = DashMap::new();
        for entry in self.blocked_by_type.iter() {
            blocked_by_type.insert(
                *entry.key(),
                AtomicU64::new(entry.value().load(Ordering::Relaxed)),
            );
        }

        Self {
            total_requests: AtomicU64::new(self.total_requests.load(Ordering::Relaxed)),
            blocked: AtomicU64::new(self.blocked.load(Ordering::Relaxed)),
            challenged: AtomicU64::new(self.challenged.load(Ordering::Relaxed)),
            proxied: AtomicU64::new(self.proxied.load(Ordering::Relaxed)),
            errors: AtomicU64::new(self.errors.load(Ordering::Relaxed)),
            current_concurrent: AtomicU64::new(self.current_concurrent.load(Ordering::Relaxed)),
            peak_concurrent: AtomicU64::new(self.peak_concurrent.load(Ordering::Relaxed)),
            total_latency_ms: AtomicU64::new(self.total_latency_ms.load(Ordering::Relaxed)),
            request_count: AtomicU64::new(self.request_count.load(Ordering::Relaxed)),
            upstream_successes: AtomicU64::new(self.upstream_successes.load(Ordering::Relaxed)),
            upstream_failures: AtomicU64::new(self.upstream_failures.load(Ordering::Relaxed)),
            latency_samples: Mutex::new(Vec::new()),
            blocked_by_type,
        }
    }
}

impl Default for SiteMetrics {
    fn default() -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            challenged: AtomicU64::new(0),
            proxied: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            current_concurrent: AtomicU64::new(0),
            peak_concurrent: AtomicU64::new(0),
            total_latency_ms: AtomicU64::new(0),
            request_count: AtomicU64::new(0),
            upstream_successes: AtomicU64::new(0),
            upstream_failures: AtomicU64::new(0),
            latency_samples: Mutex::new(Vec::with_capacity(LATENCY_SAMPLE_SIZE)),
            blocked_by_type: DashMap::new(),
        }
    }
}

impl SiteMetrics {
    pub fn record_request_start(&self) -> u64 {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let current = self.current_concurrent.fetch_add(1, Ordering::Relaxed) + 1;
        let mut peak = self.peak_concurrent.load(Ordering::Relaxed);
        while current > peak {
            match self.peak_concurrent.compare_exchange_weak(
                peak,
                current,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
        current
    }

    pub fn record_request_end(&self, latency_ms: u64) {
        self.current_concurrent.fetch_sub(1, Ordering::Relaxed);
        self.total_latency_ms
            .fetch_add(latency_ms, Ordering::Relaxed);
        self.request_count.fetch_add(1, Ordering::Relaxed);

        let mut samples = self.latency_samples.lock();
        if samples.len() < LATENCY_SAMPLE_SIZE {
            samples.push(latency_ms);
        } else {
            let idx = (self.request_count.load(Ordering::Relaxed) as usize) % LATENCY_SAMPLE_SIZE;
            samples[idx] = latency_ms;
        }
    }

    pub fn record_blocked(&self) {
        self.blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_challenged(&self) {
        self.challenged.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_proxied(&self) {
        self.proxied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_upstream_success(&self) {
        self.upstream_successes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_upstream_failure(&self) {
        self.upstream_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn to_payload(&self, _site_id: &str) -> SiteMetricsPayload {
        let mut blocked_types = HashMap::new();
        for entry in self.blocked_by_type.iter() {
            blocked_types.insert(
                entry.key().to_string(),
                entry.value().load(Ordering::Relaxed),
            );
        }

        let latency_samples = self.latency_samples.lock();
        let (avg, p50, p95, p99) = if !latency_samples.is_empty() {
            let mut sorted = latency_samples.clone();
            sorted.sort_unstable();
            let sum: u64 = sorted.iter().sum();
            let avg = sum as f64 / sorted.len() as f64;
            let p50 = sorted[sorted.len() / 2] as f64;
            let p95 = sorted[(sorted.len() as f64 * 0.95) as usize] as f64;
            let p99 = sorted[((sorted.len() as f64 * 0.99) as usize).min(sorted.len() - 1)] as f64;
            (avg, p50, p95, p99)
        } else {
            (0.0, 0.0, 0.0, 0.0)
        };

        let upstream_successes = self.upstream_successes.load(Ordering::Relaxed);
        let upstream_failures = self.upstream_failures.load(Ordering::Relaxed);
        let upstream_healthy = if upstream_failures > 0 && upstream_successes == 0 {
            HealthStatus::Unhealthy
        } else if upstream_successes > 0 {
            HealthStatus::Healthy
        } else {
            HealthStatus::Unknown
        };

        SiteMetricsPayload {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Relaxed),
            challenged: self.challenged.load(Ordering::Relaxed),
            proxied: self.proxied.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            current_concurrent: self.current_concurrent.load(Ordering::Relaxed),
            peak_concurrent: self.peak_concurrent.load(Ordering::Relaxed),
            avg_latency_ms: avg,
            p50_latency_ms: p50,
            p95_latency_ms: p95,
            p99_latency_ms: p99,
            blocked_by_type: blocked_types,
            upstream_healthy,
            proxy_cache_hits: 0,
            proxy_cache_misses: 0,
            static_cache_hits: 0,
            static_cache_misses: 0,
            bytes_received: 0,
            bytes_sent: 0,
            proxied_bytes_sent: 0,
            proxied_bytes_received: 0,
            mesh_bytes_sent: 0,
            mesh_bytes_received: 0,
            healthy_backends: 0,
            unhealthy_backends: 0,
            total_backends: 0,
            metrics_timestamp_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkerInlineCpuPhase {
    RequestPreparation,
    BufferedWaf,
    BackendDispatch,
}

impl WorkerInlineCpuPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            WorkerInlineCpuPhase::RequestPreparation => "request_preparation",
            WorkerInlineCpuPhase::BufferedWaf => "buffered_waf",
            WorkerInlineCpuPhase::BackendDispatch => "backend_dispatch",
        }
    }
}

#[derive(Debug)]
pub struct WorkerMetrics {
    pub total_requests: AtomicU64,
    pub blocked: AtomicU64,
    pub challenged: AtomicU64,
    pub proxied: AtomicU64,
    pub errors: AtomicU64,
    pub current_concurrent: AtomicU64,
    pub peak_concurrent: AtomicU64,
    pub total_latency_ms: AtomicU64,
    pub request_count: AtomicU64,
    pub latency_samples: Mutex<Vec<u64>>,
    pub request_queue_samples: Mutex<VecDeque<u64>>,
    pub inline_cpu_phase_samples: Mutex<HashMap<WorkerInlineCpuPhase, VecDeque<u64>>>,
    pub blocked_by_type: DashMap<&'static str, AtomicU64>,
    pub per_site: Mutex<HashMap<String, SiteMetrics>>,
    pub bandwidth: Arc<BandwidthTracker>,
    pub per_serverless: Mutex<HashMap<String, ServerlessMetrics>>,
    pub event_loop_lag_ms: AtomicU64,
    pub body_buffering_bytes_total: AtomicU64,
    pub active_connections: AtomicU64,
    pub offload_submissions_total: AtomicU64,
    pub offload_timeouts_total: AtomicU64,
    pub offload_rejections_total: AtomicU64,
    pub offload_fallbacks_total: AtomicU64,
    pub memory_bytes: AtomicU64,
    pub cpu_percent_bits: AtomicU64,
}

impl Clone for WorkerMetrics {
    fn clone(&self) -> Self {
        let blocked_by_type = DashMap::new();
        for entry in self.blocked_by_type.iter() {
            blocked_by_type.insert(
                *entry.key(),
                AtomicU64::new(entry.value().load(Ordering::Relaxed)),
            );
        }

        Self {
            total_requests: AtomicU64::new(self.total_requests.load(Ordering::Relaxed)),
            blocked: AtomicU64::new(self.blocked.load(Ordering::Relaxed)),
            challenged: AtomicU64::new(self.challenged.load(Ordering::Relaxed)),
            proxied: AtomicU64::new(self.proxied.load(Ordering::Relaxed)),
            errors: AtomicU64::new(self.errors.load(Ordering::Relaxed)),
            current_concurrent: AtomicU64::new(self.current_concurrent.load(Ordering::Relaxed)),
            peak_concurrent: AtomicU64::new(self.peak_concurrent.load(Ordering::Relaxed)),
            total_latency_ms: AtomicU64::new(self.total_latency_ms.load(Ordering::Relaxed)),
            request_count: AtomicU64::new(self.request_count.load(Ordering::Relaxed)),
            latency_samples: Mutex::new(Vec::new()),
            request_queue_samples: Mutex::new(VecDeque::new()),
            inline_cpu_phase_samples: Mutex::new(HashMap::new()),
            blocked_by_type,
            per_site: Mutex::new(HashMap::new()),
            bandwidth: self.bandwidth.clone(),
            per_serverless: Mutex::new(HashMap::new()),
            event_loop_lag_ms: AtomicU64::new(self.event_loop_lag_ms.load(Ordering::Relaxed)),
            body_buffering_bytes_total: AtomicU64::new(
                self.body_buffering_bytes_total.load(Ordering::Relaxed),
            ),
            active_connections: AtomicU64::new(self.active_connections.load(Ordering::Relaxed)),
            offload_submissions_total: AtomicU64::new(
                self.offload_submissions_total.load(Ordering::Relaxed),
            ),
            offload_timeouts_total: AtomicU64::new(
                self.offload_timeouts_total.load(Ordering::Relaxed),
            ),
            offload_rejections_total: AtomicU64::new(
                self.offload_rejections_total.load(Ordering::Relaxed),
            ),
            offload_fallbacks_total: AtomicU64::new(
                self.offload_fallbacks_total.load(Ordering::Relaxed),
            ),
            memory_bytes: AtomicU64::new(self.memory_bytes.load(Ordering::Relaxed)),
            cpu_percent_bits: AtomicU64::new(self.cpu_percent_bits.load(Ordering::Relaxed)),
        }
    }
}

impl Default for WorkerMetrics {
    fn default() -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            challenged: AtomicU64::new(0),
            proxied: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            current_concurrent: AtomicU64::new(0),
            peak_concurrent: AtomicU64::new(0),
            total_latency_ms: AtomicU64::new(0),
            request_count: AtomicU64::new(0),
            latency_samples: Mutex::new(Vec::with_capacity(LATENCY_SAMPLE_SIZE)),
            request_queue_samples: Mutex::new(VecDeque::with_capacity(LATENCY_SAMPLE_SIZE)),
            inline_cpu_phase_samples: Mutex::new(HashMap::new()),
            blocked_by_type: DashMap::new(),
            per_site: Mutex::new(HashMap::new()),
            bandwidth: Arc::new(BandwidthTracker::default()),
            per_serverless: Mutex::new(HashMap::new()),
            event_loop_lag_ms: AtomicU64::new(0),
            body_buffering_bytes_total: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            offload_submissions_total: AtomicU64::new(0),
            offload_timeouts_total: AtomicU64::new(0),
            offload_rejections_total: AtomicU64::new(0),
            offload_fallbacks_total: AtomicU64::new(0),
            memory_bytes: AtomicU64::new(0),
            cpu_percent_bits: AtomicU64::new(0),
        }
    }
}

impl WorkerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn shared_with_bandwidth(_retention_days: u32, _mesh_excluded: bool) -> Arc<Self> {
        let metrics = Self::default();
        // bandwidth tracking is usually global or injected
        Arc::new(metrics)
    }

    pub fn record_request_start(&self) -> u64 {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let current = self.current_concurrent.fetch_add(1, Ordering::Relaxed) + 1;
        let mut peak = self.peak_concurrent.load(Ordering::Relaxed);
        while current > peak {
            match self.peak_concurrent.compare_exchange_weak(
                peak,
                current,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
        current
    }

    pub fn record_request_end(&self, latency_ms: u64) {
        self.current_concurrent.fetch_sub(1, Ordering::Relaxed);
        self.total_latency_ms
            .fetch_add(latency_ms, Ordering::Relaxed);
        self.request_count.fetch_add(1, Ordering::Relaxed);

        let mut samples = self.latency_samples.lock();
        if samples.len() < LATENCY_SAMPLE_SIZE {
            samples.push(latency_ms);
        } else {
            let idx = (self.request_count.load(Ordering::Relaxed) as usize) % LATENCY_SAMPLE_SIZE;
            samples[idx] = latency_ms;
        }
    }

    pub fn record_request_queue_time_ms(&self, queue_time_ms: u64) {
        let mut samples = self.request_queue_samples.lock();
        if samples.len() >= LATENCY_SAMPLE_SIZE {
            samples.pop_front();
        }
        samples.push_back(queue_time_ms);
    }

    pub fn record_inline_cpu_phase_time_ms(&self, phase: WorkerInlineCpuPhase, cpu_time_ms: u64) {
        let mut samples = self.inline_cpu_phase_samples.lock();
        let phase_samples = samples
            .entry(phase)
            .or_insert_with(|| VecDeque::with_capacity(LATENCY_SAMPLE_SIZE));
        if phase_samples.len() >= LATENCY_SAMPLE_SIZE {
            phase_samples.pop_front();
        }
        phase_samples.push_back(cpu_time_ms);
    }

    pub fn record_body_buffering_bytes(&self, body_buffering_bytes: u64) {
        self.body_buffering_bytes_total
            .fetch_add(body_buffering_bytes, Ordering::Relaxed);
    }

    pub fn set_active_connections(&self, active_connections: u64) {
        self.active_connections
            .store(active_connections, Ordering::Relaxed);
    }

    pub fn set_offload_counters(
        &self,
        submissions_total: u64,
        timeout_total: u64,
        rejection_total: u64,
    ) {
        self.offload_submissions_total
            .store(submissions_total, Ordering::Relaxed);
        self.offload_timeouts_total
            .store(timeout_total, Ordering::Relaxed);
        self.offload_rejections_total
            .store(rejection_total, Ordering::Relaxed);
    }

    pub fn set_offload_fallbacks(&self, fallbacks_total: u64) {
        self.offload_fallbacks_total
            .store(fallbacks_total, Ordering::Relaxed);
    }

    pub fn record_process_usage(&self, memory_bytes: u64, cpu_percent: f64) {
        self.memory_bytes.store(memory_bytes, Ordering::Relaxed);
        self.cpu_percent_bits
            .store(cpu_percent.to_bits(), Ordering::Relaxed);
    }

    pub fn record_blocked(&self, label: &'static str) {
        self.blocked.fetch_add(1, Ordering::Relaxed);
        if let Some(counter) = self.blocked_by_type.get(label) {
            counter.fetch_add(1, Ordering::Relaxed);
        } else if self.blocked_by_type.len() < MAX_BLOCKED_TYPE_LABELS {
            let counter = self
                .blocked_by_type
                .entry(label)
                .or_insert_with(|| AtomicU64::new(0));
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_challenged(&self) {
        self.challenged.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_proxied(&self) {
        self.proxied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn total_requests(&self) -> u64 {
        self.total_requests.load(Ordering::Relaxed)
    }

    pub fn blocked(&self) -> u64 {
        self.blocked.load(Ordering::Relaxed)
    }

    pub fn challenged(&self) -> u64 {
        self.challenged.load(Ordering::Relaxed)
    }

    pub fn proxied(&self) -> u64 {
        self.proxied.load(Ordering::Relaxed)
    }

    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }

    pub fn memory_bytes(&self) -> u64 {
        self.memory_bytes.load(Ordering::Relaxed)
    }

    pub fn cpu_percent(&self) -> f64 {
        f64::from_bits(self.cpu_percent_bits.load(Ordering::Relaxed))
    }

    pub fn current_load(&self) -> f64 {
        self.current_concurrent.load(Ordering::Relaxed) as f64
    }

    pub fn avg_latency_ms(&self) -> f64 {
        let count = self.request_count.load(Ordering::Relaxed);
        if count > 0 {
            self.total_latency_ms.load(Ordering::Relaxed) as f64 / count as f64
        } else {
            0.0
        }
    }

    pub fn requests_per_second(&self, uptime_secs: u64) -> f64 {
        let total = self.total_requests.load(Ordering::Relaxed);
        if uptime_secs > 0 {
            total as f64 / uptime_secs as f64
        } else {
            0.0
        }
    }

    pub fn blocked_by_type(&self) -> HashMap<&'static str, u64> {
        let mut result = HashMap::new();
        for entry in self.blocked_by_type.iter() {
            result.insert(*entry.key(), entry.value().load(Ordering::Relaxed));
        }
        result
    }

    const MAX_PER_SITE_ENTRIES: usize = 10000;

    pub fn record_site_request_start(&self, site_id: &str) -> u64 {
        // Phase 52: borrowed fast path for the common existing-site hit. No
        // owned-key allocation and no capacity/eviction work unless the site
        // is actually absent.
        {
            let sites = self.per_site.lock();
            if let Some(site) = sites.get(site_id) {
                return site.record_request_start();
            }
        }
        // Cold path: insertion pressure only. Eviction runs here, never on a
        // hot hit, and an owned key is allocated only for the insert.
        let mut sites = self.per_site.lock();
        if let Some(site) = sites.get(site_id) {
            return site.record_request_start();
        }
        if sites.len() >= Self::MAX_PER_SITE_ENTRIES {
            sites.retain(|_, v| v.current_concurrent.load(Ordering::Relaxed) > 0);
        }
        if sites.len() >= Self::MAX_PER_SITE_ENTRIES {
            let key_to_remove = sites
                .iter()
                .find(|(_, v)| v.current_concurrent.load(Ordering::Relaxed) == 0)
                .map(|(k, _)| k.clone());
            if let Some(key) = key_to_remove {
                sites.remove(&key);
            }
        }
        let site = sites.entry(site_id.to_string()).or_default();
        site.record_request_start()
    }

    pub fn record_site_request_end(&self, site_id: &str, latency_ms: u64) {
        let sites = self.per_site.lock();
        if let Some(site) = sites.get(site_id) {
            site.record_request_end(latency_ms);
        }
    }

    pub fn record_site_blocked(&self, site_id: &str) {
        let sites = self.per_site.lock();
        if let Some(site) = sites.get(site_id) {
            site.record_blocked();
        }
    }

    pub fn record_site_challenged(&self, site_id: &str) {
        let sites = self.per_site.lock();
        if let Some(site) = sites.get(site_id) {
            site.record_challenged();
        }
    }

    pub fn record_site_proxied(&self, site_id: &str) {
        let sites = self.per_site.lock();
        if let Some(site) = sites.get(site_id) {
            site.record_proxied();
        }
    }

    pub fn record_site_error(&self, site_id: &str) {
        let sites = self.per_site.lock();
        if let Some(site) = sites.get(site_id) {
            site.record_error();
        }
    }

    pub fn record_site_upstream_success(&self, site_id: &str) {
        let sites = self.per_site.lock();
        if let Some(site) = sites.get(site_id) {
            site.record_upstream_success();
        }
    }

    pub fn record_site_upstream_failure(&self, site_id: &str) {
        let sites = self.per_site.lock();
        if let Some(site) = sites.get(site_id) {
            site.record_upstream_failure();
        }
    }

    pub fn record_event_loop_lag_ms(&self, lag_ms: u64) {
        self.event_loop_lag_ms.store(lag_ms, Ordering::Relaxed);
    }

    pub fn to_payload(&self, uptime_secs: u64) -> WorkerMetricsPayload {
        let mut per_site = HashMap::new();
        let sites = self.per_site.lock();
        for (site_id, site_metrics) in sites.iter() {
            per_site.insert(site_id.clone(), site_metrics.to_payload(site_id));
        }

        let blocked_by_type = self.blocked_by_type();
        let mut blocked_by_type_str = HashMap::new();
        for (k, v) in blocked_by_type {
            blocked_by_type_str.insert(k.to_string(), v);
        }

        let latency_samples = self.latency_samples.lock();
        let latency_summary = summarize_timing_samples(&latency_samples);

        let request_queue_samples = self.request_queue_samples.lock();
        let request_queue_samples: Vec<u64> = request_queue_samples.iter().copied().collect();
        let request_queue_time_ms = summarize_timing_samples(&request_queue_samples);

        let inline_cpu_phase_samples = self.inline_cpu_phase_samples.lock();
        let mut inline_cpu_phase_times_ms = HashMap::new();
        for (phase, samples) in inline_cpu_phase_samples.iter() {
            let samples: Vec<u64> = samples.iter().copied().collect();
            inline_cpu_phase_times_ms.insert(
                phase.as_str().to_string(),
                summarize_timing_samples(&samples),
            );
        }

        WorkerMetricsPayload {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Relaxed),
            challenged: self.challenged.load(Ordering::Relaxed),
            proxied: self.proxied.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            current_concurrent: self.current_concurrent.load(Ordering::Relaxed),
            peak_concurrent: self.peak_concurrent.load(Ordering::Relaxed),
            avg_latency_ms: latency_summary.avg_ms,
            p50_latency_ms: latency_summary.p50_ms,
            p95_latency_ms: latency_summary.p95_ms,
            p99_latency_ms: latency_summary.p99_ms,
            uptime_secs,
            memory_bytes: self.memory_bytes(),
            cpu_percent: self.cpu_percent(),
            event_loop_lag_ms: self.event_loop_lag_ms.load(Ordering::Relaxed),
            request_queue_time_ms,
            inline_cpu_phase_times_ms,
            body_buffering_bytes_total: self.body_buffering_bytes_total.load(Ordering::Relaxed),
            offload_submissions_total: self.offload_submissions_total.load(Ordering::Relaxed),
            offload_timeouts_total: self.offload_timeouts_total.load(Ordering::Relaxed),
            offload_rejections_total: self.offload_rejections_total.load(Ordering::Relaxed),
            offload_fallbacks_total: self.offload_fallbacks_total.load(Ordering::Relaxed),
            blocked_by_type: blocked_by_type_str,
            per_site,
            static_cache_hits: get_static_cache_hits(),
            static_cache_misses: get_static_cache_misses(),
            proxy_cache_hits: get_proxy_cache_hits(),
            proxy_cache_misses: get_proxy_cache_misses(),
            bandwidth: self.bandwidth.to_payload(),
            serverless_metrics: get_all_serverless_metrics(),
            health_score: 1.0,
            last_request_at: None,
            active_connections: self.active_connections.load(Ordering::Relaxed),
            restart_count: 0,
            mesh_phase: String::new(),
            mesh_restart_attempts: 0,
            mesh_healthy: false,
            mesh_degraded: false,
            // Admin limiter counts are worker-local to the process serving
            // the admin API; populated by the unified-server heartbeat in
            // `lifecycle.rs`, zero for payloads built elsewhere.
            admin_rate_limited_minute_total: 0,
            admin_rate_limited_second_total: 0,
        }
    }
}

#[derive(Debug, Default)]
pub struct CpuWorkerMetrics {
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub minifications: AtomicU64,
    pub compressions: AtomicU64,
    pub errors: AtomicU64,
}

impl CpuWorkerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn record_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_minification(&self) {
        self.minifications.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_compression(&self) {
        self.compressions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn cache_hits(&self) -> u64 {
        self.cache_hits.load(Ordering::Relaxed)
    }

    pub fn cache_misses(&self) -> u64 {
        self.cache_misses.load(Ordering::Relaxed)
    }

    pub fn cache_hit_rate(&self) -> f64 {
        let hits = self.cache_hits.load(Ordering::Relaxed);
        let misses = self.cache_misses.load(Ordering::Relaxed);
        let total = hits + misses;
        if total > 0 {
            (hits as f64 / total as f64) * 100.0
        } else {
            0.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_type_labels_are_bounded_and_export_without_renaming() {
        let metrics = WorkerMetrics::new();
        for label in [
            "Sqli",
            "Xss",
            "PathTraversal",
            "Rfi",
            "Ssrf",
            "Ssti",
            "CmdInjection",
            "Xxe",
            "Jwt",
            "RequestSmuggling",
            "LdapInjection",
            "XPathInjection",
            "OpenRedirect",
            "Other",
        ] {
            metrics.record_blocked(label);
        }
        metrics.record_blocked("extra-one");
        metrics.record_blocked("extra-two");
        metrics.record_blocked("bounded-overflow");
        assert_eq!(metrics.blocked_by_type.len(), MAX_BLOCKED_TYPE_LABELS);
        let payload = metrics.to_payload(1);
        assert_eq!(payload.blocked_by_type.len(), MAX_BLOCKED_TYPE_LABELS);
        assert_eq!(payload.blocked_by_type.get("Sqli"), Some(&1));
        assert_eq!(payload.blocked_by_type.get("XPathInjection"), Some(&1));
    }

    /// Phase 52: repeated hot-key accounting must not allocate a new key and
    /// must not run eviction that removes unrelated idle entries.
    #[test]
    fn existing_site_start_creates_no_key_and_evicts_nothing() {
        let metrics = WorkerMetrics::new();
        // Seed one hot site and one idle site.
        metrics.record_site_request_start("hot-site");
        metrics.record_site_request_start("idle-site");
        metrics.record_site_request_end("idle-site", 1);
        let len_before = metrics.per_site.lock().len();

        for _ in 0..100 {
            metrics.record_site_request_start("hot-site");
        }

        let sites = metrics.per_site.lock();
        assert_eq!(
            sites.len(),
            len_before,
            "hot-key accounting must not create keys"
        );
        assert!(
            sites.contains_key("idle-site"),
            "hot-key accounting must not evict unrelated idle entries"
        );
        assert!(
            sites.contains_key("hot-site"),
            "hot site must still be present"
        );
    }

    /// Phase 52: one logical blocked-egress event increments each exported
    /// egress counter exactly once. (The postlude previously wrote global +
    /// per-site egress twice per blocked response: once via the adapter and
    /// once directly. The adapter path below is the single retained write.)
    #[test]
    fn single_blocked_egress_event_counts_once() {
        use crate::bandwidth::{BandwidthProtocol, EgressDirection};

        let metrics = WorkerMetrics::new();
        metrics.record_site_request_start("egress-site");

        let bytes = 1024u64;
        metrics
            .bandwidth
            .record_egress(bytes, BandwidthProtocol::Http, EgressDirection::Blocked);
        metrics.bandwidth.record_site_egress("egress-site", bytes);

        assert_eq!(
            metrics.bandwidth.get_total_bytes_sent(),
            bytes,
            "global egress must count the event exactly once"
        );
        let per_site = metrics.bandwidth.get_per_site();
        let site = per_site
            .get("egress-site")
            .expect("site egress must be recorded");
        assert_eq!(
            site.bytes_sent, bytes,
            "per-site egress must count the event exactly once"
        );
    }
}
