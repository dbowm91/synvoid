use super::alerting::AlertManager;
use super::audit::{AuditState, ConfigVersionManager};
use super::ws::broadcaster::Broadcaster;
use crate::config::ConfigManager;

pub const SESSION_COOKIE_NAME: &str = "synvoid_session";
#[cfg(feature = "icmp-filter")]
use crate::icmp_filter::IcmpFilterManager;
#[cfg(feature = "mesh")]
use crate::mesh::transport::MeshTransport;
use crate::metrics::SiteMetricsPayload;
use crate::plugin::PluginManager;
use crate::process::ProcessManager;
use crate::waf::{
    ProbeTracker, RuleFeedManagerForWaf, SuspiciousWordTracker, ThreatLevelManager,
    UpstreamErrorTracker,
};
use arc_swap::ArcSwap;
use base64::Engine;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;
use subtle::ConstantTimeEq;
use synvoid_http::{RequestLogRecord, RequestLogSink};
use tokio::sync::RwLock as TokioRwLock;
use utoipa::ToSchema;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReloadEvent {
    pub timestamp: String,
    pub plugin_name: String,
    pub success: bool,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct AdminRateLimiter {
    inner: Arc<AdminRateLimiterInner>,
}

struct AdminRateLimiterInner {
    requests: RwLock<HashMap<String, (u32, Instant)>>,
    requests_per_minute: u32,
    // SAFETY_REASON: Debugging - stored for introspection
    #[allow(dead_code)]
    burst: u32,
}

impl AdminRateLimiter {
    pub fn new(requests_per_minute: u32, burst: u32) -> Self {
        Self {
            inner: Arc::new(AdminRateLimiterInner {
                requests: RwLock::new(HashMap::new()),
                requests_per_minute,
                burst,
            }),
        }
    }

    pub fn check(&self, ip: &str) -> bool {
        let now = Instant::now();
        let mut requests = self.inner.requests.write();

        if let Some((count, window_start)) = requests.get(ip) {
            let elapsed = now.duration_since(*window_start);
            if elapsed.as_secs() < 60 {
                return *count < self.inner.requests_per_minute;
            }
        }

        requests.insert(ip.to_string(), (1, now));
        true
    }

    pub fn cleanup(&self) {
        let now = Instant::now();
        let mut requests = self.inner.requests.write();
        requests.retain(|_, (_, window_start)| now.duration_since(*window_start).as_secs() < 120);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum YaraRateLimitOp {
    Submit,
    BroadcastApply,
    ApproveReject,
    StatusList,
}

#[derive(Clone)]
pub struct YaraRateLimiter {
    inner: Arc<YaraRateLimiterInner>,
}

struct YaraRateLimiterInner {
    submit_limiter: AdminRateLimiter,
    broadcast_apply_limiter: AdminRateLimiter,
    approve_reject_limiter: AdminRateLimiter,
    status_list_limiter: AdminRateLimiter,
}

impl YaraRateLimiter {
    pub fn new(
        submit_limit: u32,
        broadcast_apply_limit: u32,
        approve_reject_limit: u32,
        status_list_limit: u32,
    ) -> Self {
        Self {
            inner: Arc::new(YaraRateLimiterInner {
                submit_limiter: AdminRateLimiter::new(submit_limit, 1),
                broadcast_apply_limiter: AdminRateLimiter::new(broadcast_apply_limit, 1),
                approve_reject_limiter: AdminRateLimiter::new(approve_reject_limit, 1),
                status_list_limiter: AdminRateLimiter::new(status_list_limit, 1),
            }),
        }
    }

    pub fn default_for_yara() -> Self {
        Self::new(10, 5, 10, 30)
    }

    pub fn check(&self, ip: &str, op: YaraRateLimitOp) -> bool {
        match op {
            YaraRateLimitOp::Submit => self.inner.submit_limiter.check(ip),
            YaraRateLimitOp::BroadcastApply => self.inner.broadcast_apply_limiter.check(ip),
            YaraRateLimitOp::ApproveReject => self.inner.approve_reject_limiter.check(ip),
            YaraRateLimitOp::StatusList => self.inner.status_list_limiter.check(ip),
        }
    }

    pub fn cleanup(&self) {
        self.inner.submit_limiter.cleanup();
        self.inner.broadcast_apply_limiter.cleanup();
        self.inner.approve_reject_limiter.cleanup();
        self.inner.status_list_limiter.cleanup();
    }

    pub fn start_cleanup_task(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                self.cleanup();
            }
        });
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AggregatedMetrics {
    pub total_requests: u64,
    pub blocked: u64,
    pub challenged: u64,
    pub proxied: u64,
    pub errors: u64,
    pub current_concurrent: u64,
    pub peak_concurrent: u64,
    pub avg_latency_ms: f64,
    pub p50_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub p99_latency_ms: f64,
    pub uptime_secs: u64,
    pub memory_bytes: u64,
    pub cpu_percent: f64,
    pub requests_per_second: f64,
    pub blocked_per_second: f64,
    pub healthy_backends: usize,
    pub unhealthy_backends: usize,
    pub healthy_workers: usize,
    pub unhealthy_workers: usize,
    pub blocked_by_type: std::collections::HashMap<String, u64>,
    pub metrics_timestamp_ms: u64,
    #[serde(default)]
    pub threat_level: Option<u8>,
    #[serde(default)]
    pub threat_level_is_manual: bool,
}

#[derive(Clone, Default)]
pub struct SystemResources {
    pub memory_used_mb: u64,
    pub memory_total_mb: u64,
    pub cpu_usage_percent: f32,
    pub time_validation_errors: u64,
}

#[derive(Clone)]
pub struct MetricsState {
    pub metrics_broadcaster: Arc<Broadcaster>,
    pub metrics: Arc<RwLock<AggregatedMetrics>>,
    pub system_resources: Arc<RwLock<SystemResources>>,
    pub metrics_history: Arc<RwLock<VecDeque<AggregatedMetrics>>>,
    pub site_metrics: Arc<RwLock<HashMap<String, SiteMetricsPayload>>>,
    pub start_time: Instant,
    pub request_logs: Arc<RwLock<VecDeque<RequestLogEntry>>>,
    pub logs_broadcaster: Arc<Broadcaster>,
    pub config_write_lock: Arc<TokioRwLock<()>>,
}

#[derive(Clone)]
pub struct WafTrackingState {
    pub probe_tracker: Option<Arc<ProbeTracker>>,
    pub suspicious_word_tracker: Option<Arc<SuspiciousWordTracker>>,
    pub upstream_error_tracker: Option<Arc<UpstreamErrorTracker>>,
    pub threat_level_manager: Option<Arc<ThreatLevelManager>>,
    pub rule_feed_manager: Option<Arc<RuleFeedManagerForWaf>>,
    /// Shared handle to the live global block-page theme. The worker owns
    /// the same `Arc` inside its `ErrorPageManager`; the admin `PUT /theme`
    /// stores a fresh conversion here so served pages follow settings
    /// without a restart. `None` in tests and builds without a WAF.
    pub error_page_theme: Option<Arc<ArcSwap<crate::theme::ThemeConfig>>>,
    #[cfg(feature = "mesh")]
    pub yara_rules: Option<Arc<crate::mesh::yara_rules::YaraRulesManager>>,
    #[cfg(feature = "mesh")]
    pub behavioral_intel_manager:
        Option<Arc<crate::mesh::behavioral_intel::BehavioralIntelligenceManager>>,
}

#[derive(Clone)]
pub struct SecurityState {
    /// Bcrypt hashes and roles for `[admin].token` and `[admin.api_tokens]`.
    pub admin_bearer_slots: Arc<Vec<synvoid_admin::auth::AdminBearerSlot>>,
    pub csrf_tokens: Arc<RwLock<std::collections::HashMap<String, CsrfTokenData>>>,
    pub sessions: Arc<RwLock<std::collections::HashMap<String, SessionData>>>,
    pub rate_limiter: Option<Arc<AdminRateLimiter>>,
    pub yara_rate_limiter: Option<Arc<YaraRateLimiter>>,
}

pub struct SessionData {
    pub id_hash: String,
    pub created: Instant,
    pub last_used: Instant,
}

#[derive(Clone)]
pub struct MeshState {
    #[cfg(feature = "mesh")]
    pub mesh_transport: Option<Arc<MeshTransport>>,
    #[cfg(feature = "mesh")]
    pub client_audit_manager: Option<Arc<crate::mesh::client_audit::ClientAuditManager>>,
    #[cfg(feature = "mesh")]
    pub org_key_manager: Option<Arc<crate::mesh::org_key_manager::OrgKeyManager>>,
}

#[derive(Clone)]
pub struct HoneypotState {
    pub port_honeypot_controller: Option<Arc<crate::honeypot_port::PortHoneypotController>>,
    pub port_honeypot_runner: Option<Arc<crate::honeypot_port::PortHoneypotRunner>>,
    #[cfg(feature = "icmp-filter")]
    pub icmp_filter: Option<Arc<TokioRwLock<IcmpFilterManager>>>,
}

#[derive(Clone)]
pub struct ProcessState {
    pub config: Arc<TokioRwLock<ConfigManager>>,
    pub process_manager: Option<Arc<ProcessManager>>,
    pub alert_manager: Option<Arc<AlertManager>>,
    pub plugin_manager: Option<Arc<PluginManager>>,
    /// Number of serving workers used to scale their local WAF rate limits.
    pub worker_count: usize,
}

#[derive(Clone)]
pub struct PluginsState {
    pub reload_log: Arc<RwLock<VecDeque<ReloadEvent>>>,
}

#[derive(Clone)]
pub struct AdminState {
    pub metrics: MetricsState,
    pub waf_tracking: WafTrackingState,
    pub security: SecurityState,
    pub mesh: MeshState,
    pub honeypot: HoneypotState,
    pub process: ProcessState,
    pub plugins: PluginsState,
    pub audit: AuditState,
    pub config_versions: ConfigVersionManager,
    pub secure_cookie: bool,
    /// Live DNS health checker, when the worker built a DNS server.
    ///
    /// `/health` reports `dns.capabilities` from this handle. It is the live
    /// checker, not a snapshot: the DNS runtime updates it as listeners bind
    /// and handlers attach, so the endpoint always answers for the current
    /// process.
    #[cfg(feature = "dns")]
    dns_health: Arc<RwLock<Option<Arc<crate::dns::health::DnsHealthChecker>>>>,

    /// Live WAF handle, attached by the worker composition root for health and reload reporting.
    pub waf_handle: Option<crate::waf::WafHandle>,

    /// Routing/upstream reload targets when the data plane has started.
    pub policy_reload_shared: Option<crate::server::PolicyReloadShared>,

    /// Upload-validator capability report attached by composition after
    /// startup. `/health` reports `upload.capabilities` from this handle.
    ///
    /// The report owns the worker's live
    /// [`synvoid_upload::UploadHealth`], so `last_error`/`last_error_at`/
    /// `last_error_stage` are read when `/health` renders; they are not the
    /// startup snapshot. The other capability fields keep their startup
    /// `config_requested` vs `realized` meaning.
    upload_health: Arc<RwLock<Option<Arc<synvoid_upload::UploadCapabilities>>>>,

    /// Honeypot runtime state (disabled, failed, or running) attached after
    /// startup. `/health` reports `honeypot.capabilities` from this handle.
    honeypot_runtime: Arc<RwLock<Option<Arc<crate::honeypot_port::HoneypotRuntime>>>>,

    /// Live honeypot controller attached by composition. The admin control
    /// endpoints read this, never the `HoneypotState` defaults.
    honeypot_controller: Arc<RwLock<Option<Arc<crate::honeypot_port::PortHoneypotController>>>>,

    /// Per-site access-log sinks (audit finding M3, design A).
    ///
    /// `emit` routes a record here first; a site that declares no
    /// `[logging] path` is absent from the registry and keeps the
    /// process-wide behaviour. The reload path reconciles this same handle,
    /// so a reload swaps the files behind it without re-installing a sink.
    site_logs: Arc<crate::log_controller::SiteLogRegistry>,

    pub agent_credentials: synvoid_admin::agent::SharedAgentCredentials,

    /// synvoid-auth store for optional browser username/password login.
    pub browser_auth: Option<Arc<synvoid_auth::AuthManager>>,
    /// Mirrors `[admin.browser_auth].enabled` even when the auth store failed to load.
    pub browser_password_login_enabled: bool,
}

#[derive(Clone)]
pub struct RequestLogEntry {
    pub id: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub response_time_ms: u32,
    pub site_id: String,
    pub user_agent: Option<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

impl RequestLogEntry {
    pub fn new(
        client_ip: String,
        method: String,
        path: String,
        status: u16,
        response_time_ms: u32,
        site_id: String,
        user_agent: Option<String>,
        bytes_sent: u64,
        bytes_received: u64,
    ) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: chrono::Utc::now(),
            client_ip,
            method,
            path,
            status,
            response_time_ms,
            site_id,
            user_agent,
            bytes_sent,
            bytes_received,
        }
    }
}

const MAX_REQUEST_LOGS: usize = 10000;
const MAX_HISTORY_SIZE: usize = 3600;
const MAX_CSRF_TOKENS_PER_SESSION: usize = 10;

// A 32-byte URL-safe base64 token without padding is 43 bytes long. Keep the
// validation bound aligned with `SESSION_ID_BYTES`; a 32-byte token must not
// be rejected merely because its encoded representation is longer than its
// entropy source.
const MAX_SESSION_ID_LENGTH: usize = 43;
const SESSION_ID_BYTES: usize = 32;
const SESSION_TTL_SECS: u64 = 3600;

impl AdminState {
    pub fn new(
        config: Arc<TokioRwLock<ConfigManager>>,
        admin_bearer_slots: Arc<Vec<synvoid_admin::auth::AdminBearerSlot>>,
    ) -> Self {
        Self {
            metrics: MetricsState {
                metrics_broadcaster: Arc::new(Broadcaster::new(100)),
                metrics: Arc::new(RwLock::new(AggregatedMetrics::default())),
                system_resources: Arc::new(RwLock::new(SystemResources::default())),
                metrics_history: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_HISTORY_SIZE))),
                site_metrics: Arc::new(RwLock::new(HashMap::new())),
                start_time: Instant::now(),
                request_logs: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_REQUEST_LOGS))),
                logs_broadcaster: Arc::new(Broadcaster::new(1000)),
                config_write_lock: Arc::new(TokioRwLock::new(())),
            },
            waf_tracking: WafTrackingState {
                probe_tracker: None,
                suspicious_word_tracker: None,
                upstream_error_tracker: None,
                threat_level_manager: None,
                rule_feed_manager: None,
                error_page_theme: None,
                #[cfg(feature = "mesh")]
                yara_rules: None,
                #[cfg(feature = "mesh")]
                behavioral_intel_manager: None,
            },
            security: SecurityState {
                admin_bearer_slots,
                csrf_tokens: Arc::new(RwLock::new(std::collections::HashMap::new())),
                sessions: Arc::new(RwLock::new(std::collections::HashMap::new())),
                rate_limiter: None,
                yara_rate_limiter: None,
            },
            mesh: MeshState {
                #[cfg(feature = "mesh")]
                mesh_transport: None,
                #[cfg(feature = "mesh")]
                client_audit_manager: None,
                #[cfg(feature = "mesh")]
                org_key_manager: None,
            },
            honeypot: HoneypotState {
                port_honeypot_controller: None,
                port_honeypot_runner: None,
                #[cfg(feature = "icmp-filter")]
                icmp_filter: None,
            },
            process: ProcessState {
                config,
                process_manager: None,
                alert_manager: Some(Arc::new(AlertManager::new())),
                plugin_manager: None,
                worker_count: 1,
            },
            plugins: PluginsState {
                reload_log: Arc::new(RwLock::new(VecDeque::new())),
            },
            audit: AuditState::new(),
            config_versions: ConfigVersionManager::new(std::path::PathBuf::new()),
            secure_cookie: true,
            #[cfg(feature = "dns")]
            dns_health: Arc::new(RwLock::new(None)),
            waf_handle: None,
            policy_reload_shared: None,
            upload_health: Arc::new(RwLock::new(None)),
            honeypot_runtime: Arc::new(RwLock::new(None)),
            honeypot_controller: Arc::new(RwLock::new(None)),
            site_logs: crate::log_controller::global_site_log_registry(),
            agent_credentials: synvoid_admin::agent::SharedAgentCredentials::default(),
            browser_auth: None,
            browser_password_login_enabled: false,
        }
    }

    pub fn with_browser_auth(
        mut self,
        auth: Option<Arc<synvoid_auth::AuthManager>>,
        enabled: bool,
    ) -> Self {
        self.browser_auth = auth;
        self.browser_password_login_enabled = enabled;
        self
    }

    pub async fn verify_admin_bearer_token(
        &self,
        token: &str,
    ) -> crate::admin::auth::AdminTokenResult {
        crate::admin::auth::verify_admin_token_against_slots_async(
            token,
            &self.security.admin_bearer_slots,
        )
        .await
    }

    pub fn with_agent_credentials(
        mut self,
        credentials: synvoid_admin::agent::SharedAgentCredentials,
    ) -> Self {
        self.agent_credentials = credentials;
        self
    }

    pub fn with_waf_handle(mut self, handle: crate::waf::WafHandle) -> Self {
        self.waf_handle = Some(handle);
        self
    }

    pub fn with_policy_reload_shared(mut self, shared: crate::server::PolicyReloadShared) -> Self {
        self.policy_reload_shared = Some(shared);
        self
    }

    /// Record how many serving workers the process runs.
    ///
    /// A worker scales its local rate limits by this count at startup; the
    /// admin reload path must scale by the same value or a reload would quietly
    /// change every limit.
    pub fn with_worker_count(mut self, worker_count: usize) -> Self {
        self.process.worker_count = worker_count.max(1);
        self
    }

    pub fn waf_handle(&self) -> Option<crate::waf::WafHandle> {
        self.waf_handle.clone()
    }

    /// Attach the live DNS health checker that `/health` reports from.
    ///
    /// Composition calls this after building the router state and before the
    /// admin listener starts. The handle is the DNS server's own checker, so
    /// realization updates after startup are visible without re-wiring.
    #[cfg(feature = "dns")]
    pub fn set_dns_health(&self, checker: Arc<crate::dns::health::DnsHealthChecker>) {
        *self.dns_health.write() = Some(checker);
    }

    /// The attached DNS health checker, if this worker built a DNS server.
    #[cfg(feature = "dns")]
    pub fn dns_health(&self) -> Option<Arc<crate::dns::health::DnsHealthChecker>> {
        self.dns_health.read().clone()
    }

    /// Attach the upload-validator capability report that `/health` serves.
    pub fn set_upload_health(&self, health: Arc<synvoid_upload::UploadCapabilities>) {
        *self.upload_health.write() = Some(health);
    }

    /// The attached upload-validator capability report, if startup ran.
    pub fn upload_health(&self) -> Option<Arc<synvoid_upload::UploadCapabilities>> {
        self.upload_health.read().clone()
    }

    /// Attach the honeypot runtime state that `/health` serves and the live
    /// controller the admin endpoints command.
    pub fn set_honeypot_runtime(&self, runtime: Arc<crate::honeypot_port::HoneypotRuntime>) {
        *self.honeypot_controller.write() = Some(runtime.controller.clone());
        *self.honeypot_runtime.write() = Some(runtime);
    }

    /// The attached honeypot runtime state, if startup ran.
    pub fn honeypot_runtime(&self) -> Option<Arc<crate::honeypot_port::HoneypotRuntime>> {
        self.honeypot_runtime.read().clone()
    }

    /// The live honeypot controller, if startup ran.
    pub fn honeypot_controller(&self) -> Option<Arc<crate::honeypot_port::PortHoneypotController>> {
        self.honeypot_controller.read().clone()
    }

    /// The process-wide per-site access-log registry.
    ///
    /// Composition and the reload path share this handle, so the sinks a
    /// request writes through are exactly the ones a reload reconciled.
    pub fn site_log_sink(&self) -> Arc<crate::log_controller::SiteLogRegistry> {
        self.site_logs.clone()
    }

    pub fn with_secure_cookie(mut self, secure: bool) -> Self {
        self.secure_cookie = secure;
        self
    }

    pub fn with_config_versions(mut self, config_versions: ConfigVersionManager) -> Self {
        self.config_versions = config_versions;
        self
    }

    pub fn with_audit_dir(mut self, audit_dir: std::path::PathBuf) -> Self {
        self.audit = self.audit.with_audit_dir(audit_dir);
        self
    }

    pub fn load_audit_logs(&self) -> Result<(), String> {
        self.audit.load_recent_entries()
    }

    pub fn with_rate_limiter(mut self, rate_limiter: Option<Arc<AdminRateLimiter>>) -> Self {
        self.security.rate_limiter = rate_limiter;
        self
    }

    pub fn with_yara_rate_limiter(mut self, rate_limiter: Option<Arc<YaraRateLimiter>>) -> Self {
        self.security.yara_rate_limiter = rate_limiter;
        self
    }

    pub fn with_probe_tracker(mut self, tracker: Option<Arc<ProbeTracker>>) -> Self {
        self.waf_tracking.probe_tracker = tracker;
        self
    }

    pub fn with_suspicious_word_tracker(
        mut self,
        tracker: Option<Arc<SuspiciousWordTracker>>,
    ) -> Self {
        self.waf_tracking.suspicious_word_tracker = tracker;
        self
    }

    pub fn with_upstream_error_tracker(
        mut self,
        tracker: Option<Arc<UpstreamErrorTracker>>,
    ) -> Self {
        self.waf_tracking.upstream_error_tracker = tracker;
        self
    }

    pub fn with_threat_level_manager(mut self, manager: Option<Arc<ThreatLevelManager>>) -> Self {
        self.waf_tracking.threat_level_manager = manager;
        self
    }

    pub fn with_rule_feed_manager(mut self, manager: Option<Arc<RuleFeedManagerForWaf>>) -> Self {
        self.waf_tracking.rule_feed_manager = manager;
        self
    }

    pub fn with_error_page_theme(
        mut self,
        theme: Option<Arc<ArcSwap<crate::theme::ThemeConfig>>>,
    ) -> Self {
        self.waf_tracking.error_page_theme = theme;
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_yara_rules(
        mut self,
        manager: Option<Arc<crate::mesh::yara_rules::YaraRulesManager>>,
    ) -> Self {
        self.waf_tracking.yara_rules = manager;
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_behavioral_intel_manager(
        mut self,
        manager: Option<Arc<crate::mesh::behavioral_intel::BehavioralIntelligenceManager>>,
    ) -> Self {
        self.waf_tracking.behavioral_intel_manager = manager;
        self
    }

    pub fn with_process_manager(mut self, manager: Option<Arc<ProcessManager>>) -> Self {
        self.process.process_manager = manager;
        self
    }

    pub fn with_plugin_manager(mut self, manager: Option<Arc<PluginManager>>) -> Self {
        self.process.plugin_manager = manager;
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_mesh_transport(mut self, transport: Option<Arc<MeshTransport>>) -> Self {
        self.mesh.mesh_transport = transport;
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_org_key_manager(
        mut self,
        manager: Option<Arc<crate::mesh::org_key_manager::OrgKeyManager>>,
    ) -> Self {
        self.mesh.org_key_manager = manager;
        self
    }

    #[cfg(feature = "mesh")]
    pub fn with_client_audit_manager(
        mut self,
        manager: Option<Arc<crate::mesh::client_audit::ClientAuditManager>>,
    ) -> Self {
        self.mesh.client_audit_manager = manager;
        self
    }

    #[cfg(feature = "icmp-filter")]
    pub fn with_icmp_filter(mut self, filter: Option<Arc<TokioRwLock<IcmpFilterManager>>>) -> Self {
        self.honeypot.icmp_filter = filter;
        self
    }

    pub fn with_port_honeypot_controller(
        mut self,
        controller: Option<Arc<crate::honeypot_port::PortHoneypotController>>,
    ) -> Self {
        self.honeypot.port_honeypot_controller = controller;
        self
    }

    pub fn with_port_honeypot_runner(
        mut self,
        runner: Option<Arc<crate::honeypot_port::PortHoneypotRunner>>,
    ) -> Self {
        self.honeypot.port_honeypot_runner = runner;
        self
    }

    pub fn with_honeypot_state(
        mut self,
        controller: Option<Arc<crate::honeypot_port::PortHoneypotController>>,
        runner: Option<Arc<crate::honeypot_port::PortHoneypotRunner>>,
    ) -> Self {
        self.honeypot.port_honeypot_controller = controller;
        self.honeypot.port_honeypot_runner = runner;
        self
    }

    #[cfg(not(feature = "icmp-filter"))]
    pub fn with_icmp_filter(self, _filter: Option<Arc<TokioRwLock<()>>>) -> Self {
        self
    }

    pub fn probe_tracker(&self) -> Option<&Arc<ProbeTracker>> {
        self.waf_tracking.probe_tracker.as_ref()
    }

    pub fn suspicious_word_tracker(&self) -> Option<&Arc<SuspiciousWordTracker>> {
        self.waf_tracking.suspicious_word_tracker.as_ref()
    }

    pub fn upstream_error_tracker(&self) -> Option<&Arc<UpstreamErrorTracker>> {
        self.waf_tracking.upstream_error_tracker.as_ref()
    }

    pub fn threat_level_manager(&self) -> Option<&Arc<ThreatLevelManager>> {
        self.waf_tracking.threat_level_manager.as_ref()
    }

    #[cfg(feature = "icmp-filter")]
    pub fn icmp_filter(&self) -> Option<&Arc<TokioRwLock<IcmpFilterManager>>> {
        self.honeypot.icmp_filter.as_ref()
    }

    pub fn update_metrics(&self, metrics: AggregatedMetrics) {
        *self.metrics.metrics.write() = metrics;
    }

    pub fn get_metrics(&self) -> AggregatedMetrics {
        self.metrics.metrics.read().clone()
    }

    #[cfg(feature = "mesh")]
    pub async fn setup_site_config_sync(&self) {
        let mesh_transport = match &self.mesh.mesh_transport {
            Some(t) => t.clone(),
            None => {
                tracing::debug!("No mesh transport available for site config sync");
                return;
            }
        };

        let (tx, mut rx) = tokio::sync::mpsc::channel::<(
            String,
            Option<String>,
            Option<crate::mesh::protocol::ProxyCachePreferences>,
        )>(32);
        mesh_transport.set_site_config_sync_callback(tx);

        let config = self.process.config.clone();
        let config_write_lock = self.metrics.config_write_lock.clone();
        let policy_reload = self.policy_reload_shared.clone();

        tokio::spawn(async move {
            while let Some((site_id, config_json, proxy_cache_preferences)) = rx.recv().await {
                tracing::info!("Received site config sync for site: {}", site_id);

                let config_path = {
                    let cfg = config.read().await;
                    synvoid_config::site_config_sync::site_config_path(&cfg.sites_dir, &site_id)
                };

                let touched = std::slice::from_ref(&site_id);

                match config_json {
                    None => {
                        let _guard = config_write_lock.write().await;
                        if let Err(e) = tokio::fs::remove_file(&config_path).await {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                tracing::error!(
                                    "Failed to remove synced site config for {}: {}",
                                    site_id,
                                    e
                                );
                                continue;
                            }
                        }
                        let mut cfg = config.write().await;
                        cfg.sites.remove(&site_id);
                        drop(cfg);
                        drop(_guard);
                        tracing::info!("Removed synced site {}", site_id);
                    }
                    Some(body) => {
                        let final_config_json = if let Some(prefs) = proxy_cache_preferences {
                            match serde_json::from_str::<serde_json::Value>(&body) {
                                Ok(mut config) => {
                                    let prefs_obj =
                                        serde_json::to_value(&prefs).unwrap_or_default();
                                    config["proxy_cache_preferences"] = prefs_obj;
                                    serde_json::to_string(&config).unwrap_or(body.clone())
                                }
                                Err(_) => body.clone(),
                            }
                        } else {
                            body.clone()
                        };

                        {
                            let _guard = config_write_lock.write().await;
                            if let Err(e) = super::handlers::common::write_config_file_secure(
                                &config_path,
                                &final_config_json,
                            )
                            .await
                            {
                                tracing::error!(
                                    "Failed to write synced site config for {}: {}",
                                    site_id,
                                    e
                                );
                                continue;
                            }
                        }

                        let mut cfg = config.write().await;
                        if let Err(e) = cfg.load_site(config_path.clone()) {
                            tracing::error!(
                                "Failed to reload synced site config for {}: {}",
                                site_id,
                                e
                            );
                        } else {
                            tracing::info!(
                                "Successfully applied synced site config for {}",
                                site_id
                            );
                            crate::http::invalidate_image_rights_cache_for_site(&site_id);
                        }
                    }
                }

                let (main, sites) = {
                    let cfg = config.read().await;
                    (cfg.main.clone(), cfg.sites.clone())
                };
                let _ = crate::server::site_routing_apply::apply_if_attached(
                    &main,
                    sites,
                    policy_reload.as_ref(),
                    touched,
                );
            }
        });
    }

    pub fn update_system_resources(&self, resources: SystemResources) {
        *self.metrics.system_resources.write() = resources;
    }

    pub fn get_system_resources(&self) -> SystemResources {
        (*self.metrics.system_resources.read()).clone()
    }

    pub fn add_metrics_to_history(&self, metrics: AggregatedMetrics) {
        let mut history = self.metrics.metrics_history.write();
        if history.len() >= MAX_HISTORY_SIZE {
            history.pop_front();
        }
        history.push_back(metrics);
    }

    pub fn get_metrics_history(&self, seconds: u64) -> Vec<AggregatedMetrics> {
        let history = self.metrics.metrics_history.read();
        let count = seconds.min(MAX_HISTORY_SIZE as u64) as usize;
        let start = if history.len() > count {
            history.len() - count
        } else {
            0
        };
        history.iter().skip(start).cloned().collect()
    }

    pub fn update_site_metrics(&self, site_metrics: HashMap<String, SiteMetricsPayload>) {
        *self.metrics.site_metrics.write() = site_metrics;
    }

    pub fn get_site_metrics(&self) -> HashMap<String, SiteMetricsPayload> {
        self.metrics.site_metrics.read().clone()
    }

    pub fn add_request_log(&self, entry: RequestLogEntry) {
        let mut logs = self.metrics.request_logs.write();
        if logs.len() >= MAX_REQUEST_LOGS {
            logs.pop_front();
        }
        logs.push_back(entry);
    }

    pub fn get_request_logs(
        &self,
        site_id: Option<&str>,
        method: Option<&str>,
        status_prefix: Option<&str>,
        search: Option<&str>,
        from_timestamp: Option<chrono::DateTime<chrono::Utc>>,
        to_timestamp: Option<chrono::DateTime<chrono::Utc>>,
        limit: usize,
        offset: usize,
    ) -> (Vec<RequestLogEntry>, usize, bool) {
        let logs = self.metrics.request_logs.read();

        let filtered: Vec<RequestLogEntry> = logs
            .iter()
            .filter(|log| {
                if let Some(site_id) = site_id {
                    if log.site_id != site_id {
                        return false;
                    }
                }
                if let Some(method) = method {
                    if !log.method.eq_ignore_ascii_case(method) {
                        return false;
                    }
                }
                if let Some(prefix) = status_prefix {
                    let status_str = log.status.to_string();
                    if !status_str.starts_with(prefix) {
                        return false;
                    }
                }
                if let Some(search) = search {
                    let search_lower = search.to_lowercase();
                    if !log.path.to_lowercase().contains(&search_lower)
                        && !log.client_ip.contains(&search_lower)
                    {
                        return false;
                    }
                }
                if let Some(from) = from_timestamp {
                    if log.timestamp < from {
                        return false;
                    }
                }
                if let Some(to) = to_timestamp {
                    if log.timestamp > to {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        let total = filtered.len();
        let has_more = offset + limit < total;
        let result: Vec<RequestLogEntry> = filtered.into_iter().skip(offset).take(limit).collect();

        (result, total, has_more)
    }

    pub fn uptime(&self) -> u64 {
        self.metrics.start_time.elapsed().as_secs()
    }

    pub fn validate_csrf(&self, token: &str, session_id: &str) -> bool {
        use std::time::Duration;

        let now = Instant::now();
        let mut csrf_tokens = self.security.csrf_tokens.write();
        let session_hash = hex::encode(sha2::Sha256::digest(session_id));

        let valid = csrf_tokens.get(token).is_some_and(|valid_token| {
            now.duration_since(valid_token.created) < Duration::from_secs(3600)
                && bool::from(
                    valid_token
                        .session_id_hash
                        .as_bytes()
                        .ct_eq(session_hash.as_bytes()),
                )
        });

        if valid {
            csrf_tokens.remove(token);
            return true;
        }

        false
    }

    pub fn generate_csrf_token(&self, session_id: String) -> String {
        use uuid::Uuid;

        let token = Uuid::new_v4().to_string();
        let session_hash = hex::encode(sha2::Sha256::digest(&session_id));

        {
            let mut tokens = self.security.csrf_tokens.write();
            let count_for_session = tokens
                .iter()
                .filter(|(_, v)| v.session_id_hash == session_hash)
                .count();
            if count_for_session >= MAX_CSRF_TOKENS_PER_SESSION {
                let mut to_remove: Vec<_> = tokens
                    .iter()
                    .filter(|(_, v)| v.session_id_hash == session_hash)
                    .map(|(k, v)| (k.clone(), v.created))
                    .collect();
                to_remove.sort_by_key(|(_, created)| *created);
                let to_remove_count = count_for_session - MAX_CSRF_TOKENS_PER_SESSION + 1;
                for (key, _) in to_remove.into_iter().take(to_remove_count) {
                    tokens.remove(&key);
                }
            }
            tokens.insert(token.clone(), CsrfTokenData::new(&session_id));
        }

        token
    }

    pub fn invalidate_csrf_tokens_for_session(&self, session_id: &str) {
        let session_hash = hex::encode(sha2::Sha256::digest(session_id));
        let mut tokens = self.security.csrf_tokens.write();
        tokens.retain(|_, v| v.session_id_hash != session_hash);
    }

    pub fn cleanup_expired_csrf_tokens(&self) {
        use std::time::Duration;

        let now = Instant::now();
        let mut tokens = self.security.csrf_tokens.write();

        tokens.retain(|_, v| now.duration_since(v.created) < Duration::from_secs(3600));
    }

    pub fn create_session(&self) -> String {
        use std::time::Duration;

        let mut rng = rand::rng();
        let mut bytes = [0u8; SESSION_ID_BYTES];
        rand::Rng::fill(&mut rng, &mut bytes);

        let session_id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);

        let id_hash = hex::encode(sha2::Sha256::digest(session_id.as_bytes()));

        {
            let mut sessions = self.security.sessions.write();
            let now = Instant::now();

            if sessions.len() >= 10000 {
                sessions.retain(|_, v| {
                    now.duration_since(v.last_used) < Duration::from_secs(SESSION_TTL_SECS)
                });
            }

            sessions.insert(
                session_id.clone(),
                SessionData {
                    id_hash,
                    created: now,
                    last_used: now,
                },
            );
        }

        session_id
    }

    pub fn validate_session(&self, session_id: &str) -> bool {
        use std::time::Duration;

        if session_id.len() > MAX_SESSION_ID_LENGTH {
            return false;
        }

        let now = Instant::now();
        let mut sessions = self.security.sessions.write();

        if let Some(session) = sessions.get_mut(session_id) {
            if now.duration_since(session.last_used) < Duration::from_secs(SESSION_TTL_SECS) {
                session.last_used = now;
                return true;
            }
        }

        false
    }

    pub fn invalidate_session(&self, session_id: &str) {
        let mut sessions = self.security.sessions.write();
        sessions.remove(session_id);
    }

    pub fn cleanup_expired_sessions(&self) {
        use std::time::Duration;

        let now = Instant::now();
        let mut sessions = self.security.sessions.write();
        sessions
            .retain(|_, v| now.duration_since(v.last_used) < Duration::from_secs(SESSION_TTL_SECS));
    }

    pub fn session_id_hash(session_id: &str) -> String {
        hex::encode(sha2::Sha256::digest(session_id.as_bytes()))
    }
}

/// `synvoid_http::RequestLogSink` for the request path: the narrow seam
/// through which the neutral pipeline records into this state without
/// naming `AdminState`. Wired by the composition root
/// (`src/server/listener_tasks.rs`); the gates (enabled, category,
/// rate-limit) already ran in `send_request_log_with_sink`.
impl RequestLogSink for AdminState {
    fn emit(&self, record: RequestLogRecord<'_>) {
        let entry = RequestLogEntry::new(
            record.client_ip.to_string(),
            record.method.to_string(),
            record.path.to_string(),
            record.status,
            record.latency_ms.min(u32::MAX as u64) as u32,
            record.site_id.to_string(),
            record.user_agent.map(|s| s.to_string()),
            0,
            0,
        );
        // The WAF-logs tab streams this broadcaster over `/api/ws/logs`;
        // the payload matches the UI `LogEntry` shape it parses.
        let level = if entry.status >= 500 {
            "error"
        } else if entry.status >= 400 {
            "warn"
        } else {
            "info"
        };
        let line = serde_json::json!({
            "timestamp": entry.timestamp.to_rfc3339(),
            "level": level,
            "site_id": entry.site_id,
            "message": format!(
                "{} {} -> {} ({} ms)",
                entry.method, entry.path, entry.status, entry.response_time_ms
            ),
            "client_ip": entry.client_ip,
            "path": entry.path,
            "status": entry.status,
        });
        let payload = line.to_string();
        // M3 design A: a site that declares `[logging] path` writes its own
        // access-log line before `add_request_log` consumes the record. A
        // site with no sink is absent from the registry, so it pays one
        // lookup and keeps today's single process-wide behaviour.
        if let Some(sink) = self.site_logs.sink(&entry.site_id) {
            let site_line = site_access_log_line(&sink.spec().format, &entry, &payload);
            self.site_logs.dispatch(&entry.site_id, &site_line);
        }
        self.metrics.logs_broadcaster.broadcast(payload);
        self.add_request_log(entry);
    }
}

/// One access-log line for a site that owns its file (M3 design A).
///
/// `combined` uses the NCSA shape with `-` for the two fields the
/// `synvoid_http::RequestLogRecord` does not carry (bytes and referer). Every
/// other declared format gets the same JSON object the admin broadcast
/// publishes, so a site log and the UI cannot describe one request
/// differently.
fn site_access_log_line(format: &str, entry: &RequestLogEntry, payload: &str) -> String {
    if format.eq_ignore_ascii_case("combined") {
        format!(
            "{} - - [{}] \"{} {} HTTP/1.1\" {} - \"-\" \"{}\"",
            entry.client_ip,
            entry.timestamp.to_rfc3339(),
            entry.method,
            entry.path,
            entry.status,
            entry.user_agent.as_deref().unwrap_or("-"),
        )
    } else {
        payload.to_string()
    }
}

impl synvoid_admin::handlers::state::AdminStateProvider for AdminState {
    fn get_metrics(&self) -> synvoid_admin::handlers::state::AggregatedMetrics {
        let m = self.metrics.metrics.read().clone();
        synvoid_admin::handlers::state::AggregatedMetrics {
            total_requests: m.total_requests,
            blocked: m.blocked,
            challenged: m.challenged,
            proxied: m.proxied,
            errors: m.errors,
            current_concurrent: m.current_concurrent,
            peak_concurrent: m.peak_concurrent,
            avg_latency_ms: m.avg_latency_ms,
            p50_latency_ms: m.p50_latency_ms,
            p95_latency_ms: m.p95_latency_ms,
            p99_latency_ms: m.p99_latency_ms,
            uptime_secs: m.uptime_secs,
            memory_bytes: m.memory_bytes,
            cpu_percent: m.cpu_percent,
            requests_per_second: m.requests_per_second,
            blocked_per_second: m.blocked_per_second,
            healthy_backends: m.healthy_backends,
            unhealthy_backends: m.unhealthy_backends,
            healthy_workers: m.healthy_workers,
            unhealthy_workers: m.unhealthy_workers,
            blocked_by_type: m.blocked_by_type,
            metrics_timestamp_ms: m.metrics_timestamp_ms,
        }
    }

    fn get_site_metrics(
        &self,
    ) -> std::collections::HashMap<String, crate::metrics::SiteMetricsPayload> {
        self.metrics.site_metrics.read().clone()
    }

    fn get_metrics_history(
        &self,
        seconds: u64,
    ) -> Vec<synvoid_admin::handlers::state::AggregatedMetrics> {
        let history = self.metrics.metrics_history.read();
        let count = seconds.min(MAX_HISTORY_SIZE as u64) as usize;
        let start = if history.len() > count {
            history.len() - count
        } else {
            0
        };
        history
            .iter()
            .skip(start)
            .map(|m| synvoid_admin::handlers::state::AggregatedMetrics {
                total_requests: m.total_requests,
                blocked: m.blocked,
                challenged: m.challenged,
                proxied: m.proxied,
                errors: m.errors,
                current_concurrent: m.current_concurrent,
                peak_concurrent: m.peak_concurrent,
                avg_latency_ms: m.avg_latency_ms,
                p50_latency_ms: m.p50_latency_ms,
                p95_latency_ms: m.p95_latency_ms,
                p99_latency_ms: m.p99_latency_ms,
                uptime_secs: m.uptime_secs,
                memory_bytes: m.memory_bytes,
                cpu_percent: m.cpu_percent,
                requests_per_second: m.requests_per_second,
                blocked_per_second: m.blocked_per_second,
                healthy_backends: m.healthy_backends,
                unhealthy_backends: m.unhealthy_backends,
                healthy_workers: m.healthy_workers,
                unhealthy_workers: m.unhealthy_workers,
                blocked_by_type: m.blocked_by_type.clone(),
                metrics_timestamp_ms: m.metrics_timestamp_ms,
            })
            .collect()
    }

    fn get_system_resources(&self) -> synvoid_admin::handlers::state::SystemResources {
        let r = self.metrics.system_resources.read().clone();
        synvoid_admin::handlers::state::SystemResources {
            memory_used_mb: r.memory_used_mb,
            memory_total_mb: r.memory_total_mb,
            cpu_usage_percent: r.cpu_usage_percent,
            time_validation_errors: r.time_validation_errors,
        }
    }

    fn uptime(&self) -> u64 {
        self.metrics.start_time.elapsed().as_secs()
    }

    fn get_request_logs(
        &self,
        site_id: Option<&str>,
        method: Option<&str>,
        status_prefix: Option<&str>,
        search: Option<&str>,
        from_timestamp: Option<chrono::DateTime<chrono::Utc>>,
        to_timestamp: Option<chrono::DateTime<chrono::Utc>>,
        limit: usize,
        offset: usize,
    ) -> (
        Vec<synvoid_admin::handlers::state::RequestLogEntry>,
        usize,
        bool,
    ) {
        let logs = self.metrics.request_logs.read();

        let filtered: Vec<synvoid_admin::handlers::state::RequestLogEntry> = logs
            .iter()
            .filter(|log| {
                if let Some(site_id) = site_id {
                    if log.site_id != site_id {
                        return false;
                    }
                }
                if let Some(method) = method {
                    if !log.method.eq_ignore_ascii_case(method) {
                        return false;
                    }
                }
                if let Some(prefix) = status_prefix {
                    let status_str = log.status.to_string();
                    if !status_str.starts_with(prefix) {
                        return false;
                    }
                }
                if let Some(search) = search {
                    let search_lower = search.to_lowercase();
                    if !log.path.to_lowercase().contains(&search_lower)
                        && !log.client_ip.contains(&search_lower)
                    {
                        return false;
                    }
                }
                if let Some(from) = from_timestamp {
                    if log.timestamp < from {
                        return false;
                    }
                }
                if let Some(to) = to_timestamp {
                    if log.timestamp > to {
                        return false;
                    }
                }
                true
            })
            .map(|log| synvoid_admin::handlers::state::RequestLogEntry {
                id: log.id.clone(),
                timestamp: log.timestamp,
                client_ip: log.client_ip.clone(),
                method: log.method.clone(),
                path: log.path.clone(),
                status: log.status,
                response_time_ms: log.response_time_ms,
                site_id: log.site_id.clone(),
                user_agent: log.user_agent.clone(),
                bytes_sent: log.bytes_sent,
                bytes_received: log.bytes_received,
            })
            .collect();

        let total = filtered.len();
        let has_more = offset + limit < total;
        let result = filtered.into_iter().skip(offset).take(limit).collect();

        (result, total, has_more)
    }

    fn probe_tracker(&self) -> Option<&std::sync::Arc<crate::waf::ProbeTracker>> {
        self.waf_tracking.probe_tracker.as_ref()
    }

    fn suspicious_word_tracker(
        &self,
    ) -> Option<&std::sync::Arc<crate::waf::SuspiciousWordTracker>> {
        self.waf_tracking.suspicious_word_tracker.as_ref()
    }

    fn upstream_error_tracker(&self) -> Option<&std::sync::Arc<crate::waf::UpstreamErrorTracker>> {
        self.waf_tracking.upstream_error_tracker.as_ref()
    }

    fn process_manager(&self) -> Option<&std::sync::Arc<crate::process::ProcessManager>> {
        self.process.process_manager.as_ref()
    }

    fn config(&self) -> std::sync::Arc<TokioRwLock<ConfigManager>> {
        self.process.config.clone()
    }

    fn get_audit_logs(
        &self,
        limit: usize,
        offset: usize,
    ) -> Vec<synvoid_admin::handlers::state::AuditLog> {
        self.audit
            .get_logs(limit, offset)
            .into_iter()
            .map(|log| synvoid_admin::handlers::state::AuditLog {
                id: log.id,
                timestamp: log.timestamp,
                user_id: log.user_id,
                username: log.username,
                action: log.action,
                target_resource: log.target_resource,
                client_ip: log.client_ip,
                user_agent: log.user_agent,
                details: log.details,
                success: log.success,
            })
            .collect()
    }

    fn get_audit_logs_for_user(
        &self,
        username: &str,
        limit: usize,
    ) -> Vec<synvoid_admin::handlers::state::AuditLog> {
        self.audit
            .get_logs_for_user(username, limit)
            .into_iter()
            .map(|log| synvoid_admin::handlers::state::AuditLog {
                id: log.id,
                timestamp: log.timestamp,
                user_id: log.user_id,
                username: log.username,
                action: log.action,
                target_resource: log.target_resource,
                client_ip: log.client_ip,
                user_agent: log.user_agent,
                details: log.details,
                success: log.success,
            })
            .collect()
    }

    fn get_audit_logs_for_resource(
        &self,
        resource: &str,
        limit: usize,
    ) -> Vec<synvoid_admin::handlers::state::AuditLog> {
        self.audit
            .get_logs_for_resource(resource, limit)
            .into_iter()
            .map(|log| synvoid_admin::handlers::state::AuditLog {
                id: log.id,
                timestamp: log.timestamp,
                user_id: log.user_id,
                username: log.username,
                action: log.action,
                target_resource: log.target_resource,
                client_ip: log.client_ip,
                user_agent: log.user_agent,
                details: log.details,
                success: log.success,
            })
            .collect()
    }

    fn audit_log_count(&self) -> usize {
        self.audit.count()
    }

    fn log_admin_audit_event(&self, event: &synvoid_core::admin_mutation::AdminAuditEvent) {
        self.audit.log_audit_event(event);
    }
}

pub struct CsrfTokenData {
    pub created: Instant,
    pub session_id_hash: String,
}

impl CsrfTokenData {
    fn new(session_id: &str) -> Self {
        let session_id_hash = hex::encode(sha2::Sha256::digest(session_id));
        Self {
            created: Instant::now(),
            session_id_hash,
        }
    }
}

static CURRENT_CONNECTIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn get_current_connections() -> u64 {
    CURRENT_CONNECTIONS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_current_connections(count: u64) {
    CURRENT_CONNECTIONS.store(count, std::sync::atomic::Ordering::Relaxed);
}

pub fn get_cpu_memory_usage() -> (f32, f32) {
    let mut sys = sysinfo::System::new_all();
    sys.refresh_all();
    let cpus = sys.cpus();
    let cpu_percent = if !cpus.is_empty() {
        cpus.iter().map(|c| c.cpu_usage()).sum::<f32>() / cpus.len() as f32
    } else {
        0.0
    };
    let memory_percent = if sys.total_memory() > 0 {
        (sys.used_memory() as f32 / sys.total_memory() as f32) * 100.0
    } else {
        0.0
    };
    (cpu_percent, memory_percent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_state() -> AdminState {
        let config_dir = std::env::temp_dir();
        let config = Arc::new(TokioRwLock::new(crate::config::ConfigManager::new(
            config_dir,
        )));
        AdminState::new(config, crate::admin::test_admin_bearer_slots())
    }

    /// M3 design A hook: a record whose site owns a `[logging] path` reaches
    /// that file through `AdminState::emit`, and the registry the reload path
    /// reconciles is the same one the request path writes through.
    #[tokio::test]
    async fn emit_routes_a_site_record_to_its_own_file() {
        let state = create_test_state();
        let registry = state.site_log_sink();
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("blog.access.log");
        registry.reconcile(&HashMap::from([(
            "blog".to_string(),
            crate::log_controller::SiteLogSpec {
                path: path.clone(),
                rotation: crate::config::site::SiteLogRotation::None,
                max_size_bytes: 256 * 1024 * 1024,
                keep: 7,
                format: "combined".to_string(),
            },
        )]));

        state.emit(RequestLogRecord {
            client_ip: std::net::IpAddr::from([127, 0, 0, 1]),
            method: "GET",
            path: "/hello",
            status: 200,
            latency_ms: 4,
            site_id: "blog",
            user_agent: Some("probe/1.0"),
            is_internal: false,
        });

        let mut seen = String::new();
        for _ in 0..400 {
            seen = std::fs::read_to_string(&path).unwrap_or_default();
            if seen.contains("GET /hello") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // Leave the shared registry empty for the rest of the test binary.
        registry.reconcile(&HashMap::new());

        assert!(seen.contains("GET /hello"), "{seen:?}");
        assert!(seen.contains("probe/1.0"), "{seen:?}");
        assert!(seen.contains(" 200 "), "{seen:?}");
    }

    #[test]
    fn test_csrf_token_generation() {
        let state = create_test_state();
        let session_id = "test-session-123";

        let token = state.generate_csrf_token(session_id.to_string());
        assert!(!token.is_empty());
        assert_eq!(token.len(), 36);
    }

    #[test]
    fn test_created_session_can_be_validated() {
        let state = create_test_state();
        let session_id = state.create_session();

        assert_eq!(session_id.len(), 43);
        assert!(state.validate_session(&session_id));
    }

    #[test]
    fn test_csrf_token_generation_multiple_per_session() {
        let state = create_test_state();
        let session_id = "test-session-456";

        let tokens: Vec<String> = (0..5)
            .map(|_| state.generate_csrf_token(session_id.to_string()))
            .collect();

        for token in &tokens {
            assert!(state.validate_csrf(token, session_id));
        }
    }

    #[test]
    fn test_csrf_token_validation_valid() {
        let state = create_test_state();
        let session_id = "valid-session";

        let token = state.generate_csrf_token(session_id.to_string());
        assert!(state.validate_csrf(&token, session_id));
        assert!(!state.validate_csrf(&token, session_id));
    }

    #[test]
    fn test_csrf_token_is_single_use() {
        let state = create_test_state();
        let session_id = "single-use-session";
        let token = state.generate_csrf_token(session_id.to_string());

        assert!(state.validate_csrf(&token, session_id));
        assert!(!state.validate_csrf(&token, session_id));
    }

    #[test]
    fn test_csrf_token_validation_invalid_token() {
        let state = create_test_state();
        let session_id = "some-session";

        let _token = state.generate_csrf_token(session_id.to_string());
        assert!(!state.validate_csrf("invalid-token", session_id));
    }

    #[test]
    fn test_csrf_token_validation_wrong_session() {
        let state = create_test_state();

        let token = state.generate_csrf_token("session-a".to_string());
        assert!(!state.validate_csrf(&token, "session-b"));
    }

    #[test]
    fn test_csrf_token_max_per_session() {
        let state = create_test_state();
        let session_id = "limited-session";
        let session_hash = hex::encode(sha2::Sha256::digest(session_id));

        for _ in 0..15 {
            let _ = state.generate_csrf_token(session_id.to_string());
        }

        let tokens = state.security.csrf_tokens.read();
        let count_for_session = tokens
            .iter()
            .filter(|(_, v)| v.session_id_hash == session_hash)
            .count();
        assert_eq!(count_for_session, MAX_CSRF_TOKENS_PER_SESSION);
    }

    #[test]
    fn test_invalidate_csrf_tokens_for_session() {
        let state = create_test_state();
        let session_id = "to-invalidate";
        let _session_hash = hex::encode(sha2::Sha256::digest(session_id));

        state.generate_csrf_token(session_id.to_string());
        state.generate_csrf_token(session_id.to_string());

        state.invalidate_csrf_tokens_for_session(session_id);

        let tokens = state.security.csrf_tokens.read();
        assert_eq!(tokens.len(), 0);
    }

    #[test]
    fn test_cleanup_expired_csrf_tokens() {
        let state = create_test_state();
        let session_id = "cleanup-test";

        state.generate_csrf_token(session_id.to_string());

        state.cleanup_expired_csrf_tokens();
        assert_eq!(state.security.csrf_tokens.read().len(), 1);
    }

    #[test]
    fn test_admin_rate_limiter_check_allowed() {
        let limiter = AdminRateLimiter::new(100, 10);
        let ip = "192.168.1.1";

        for _ in 0..100 {
            assert!(limiter.check(ip));
        }
    }

    #[test]
    fn test_admin_rate_limiter_multiple_ips() {
        let limiter = AdminRateLimiter::new(100, 10);

        assert!(limiter.check("192.168.1.1"));
        assert!(limiter.check("192.168.1.2"));
        assert!(limiter.check("192.168.1.3"));
    }

    #[test]
    fn test_admin_rate_limiter_cleanup() {
        let limiter = AdminRateLimiter::new(10, 1);
        let ip = "10.0.0.1";

        limiter.check(ip);
        limiter.check(ip);

        limiter.cleanup();

        assert!(limiter.check(ip));
    }

    #[test]
    fn test_yara_rate_limiter_operations() {
        let limiter = YaraRateLimiter::default_for_yara();
        let ip = "192.168.1.100";

        assert!(limiter.check(ip, YaraRateLimitOp::Submit));
        assert!(limiter.check(ip, YaraRateLimitOp::BroadcastApply));
        assert!(limiter.check(ip, YaraRateLimitOp::ApproveReject));
        assert!(limiter.check(ip, YaraRateLimitOp::StatusList));
    }

    #[test]
    fn test_yara_rate_limiter_separate_limits() {
        let limiter = YaraRateLimiter::new(2, 3, 4, 5);
        let ip = "test-ip";

        assert!(limiter.check(ip, YaraRateLimitOp::Submit));
        assert!(limiter.check(ip, YaraRateLimitOp::BroadcastApply));
        assert!(limiter.check(ip, YaraRateLimitOp::ApproveReject));
        assert!(limiter.check(ip, YaraRateLimitOp::StatusList));
    }

    #[test]
    fn test_csrf_token_data_creation() {
        let data = CsrfTokenData::new("session-xyz");
        let expected_hash = hex::encode(sha2::Sha256::digest("session-xyz"));
        assert_eq!(data.session_id_hash, expected_hash);
        assert!(data.created <= Instant::now());
    }

    #[test]
    fn test_request_log_entry_new() {
        let entry = RequestLogEntry::new(
            "192.168.1.1".to_string(),
            "GET".to_string(),
            "/test".to_string(),
            200,
            50,
            "site1".to_string(),
            Some("Mozilla/5.0".to_string()),
            1024,
            0,
        );

        assert!(!entry.id.is_empty());
        assert_eq!(entry.client_ip, "192.168.1.1");
        assert_eq!(entry.method, "GET");
        assert_eq!(entry.path, "/test");
        assert_eq!(entry.status, 200);
        assert_eq!(entry.response_time_ms, 50);
    }

    #[test]
    fn test_request_log_entry_id_unique() {
        let entry1 = RequestLogEntry::new(
            "10.0.0.1".to_string(),
            "POST".to_string(),
            "/api".to_string(),
            201,
            100,
            "site2".to_string(),
            None,
            500,
            100,
        );

        let entry2 = RequestLogEntry::new(
            "10.0.0.2".to_string(),
            "POST".to_string(),
            "/api".to_string(),
            201,
            100,
            "site2".to_string(),
            None,
            500,
            100,
        );

        assert_ne!(entry1.id, entry2.id);
    }

    #[test]
    fn test_admin_state_secure_cookie_defaults_to_true() {
        let state = create_test_state();
        assert!(state.secure_cookie, "secure_cookie should default to true");
    }

    #[test]
    fn test_admin_config_secure_cookie_default_is_true() {
        let config = crate::config::admin::AdminConfig::default();
        assert!(
            config.secure_cookie,
            "AdminConfig.secure_cookie should default to true"
        );
    }

    #[test]
    fn test_aggregated_metrics_threat_level_default() {
        let metrics = AggregatedMetrics::default();
        assert_eq!(metrics.threat_level, None);
        assert!(!metrics.threat_level_is_manual);
    }

    #[test]
    fn test_aggregated_metrics_threat_level_serialization() {
        let metrics = AggregatedMetrics {
            threat_level: Some(3),
            threat_level_is_manual: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&metrics).unwrap();
        assert!(json.contains("\"threat_level\":3"));
        assert!(json.contains("\"threat_level_is_manual\":true"));
    }

    #[test]
    fn test_aggregated_metrics_threat_level_deserialization_backward_compat() {
        let json = r#"{"total_requests":100,"blocked":5,"challenged":0,"proxied":0,"errors":0,"current_concurrent":0,"peak_concurrent":0,"avg_latency_ms":0.0,"p50_latency_ms":0.0,"p95_latency_ms":0.0,"p99_latency_ms":0.0,"uptime_secs":0,"memory_bytes":0,"cpu_percent":0.0,"requests_per_second":0.0,"blocked_per_second":0.0,"healthy_backends":0,"unhealthy_backends":0,"healthy_workers":0,"unhealthy_workers":0,"blocked_by_type":{},"metrics_timestamp_ms":0,"threat_level":2,"threat_level_is_manual":false}"#;
        let metrics: AggregatedMetrics = serde_json::from_str(json).unwrap();
        assert_eq!(metrics.threat_level, Some(2));
        assert!(!metrics.threat_level_is_manual);
        assert_eq!(metrics.total_requests, 100);
    }

    #[test]
    fn test_aggregated_metrics_threat_level_missing_fields_default() {
        let json = r#"{"total_requests":42,"blocked":0,"challenged":0,"proxied":0,"errors":0,"current_concurrent":0,"peak_concurrent":0,"avg_latency_ms":0.0,"p50_latency_ms":0.0,"p95_latency_ms":0.0,"p99_latency_ms":0.0,"uptime_secs":0,"memory_bytes":0,"cpu_percent":0.0,"requests_per_second":0.0,"blocked_per_second":0.0,"healthy_backends":0,"unhealthy_backends":0,"healthy_workers":0,"unhealthy_workers":0,"blocked_by_type":{},"metrics_timestamp_ms":0}"#;
        let metrics: AggregatedMetrics = serde_json::from_str(json).unwrap();
        assert_eq!(metrics.threat_level, None);
        assert!(!metrics.threat_level_is_manual);
        assert_eq!(metrics.total_requests, 42);
    }

    #[test]
    fn test_aggregated_metrics_history_cap() {
        let state = create_test_state();
        let mut metrics_vec = Vec::new();
        for i in 0..5 {
            let m = AggregatedMetrics {
                total_requests: i,
                threat_level: Some(1),
                ..Default::default()
            };
            state.add_metrics_to_history(m);
            metrics_vec.push(i);
        }
        let history = state.get_metrics_history(3600);
        assert!(!history.is_empty());
    }
}
