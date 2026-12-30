//! Root WAF application composition over the canonical `synvoid-waf` engine.
//!
//! Ownership: `synvoid-waf` owns reusable request-policy evaluation and detector
//! state (attack detection, bots, endpoints, flood, rate-limit sliding windows,
//! traffic buckets/`ConnectionLimiter`, probe/violation trackers, enforcement
//! adapters, narrow traits). This module owns construction/wiring of
//! runtime-specific services and compatibility adapters (`WafCore`/`AppWaf`).
//! See `architecture/waf_ownership_convergence.md`. Request-path code must
//! consume narrow traits (`WafProcessor`, `WafAccess`, `BlockListStore`),
//! never concrete composition types.
//!
//! Block-store enforcement lives in the worker admission boundary, not in WAF
//! mutation shims. Timed blocks go through `block_ip_with_provenance` with a
//! `BlockProvenanceKind` on the control-plane path.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use http::HeaderMap;
use lru_time_cache::LruCache;
use parking_lot::Mutex;
pub use synvoid_block_store::{BlockProvenance, BlockProvenanceKind};
use synvoid_challenge::{ChallengeConfig, ChallengePriority};
use synvoid_core::enforcement::{
    EnforcementCandidate, EnforcementClass, EnforcementReason, EnforcementSource,
};
use synvoid_waf::enforcement::{
    attack_candidate, bot_candidate, endpoint_candidate, flood_candidate,
};

pub mod adapters;
pub mod asn_tracker;
pub mod assembly;
pub mod attack_detection;
pub mod endpoints;
pub mod flood;
pub mod ip_feed;
pub use synvoid_waf::mitigation;
pub mod probe_tracker;
pub mod ratelimit;
pub mod rule_feed;
pub mod site_attack_config;
pub mod threat_intel;
pub mod threat_level;
pub mod traffic_shaper;
pub mod violation_tracker;
#[cfg(feature = "mesh")]
pub mod yara_snapshot;

pub mod adapter;

// Re-exports from extracted synvoid-waf crate
pub use synvoid_waf::bot;
pub use synvoid_waf::request_sanitization;

pub use attack_detection::AttackDetectionConfig;
pub use attack_detection::AttackType;
pub use probe_tracker::{
    ProbeConfig, ProbeTracker, SuspiciousWordTracker, UpstreamErrorResult, UpstreamErrorTracker,
};
pub use rule_feed::RuleFeedManagerForWaf;
pub use threat_level::{ThreatHistorySample, ThreatLevelManager};
pub use traffic_shaper::{ConnectionLimiter, ConnectionToken, GlobalTrafficShaper};
pub use violation_tracker::ViolationTracker;

use crate::config::defaults::{AsnScrapingConfig, BlockedDefaults, BotDefaults};
use crate::config::limits::RateLimitMemoryConfig;
use crate::config::traffic::{BandwidthConfig, TrafficShapingConfig};
pub use crate::config::{SuspiciousWordsConfig, UpstreamErrorsConfig};
use crate::geoip::GeoIpManager;
use crate::waf::asn_tracker::{AsnCheckResult, AsnTracker};
use crate::waf::attack_detection::AttackDetector;
use crate::waf::bot::{
    is_exempt, BotDetectionResult, BotDetector, BotRequestContext, UNVERIFIED_CRAWLER_REASON,
};
#[allow(unused_imports)]
use crate::waf::endpoints::{
    EndpointBlockerManager, EndpointCheckResult, ErrorPageManager, SensitiveEndpointManager,
};
use crate::waf::ip_feed::IpFeedManager;
use crate::waf::site_attack_config::{AttackAction, ResolvedAttackPolicy};
pub use request_sanitization::RequestSanitizer;
use synvoid_auth::AuthManager;
use synvoid_challenge::ChallengeManager;

pub use flood::{FloodConfig, FloodDecision, FloodProtector};
pub use ratelimit::{AcceptGlobalRateAction, RateLimitResult, RateLimiterManager};

#[cfg(feature = "mesh")]
// YaraRulesManager is actually in mesh module
pub use crate::mesh::yara_rules::YaraRulesManager;

pub use synvoid_waf::primitives::{TestModeConfig, WafConfig, WafDecision};

#[cfg(test)]
thread_local! {
    static ENFORCEMENT_OUTCOME_RECORDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ATTACK_INSPECTION_RECORDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ASN_LOOKUP_FAILURE_RECORDS: std::cell::RefCell<std::collections::HashMap<&'static str, usize>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// One staged policy outcome: the rendered directive plus its canonical
/// candidate for deterministic reduction.
///
/// The directive carries the response payload (status, HTML, cookies); the
/// candidate carries only the transport-neutral class, source, and bounded
/// reason. Reduction selects the winner; dispatch renders the winner's
/// directive.
struct StagedOutcome {
    decision: WafDecision,
    candidate: synvoid_core::enforcement::EnforcementCandidate,
}

impl StagedOutcome {
    fn new(
        decision: WafDecision,
        candidate: synvoid_core::enforcement::EnforcementCandidate,
    ) -> Self {
        Self {
            decision,
            candidate,
        }
    }
}

/// ASCII-case-insensitive substring search without allocating.
///
/// `str::to_lowercase` allocates and applies Unicode folding; a user-agent
/// token is ASCII, so a byte-window scan is both cheaper and stricter.
fn ua_contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    needle.is_empty()
        || (haystack.len() >= needle.len()
            && haystack
                .as_bytes()
                .windows(needle.len())
                .any(|window| window.eq_ignore_ascii_case(needle.as_bytes())))
}

/// Which challenge class, if any, this request may be shown.
///
/// The engine is process-global; this value is the per-site *selection* of
/// an assembled mechanism (`challenge_type` in `[site.bot]`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChallengeSelection {
    /// Use the engine's own priority.
    Only(ChallengePriority),
    /// Issue no challenge for this request (the bot lists still apply).
    Suppress,
}

impl ChallengeSelection {
    fn priority(&self) -> Option<ChallengePriority> {
        match self {
            Self::Only(priority) => Some(priority.clone()),
            Self::Suppress => None,
        }
    }
}

/// Fold a staged outcome into the running winner with the canonical reducer.
///
/// Allocation-free: the winner is always one of the inputs, so the common
/// allow path (all `None`) never touches the heap.
fn fold_outcome(best: Option<StagedOutcome>, next: Option<StagedOutcome>) -> Option<StagedOutcome> {
    match (best, next) {
        (None, next) => next,
        (best, None) => best,
        (Some(current), Some(candidate)) => {
            let winner = synvoid_core::enforcement::reduce(current.candidate, candidate.candidate);
            if winner == current.candidate {
                Some(current)
            } else {
                Some(candidate)
            }
        }
    }
}

/// Emit the terminal-outcome observability for the reduced winner.
///
/// Source/class/reason labels are frozen bounded codes from the canonical
/// contract — never IPs, URLs, user agents, or rule text. The allow path
/// emits nothing.
fn record_enforcement_outcome(candidate: &synvoid_core::enforcement::EnforcementCandidate) {
    #[cfg(test)]
    ENFORCEMENT_OUTCOME_RECORDS.with(|records| records.set(records.get() + 1));
    metrics::counter!("synvoid_request_enforcement_source_total", "source" => candidate.source.as_str())
        .increment(1);
    metrics::counter!(
        "synvoid_request_enforcement_reason_total",
        "source" => candidate.source.as_str(),
        "class" => candidate.class.as_str(),
        "reason" => candidate.reason.as_str()
    )
    .increment(1);
}

/// Rate-limit policy as carried by [`WafCoreConfig`].
///
/// NOTE: a second, structurally identical type lives at
/// `src/waf/ratelimit.rs` for the limiter's own use. Both are kept because they
/// are converted explicitly at the assembly boundary; unifying them is tracked
/// as a finding in the phase closeout rather than changed here.
#[derive(Clone)]
pub struct RateLimitConfigStore {
    pub ip: crate::config::defaults::IpRateLimitConfig,
    pub global: crate::config::defaults::GlobalRateLimitConfig,
    pub cleanup_interval_secs: u64,
}

/// Composition constructor for [`WafCore`]/[`AppWaf`].
///
/// This is root-owned application wiring, not reusable domain configuration:
/// data-only WAF policy (`waf_config`, `attack_detection_config`, `test_mode`,
/// `whitelist`) plus an explicit dependency bundle of service configs and
/// handles (rate-limit/bot/endpoint/threat/feed/probe/traffic/ASN configs,
/// `auth_manager`, `geoip`, `data_dir`, `tarpit_defaults`). Reusable WAF logic
/// in `synvoid-waf` never touches this type (the crate does not import root).
/// Prefer data-only `synvoid_waf::primitives::{WafConfig, TestModeConfig}` for
/// domain needs. See `architecture/waf_ownership_convergence.md`.
pub struct WafCoreConfig {
    pub rate_config: RateLimitConfigStore,
    pub memory_config: RateLimitMemoryConfig,
    pub bot_config: BotDefaults,
    pub endpoint_config: BlockedDefaults,
    pub waf_config: WafConfig,
    /// Startup challenge-engine projection from `[defaults.bot]`,
    /// `[defaults.pow_challenge]` and `[defaults.css_challenge]`. The engine
    /// is assembled once; a reload carries the previous config and state,
    /// which is why `[defaults.pow_challenge]` stays restart-required while
    /// per-site challenge selection is live.
    pub challenge_config: ChallengeConfig,
    pub whitelist: Vec<String>,
    pub attack_detection_config: Option<AttackDetectionConfig>,
    pub auth_manager: Option<Arc<AuthManager>>,
    pub threat_level_config: Option<crate::config::ThreatLevelConfig>,
    pub ip_feed_config: Option<crate::config::IpFeedConfig>,
    pub probe_config: Option<crate::config::HoneypotProbingDefaults>,
    pub suspicious_words_config: Option<SuspiciousWordsConfig>,
    pub upstream_errors_config: Option<UpstreamErrorsConfig>,
    pub traffic_shaping_config: Option<TrafficShapingConfig>,
    pub bandwidth_config: BandwidthConfig,
    pub asn_scraping_config: Option<AsnScrapingConfig>,
    pub geoip: Option<Arc<GeoIpManager>>,
    /// Identity of the provider source (`[geoip]`), carried into the ASN
    /// tracker so a reload can tell whether the provider changed.
    pub geoip_identity: crate::waf::asn_tracker::ProviderIdentity,
    pub data_dir: Option<PathBuf>,
    pub test_mode: TestModeConfig,
    pub tarpit_defaults: Option<crate::config::TarpitDefaults>,
    /// Global `[defaults.error_pages]` (directory/mode/enabled). Previously
    /// the manager hard-coded a relative `error_pages` dir and generic mode,
    /// so operator-configured template directories were never loaded.
    pub error_pages: crate::config::defaults::ErrorPagesDefaults,
    /// Initial global block-page theme, converted from `[defaults.theme]`.
    /// Served pages always read the live handle (see `ErrorPageManager`),
    /// so the admin `PUT /theme` takes effect without a restart.
    pub error_page_theme: crate::theme::ThemeConfig,
}

/// Root-owned WAF application composition over the canonical `synvoid-waf`
/// domain engine.
///
/// After Phase 19 this type is deliberately composition, not the canonical
/// policy engine: reusable detector/policy state lives in `synvoid-waf` (bot,
/// endpoints, attack detection, flood, sliding windows, traffic buckets,
/// probe/violation trackers, enforcement adapters); this struct wires those
/// together with runtime services (rate-limiter manager, challenge/auth
/// managers, threat-level, feeds, GeoIP, tarpit, traffic shaper, ASN tracker,
/// upload validator, `RequestServices`). Field classification lives in
/// `architecture/waf_ownership_convergence.md`. Request-path code must consume
/// narrow traits (`WafProcessor`, `WafAccess`), never this concrete type.
/// Upper bound on per-site detector variants. Each entry owns compiled
/// Aho-Corasick/regex structures, so this is a memory-budget boundary, not a
/// tuning knob. Least-recently-used variants are evicted.
const SITE_DETECTOR_CACHE_CAPACITY: usize = 64;

/// Historical scanner ceiling when no per-request body cap is supplied.
const DEFAULT_WAF_STREAMING_BODY_LIMIT: usize = 10 * 1024 * 1024;

/// A process-local atomic WAF generation. Request entry points must call
/// `load()` exactly once and thread that snapshot throughout the request, so
/// an in-flight request cannot mix policy generations.
#[derive(Clone)]
pub struct WafHandle {
    inner: Arc<ArcSwap<WafCore>>,
    generation: Arc<AtomicU64>,
    applied_at: Arc<arc_swap::ArcSwap<SystemTime>>,
}

impl WafHandle {
    pub fn new(core: WafCore) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(core)),
            generation: Arc::new(AtomicU64::new(0)),
            applied_at: Arc::new(arc_swap::ArcSwap::from_pointee(SystemTime::now())),
        }
    }

    pub fn load(&self) -> Arc<WafCore> {
        self.inner.load_full()
    }

    pub fn store(&self, core: WafCore) -> u64 {
        self.inner.store(Arc::new(core));
        self.applied_at.store(Arc::new(SystemTime::now()));
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn applied_at(&self) -> SystemTime {
        *self.applied_at.load_full()
    }
}

/// Typed result of a configuration reload attempt.
///
/// Every field is derived from what actually happened: a reload that could not
/// read `main.toml` reports `waf_rebuilt: false` and the parse error, a site
/// file failure is listed in `failed`, and a detector rebuild failure is
/// reported instead of only logged.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ReloadOutcome {
    pub waf_rebuilt: bool,
    pub policy_generation: u64,
    pub restart_required: Vec<&'static str>,
    /// Site files that failed to reload. The rest of the configuration was
    /// still applied; the caller must surface these rather than report a clean
    /// reload.
    pub failed: Vec<(String, String)>,
    /// `main.toml` was re-read and accepted.
    pub main_reloaded: bool,
    pub mimes_reloaded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mimes_error: Option<String>,
    /// Set when the attack detector could not be recompiled from the installed
    /// rule feed against the new policy. The core still serves; the reload
    /// reports the failure rather than only logging it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detector_error: Option<String>,
    /// Set when the reload was refused before any mutation. Reserved for cases
    /// where no part of the reload can be applied safely; runtime mesh no
    /// longer uses this path (mesh edits surface in `restart_required` instead).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_reload_unsupported: Option<String>,
}

/// Exhaustive WAF policy projection. Its field list mirrors `WafCoreConfig`;
/// additions to startup config must be wired here explicitly.
pub struct WafPolicyParts {
    pub rate_config: RateLimitConfigStore,
    pub memory_config: RateLimitMemoryConfig,
    pub bot_config: BotDefaults,
    pub endpoint_config: BlockedDefaults,
    pub waf_config: WafConfig,
    /// Startup challenge-engine projection from `[defaults.bot]`,
    /// `[defaults.pow_challenge]` and `[defaults.css_challenge]`. The engine
    /// is assembled once; a reload carries the previous config and state,
    /// which is why `[defaults.pow_challenge]` stays restart-required while
    /// per-site challenge selection is live.
    pub challenge_config: ChallengeConfig,
    pub whitelist: Vec<String>,
    pub attack_detection_config: Option<AttackDetectionConfig>,
    pub auth_manager: Option<Arc<AuthManager>>,
    pub threat_level_config: Option<crate::config::ThreatLevelConfig>,
    pub ip_feed_config: Option<crate::config::IpFeedConfig>,
    pub probe_config: Option<crate::config::HoneypotProbingDefaults>,
    pub suspicious_words_config: Option<SuspiciousWordsConfig>,
    pub upstream_errors_config: Option<UpstreamErrorsConfig>,
    pub traffic_shaping_config: Option<TrafficShapingConfig>,
    pub bandwidth_config: BandwidthConfig,
    pub asn_scraping_config: Option<AsnScrapingConfig>,
    pub geoip: Option<Arc<GeoIpManager>>,
    /// What the provider above was built from; a reload compares it before
    /// carrying per-ASN window state.
    pub geoip_identity: crate::waf::asn_tracker::ProviderIdentity,
    pub data_dir: Option<PathBuf>,
    pub test_mode: TestModeConfig,
    pub tarpit_defaults: Option<crate::config::TarpitDefaults>,
    pub error_pages: crate::config::defaults::ErrorPagesDefaults,
    pub error_page_theme: crate::theme::ThemeConfig,
}

impl WafPolicyParts {
    pub fn into_core_config(self) -> WafCoreConfig {
        WafCoreConfig {
            rate_config: self.rate_config,
            memory_config: self.memory_config,
            bot_config: self.bot_config,
            endpoint_config: self.endpoint_config,
            waf_config: self.waf_config,
            challenge_config: self.challenge_config,
            whitelist: self.whitelist,
            attack_detection_config: self.attack_detection_config,
            auth_manager: self.auth_manager,
            threat_level_config: self.threat_level_config,
            ip_feed_config: self.ip_feed_config,
            probe_config: self.probe_config,
            suspicious_words_config: self.suspicious_words_config,
            upstream_errors_config: self.upstream_errors_config,
            traffic_shaping_config: self.traffic_shaping_config,
            bandwidth_config: self.bandwidth_config,
            asn_scraping_config: self.asn_scraping_config,
            geoip: self.geoip,
            geoip_identity: self.geoip_identity,
            data_dir: self.data_dir,
            test_mode: self.test_mode,
            tarpit_defaults: self.tarpit_defaults,
            error_pages: self.error_pages,
            error_page_theme: self.error_page_theme,
        }
    }
}

/// Build the detector policy from the process-wide `main.toml` settings.
/// Request body policy already owns the body ceiling, so the attack detector
/// does not apply a duplicate cap.
pub fn startup_attack_detection_config(
    main_config: &crate::config::MainConfig,
) -> AttackDetectionConfig {
    let mut config = AttackDetectionConfig::default();
    config.max_request_body_size = None;
    config.anomaly_scoring.enabled = main_config.attack_detection.anomaly_scoring.enabled;
    config.anomaly_scoring.mode = main_config
        .attack_detection
        .anomaly_scoring
        .mode
        .map(|mode| match mode {
            crate::config::AnomalyModeName::Off => synvoid_waf::attack_detection::AnomalyMode::Off,
            crate::config::AnomalyModeName::Telemetry => {
                synvoid_waf::attack_detection::AnomalyMode::Telemetry
            }
            crate::config::AnomalyModeName::Enforce => {
                synvoid_waf::attack_detection::AnomalyMode::Enforce
            }
        });
    config.anomaly_scoring.threshold = main_config.attack_detection.anomaly_scoring.threshold;
    config
}

/// Project persisted configuration into the exhaustive WAF policy shape.
/// Optional overrides preserve startup-specific worker scaling and detector
/// body-cap decisions while keeping every policy field in one projection.
pub fn waf_policy_parts_from(
    main_config: &crate::config::MainConfig,
    rate_config: Option<RateLimitConfigStore>,
    attack_detection_config: Option<AttackDetectionConfig>,
) -> WafPolicyParts {
    let data_dir = main_config.persistence.data_dir.as_ref().map(PathBuf::from);
    // The pipeline and the DNS lookup share `[geoip]`. Without this projection
    // the ASN tracker could never see a provider in production, and `/health`
    // reported `no_geoip` for every configuration, including the ones that
    // configured a database.
    let projected_geoip =
        crate::geoip::GeoIpManager::new(main_config.geoip.clone(), &[], None).map(Arc::new);
    let projected_geoip_database_loaded = projected_geoip
        .as_ref()
        .is_some_and(|manager| manager.status().database_loaded);
    let projected_geoip_identity = crate::waf::asn_tracker::ProviderIdentity::from_config(
        &main_config.geoip,
        projected_geoip_database_loaded,
    );
    // The challenge engine is process-global and startup-assembled: per-IP
    // attempt state, CSS sessions and honeypot state cannot be per-site.
    // Projecting the operator's defaults here is what makes the documented
    // knobs authoritative instead of decorative.
    let error_page_theme: crate::theme::ThemeConfig = main_config.defaults.theme.clone().into();
    let challenge_config = assembly::challenge_config_from(
        &main_config.defaults.bot,
        &main_config.defaults.pow_challenge,
        &main_config.defaults.css_challenge,
        &error_page_theme,
        &main_config.defaults.challenge,
    );
    if main_config.geoip.enabled {
        // `GeoIpManager::new` returns `Some` for every enabled configuration,
        // even when the database file is missing or unparseable (the geoip
        // crate logs and falls back to an empty reader). Treat that as a load
        // failure here too, or `waf.asn` would report `active` for a provider
        // that can never resolve an ASN.
        let load_failed = projected_geoip.is_none()
            || (main_config.geoip.database_path.is_some() && !projected_geoip_database_loaded);
        if load_failed {
            tracing::warn!(
                database_path = ?main_config.geoip.database_path,
                "GeoIP is enabled but the provider has no usable database; ASN enforcement will report no_geoip"
            );
            metrics::counter!("synvoid_waf_asn_provider_load_failed_total").increment(1);
        }
    }
    WafPolicyParts {
        rate_config: rate_config.unwrap_or_else(|| RateLimitConfigStore {
            ip: main_config.defaults.ratelimit.ip.clone(),
            global: main_config.defaults.ratelimit.global.clone(),
            cleanup_interval_secs: main_config.rate_limit_memory.cleanup_interval_secs,
        }),
        memory_config: main_config.rate_limit_memory.clone(),
        bot_config: main_config.defaults.bot.clone(),
        endpoint_config: main_config.defaults.blocked.clone(),
        waf_config: WafConfig {
            enable_css_honeypot: main_config.defaults.css_challenge.enabled,
            enable_auth_challenge: main_config.defaults.auth.enabled,
            auth_login_path: main_config.defaults.auth.login_path.clone(),
            block_ai_crawlers: main_config.defaults.bot.block_ai_crawlers,
            drop_blocked_requests: false,
            test_mode: TestModeConfig::default(),
            honeypot_ban_duration_secs: 86400,
            css_exempt_paths: main_config.defaults.css_challenge.exempt_paths.clone(),
        },
        challenge_config,
        whitelist: Vec::new(),
        attack_detection_config: Some(
            attack_detection_config.unwrap_or_else(|| startup_attack_detection_config(main_config)),
        ),
        auth_manager: None,
        threat_level_config: Some(main_config.threat_level.clone()),
        ip_feed_config: Some(main_config.ip_feeds.clone()),
        probe_config: Some(main_config.defaults.honeypot_probe.clone()),
        suspicious_words_config: Some(main_config.defaults.suspicious_words.clone()),
        upstream_errors_config: Some(main_config.defaults.upstream_errors.clone()),
        traffic_shaping_config: Some(main_config.traffic_shaping.clone()),
        bandwidth_config: main_config.traffic_shaping.bandwidth.clone(),
        asn_scraping_config: Some(main_config.defaults.asn_scraping.clone()),
        geoip: projected_geoip,
        geoip_identity: projected_geoip_identity,
        data_dir,
        test_mode: TestModeConfig::default(),
        tarpit_defaults: Some(main_config.tarpit.clone()),
        error_pages: main_config.defaults.error_pages.clone(),
        error_page_theme,
    }
}

pub struct WafCore {
    pub rate_limiter: RateLimiterManager,
    pub bot_detector: BotDetector,
    pub endpoint_blocker: EndpointBlockerManager,
    pub sensitive_endpoint_manager: SensitiveEndpointManager,
    pub error_page_manager: ErrorPageManager,
    pub challenge_manager: ChallengeManager,
    pub auth_manager: Arc<AuthManager>,
    pub attack_detector: ArcSwapOption<AttackDetector>,
    pub attack_detection_config: ArcSwapOption<AttackDetectionConfig>,
    attack_config_generation: AtomicU64,
    site_detector_cache: Mutex<LruCache<u64, Arc<AttackDetector>>>,
    pub config: WafConfig,
    pub whitelist: Arc<HashSet<IpAddr>>,
    _tarpit_generator: Arc<crate::tarpit::MarkovChain>,
    tarpit_defaults: crate::config::TarpitDefaults,
    pub threat_level: Option<Arc<ThreatLevelManager>>,
    pub violation_tracker: Option<Arc<ViolationTracker>>,
    pub ip_feed: Option<Arc<IpFeedManager>>,
    pub probe_tracker: Option<Arc<ProbeTracker>>,
    pub suspicious_word_tracker: Option<Arc<SuspiciousWordTracker>>,
    pub upstream_error_tracker: Option<Arc<UpstreamErrorTracker>>,
    pub traffic_shaper: Option<Arc<GlobalTrafficShaper>>,
    pub connection_limiter: Option<Arc<ConnectionLimiter>>,
    pub asn_tracker: Option<Arc<AsnTracker>>,
    pub test_mode: TestModeConfig,
    pub honeypot_ban_duration_secs: u64,
    pub request_services: ArcSwapOption<RequestServices>,
    pub flood_protector: Option<Arc<FloodProtector>>,
    pub trust_token_key: [u8; 32],
    /// Worker admission reads block state here (not inside `check_request_full`).
    block_list: ArcSwapOption<synvoid_waf::traits::ErasedBlockStore>,
}

/// Root composition alias: `WafCore` is application wiring over `synvoid-waf`.
/// Prefer narrow traits (`WafProcessor`, `WafAccess`) at request-path call
/// sites; use this alias where the composition type itself must be named.
pub type AppWaf = WafCore;
/// Composition-constructor alias for [`WafCoreConfig`].
pub type AppWafConfig = WafCoreConfig;

impl synvoid_proxy::protocol::trait_def::WafCoreBackend for WafCore {}

#[derive(Clone)]
pub struct ReloadingHttp3Waf {
    handle: WafHandle,
}

impl ReloadingHttp3Waf {
    pub fn new(handle: WafHandle) -> Self {
        Self { handle }
    }
}

#[async_trait]
impl synvoid_http3::Http3RequestWaf for ReloadingHttp3Waf {
    async fn check_request_full(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body: Option<&[u8]>,
        ua: Option<&str>,
        ja4_hash: Option<&str>,
        site_bot_config: Option<&synvoid_config::site::SiteBotConfig>,
        site_attack_config: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
    ) -> synvoid_proxy::WafDecision {
        self.handle
            .load()
            .check_request_full(
                site_id,
                ip,
                method,
                path,
                query,
                headers,
                body,
                ua,
                ja4_hash,
                site_bot_config,
                site_attack_config,
                None,
            )
            .await
    }

    fn generate_tarpit_response(&self, path: &str) -> String {
        self.handle.load().generate_tarpit_response(path)
    }
}

impl synvoid_waf::access::WafAccess for ReloadingHttp3Waf {
    fn connection_limiter(&self) -> Option<Arc<ConnectionLimiter>> {
        self.handle.load().connection_limiter()
    }

    fn is_over_bandwidth_limit(&self) -> bool {
        self.handle.load().is_over_bandwidth_limit()
    }

    fn streaming(&self) -> Option<Box<dyn synvoid_core::streaming_waf::StreamingWafScanner>> {
        self.handle.load().streaming().map(|scanner| {
            Box::new(scanner) as Box<dyn synvoid_core::streaming_waf::StreamingWafScanner>
        })
    }

    fn accept_global_rate_action(&self) -> synvoid_waf::access::AcceptGlobalRateAction {
        self.handle.load().rate_limiter.accept_global_rate_action()
    }
}

#[async_trait]
impl synvoid_http3::Http3RequestWaf for WafCore {
    async fn check_request_full(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body: Option<&[u8]>,
        ua: Option<&str>,
        ja4_hash: Option<&str>,
        site_bot_config: Option<&synvoid_config::site::SiteBotConfig>,
        site_attack_config: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
    ) -> synvoid_proxy::WafDecision {
        WafCore::check_request_full(
            self,
            site_id,
            ip,
            method,
            path,
            query,
            headers,
            body,
            ua,
            ja4_hash,
            site_bot_config,
            site_attack_config,
            None,
        )
        .await
    }

    fn generate_tarpit_response(&self, path: &str) -> String {
        WafCore::generate_tarpit_response(self, path)
    }
}

pub use crate::worker::context::RequestServices;

/// A core rebuilt across a reload, plus anything the rebuild could not do.
///
/// The core is still returned when the attack detector fails to recompile: the
/// reload applies the rest of the policy, and the failure travels in
/// [`ReloadOutcome`] instead of a log line only.
pub struct RebuiltCore {
    pub core: WafCore,
    pub detector_error: Option<String>,
}

impl WafCore {
    /// Rebuild WAF policy while preserving state-bearing runtime handles.
    pub fn rebuild(policy: WafPolicyParts, previous: &WafCore) -> RebuiltCore {
        let next_asn_config = policy.asn_scraping_config.clone();
        let next_geoip_identity = policy.geoip_identity.clone();
        // Carry ASN windows only when both the policy and the provider source
        // are unchanged. The provider is rebuilt on every reload (a fresh
        // `Arc<GeoIpManager>`), so comparing the `Arc`s would differ every
        // time and reset the windows on a no-op reload.
        let carry_asn_tracker = match (&previous.asn_tracker, &next_asn_config) {
            (None, None) => true,
            (Some(previous_tracker), Some(next_config)) => {
                previous_tracker.config() == next_config
                    && previous_tracker.provider_identity() == &next_geoip_identity
            }
            _ => false,
        };
        let WafPolicyParts {
            rate_config,
            memory_config,
            bot_config,
            endpoint_config,
            waf_config,
            // The reloaded file may change `[defaults.pow_challenge]`, and the
            // restart-required message says so; the engine therefore keeps the
            // startup config and only carries live state below.
            challenge_config: _reloaded_challenge_config,
            whitelist,
            attack_detection_config,
            auth_manager,
            threat_level_config,
            ip_feed_config,
            probe_config,
            suspicious_words_config,
            upstream_errors_config,
            traffic_shaping_config,
            bandwidth_config,
            asn_scraping_config,
            geoip,
            geoip_identity,
            data_dir,
            test_mode,
            tarpit_defaults,
            error_pages,
            error_page_theme,
        } = policy;
        let rate_limiter = RateLimiterManager::with_carried_state(
            rate_config.ip.clone(),
            rate_config.global.clone(),
            rate_config.cleanup_interval_secs,
            &previous.rate_limiter,
        );
        let mut rebuilt = Self::new_with_rate_limiter(
            WafCoreConfig {
                rate_config,
                memory_config,
                bot_config,
                endpoint_config,
                waf_config,
                challenge_config: previous.challenge_manager.config().clone(),
                whitelist,
                attack_detection_config,
                auth_manager,
                threat_level_config,
                ip_feed_config,
                probe_config,
                suspicious_words_config,
                upstream_errors_config,
                traffic_shaping_config,
                bandwidth_config,
                asn_scraping_config,
                geoip,
                geoip_identity,
                data_dir,
                test_mode,
                tarpit_defaults,
                error_pages,
                error_page_theme,
            },
            rate_limiter,
        );
        rebuilt
            .error_page_manager
            .adopt_theme_handle(Arc::clone(&previous.error_page_manager.theme_handle()));
        // Carry only live state. The startup assembly owns the challenge
        // config; rebuilding it here from a partial policy projection would
        // silently change enablement/difficulty on reload (the audit found
        // startup hardcodes the machinery off while this path enabled it).
        rebuilt
            .challenge_manager
            .carry_state_from(&previous.challenge_manager);
        rebuilt.auth_manager = Arc::clone(&previous.auth_manager);
        rebuilt.threat_level = previous.threat_level.clone();
        rebuilt.violation_tracker = previous.violation_tracker.clone();
        rebuilt.ip_feed = previous.ip_feed.clone();
        rebuilt.probe_tracker = previous.probe_tracker.clone();
        rebuilt.suspicious_word_tracker = previous.suspicious_word_tracker.clone();
        rebuilt.upstream_error_tracker = previous.upstream_error_tracker.clone();
        rebuilt._tarpit_generator = Arc::clone(&previous._tarpit_generator);
        rebuilt.honeypot_ban_duration_secs = previous.honeypot_ban_duration_secs;
        rebuilt.request_services = ArcSwapOption::new(previous.request_services.load_full());
        rebuilt.flood_protector = previous.flood_protector.clone();
        rebuilt.block_list.store(previous.block_list.load_full());
        if carry_asn_tracker {
            rebuilt.asn_tracker = previous.asn_tracker.clone();
        } else if previous.asn_tracker.is_some() || next_asn_config.is_some() {
            tracing::info!(
                "WAF reload reset ASN window state because the ASN policy or GeoIP provider changed"
            );
        }
        rebuilt.trust_token_key = previous.trust_token_key;
        rebuilt.site_detector_cache.lock().clear();
        // Rebuild the live detector from the new attack policy plus the
        // currently installed rule feed. A failure is returned rather than
        // panicked: aborting here would leave the caller with no reload
        // outcome at all, and the caller now reports it.
        let detector_error = match rebuilt.reload_attack_detector() {
            Ok(()) => None,
            Err(error) => {
                let message = error.to_string();
                tracing::warn!(
                    error = %message,
                    "WAF reload: attack detector rebuild failed; the new core keeps no detector"
                );
                Some(message)
            }
        };
        RebuiltCore {
            core: rebuilt,
            detector_error,
        }
    }

    pub fn generate_trust_token(&self, client_ip: IpAddr) -> String {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;

        let mut mac = HmacSha256::new_from_slice(&self.trust_token_key)
            .expect("HMAC can take key of any size");
        mac.update(client_ip.to_string().as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    pub fn verify_trust_token(&self, client_ip: IpAddr, token: &str) -> bool {
        let expected = self.generate_trust_token(client_ip);
        // M-06: Trust tokens are always 64 hex chars (32-byte HMAC hex). The
        // previous dummy-allocation path added a distinct timing branch for
        // length mismatches. `ct_eq` on slices of different length returns 0
        // without an allocation; the length (64) is public and fixed, so a
        // single constant-time compare is sufficient.
        subtle::ConstantTimeEq::ct_eq(expected.as_bytes(), token.as_bytes()).unwrap_u8() == 1
    }

    /// Phase 04 orchestration: `WafCore::new` wires narrow staged bundles in
    /// dependency order (rate limiter → threat → feeds → traffic → detectors
    /// → whitelist/auth/trust-key). Each stage lives in `assembly`; this
    /// constructor stays at one abstraction level and changes no behavior.
    /// Build a WAF core from configuration with a freshly constructed rate
    /// limiter.
    pub fn new(config: WafCoreConfig) -> Self {
        let rate_config = config.rate_config.clone();
        let memory_config = config.memory_config.clone();
        let rate_limiter = assembly::assemble_rate_limiter(rate_config, memory_config);
        Self::new_with_rate_limiter(config, rate_limiter)
    }

    /// Build a WAF core around a supplied rate limiter.
    ///
    /// A reload passes the carried-state limiter here so it does not allocate a
    /// replacement state (and a cleanup task for it) that would be discarded.
    pub fn new_with_rate_limiter(config: WafCoreConfig, rate_limiter: RateLimiterManager) -> Self {
        let WafCoreConfig {
            rate_config: _,
            memory_config: _,
            bot_config,
            endpoint_config,
            waf_config,
            challenge_config,
            whitelist,
            attack_detection_config,
            auth_manager,
            threat_level_config,
            ip_feed_config,
            probe_config,
            suspicious_words_config,
            upstream_errors_config,
            traffic_shaping_config,
            bandwidth_config,
            asn_scraping_config,
            geoip,
            geoip_identity,
            data_dir,
            test_mode,
            tarpit_defaults,
            error_pages,
            error_page_theme,
        } = config;

        // Stage 1 (rate limiter) is supplied by the caller.

        // Stage 2: threat-level + violation escalation.
        let threat_bundle = assembly::assemble_threat_services(&threat_level_config, &data_dir);

        // Stage 3: threat/rule-feed integration trackers.
        let feed_bundle = assembly::assemble_feed_trackers(
            ip_feed_config,
            probe_config,
            suspicious_words_config,
            upstream_errors_config,
            &data_dir,
        );

        // Stage 4: rate/traffic controls + ASN tracker.
        let traffic_bundle = assembly::assemble_traffic_controls(
            &traffic_shaping_config,
            &bandwidth_config,
            &asn_scraping_config,
            &geoip,
            &geoip_identity,
        );

        // Stage 5: detector/policy setup (bot, endpoints, challenge, attack).
        let attack_detection_snapshot = attack_detection_config.clone();
        let detectors = assembly::assemble_detectors(
            &bot_config,
            &endpoint_config,
            attack_detection_config,
            &error_pages,
            error_page_theme,
            challenge_config,
        );

        // Stage 6: render/backends (tarpit, whitelist, auth, trust key).
        let tarpit_defaults = tarpit_defaults.unwrap_or_default();
        let tarpit_generator = Arc::new(crate::tarpit::MarkovChain::new());
        let whitelist_set = assembly::assemble_whitelist(whitelist);
        let auth_manager_instance = assembly::assemble_auth_manager(auth_manager, &data_dir);
        let trust_token_key = assembly::generate_trust_token_key();

        Self {
            rate_limiter,
            bot_detector: detectors.bot_detector,
            endpoint_blocker: detectors.endpoint_blocker,
            sensitive_endpoint_manager: detectors.sensitive_endpoint_manager,
            error_page_manager: detectors.error_page_manager,
            challenge_manager: detectors.challenge_manager,
            auth_manager: auth_manager_instance,
            attack_detector: ArcSwapOption::new(detectors.attack_detector),
            attack_detection_config: ArcSwapOption::new(attack_detection_snapshot.map(Arc::new)),
            attack_config_generation: AtomicU64::new(0),
            site_detector_cache: Mutex::new(LruCache::with_capacity(SITE_DETECTOR_CACHE_CAPACITY)),
            config: waf_config,
            whitelist: whitelist_set,
            _tarpit_generator: tarpit_generator,
            tarpit_defaults,
            threat_level: threat_bundle.threat_level,
            violation_tracker: threat_bundle.violation_tracker,
            ip_feed: feed_bundle.ip_feed,
            probe_tracker: feed_bundle.probe_tracker,
            suspicious_word_tracker: feed_bundle.suspicious_word_tracker,
            upstream_error_tracker: feed_bundle.upstream_error_tracker,
            traffic_shaper: traffic_bundle.traffic_shaper,
            connection_limiter: traffic_bundle.connection_limiter,
            asn_tracker: traffic_bundle.asn_tracker,
            test_mode,
            honeypot_ban_duration_secs: 86400,
            request_services: ArcSwapOption::new(None),
            flood_protector: None, // Initialized separately usually
            trust_token_key,
            block_list: ArcSwapOption::empty(),
        }
    }

    /// Wire the worker-local block store for HTTP admission (composition root).
    pub fn install_block_list_store(&self, store: synvoid_waf::traits::ErasedBlockStore) {
        self.block_list.store(Some(Arc::new(store)));
    }

    /// Full request enforcement pipeline.
    ///
    /// Policy is produced in explicit stages and composed with the canonical
    /// reducer (`synvoid_core::enforcement`), so precedence is data + tests
    /// rather than incidental call order. See
    /// `architecture/enforcement_decision_contract.md`.
    ///
    /// Stages:
    ///
    /// 1. cheap local policy checks (rate limit, endpoint policy). Block-store
    ///    admission is checked at the worker composition root before this
    ///    pipeline runs, never here.
    /// 2. challenge/bot/rate/flood candidates (honeypot, bot, flood).
    /// 3. expensive attack/body inspection — skipped when stages 1–2 already
    ///    selected `Drop` or `Block`, which attack inspection (Block-class
    ///    only) cannot outrank. Documented resource-protection short-circuit:
    ///    the interim winner's provenance is retained.
    /// 4. deterministic reduction of all claimed candidates.
    /// 5. response rendering/dispatch from the winner's directive at the HTTP
    ///    dispatch layer.
    pub async fn check_request_full(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
        ua: Option<&str>,
        ja4_hash: Option<&str>,
        site_bot_config: Option<&crate::config::site::SiteBotConfig>,
        site_attack_config: Option<&crate::config::site::SiteAttackDetectionConfig>,
        _ctx: Option<&RequestServices>,
    ) -> WafDecision {
        if let Some(ref tl) = self.threat_level {
            tl.record_request();
        }

        let mut best: Option<StagedOutcome> = None;

        // Stage 1: cheap local policy checks.
        best = fold_outcome(best, self.check_rate_limits(ip, site_id).await);
        best = fold_outcome(best, self.check_endpoint_block(path, method));
        best = fold_outcome(best, self.check_asn(ip));

        // Stage 2: challenge/bot/rate/flood candidates.
        best = fold_outcome(best, self.check_honeypot(ip, path, method, ua));
        // A solved challenge is durable proof for this client, so consult the
        // verification cookie once (a single Cookie parse covers both the PoW
        // and CSS names) and let the bot stage suppress its Challenge class.
        // It never suppresses Block or Tarpit: a browser cookie does not make
        // an AI crawler a browser.
        let challenge_verified = self.challenge_verified(headers);
        let bot_challenge = self.bot_challenge_selection(site_bot_config);
        let (bot_outcome, bot_allowlisted) = self.check_bot_protection(
            ip,
            method,
            path,
            ua,
            ja4_hash,
            site_bot_config,
            challenge_verified,
            bot_challenge,
        );
        best = fold_outcome(best, bot_outcome);
        best = fold_outcome(best, self.check_flood(ip));

        // Stage 3: expensive attack inspection (skipped on interim Drop/Block).
        let interim_is_denied = matches!(
            best,
            Some(ref outcome)
                if matches!(
                    outcome.candidate.class,
                    synvoid_core::enforcement::EnforcementClass::Drop
                        | synvoid_core::enforcement::EnforcementClass::Block
                )
        );
        if !interim_is_denied {
            // An explicitly allowlisted client identifies itself in
            // User-Agent by definition; mining that self-identification
            // string for redirect targets is pure false-positive surface
            // (every preview crawler ships a documentation URL in its UA).
            // Path, query and body scanning stay fully active, so a spoofed
            // crawler UA carrying a real attack payload still blocks.
            if bot_allowlisted {
                let mut filtered = headers.clone();
                filtered.remove(http::header::USER_AGENT);
                best = fold_outcome(
                    best,
                    self.check_attack(ip, method, path, query, &filtered, body, site_attack_config)
                        .await,
                );
            } else {
                best = fold_outcome(
                    best,
                    self.check_attack(ip, method, path, query, headers, body, site_attack_config)
                        .await,
                );
            }
        }

        // Stage 5: deterministic reduction already folded above; observe.
        // Stage 6 (rendering) happens at the dispatch layer.
        match best {
            None => WafDecision::Pass,
            Some(outcome) => {
                record_enforcement_outcome(&outcome.candidate);
                if let Some(ref tl) = self.threat_level {
                    if matches!(
                        outcome.decision,
                        WafDecision::Block(_, _) | WafDecision::Drop
                    ) {
                        tl.record_blocked();
                    }
                }
                outcome.decision
            }
        }
    }

    pub async fn check_request(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
        method: &str,
        path: &str,
        ua: Option<&str>,
    ) -> WafDecision {
        let headers = http::HeaderMap::new();
        self.check_request_full(
            site_id, ip, method, path, None, &headers, None, ua, None, None, None, None,
        )
        .await
    }

    /// Report the current ASN enforcement capability to health surfaces.
    pub fn asn_enforcement_state(&self) -> &'static str {
        let Some(tracker) = self.asn_tracker.as_ref() else {
            return "disabled";
        };
        if !tracker.config().enabled {
            "disabled"
        } else if !tracker.has_provider() || !tracker.provider_can_answer() {
            // A configured database that did not load is `no_geoip` per D-R5,
            // not `active`: thresholds cannot fire and lookups fail open.
            // `asn_provider_database` still names the configured path.
            "no_geoip"
        } else {
            "active"
        }
    }

    /// Where the ASN provider came from, for `/health`: the database path, the
    /// path with `(not loaded)`, or `list-only`. `None` when there is no
    /// provider at all, so `asn_enforcement_state()` alone explains the state.
    pub fn asn_provider_database(&self) -> Option<String> {
        let tracker = self.asn_tracker.as_ref()?;
        tracker
            .has_provider()
            .then(|| tracker.provider_identity().database_label())
    }

    fn check_asn(&self, ip: IpAddr) -> Option<StagedOutcome> {
        let tracker = self.asn_tracker.as_ref()?;
        if !tracker.config().enabled {
            return None;
        }

        match tracker.check_request(ip) {
            AsnCheckResult::Pass | AsnCheckResult::Disabled => None,
            AsnCheckResult::NoProvider => {
                #[cfg(test)]
                ASN_LOOKUP_FAILURE_RECORDS.with(|records| {
                    *records.borrow_mut().entry("no_provider").or_default() += 1;
                });
                metrics::counter!("synvoid_waf_asn_lookup_failed_total", "reason" => "no_provider")
                    .increment(1);
                None
            }
            AsnCheckResult::UnknownAsn => {
                #[cfg(test)]
                ASN_LOOKUP_FAILURE_RECORDS.with(|records| {
                    *records.borrow_mut().entry("unknown_ip").or_default() += 1;
                });
                metrics::counter!("synvoid_waf_asn_lookup_failed_total", "reason" => "unknown_ip")
                    .increment(1);
                None
            }
            AsnCheckResult::Blocked { .. } => Some(StagedOutcome::new(
                WafDecision::Drop,
                EnforcementCandidate::new(
                    EnforcementClass::Drop,
                    EnforcementSource::AsnPolicy,
                    EnforcementReason::AsnScrapingBlocked,
                ),
            )),
        }
    }

    async fn check_rate_limits(&self, ip: IpAddr, site_id: Option<&str>) -> Option<StagedOutcome> {
        let result = self.rate_limiter.check_rate_limit(site_id, ip).await;
        match result {
            RateLimitResult::Allowed => None,
            RateLimitResult::Limited {
                limit_type,
                retry_after_millis,
            } => {
                tracing::info!(
                    "Rate limiting IP {}: {} (site: {:?}, retry after: {}ms)",
                    ip,
                    limit_type,
                    site_id.unwrap_or("global"),
                    retry_after_millis
                );

                if let Some(ref tl) = self.threat_level {
                    tl.record_rate_limit_hit();
                }

                let threat_level = self
                    .threat_level
                    .as_ref()
                    .map(|tl| tl.get_level().as_u8())
                    .unwrap_or(1);

                let candidate = EnforcementCandidate::new(
                    EnforcementClass::Block,
                    EnforcementSource::RateLimit,
                    EnforcementReason::RateLimited,
                );

                if threat_level >= 2 {
                    if let Some(decision) = self.maybe_escalate_and_block(
                        ip,
                        "rate_limit",
                        threat_level,
                        429,
                        "Too Many Requests",
                    ) {
                        return Some(StagedOutcome::new(decision, candidate));
                    }
                }

                Some(StagedOutcome::new(
                    WafDecision::Block(429, "Too Many Requests".to_string()),
                    candidate,
                ))
            }
            RateLimitResult::Blackholed => Some(StagedOutcome::new(
                WafDecision::Drop,
                EnforcementCandidate::new(
                    EnforcementClass::Drop,
                    EnforcementSource::RateLimit,
                    EnforcementReason::RateLimited,
                ),
            )),
        }
    }

    fn check_endpoint_block(&self, path: &str, method: &str) -> Option<StagedOutcome> {
        let result = self.endpoint_blocker.check(path, method);
        let candidate = endpoint_candidate(&result)?;
        match result {
            EndpointCheckResult::Allowed => None,
            EndpointCheckResult::Blocked {
                response_code,
                html,
                ..
            } => Some(StagedOutcome::new(
                WafDecision::Block(response_code, html.unwrap_or_default()),
                candidate,
            )),
        }
    }

    /// Stage 2 flood candidate. The candidate mapping is single-sourced from
    /// `synvoid_waf::enforcement::flood_candidate`; rendering preserves the
    /// historical 429/`Drop` outcomes.
    fn check_flood(&self, ip: IpAddr) -> Option<StagedOutcome> {
        let protector = self.flood_protector.as_ref()?;
        let flood = protector.check_tcp_connection(ip);
        let candidate = flood_candidate(flood)?;
        let decision = match flood {
            FloodDecision::Allowed => return None,
            FloodDecision::RateLimited => WafDecision::Block(429, "Rate Limited".to_string()),
            FloodDecision::Blackholed => WafDecision::Drop,
        };
        Some(StagedOutcome::new(decision, candidate))
    }

    /// Stage 3 expensive attack inspection. Produces Block-class claims only.
    async fn check_attack(
        &self,
        ip: IpAddr,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
        site_attack_config: Option<&crate::config::site::SiteAttackDetectionConfig>,
    ) -> Option<StagedOutcome> {
        #[cfg(test)]
        ATTACK_INSPECTION_RECORDS.with(|records| records.set(records.get() + 1));
        let loaded = self.attack_detection_config.load();
        let fallback;
        let global: &AttackDetectionConfig = match loaded.as_ref() {
            Some(cfg) => cfg,
            None => {
                fallback = AttackDetectionConfig::default();
                &fallback
            }
        };

        let generation = self.attack_config_generation.load(Ordering::Relaxed);
        let policy =
            site_attack_config::resolve_attack_policy(site_attack_config, global, path, generation);
        if !policy.enabled {
            return None;
        }

        let Some(ad) = self.detector_for_policy(&policy) else {
            return None;
        };

        let http_method = http::Method::from_bytes(method.as_bytes()).unwrap_or(http::Method::GET);

        // Site-disabled detectors neither report nor score, so a disabled
        // detector cannot mask a lower-priority hit for an enabled one.
        let mut disabled_buf = [AttackType::Sqli; 5];
        let site_disabled =
            site_attack_config::site_disabled_list(site_attack_config, global, &mut disabled_buf);
        let (result, score) = ad
            .check_request_with_site_disabled(
                ip,
                &http_method,
                path,
                query,
                headers,
                body,
                site_disabled,
            )
            .await;

        let res = result?;
        if !site_attack_config::attack_type_enabled(site_attack_config, global, res.attack_type) {
            return None;
        }

        // Phase 03 (W5c): there is no `body_size:` interception here any more.
        // The request-body cap has exactly one owner — the pipeline
        // (`collect_and_scan_request_body`), which renders the 413 and owns the
        // counter — and `AttackDetector::detect` no longer synthesises a
        // `body_size` result, so a "too large" body can never be counted as an
        // attack by a second code path.
        if policy.is_log() {
            tracing::warn!(
                ip = %ip,
                attack_type = ?res.attack_type,
                location = %res.input_location,
                path = %path,
                action = policy.action.as_str(),
                confidence = res.confidence().as_str(),
                "attack-pattern match observed under log-only policy"
            );
            return None;
        }

        tracing::info!(
            "Attack detected from {}: {:?} (score: {}) at {} (action: {}, confidence: {})",
            ip,
            res.attack_type,
            score,
            res.input_location,
            policy.action.as_str(),
            res.confidence().as_str()
        );

        if res.should_record_violation() {
            if let Some(ref tl) = self.threat_level {
                tl.record_attack();
            }

            if let Some(ref violation_tracker) = self.violation_tracker {
                violation_tracker.record_violation(ip, "attack_detected", 3);
            }
        }

        let (decision, candidate) = match policy.action {
            AttackAction::Block => (
                WafDecision::Block(403, "Attack Detected".to_string()),
                attack_candidate(&res),
            ),
            AttackAction::Stall => (
                WafDecision::Stall,
                synvoid_waf::enforcement::attack_candidate_with_class(
                    &res,
                    EnforcementClass::Stall,
                ),
            ),
            AttackAction::Log => unreachable!("log action returned above"),
        };

        Some(StagedOutcome::new(decision, candidate))
    }

    /// Select the immutable detector for a resolved policy.
    ///
    /// The no-override path returns the single global detector. A per-site
    /// policy is built once and cached under a bounded LRU keyed by the policy
    /// fingerprint (which includes the configuration generation).
    fn detector_for_policy(
        &self,
        policy: &ResolvedAttackPolicy<'_>,
    ) -> Option<Arc<AttackDetector>> {
        let Some(fingerprint) = policy.fingerprint else {
            return self.attack_detector.load().as_ref().cloned();
        };

        {
            let mut cache = self.site_detector_cache.lock();
            if let Some(detector) = cache.get(&fingerprint).cloned() {
                metrics::counter!("synvoid_waf_site_detector_cache_hits_total").increment(1);
                return Some(detector);
            }
        }
        metrics::counter!("synvoid_waf_site_detector_cache_misses_total").increment(1);

        // Site variants consume the same global rule-feed patterns as the
        // global detector; reload clears the cache so they are rebuilt.
        let detector_config = config_with_rule_feed_patterns(policy.detector_config.as_ref());
        let detector = Arc::new(AttackDetector::new(detector_config));
        metrics::counter!("synvoid_waf_site_detector_rebuilds_total").increment(1);

        let mut cache = self.site_detector_cache.lock();
        cache.insert(fingerprint, detector.clone());
        metrics::gauge!("synvoid_waf_site_detector_cache_size").set(cache.len() as f64);
        Some(detector)
    }

    fn check_honeypot(
        &self,
        ip: IpAddr,
        path: &str,
        _method: &str,
        user_agent: Option<&str>,
    ) -> Option<StagedOutcome> {
        if let Some(matched) = self.sensitive_endpoint_manager.check(path) {
            tracing::info!(
                "Honeypot hit: IP {} accessed sensitive endpoint {} (matched: {}) (UA: {:?})",
                ip,
                path,
                matched,
                user_agent
            );

            if let Some(ref tl) = self.threat_level {
                tl.record_attack();
            }

            if let Some(decision) = self.maybe_escalate_and_block(
                ip,
                "honeypot_hit",
                4, // Critical threat level for honeypot hits
                403,
                "Access Denied",
            ) {
                return Some(StagedOutcome::new(
                    decision,
                    EnforcementCandidate::new(
                        EnforcementClass::Block,
                        EnforcementSource::Honeypot,
                        EnforcementReason::HoneypotHit,
                    ),
                ));
            }

            return Some(StagedOutcome::new(
                WafDecision::Stall,
                EnforcementCandidate::new(
                    EnforcementClass::Stall,
                    EnforcementSource::Honeypot,
                    EnforcementReason::HoneypotHit,
                ),
            ));
        }
        None
    }

    fn js_challenge_disabled(site_bot_config: Option<&crate::config::site::SiteBotConfig>) -> bool {
        site_bot_config
            .and_then(|site| site.enable_js_challenge)
            .is_some_and(|enabled| !enabled)
    }

    /// Per-request challenge decision for a site.
    ///
    /// The challenge *engine* is assembled once at startup; a site selects
    /// which assembled mechanism it is shown. `Suppress` means no challenge
    /// is issued for this request, never that the bot lists stop applying.
    fn bot_challenge_selection(
        &self,
        site_bot_config: Option<&crate::config::site::SiteBotConfig>,
    ) -> ChallengeSelection {
        let engine_has_machinery = self.challenge_manager.pow_enabled()
            || self.challenge_manager.css_enabled()
            || self.challenge_manager.mesh_pow_enabled();
        let global = if engine_has_machinery {
            ChallengeSelection::Only(self.challenge_manager.priority())
        } else {
            ChallengeSelection::Suppress
        };

        let Some(site) = site_bot_config else {
            return global;
        };

        let requested = site.challenge_type.as_deref().map(str::trim);
        let mut selection = match requested {
            Some(name) if name.eq_ignore_ascii_case("none") => ChallengeSelection::Suppress,
            Some(name) if name.eq_ignore_ascii_case("pow") => {
                self.select_challenge(ChallengePriority::PowOnly)
            }
            Some(name) if name.eq_ignore_ascii_case("css") => {
                self.select_challenge(ChallengePriority::CssOnly)
            }
            Some(name) if name.eq_ignore_ascii_case("mesh_pow") => {
                self.select_challenge(ChallengePriority::MeshPowOnly)
            }
            Some(name) if name.eq_ignore_ascii_case("pow_then_css") => {
                self.select_challenge(ChallengePriority::PowThenCss)
            }
            Some(name) if name.eq_ignore_ascii_case("css_then_pow") => {
                self.select_challenge(ChallengePriority::CssThenPow)
            }
            // Unknown names keep the global policy instead of guessing.
            _ => global,
        };

        if Self::js_challenge_disabled(site_bot_config) {
            // PoW and mesh-PoW pages need a JS solver. CSS-only verification
            // does not, so keep that class available when the operator selects
            // it or leaves CSS as the only assembled mechanism.
            if let ChallengeSelection::Only(ref priority) = selection {
                if *priority != ChallengePriority::CssOnly {
                    selection = ChallengeSelection::Suppress;
                }
            }
        }

        selection
    }

    fn select_challenge(&self, priority: ChallengePriority) -> ChallengeSelection {
        let available = match priority {
            ChallengePriority::PowOnly => self.challenge_manager.pow_enabled(),
            ChallengePriority::CssOnly => self.challenge_manager.css_enabled(),
            ChallengePriority::MeshPowOnly | ChallengePriority::MeshPowThenCss => {
                self.challenge_manager.mesh_pow_enabled()
            }
            ChallengePriority::PowThenCss => {
                self.challenge_manager.pow_enabled() || self.challenge_manager.css_enabled()
            }
            ChallengePriority::CssThenPow => {
                self.challenge_manager.css_enabled() || self.challenge_manager.pow_enabled()
            }
        };
        if available {
            ChallengeSelection::Only(priority)
        } else {
            ChallengeSelection::Suppress
        }
    }

    /// One Cookie parse for both verification names.
    ///
    /// The PoW cookie carries `nonce:challenge` and the CSS cookie carries
    /// `verified`; `ChallengeManager::check_cookie` accepts either, so the PoW
    /// value is offered first and the CSS value is the fallback.
    fn challenge_verified(&self, headers: &HeaderMap) -> bool {
        if !(self.challenge_manager.pow_enabled()
            || self.challenge_manager.css_enabled()
            || self.challenge_manager.mesh_pow_enabled())
        {
            return false;
        }
        let pow_name = self.challenge_manager.cookie_name();
        let css_name = self.challenge_manager.css_verified_cookie_name();
        let Some(cookie_header) = headers
            .get(http::header::COOKIE)
            .and_then(|value| value.to_str().ok())
        else {
            return false;
        };

        let mut pow_value = None;
        let mut css_value = None;
        for pair in cookie_header.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if name == pow_name {
                pow_value = Some(value);
            } else if name == css_name {
                css_value = Some(value);
            }
        }

        matches!(
            self.challenge_manager.check_cookie(pow_value.or(css_value)),
            synvoid_challenge::ChallengeResult::Passed
        )
    }

    /// Report the process-wide anomaly mode resolved from the installed policy.
    pub fn anomaly_mode_state(&self) -> &'static str {
        self.attack_detection_config
            .load()
            .as_ref()
            .map(|config| config.anomaly_scoring.resolved_mode().as_str())
            .unwrap_or("telemetry")
    }

    /// Stable 0/1/2 value exported by `synvoid_waf_anomaly_mode`.
    pub fn anomaly_mode_gauge_value(&self) -> u8 {
        self.attack_detection_config
            .load()
            .as_ref()
            .map(|config| config.anomaly_scoring.resolved_mode().gauge_value())
            .unwrap_or(1)
    }

    /// Report the assembled challenge engine (not the per-site selection).
    pub fn challenge_mode_state(&self) -> &'static str {
        if self.challenge_manager.mesh_pow_enabled() {
            "mesh_pow"
        } else if self.challenge_manager.pow_enabled() {
            "pow"
        } else if self.challenge_manager.css_enabled() {
            "css"
        } else {
            "off"
        }
    }

    fn check_bot_protection(
        &self,
        client_ip: IpAddr,
        method: &str,
        path: &str,
        user_agent: Option<&str>,
        ja4_hash: Option<&str>,
        site_bot_config: Option<&crate::config::site::SiteBotConfig>,
        challenge_verified: bool,
        challenge: ChallengeSelection,
    ) -> (Option<StagedOutcome>, bool) {
        // Site-declared exemptions discharge the Challenge and Tarpit classes
        // only. They never discharge Block: a confirmed AI crawler still gets
        // 403 on an exempt path.
        let exempt = is_exempt(site_bot_config, path, method);

        // The site config travels whole: the detector resolves block_ai,
        // block_scrapers and the pattern lists per field, so a site value
        // replaces the global policy instead of layering on top of it.
        let context =
            BotRequestContext::new(Some(client_ip), method, path).with_site(site_bot_config);

        // Use full fingerprinting check (JA3 is None here, JA4 is passed)
        let bot_result = self
            .bot_detector
            .check_with_context(user_agent, &context, None, ja4_hash);

        // Canonical candidate is single-sourced from the detector mapping.
        let candidate = bot_candidate(&bot_result);

        match bot_result {
            BotDetectionResult::Blocked { reason, .. } => {
                tracing::info!(
                    "Blocking bot from {}: {} - UA: {:?}, JA4: {:?}",
                    client_ip,
                    reason,
                    user_agent,
                    ja4_hash
                );
                crate::metrics::record_attack_type("Bots");
                (
                    Some(StagedOutcome::new(
                        WafDecision::Block(403, "Forbidden".to_string()),
                        candidate.expect("blocked bot must yield a candidate"),
                    )),
                    false,
                )
            }
            BotDetectionResult::Tarpit { reason, .. } => {
                if exempt {
                    tracing::debug!(
                        "Skipping tarpit on an exempt request from {}: {} - UA: {:?}",
                        client_ip,
                        reason,
                        user_agent
                    );
                    return (None, false);
                }
                tracing::info!(
                    "Tarpitting scraper from {}: {} - UA: {:?}, JA4: {:?}",
                    client_ip,
                    reason,
                    user_agent,
                    ja4_hash
                );
                (
                    Some(StagedOutcome::new(
                        WafDecision::Tarpit(path.to_string()),
                        candidate.expect("tarpitted scraper must yield a candidate"),
                    )),
                    false,
                )
            }
            BotDetectionResult::Allowed { reason } => {
                // Suspicious if it's a known automated tool but not explicitly blocked
                // ASCII-case-insensitive: `to_lowercase` allocates for every
                // allowed bot and Unicode case folding is not what a UA match
                // means here (Phase 07, O10).
                let is_automated = user_agent.is_some_and(|ua| {
                    ua_contains_ignore_ascii_case(ua, "curl")
                        || ua_contains_ignore_ascii_case(ua, "postman")
                        || ua_contains_ignore_ascii_case(ua, "python-requests")
                        || ua_contains_ignore_ascii_case(ua, "go-http-client")
                });

                // Finding B1: the UA claims an allowlisted crawler identity
                // that its address does not prove. That claim earns exactly
                // what a declared automation UA earns, which is the only
                // enforcement Phase 01 left available for a spoof.
                let identity_unproven = reason == UNVERIFIED_CRAWLER_REASON;

                let challenge_priority =
                    if (is_automated || identity_unproven) && !challenge_verified && !exempt {
                        challenge.priority()
                    } else {
                        None
                    };

                if let Some(challenge_priority) = challenge_priority {
                    let (html, session_id) = self
                        .challenge_manager
                        .generate_challenge_page_with_priority(
                            &client_ip,
                            Some(path),
                            challenge_priority.clone(),
                        );
                    let candidate = EnforcementCandidate::new(
                        EnforcementClass::Challenge,
                        EnforcementSource::BotPolicy,
                        EnforcementReason::ChallengeRequired,
                    );
                    if let Some(sid) = session_id {
                        return (
                            Some(StagedOutcome::new(
                                WafDecision::ChallengeWithCookie {
                                    challenge_type: self
                                        .challenge_manager
                                        .challenge_type_for(&challenge_priority),
                                    html,
                                    session_cookie_name: self
                                        .challenge_manager
                                        .css_session_cookie_name(),
                                    session_cookie_value: sid,
                                    session_cookie_max_age: self
                                        .challenge_manager
                                        .css_window_secs(),
                                },
                                candidate,
                            )),
                            false,
                        );
                    } else {
                        return (
                            Some(StagedOutcome::new(
                                WafDecision::Challenge(
                                    self.challenge_manager
                                        .challenge_type_for(&challenge_priority),
                                    html,
                                ),
                                candidate,
                            )),
                            false,
                        );
                    }
                }

                (None, reason == "known_search_bot")
            }
        }
    }

    fn maybe_escalate_and_block(
        &self,
        ip: IpAddr,
        reason: &str,
        threat_level: u8,
        code: u16,
        msg: &str,
    ) -> Option<WafDecision> {
        if let Some(ref tracker) = self.violation_tracker {
            if tracker.record_violation(ip, reason, threat_level) > 0 {
                return Some(WafDecision::Block(code, msg.to_string()));
            }
        }
        None
    }

    pub async fn check_honeypot_async(
        &self,
        ip: IpAddr,
        path: &str,
        method: &str,
        user_agent: Option<&str>,
    ) -> Option<WafDecision> {
        self.check_honeypot(ip, path, method, user_agent)
            .map(|outcome| outcome.decision)
    }

    pub fn streaming(&self) -> Option<crate::waf::attack_detection::StreamingWafCore> {
        // The application detector intentionally leaves the body cap to the
        // request pipeline. Scanners built without a per-request site context
        // (HTTP/3 body/upstream paths) use the historical 10 MiB scan ceiling;
        // `streaming_for_path_with_limit` overrides it with the resolved cap.
        self.attack_detector.load().as_ref().map(|ad| {
            ad.clone()
                .streaming_with_fallback_body_limit(DEFAULT_WAF_STREAMING_BODY_LIMIT)
        })
    }

    fn streaming_scanner_for_path(
        &self,
        path: &str,
        site_attack_config: Option<&crate::config::site::SiteAttackDetectionConfig>,
        max_body_size: Option<usize>,
    ) -> Option<Box<dyn synvoid_http::shared_handler::StreamingWafScanner>> {
        let loaded = self.attack_detection_config.load();
        let fallback;
        let global: &AttackDetectionConfig = match loaded.as_ref() {
            Some(cfg) => cfg,
            None => {
                fallback = AttackDetectionConfig::default();
                &fallback
            }
        };

        let generation = self.attack_config_generation.load(Ordering::Relaxed);
        let policy =
            site_attack_config::resolve_attack_policy(site_attack_config, global, path, generation);
        if !policy.enabled {
            return None;
        }

        let detector = self.detector_for_policy(&policy)?;
        let mut core = match max_body_size {
            Some(limit) => detector.streaming_with_body_limit(limit),
            None => detector.streaming_with_fallback_body_limit(DEFAULT_WAF_STREAMING_BODY_LIMIT),
        };
        core.set_log_only(policy.is_log());
        Some(Box::new(core) as Box<dyn synvoid_http::shared_handler::StreamingWafScanner>)
    }

    pub fn set_flood_protector(&mut self, protector: Arc<FloodProtector>) {
        self.flood_protector = Some(protector);
    }

    pub fn is_over_bandwidth_limit(&self) -> bool {
        if let Some(ref shaper) = self.traffic_shaper {
            let (ingress_over, egress_over) = shaper.is_over_monthly_limit();
            ingress_over || egress_over
        } else {
            false
        }
    }

    /// Deprecated no-op placeholder (Phase 19): suspicious-word recording is not
    /// wired in this composition. No production call site may rely on it.
    pub fn record_suspicious_words(
        &self,
        _ip: IpAddr,
        _path: &str,
        _query: Option<&str>,
        _ua: Option<&str>,
    ) {
        // Placeholder
    }

    /// Deprecated no-op placeholder (Phase 19): WAF composition owns no
    /// background tasks. No production call site may rely on it.
    pub fn start_background_tasks(&self) {
        // Placeholder
    }

    pub fn get_upload_validator(&self) -> Option<Arc<synvoid_upload::UploadValidator>> {
        get_upload_validator()
    }

    pub fn generate_tarpit_response(&self, _path: &str) -> String {
        "Tarpit active".to_string()
    }

    pub fn stream_tarpit(
        &self,
        path: &str,
        user_agent: Option<&str>,
    ) -> impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> {
        let tarpit_config = crate::tarpit::TarpitConfig {
            enabled: self.tarpit_defaults.enabled,
            max_depth: self.tarpit_defaults.max_depth,
            links_per_page: self.tarpit_defaults.links_per_page,
            response_delay_ms: self.tarpit_defaults.response_delay_ms,
            scraper_patterns: self.tarpit_defaults.scraper_user_agents.clone(),
            redirect_policy: synvoid_tarpit::config::RedirectPolicy::RelativeOnly,
            admission: synvoid_tarpit::config::AdmissionConfig {
                max_concurrent: self.tarpit_defaults.max_concurrent_sessions,
                max_per_ip: self.tarpit_defaults.max_sessions_per_ip,
            },
            budget: synvoid_tarpit::config::BudgetConfig {
                max_duration_secs: self.tarpit_defaults.max_duration_secs,
                max_chunks: self.tarpit_defaults.max_chunks,
                max_bytes: self.tarpit_defaults.max_bytes,
                max_idle_secs: self.tarpit_defaults.max_idle_secs,
                write_timeout_ms: self.tarpit_defaults.write_timeout_ms,
            },
            fingerprint: synvoid_tarpit::config::FingerprintConfig {
                min_chunk_delay_ms: self.tarpit_defaults.min_chunk_delay_ms,
                max_chunk_delay_ms: self.tarpit_defaults.max_chunk_delay_ms,
                vary_content_type: true,
                vary_status_code: true,
            },
        };
        let handler = crate::tarpit::TarpitHandler::new(tarpit_config);
        handler.stream_request(path, user_agent)
    }

    pub fn check_request_body(&self, _chunk: &[u8]) -> (bool, Option<WafDecision>) {
        (false, None)
    }

    /// Rebuild the global attack detector from the effective configuration and
    /// the current global rule-feed patterns, then invalidate the per-site
    /// detector cache.
    ///
    /// Site variants are rebuilt lazily on their next request. Streaming
    /// scanner settings (`max_request_body_size` and per-path log-only policy)
    /// are preserved because they come from the same configuration snapshot
    /// and request policy resolution.
    pub fn reload_attack_detector(&self) -> Result<(), String> {
        let Some(base) = self.attack_detection_config.load().as_ref().cloned() else {
            return Ok(());
        };

        let merged = config_with_rule_feed_patterns(&base);
        // The detector constructors fall back to the static patterns when the
        // automaton cannot be built. An empty literal pattern matches every
        // request, so installing the merged set would block all traffic while
        // looking like a successful reload; reject it and let the reload
        // report the failure instead.
        if let Some(pattern) = first_unusable_pattern(&merged) {
            return Err(format!(
                "rule feed pattern {pattern:?} is empty or whitespace-only; \
                 refusing to install a detector that would match every request"
            ));
        }
        let detector = Arc::new(AttackDetector::new(merged));

        self.attack_detector.store(Some(detector));
        self.attack_config_generation.fetch_add(1, Ordering::SeqCst);

        let mut cache = self.site_detector_cache.lock();
        cache.clear();
        metrics::gauge!("synvoid_waf_site_detector_cache_size").set(0.0);
        drop(cache);
        metrics::counter!("synvoid_waf_detector_reloads_total").increment(1);

        Ok(())
    }

    /// Deprecated no-op placeholder (Phase 19): request services are threaded
    /// through dispatch call sites instead. No production call site may rely
    /// on it.
    pub fn set_request_services(&self, _services: Arc<RequestServices>) {
        // Placeholder
    }
}

impl synvoid_http::request_parse::EarlyWafHooks for WafCore {
    fn verify_trust_token(&self, client_ip: IpAddr, token: &str) -> bool {
        WafCore::verify_trust_token(self, client_ip, token)
    }
}

impl synvoid_http::WorkerIpAdmission for WafCore {
    fn worker_ip_admission_denied(
        &self,
        ip: &IpAddr,
        site_scope: &str,
    ) -> Option<synvoid_http::WorkerAdmissionDeny> {
        if self.whitelist.contains(ip) {
            return None;
        }
        if let Some(store) = self.block_list.load_full() {
            if store.is_blocked(ip, site_scope).is_some() {
                return Some(synvoid_http::WorkerAdmissionDeny::BlockStore);
            }
        }
        if let Some(feed) = &self.ip_feed {
            if feed.is_blocked(ip) {
                return Some(synvoid_http::WorkerAdmissionDeny::IpFeed);
            }
        }
        None
    }
}

impl synvoid_http::ChallengePathWaf for WafCore {
    fn generate_challenge_page(
        &self,
        ip: &IpAddr,
        app_path: Option<&str>,
    ) -> (String, Option<String>) {
        self.challenge_manager.generate_challenge_page(ip, app_path)
    }

    fn css_enabled(&self) -> bool {
        self.challenge_manager.css_enabled()
    }

    fn css_session_cookie_name(&self) -> String {
        self.challenge_manager.css_session_cookie_name()
    }

    fn record_css_asset_request(
        &self,
        session_id: &str,
        asset_name: &str,
    ) -> (
        synvoid_challenge::css::AssetRequestResult,
        synvoid_challenge::css::CssAssetAction,
    ) {
        self.challenge_manager
            .record_css_asset_request(session_id, asset_name)
    }

    fn css_verified_cookie_name(&self) -> String {
        self.challenge_manager.css_verified_cookie_name()
    }

    fn css_window_secs(&self) -> u64 {
        self.challenge_manager.css_window_secs()
    }

    fn pow_enabled(&self) -> bool {
        self.challenge_manager.pow_enabled()
    }

    fn verify_pow(&self, challenge: &str, nonce: &str) -> bool {
        self.challenge_manager.verify_pow(challenge, nonce)
    }

    /// PoW solution cookie name.
    ///
    /// The generated page writes `nonce:challenge` to this name client-side,
    /// so the server route and the page must agree on one name.
    fn pow_verified_cookie_name(&self) -> String {
        self.challenge_manager.cookie_name().to_string()
    }

    fn pow_cookie_window_secs(&self) -> u64 {
        self.challenge_manager.pow_window_secs()
    }

    fn is_challenge_rate_limited(&self, ip: &IpAddr) -> bool {
        self.challenge_manager.is_rate_limited(ip)
    }

    fn record_challenge_attempt(&self, ip: &IpAddr) {
        self.challenge_manager.record_attempt(ip)
    }
}

impl synvoid_http::UploadValidationWaf for WafCore {
    fn get_upload_validator(&self) -> Option<Arc<synvoid_upload::UploadValidator>> {
        WafCore::get_upload_validator(self)
    }

    fn render_upload_validation_error_page(
        &self,
        status_code: u16,
        message: Option<&str>,
    ) -> String {
        self.error_page_manager.render_page(status_code, message)
    }
}

impl synvoid_http::RequestBodyWaf for WafCore {
    fn streaming(&self) -> Option<Box<dyn synvoid_http::shared_handler::StreamingWafScanner>> {
        WafCore::streaming(self)
            .map(|s| Box::new(s) as Box<dyn synvoid_http::shared_handler::StreamingWafScanner>)
    }

    fn streaming_for_path(
        &self,
        path: &str,
        site_attack_config: Option<&crate::config::site::SiteAttackDetectionConfig>,
    ) -> Option<Box<dyn synvoid_http::shared_handler::StreamingWafScanner>> {
        self.streaming_scanner_for_path(path, site_attack_config, None)
    }

    fn streaming_for_path_with_limit(
        &self,
        path: &str,
        site_attack_config: Option<&crate::config::site::SiteAttackDetectionConfig>,
        max_body_size: usize,
    ) -> Option<Box<dyn synvoid_http::shared_handler::StreamingWafScanner>> {
        self.streaming_scanner_for_path(path, site_attack_config, Some(max_body_size))
    }

    fn check_request_body(&self, chunk: &[u8]) -> (bool, Option<synvoid_waf::WafDecision>) {
        WafCore::check_request_body(self, chunk)
    }
}

impl synvoid_http::WafErrorPageRenderer for WafCore {
    fn render_page(&self, status: u16, message: Option<&str>) -> String {
        self.error_page_manager.render_page(status, message)
    }
}

#[async_trait]
impl synvoid_http::BufferedRequestWaf for WafCore {
    fn error_page_theme(&self) -> Arc<crate::theme::ThemeConfig> {
        self.error_page_manager.theme()
    }

    fn render_page_with_theme(
        &self,
        status: u16,
        message: Option<&str>,
        override_theme: Option<&crate::theme::ThemeConfig>,
    ) -> String {
        self.error_page_manager
            .render_page_with_theme(status, message, override_theme)
    }

    fn connection_limiter(&self) -> Option<Arc<ConnectionLimiter>> {
        self.connection_limiter.clone()
    }

    fn is_over_bandwidth_limit(&self) -> bool {
        WafCore::is_over_bandwidth_limit(self)
    }

    fn honeypot_ban_duration_secs(&self) -> u64 {
        self.honeypot_ban_duration_secs
    }

    fn stream_tarpit(&self, path: &str, user_agent: Option<&str>) -> synvoid_http::TarpitStream {
        Box::pin(WafCore::stream_tarpit(self, path, user_agent))
    }

    fn generate_tarpit_response(&self, path: &str) -> String {
        WafCore::generate_tarpit_response(self, path)
    }

    async fn check_request_full(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
        ua: Option<&str>,
        ja4_hash: Option<&str>,
        site_bot_config: Option<&crate::config::site::SiteBotConfig>,
        site_attack_config: Option<&crate::config::site::SiteAttackDetectionConfig>,
    ) -> synvoid_waf::WafDecision {
        WafCore::check_request_full(
            self,
            site_id,
            ip,
            method,
            path,
            query,
            headers,
            body,
            ua,
            ja4_hash,
            site_bot_config,
            site_attack_config,
            None,
        )
        .await
    }

    async fn check_request_full_owned(
        self: Arc<Self>,
        site_id: Option<String>,
        ip: IpAddr,
        method: String,
        path: String,
        query: Option<String>,
        headers: http::HeaderMap,
        body: Option<bytes::Bytes>,
        ua: Option<String>,
        ja4_hash: Option<String>,
        site_bot_config: Option<crate::config::site::SiteBotConfig>,
        site_attack_config: Option<crate::config::site::SiteAttackDetectionConfig>,
    ) -> synvoid_waf::WafDecision {
        WafCore::check_request_full(
            &self,
            site_id.as_deref(),
            ip,
            &method,
            &path,
            query.as_deref(),
            &headers,
            body.as_deref(),
            ua.as_deref(),
            ja4_hash.as_deref(),
            site_bot_config.as_ref(),
            site_attack_config.as_ref(),
            None,
        )
        .await
    }
}

impl synvoid_waf::access::WafAccess for WafCore {
    fn connection_limiter(&self) -> Option<Arc<ConnectionLimiter>> {
        self.connection_limiter.clone()
    }

    fn is_over_bandwidth_limit(&self) -> bool {
        WafCore::is_over_bandwidth_limit(self)
    }

    fn streaming(&self) -> Option<Box<dyn synvoid_core::streaming_waf::StreamingWafScanner>> {
        WafCore::streaming(self)
            .map(|s| Box::new(s) as Box<dyn synvoid_core::streaming_waf::StreamingWafScanner>)
    }

    fn accept_global_rate_action(&self) -> synvoid_waf::access::AcceptGlobalRateAction {
        self.rate_limiter.accept_global_rate_action()
    }
}

fn config_with_rule_feed_patterns(base: &AttackDetectionConfig) -> AttackDetectionConfig {
    fn merge(category: &str, target: &mut Vec<String>) {
        for pattern in crate::waf::rule_feed::get_custom_patterns_for_category(category, None) {
            if !target.iter().any(|existing| existing == &pattern) {
                target.push(pattern);
            }
        }
    }

    let mut config = base.clone();
    merge("sqli", &mut config.sqli.custom_patterns);
    merge("xss", &mut config.xss.custom_patterns);
    merge("cmd_injection", &mut config.cmd_injection.custom_patterns);
    merge("path_traversal", &mut config.path_traversal.custom_patterns);
    merge("ssrf", &mut config.ssrf.custom_patterns);
    merge("ssti", &mut config.ssti.custom_patterns);
    merge("open_redirect", &mut config.open_redirect.custom_patterns);
    merge("xxe", &mut config.xxe.custom_patterns);
    merge("rfi", &mut config.rfi.custom_patterns);
    merge("ldap_injection", &mut config.ldap_injection.custom_patterns);
    merge(
        "xpath_injection",
        &mut config.xpath_injection.custom_patterns,
    );
    merge("jwt", &mut config.jwt.custom_patterns);
    config
}

/// First rule-feed pattern that cannot be installed safely.
///
/// The feed is operator-supplied data. An empty or whitespace-only literal
/// pattern matches every request, so a detector built from it would deny all
/// traffic while the reload reported success.
fn first_unusable_pattern(config: &AttackDetectionConfig) -> Option<&str> {
    let categories = [
        &config.sqli.custom_patterns,
        &config.xss.custom_patterns,
        &config.cmd_injection.custom_patterns,
        &config.path_traversal.custom_patterns,
        &config.ssrf.custom_patterns,
        &config.ssti.custom_patterns,
        &config.open_redirect.custom_patterns,
        &config.xxe.custom_patterns,
        &config.rfi.custom_patterns,
        &config.ldap_injection.custom_patterns,
        &config.xpath_injection.custom_patterns,
        &config.jwt.custom_patterns,
    ];
    categories
        .into_iter()
        .flat_map(|patterns| patterns.iter())
        .find(|pattern| pattern.trim().is_empty())
        .map(String::as_str)
}

pub static UPLOAD_VALIDATOR: std::sync::OnceLock<Arc<synvoid_upload::UploadValidator>> =
    std::sync::OnceLock::new();

pub fn get_upload_validator() -> Option<Arc<synvoid_upload::UploadValidator>> {
    UPLOAD_VALIDATOR.get().cloned()
}

pub fn set_upload_validator(validator: Arc<synvoid_upload::UploadValidator>) {
    if UPLOAD_VALIDATOR.set(validator).is_err() {
        tracing::warn!("set_upload_validator ignored: validator already initialized");
    }
}

#[cfg(feature = "mesh")]
pub fn set_threat_intel(_intel: Arc<dyn crate::worker::context::ThreatIntelLookup>) {
    // Relegated to Control Plane (Supervisor)
}

#[cfg(not(feature = "mesh"))]
pub fn set_threat_intel(_intel: Arc<()>) {
    // Relegated to Control Plane (Supervisor)
}

/// Worker-local mesh YARA snapshot, created on first use.
#[cfg(feature = "mesh")]
static YARA_RULE_SNAPSHOT: std::sync::OnceLock<Arc<yara_snapshot::WorkerYaraRuleSnapshot>> =
    std::sync::OnceLock::new();

/// Rule-source provider installed for this process.
///
/// In a worker this is the supervisor-delivered [`yara_snapshot::WorkerYaraRuleSnapshot`];
/// it is the authority the upload reload path reads when it compiles a new
/// generation. Without one, the configured/bundled source stays the baseline.
#[cfg(feature = "mesh")]
static YARA_RULE_PROVIDER: std::sync::OnceLock<Arc<dyn synvoid_upload::YaraRuleSnapshotProvider>> =
    std::sync::OnceLock::new();

/// Install the process-wide mesh YARA rule provider.
///
/// Replaces the former no-op: `init_waf`'s `mesh_provider()` reads this, so a
/// worker that already holds a generation before the upload validator is built
/// still compiles it as its initial source. Only one provider may be installed
/// per process (the snapshot object is stable and updates its generation in
/// place).
#[cfg(feature = "mesh")]
pub fn set_yara_rules(provider: Arc<dyn synvoid_upload::YaraRuleSnapshotProvider>) {
    if YARA_RULE_PROVIDER.set(provider).is_err() {
        tracing::warn!("set_yara_rules ignored: a rule provider is already installed");
    }
}

#[cfg(not(feature = "mesh"))]
pub fn set_yara_rules(_rules: Arc<()>) {
    // No mesh rule authority in this build; workers keep the configured source.
}

/// The installed mesh YARA rule provider, if any.
///
/// `None` means no supervisor-delivered generation reached this process, so
/// the upload validator keeps the configured/bundled source.
#[cfg(feature = "mesh")]
pub fn get_yara_rules() -> Option<Arc<dyn synvoid_upload::YaraRuleSnapshotProvider>> {
    YARA_RULE_PROVIDER.get().cloned()
}

#[cfg(not(feature = "mesh"))]
pub fn get_yara_rules() -> Option<Arc<()>> {
    None
}

/// The worker-local snapshot that receives supervisor-delivered generations.
///
/// Creating it installs it as the rule provider exactly once, so the upload
/// reload path sees the generation as soon as one is stored.
#[cfg(feature = "mesh")]
pub fn yara_rule_snapshot() -> Arc<yara_snapshot::WorkerYaraRuleSnapshot> {
    YARA_RULE_SNAPSHOT
        .get_or_init(|| {
            let snapshot = yara_snapshot::WorkerYaraRuleSnapshot::shared();
            set_yara_rules(snapshot.clone());
            snapshot
        })
        .clone()
}

#[cfg(test)]
mod worker_admission_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use synvoid_http::WorkerIpAdmission;
    use synvoid_waf::traits::ErasedBlockStore;

    fn minimal_core(ip_feed: Option<Arc<IpFeedManager>>) -> WafCore {
        use crate::config::defaults::{GlobalRateLimitConfig, IpRateLimitConfig};
        use crate::config::limits::RateLimitMemoryConfig;
        use crate::config::traffic::BandwidthConfig;

        let mut core = WafCore::new(WafCoreConfig {
            rate_config: RateLimitConfigStore {
                ip: IpRateLimitConfig::default(),
                global: GlobalRateLimitConfig {
                    per_second: 10_000,
                    per_minute: 100_000,
                    per_5min: 500_000,
                    max_connections: 10_000,
                },
                cleanup_interval_secs: 0,
            },
            memory_config: RateLimitMemoryConfig::default(),
            bot_config: BotDefaults::default(),
            endpoint_config: BlockedDefaults::default(),
            waf_config: WafConfig::new(
                false,
                false,
                "/login".to_string(),
                false,
                false,
                TestModeConfig::default(),
                3600,
            ),
            challenge_config: crate::waf::assembly::challenge_config_from(
                &BotDefaults::default(),
                &crate::config::defaults::PowChallengeDefaults::default(),
                &crate::config::defaults::CssChallengeDefaults::default(),
                &crate::theme::ThemeConfig::default(),
                &crate::config::defaults::ChallengeDefaults::default(),
            ),
            whitelist: Vec::new(),
            attack_detection_config: Some(AttackDetectionConfig::default()),
            auth_manager: None,
            threat_level_config: None,
            ip_feed_config: None,
            probe_config: None,
            suspicious_words_config: None,
            upstream_errors_config: None,
            traffic_shaping_config: None,
            bandwidth_config: BandwidthConfig::default(),
            asn_scraping_config: None,
            geoip: None,
            geoip_identity: crate::waf::asn_tracker::ProviderIdentity::default(),
            data_dir: None,
            test_mode: TestModeConfig::default(),
            tarpit_defaults: None,
            error_pages: crate::config::defaults::ErrorPagesDefaults::default(),
            error_page_theme: crate::theme::ThemeConfig::default(),
        });
        core.ip_feed = ip_feed;
        core
    }

    #[tokio::test(flavor = "current_thread")]
    async fn block_store_admission_denies_before_waf_stage() {
        let store = crate::block_store::BlockStore::new(
            true,
            None,
            synvoid_config::DenyListLimitsConfig::default(),
        );
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let provenance = BlockProvenance {
            kind: BlockProvenanceKind::Test,
            source: Some("worker_admission_tests".to_string()),
        };
        assert!(store.block_ip_with_provenance(ip, "global", 3600, "global", provenance.clone()));
        let core = minimal_core(None);
        core.install_block_list_store(ErasedBlockStore::new(
            crate::waf::adapters::BlockStoreAdapter::new(Arc::new(store)),
        ));
        assert_eq!(
            core.worker_ip_admission_denied(&ip, "global"),
            Some(synvoid_http::WorkerAdmissionDeny::BlockStore)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ip_feed_admission_denies_when_enabled_feed_lists_client() {
        let feed = IpFeedManager::new(crate::config::IpFeedConfig::default());
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
        feed.test_insert_ip(ip);
        let core = minimal_core(Some(feed));
        assert_eq!(
            core.worker_ip_admission_denied(&ip, "global"),
            Some(synvoid_http::WorkerAdmissionDeny::IpFeed)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn whitelist_skips_block_store_admission() {
        use std::collections::HashSet;

        let store = crate::block_store::BlockStore::new(
            true,
            None,
            synvoid_config::DenyListLimitsConfig::default(),
        );
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
        let provenance = BlockProvenance {
            kind: BlockProvenanceKind::Test,
            source: None,
        };
        store.block_ip_with_provenance(ip, "listed", 0, "global", provenance);
        let mut core = minimal_core(None);
        core.whitelist = Arc::new(HashSet::from([ip]));
        core.install_block_list_store(ErasedBlockStore::new(
            crate::waf::adapters::BlockStoreAdapter::new(Arc::new(store)),
        ));
        assert!(core.worker_ip_admission_denied(&ip, "global").is_none());
    }
}

#[cfg(test)]
mod enforcement_pipeline_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    use crate::config::defaults::{AsnScrapingConfig, GlobalRateLimitConfig, IpRateLimitConfig};
    use crate::config::limits::RateLimitMemoryConfig;
    use crate::config::traffic::BandwidthConfig;
    use crate::waf::asn_tracker::{AsnTracker, ProviderIdentity};

    const NORMAL_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
    const TEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    fn test_waf_core(ip_rate: IpRateLimitConfig) -> WafCore {
        test_waf_core_with_attack_config(ip_rate, AttackDetectionConfig::default())
    }

    fn test_waf_core_with_attack_config(
        ip_rate: IpRateLimitConfig,
        attack_detection_config: AttackDetectionConfig,
    ) -> WafCore {
        WafCore::new(WafCoreConfig {
            rate_config: RateLimitConfigStore {
                ip: ip_rate,
                global: GlobalRateLimitConfig {
                    per_second: 10_000,
                    per_minute: 100_000,
                    per_5min: 500_000,
                    max_connections: 10_000,
                },
                cleanup_interval_secs: 0,
            },
            memory_config: RateLimitMemoryConfig::default(),
            bot_config: BotDefaults::default(),
            endpoint_config: BlockedDefaults::default(),
            waf_config: WafConfig::new(
                false,
                false,
                "/login".to_string(),
                false,
                false,
                TestModeConfig::default(),
                3600,
            ),
            challenge_config: crate::waf::assembly::challenge_config_from(
                &BotDefaults::default(),
                &crate::config::defaults::PowChallengeDefaults::default(),
                &crate::config::defaults::CssChallengeDefaults::default(),
                &crate::theme::ThemeConfig::default(),
                &crate::config::defaults::ChallengeDefaults::default(),
            ),
            whitelist: Vec::new(),
            attack_detection_config: Some(attack_detection_config),
            auth_manager: None,
            threat_level_config: None,
            ip_feed_config: None,
            probe_config: None,
            suspicious_words_config: None,
            upstream_errors_config: None,
            traffic_shaping_config: None,
            bandwidth_config: BandwidthConfig::default(),
            asn_scraping_config: None,
            geoip: None,
            geoip_identity: crate::waf::asn_tracker::ProviderIdentity::default(),
            data_dir: Some(std::env::temp_dir().join("synvoid-enforcement-pipeline-test")),
            test_mode: TestModeConfig::default(),
            tarpit_defaults: None,
            error_pages: crate::config::defaults::ErrorPagesDefaults::default(),
            error_page_theme: crate::theme::ThemeConfig::default(),
        })
    }

    fn permissive_ip_rate() -> IpRateLimitConfig {
        IpRateLimitConfig {
            per_second: 10_000,
            per_minute: 100_000,
            per_5min: 500_000,
            per_10min: 1_000_000,
            per_hour: 5_000_000,
            per_day: 10_000_000,
            burst: 1_000,
        }
    }

    fn headers() -> http::HeaderMap {
        http::HeaderMap::new()
    }

    const FB_UA: &str = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)";

    fn headers_with_ua(ua: &str) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::USER_AGENT,
            ua.parse().expect("test UA must parse"),
        );
        headers
    }

    fn cookie_headers(ua: &str, cookie: &str) -> http::HeaderMap {
        let mut headers = headers_with_ua(ua);
        headers.insert(
            http::header::COOKIE,
            cookie.parse().expect("test cookie must parse"),
        );
        headers
    }

    #[tokio::test]
    async fn verified_cookie_never_downgrades_a_block_or_tarpit() {
        let core = test_waf_core(permissive_ip_rate());
        let selection = core.bot_challenge_selection(None);
        assert!(matches!(selection, ChallengeSelection::Only(_)));

        // The shipped scraper list tarpits `curl` before the automation
        // challenge can fire; this site disables that class so the assertion
        // is about the challenge, not about the tarpit that would otherwise
        // win. A verified cookie must never suppress a tarpit or a block.
        let site = crate::config::site::SiteBotConfig {
            block_scrapers: Some(false),
            block_ai_crawlers: Some(true),
            ..crate::config::site::SiteBotConfig::default()
        };

        // The default detector classifies `curl` as a bot and as a scraper
        // before the automation-challenge branch can run, so this asserts the
        // reachable contract: a verification cookie never downgrades a Block
        // or a Tarpit, and the Suppress class issues nothing at all.
        for verified in [false, true] {
            let (outcome, _) = core.check_bot_protection(
                TEST_IP,
                "GET",
                "/",
                Some("GPTBot/1.0"),
                None,
                Some(&site),
                verified,
                selection.clone(),
            );
            let decision = outcome.expect("an AI crawler must still be blocked");
            assert!(matches!(decision.decision, WafDecision::Block(403, _)));
        }

        for verified in [false, true] {
            let (outcome, _) = core.check_bot_protection(
                TEST_IP,
                "GET",
                "/",
                Some("scrapy/2.11"),
                None,
                None,
                verified,
                selection.clone(),
            );
            let decision = outcome.expect("a scraper must still be tarpitted");
            assert!(matches!(decision.decision, WafDecision::Tarpit(_)));
        }

        // A solved CSS challenge is durable proof, and it is what the bot
        // stage consults before issuing another challenge.
        let cookie = format!(
            "{}={}",
            core.challenge_manager.css_verified_cookie_name(),
            "verified"
        );
        let headers = cookie_headers("curl/8.5.0", &cookie);
        assert!(core.challenge_verified(&headers));

        let suppress = crate::config::site::SiteBotConfig {
            challenge_type: Some("none".to_string()),
            ..crate::config::site::SiteBotConfig::default()
        };
        let suppress = core.bot_challenge_selection(Some(&suppress));
        assert_eq!(suppress, ChallengeSelection::Suppress);
        let (outcome, _) = core.check_bot_protection(
            TEST_IP,
            "GET",
            "/",
            Some(NORMAL_UA),
            None,
            None,
            true,
            suppress,
        );
        assert!(outcome.is_none(), "the Suppress class issues nothing");
    }

    #[tokio::test]
    async fn site_challenge_type_none_never_challenges_and_still_blocks_ai_crawlers() {
        let core = test_waf_core(permissive_ip_rate());
        let site = crate::config::site::SiteBotConfig {
            challenge_type: Some("none".to_string()),
            block_scrapers: Some(false),
            ..crate::config::site::SiteBotConfig::default()
        };
        let selection = core.bot_challenge_selection(Some(&site));
        assert_eq!(selection, ChallengeSelection::Suppress);
        let (outcome, _) = core.check_bot_protection(
            TEST_IP,
            "GET",
            "/",
            Some(NORMAL_UA),
            None,
            Some(&site),
            false,
            selection,
        );
        assert!(
            outcome.is_none(),
            "challenge_type = none must not challenge"
        );

        let site_block = crate::config::site::SiteBotConfig {
            challenge_type: Some("none".to_string()),
            block_ai_crawlers: Some(true),
            ..crate::config::site::SiteBotConfig::default()
        };
        let selection = core.bot_challenge_selection(Some(&site_block));
        let (outcome, _) = core.check_bot_protection(
            TEST_IP,
            "GET",
            "/",
            Some("GPTBot/1.0"),
            None,
            Some(&site_block),
            false,
            selection,
        );
        assert!(matches!(
            outcome.map(|outcome| outcome.decision),
            Some(WafDecision::Block(403, _))
        ));
    }

    #[tokio::test]
    async fn exempt_path_does_not_bypass_ai_blocking() {
        let mut core = test_waf_core(permissive_ip_rate());
        // isbot is a heuristic that answers 403 for every declared automation
        // token (`curl`, `postman`, `python-requests`, `go-http-client`), and it
        // runs before the challenge branch. Turn it off so this test exercises
        // the exemption contract for the Challenge class itself.
        core.bot_detector = BotDetector::new(
            BotDefaults::default().known_bots_allow,
            BotDefaults::default().ai_crawlers_block,
            BotDefaults::default().scraper_patterns,
            true,
        )
        .with_isbot_detection(false);

        let site = crate::config::site::SiteBotConfig {
            block_ai_crawlers: Some(true),
            block_scrapers: Some(true),
            scraper_patterns: Some(vec!["scrapy".to_string()]),
            exempt_paths: Some(vec!["/health".to_string()]),
            exempt_methods: Some(vec!["OPTIONS".to_string()]),
            ..crate::config::site::SiteBotConfig::default()
        };
        let selection = core.bot_challenge_selection(Some(&site));
        assert!(matches!(selection, ChallengeSelection::Only(_)));

        // Challenge class: an automation UA on a declared exempt path is left alone.
        let (outcome, _) = core.check_bot_protection(
            TEST_IP,
            "GET",
            "/health",
            Some("curl/8.5.0"),
            None,
            Some(&site),
            false,
            selection.clone(),
        );
        assert!(outcome.is_none(), "an exempt path must not be challenged");

        // Control: the same request on a path that is not exempt is still
        // challenged, so the assertion above proves the exemption and not a
        // dead branch.
        let (outcome, _) = core.check_bot_protection(
            TEST_IP,
            "GET",
            "/products",
            Some("curl/8.5.0"),
            None,
            Some(&site),
            false,
            selection.clone(),
        );
        assert!(
            matches!(
                outcome.as_ref().map(|outcome| &outcome.decision),
                Some(WafDecision::Challenge(..) | WafDecision::ChallengeWithCookie { .. })
            ),
            "a non-exempt path must still challenge an automation UA"
        );

        // Tarpit class: the same exemption suppresses the tarpit.
        let (outcome, _) = core.check_bot_protection(
            TEST_IP,
            "GET",
            "/health",
            Some("Scrapy/2.11"),
            None,
            Some(&site),
            false,
            selection.clone(),
        );
        assert!(outcome.is_none(), "an exempt path must not be tarpitted");

        // Method exemption reaches the same classes.
        let (outcome, _) = core.check_bot_protection(
            TEST_IP,
            "OPTIONS",
            "/api/data",
            Some("Scrapy/2.11"),
            None,
            Some(&site),
            false,
            selection.clone(),
        );
        assert!(outcome.is_none(), "an exempt method must not be tarpitted");

        // Exemption is a path-segment boundary, not a prefix.
        let (outcome, _) = core.check_bot_protection(
            TEST_IP,
            "GET",
            "/healthz",
            Some("Scrapy/2.11"),
            None,
            Some(&site),
            false,
            selection.clone(),
        );
        assert!(
            matches!(
                outcome.as_ref().map(|outcome| &outcome.decision),
                Some(WafDecision::Tarpit(_))
            ),
            "/healthz is not the declared /health path"
        );

        // Block class: an exemption never discharges the AI crawler block.
        let (outcome, _) = core.check_bot_protection(
            TEST_IP,
            "GET",
            "/health",
            Some("GPTBot/1.0"),
            None,
            Some(&site),
            false,
            selection,
        );
        assert!(
            matches!(
                outcome.map(|outcome| outcome.decision),
                Some(WafDecision::Block(403, _))
            ),
            "an exemption must never discharge the AI crawler block"
        );
    }

    #[tokio::test]
    async fn pow_page_form_action_is_routed() {
        let core = test_waf_core(permissive_ip_rate());
        let (html, _) = core
            .challenge_manager
            .generate_challenge_page(&TEST_IP, Some("/"));
        assert!(
            html.contains("action=\"/_waf_pow_verify\""),
            "the generated page must post to a route the dispatcher serves"
        );
    }

    #[tokio::test]
    async fn asn_stage_denies_with_distinct_provenance() {
        let mut config = AsnScrapingConfig {
            enabled: true,
            requests_per_minute: 2,
            violations_before_block: 1,
            ..AsnScrapingConfig::default()
        };
        config.whitelisted_asns.clear();
        let tracker = Arc::new(AsnTracker::new(config, None, ProviderIdentity::default()));
        tracker.prime_asn_for_test(TEST_IP, 64510);
        let mut core = test_waf_core(permissive_ip_rate());
        core.asn_tracker = Some(tracker.clone());

        assert!(core.check_asn(TEST_IP).is_none());
        assert!(core.check_asn(TEST_IP).is_none());
        // Inspect the exact staged candidate before `check_request_full` reduces
        // and returns it; a final Drop short-circuits attack inspection.
        let outcome = core.check_asn(TEST_IP).expect("threshold breach blocks");
        assert_eq!(outcome.candidate.class, EnforcementClass::Drop);
        assert_eq!(outcome.candidate.source.as_str(), "asn_policy");
        assert_eq!(outcome.candidate.reason.as_str(), "asn_scraping_blocked");
        assert!(matches!(outcome.decision, WafDecision::Drop));
        assert!(matches!(
            Some(outcome),
            Some(ref staged) if staged.candidate.class == EnforcementClass::Drop
        ));
    }

    #[tokio::test]
    async fn asn_whitelist_passes_without_creating_window() {
        let config = AsnScrapingConfig {
            enabled: true,
            requests_per_minute: 0,
            whitelisted_asns: vec![64511],
            ..AsnScrapingConfig::default()
        };
        let tracker = Arc::new(AsnTracker::new(config, None, ProviderIdentity::default()));
        tracker.prime_asn_for_test(TEST_IP, 64511);
        let mut core = test_waf_core(permissive_ip_rate());
        core.asn_tracker = Some(tracker.clone());
        assert!(core.check_asn(TEST_IP).is_none());
        assert_eq!(tracker.tracked_asn_count(), 0);
    }

    #[tokio::test]
    async fn asn_disabled_and_health_states_are_truthful() {
        let mut core = test_waf_core(permissive_ip_rate());
        assert_eq!(core.asn_enforcement_state(), "disabled");
        core.asn_tracker = Some(Arc::new(AsnTracker::new(
            AsnScrapingConfig {
                enabled: false,
                ..AsnScrapingConfig::default()
            },
            None,
            ProviderIdentity::default(),
        )));
        assert_eq!(core.asn_enforcement_state(), "disabled");
        assert!(core.check_asn(TEST_IP).is_none());
        core.asn_tracker = Some(Arc::new(AsnTracker::new(
            AsnScrapingConfig {
                enabled: true,
                ..AsnScrapingConfig::default()
            },
            crate::geoip::GeoIpManager::new(
                crate::config::geoip::GeoIpConfig {
                    enabled: true,
                    ..crate::config::geoip::GeoIpConfig::default()
                },
                &[],
                None,
            )
            .map(Arc::new),
            ProviderIdentity::default(),
        )));
        assert_eq!(core.asn_enforcement_state(), "active");
    }

    #[test]
    fn asn_and_attack_fold_to_one_reduced_enforcement_record() {
        use synvoid_core::enforcement as e;
        let asn = StagedOutcome::new(
            WafDecision::Drop,
            e::EnforcementCandidate::new(
                e::EnforcementClass::Drop,
                e::EnforcementSource::AsnPolicy,
                e::EnforcementReason::AsnScrapingBlocked,
            ),
        );
        let attack = StagedOutcome::new(
            WafDecision::Block(403, "attack".to_string()),
            e::EnforcementCandidate::new(
                e::EnforcementClass::Block,
                e::EnforcementSource::AttackDetection,
                e::EnforcementReason::AttackDetected,
            ),
        );
        let winner = fold_outcome(Some(asn), Some(attack)).expect("winner");
        assert_eq!(winner.candidate.class, e::EnforcementClass::Drop);
        assert_eq!(winner.candidate.source, e::EnforcementSource::AsnPolicy);
        ENFORCEMENT_OUTCOME_RECORDS.with(|records| records.set(0));
        record_enforcement_outcome(&winner.candidate);
        assert_eq!(ENFORCEMENT_OUTCOME_RECORDS.with(std::cell::Cell::get), 1);
    }

    #[tokio::test]
    async fn asn_pipeline_returns_drop_after_configured_violations() {
        let config = AsnScrapingConfig {
            enabled: true,
            requests_per_minute: 2,
            violations_before_block: 1,
            ..AsnScrapingConfig::default()
        };
        let tracker = Arc::new(AsnTracker::new(config, None, ProviderIdentity::default()));
        tracker.prime_asn_for_test(TEST_IP, 64513);
        let mut core = test_waf_core(permissive_ip_rate());
        core.asn_tracker = Some(tracker);
        // Two requests only increment the request window; the third breaches.
        // A request must carry a User-Agent: a missing one is tarpitted once
        // crawler verification is enforced (Phase 05), and this test is about
        // the ASN stage reaching attack inspection.
        for request in 0..2 {
            let decision = core
                .check_request_full(
                    None,
                    TEST_IP,
                    "GET",
                    "/",
                    None,
                    &headers_with_ua(NORMAL_UA),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await;
            assert!(
                matches!(decision, WafDecision::Pass),
                "request {request} must be allowed, got {decision:?}"
            );
        }
        // Positive control: an allowed request does reach attack inspection.
        // Without this the `== 0` assertion below would also pass if attack
        // inspection were skipped for some unrelated reason, proving nothing
        // about the ASN stage.
        assert!(
            ATTACK_INSPECTION_RECORDS.with(std::cell::Cell::get) > 0,
            "attack inspection must run on allowed requests for the skip assertion to mean anything"
        );
        ATTACK_INSPECTION_RECORDS.with(|records| records.set(0));
        assert!(matches!(
            core.check_request_full(
                None,
                TEST_IP,
                "GET",
                "/",
                None,
                &headers_with_ua(NORMAL_UA),
                None,
                None,
                None,
                None,
                None,
                None
            )
            .await,
            WafDecision::Drop
        ));
        assert_eq!(ATTACK_INSPECTION_RECORDS.with(std::cell::Cell::get), 0);
    }

    #[tokio::test]
    async fn asn_reload_preserves_matching_tracker_and_resets_changed_policy() {
        let mut main = crate::config::MainConfig::default_config();
        main.defaults.asn_scraping.enabled = true;
        main.defaults.asn_scraping.whitelisted_asns.clear();
        let previous = WafCore::new(waf_policy_parts_from(&main, None, None).into_core_config());
        let previous_tracker = previous
            .asn_tracker
            .as_ref()
            .expect("configured tracker")
            .clone();
        previous_tracker.prime_asn_for_test(TEST_IP, 64514);
        let mut unchanged = waf_policy_parts_from(&main, None, None);
        unchanged.asn_scraping_config = Some(previous_tracker.config().clone());
        let rebuilt = WafCore::rebuild(unchanged, &previous).core;
        assert!(Arc::ptr_eq(
            rebuilt.asn_tracker.as_ref().expect("carried tracker"),
            &previous_tracker
        ));
        assert_eq!(
            previous_tracker.check_request(TEST_IP),
            AsnCheckResult::Pass
        );
        assert_eq!(previous_tracker.tracked_asn_count(), 1);

        main.defaults.asn_scraping.requests_per_minute += 1;
        let rebuilt = WafCore::rebuild(waf_policy_parts_from(&main, None, None), &previous).core;
        assert!(!Arc::ptr_eq(
            rebuilt.asn_tracker.as_ref().expect("new tracker"),
            &previous_tracker
        ));
    }

    #[tokio::test]
    async fn allowlisted_bot_ua_with_url_passes_attack_stage() {
        // Every preview crawler ships a documentation URL in its UA; the
        // open-redirect detector mines it and blocks. An explicitly
        // allowlisted client must not be mined for redirect targets in its
        // self-identification string.
        let mut core = test_waf_core(permissive_ip_rate());
        core.bot_detector = BotDetector::new(
            vec!["facebookexternalhit".to_string()],
            Vec::new(),
            Vec::new(),
            false,
        );
        let decision = core
            .check_request_full(
                None,
                TEST_IP,
                "GET",
                "/static/uploads/abc123.jpeg",
                None,
                &headers_with_ua(FB_UA),
                None,
                Some(FB_UA),
                None,
                None,
                None,
                None,
            )
            .await;
        assert!(
            matches!(decision, WafDecision::Pass),
            "allowlisted crawler UA must pass, got {decision:?}"
        );
    }

    #[tokio::test]
    async fn non_allowlisted_ua_with_url_still_blocks() {
        // Same URL-bearing UA shape without an allowlist entry must still
        // block: path/query/body scanning is untouched by the exemption.
        let core = test_waf_core(permissive_ip_rate());
        let ua = "Mozilla/5.0 (compatible; EvilClient/1.0; +http://evil.example/)";
        let decision = core
            .check_request_full(
                None,
                TEST_IP,
                "GET",
                "/static/uploads/abc123.jpeg",
                None,
                &headers_with_ua(ua),
                None,
                Some(ua),
                None,
                None,
                None,
                None,
            )
            .await;
        assert!(
            matches!(decision, WafDecision::Block(403, _)),
            "non-allowlisted UA with URL must block, got {decision:?}"
        );
    }

    #[test]
    fn fold_outcome_allow_never_erases_terminal() {
        use synvoid_core::enforcement as e;
        let terminal = StagedOutcome::new(
            WafDecision::Block(429, "limited".to_string()),
            e::EnforcementCandidate::new(
                e::EnforcementClass::Block,
                e::EnforcementSource::RateLimit,
                e::EnforcementReason::RateLimited,
            ),
        );
        // StagedOutcome is not Clone; rebuild the allow-side as None (no
        // claim), which is how the pipeline represents allow.
        let won = fold_outcome(Some(terminal), None).expect("terminal must survive");
        assert!(matches!(won.decision, WafDecision::Block(429, _)));
        assert_eq!(won.candidate.class, e::EnforcementClass::Block);
    }

    #[test]
    fn fold_outcome_higher_precedence_wins_in_either_order() {
        use synvoid_core::enforcement as e;
        let mk = |class| {
            StagedOutcome::new(
                WafDecision::Stall,
                e::EnforcementCandidate::new(
                    class,
                    e::EnforcementSource::Honeypot,
                    e::EnforcementReason::HoneypotHit,
                ),
            )
        };
        // Stall vs Block: Block must win regardless of fold order. Rebuild
        // (StagedOutcome is not Clone) for the reversed fold.
        let fwd = fold_outcome(
            Some(mk(e::EnforcementClass::Stall)),
            Some(mk(e::EnforcementClass::Block)),
        );
        assert_eq!(
            fwd.expect("claim").candidate.class,
            e::EnforcementClass::Block
        );
        let rev = fold_outcome(
            Some(mk(e::EnforcementClass::Block)),
            Some(mk(e::EnforcementClass::Stall)),
        );
        assert_eq!(
            rev.expect("claim").candidate.class,
            e::EnforcementClass::Block
        );
    }

    #[tokio::test]
    async fn flood_drop_outranks_rate_limit_block() {
        // B1: rate-limit Block (429) and flood-blackhole Drop claimed
        // together must reduce to Drop. Legacy call order returned the rate
        // block because it ran first.
        let core = test_waf_core(IpRateLimitConfig {
            per_second: 1,
            per_minute: 10,
            per_5min: 50,
            per_10min: 100,
            per_hour: 500,
            per_day: 1000,
            burst: 0,
        });
        let mut core = core;
        let protector = Arc::new(FloodProtector::new(
            crate::waf::flood::FloodConfig::default(),
        ));
        core.set_flood_protector(protector.clone());

        // First request: rate limiter allows (primes the per-second window).
        let first = core
            .check_request_full(
                None,
                TEST_IP,
                "GET",
                "/",
                None,
                &headers(),
                None,
                Some(NORMAL_UA),
                None,
                None,
                None,
                None,
            )
            .await;
        assert!(matches!(first, WafDecision::Pass));

        // Enter flood blackhole: the next request is both rate-limited and
        // flood-blackholed.
        protector.enter_blackhole();
        let second = core
            .check_request_full(
                None,
                TEST_IP,
                "GET",
                "/",
                None,
                &headers(),
                None,
                Some(NORMAL_UA),
                None,
                None,
                None,
                None,
            )
            .await;
        assert!(
            matches!(second, WafDecision::Drop),
            "flood Drop must outrank rate-limit Block, got {second:?}"
        );
    }

    #[tokio::test]
    async fn attack_block_outranks_honeypot_stall() {
        // B2: a honeypot hit (Stall) carrying an attack payload (Block) must
        // reduce to Block. Legacy call order returned Stall because the
        // honeypot check ran before attack detection.
        let mut core = test_waf_core(permissive_ip_rate());
        core.sensitive_endpoint_manager =
            SensitiveEndpointManager::new(vec!["/secret-honeypot".to_string()]);

        let decision = core
            .check_request_full(
                None,
                TEST_IP,
                "GET",
                "/secret-honeypot",
                Some("id=1' OR '1'='1"),
                &headers(),
                None,
                Some(NORMAL_UA),
                None,
                None,
                None,
                None,
            )
            .await;
        assert!(
            matches!(decision, WafDecision::Block(403, _)),
            "attack Block must outrank honeypot Stall, got {decision:?}"
        );
    }

    #[tokio::test]
    async fn blocked_endpoint_with_attack_payload_keeps_endpoint_block() {
        // Preserved behavior + documented stage-4 skip: an endpoint Block
        // decided in stages 1–3 is final; expensive attack inspection is
        // skipped and the endpoint directive (not "Attack Detected") renders.
        let core = test_waf_core(permissive_ip_rate());
        let decision = core
            .check_request_full(
                None,
                TEST_IP,
                "GET",
                "/.env",
                Some("id=1' OR '1'='1"),
                &headers(),
                None,
                Some(NORMAL_UA),
                None,
                None,
                None,
                None,
            )
            .await;
        match decision {
            WafDecision::Block(403, ref msg) => {
                assert_ne!(
                    msg, "Attack Detected",
                    "endpoint directive must render, attack stage skipped"
                );
            }
            other => panic!("expected endpoint 403 block, got {other:?}"),
        }
    }

    use crate::config::site::{SiteAttackDetectionConfig, SiteAttackPathRule};
    use synvoid_core::enforcement::{EnforcementClass, EnforcementReason, EnforcementSource};

    fn site_with_action(action: &str) -> SiteAttackDetectionConfig {
        let mut site = SiteAttackDetectionConfig::default();
        site.action = Some(action.to_string());
        site
    }

    fn sqli_query() -> &'static str {
        "id=1' OR '1'='1"
    }

    #[tokio::test]
    async fn default_and_global_action_block() {
        let core = test_waf_core(permissive_ip_rate());
        let outcome = core
            .check_attack(
                TEST_IP,
                "GET",
                "/search",
                Some(sqli_query()),
                &headers(),
                None,
                None,
            )
            .await
            .expect("default action must block");
        assert!(matches!(outcome.decision, WafDecision::Block(403, _)));
        assert_eq!(outcome.candidate.class, EnforcementClass::Block);
        assert_eq!(outcome.candidate.source, EnforcementSource::AttackDetection);
        assert_eq!(outcome.candidate.reason, EnforcementReason::AttackDetected);

        let mut global = AttackDetectionConfig::default();
        global.action = "stall".to_string();
        let core = test_waf_core_with_attack_config(permissive_ip_rate(), global);
        let outcome = core
            .check_attack(
                TEST_IP,
                "GET",
                "/search",
                Some(sqli_query()),
                &headers(),
                None,
                None,
            )
            .await
            .expect("global stall action must stall");
        assert_eq!(outcome.decision, WafDecision::Stall);
        assert_eq!(outcome.candidate.class, EnforcementClass::Stall);
        assert_eq!(outcome.candidate.source, EnforcementSource::AttackDetection);
        assert_eq!(outcome.candidate.reason, EnforcementReason::AttackDetected);
    }

    #[tokio::test]
    async fn site_action_log_observes_without_blocking_or_escalating() {
        let mut core = test_waf_core(permissive_ip_rate());
        core.violation_tracker = Some(ViolationTracker::new(
            crate::config::ThreatLevelEscalation {
                enabled: true,
                violations_before_block: 1,
                violation_window_secs: 300,
                excluded_ips: Vec::new(),
            },
            None,
            60,
            10,
        ));
        let site = site_with_action("log");

        for _ in 0..3 {
            let outcome = core
                .check_attack(
                    TEST_IP,
                    "GET",
                    "/search",
                    Some(sqli_query()),
                    &headers(),
                    None,
                    Some(&site),
                )
                .await;
            assert!(outcome.is_none(), "log action must not block");
        }

        assert_eq!(
            core.violation_tracker
                .as_ref()
                .expect("tracker")
                .check_violations(TEST_IP),
            0,
            "log action must not record violations"
        );
    }

    #[tokio::test]
    async fn site_action_stall_returns_stall_candidate() {
        let core = test_waf_core(permissive_ip_rate());
        let site = site_with_action("stall");
        let outcome = core
            .check_attack(
                TEST_IP,
                "GET",
                "/search",
                Some(sqli_query()),
                &headers(),
                None,
                Some(&site),
            )
            .await
            .expect("stall action must stall");
        assert_eq!(outcome.decision, WafDecision::Stall);
        assert_eq!(outcome.candidate.class, EnforcementClass::Stall);
        assert_eq!(outcome.candidate.source, EnforcementSource::AttackDetection);
        assert_eq!(outcome.candidate.reason, EnforcementReason::AttackDetected);
    }

    #[tokio::test]
    async fn per_path_log_beats_site_block_action() {
        let core = test_waf_core(permissive_ip_rate());
        let mut site = site_with_action("block");
        site.per_path = vec![SiteAttackPathRule {
            path_prefix: "/admin".to_string(),
            action: Some("log".to_string()),
        }];

        let logged = core
            .check_attack(
                TEST_IP,
                "GET",
                "/admin/new",
                Some(sqli_query()),
                &headers(),
                None,
                Some(&site),
            )
            .await;
        assert!(logged.is_none(), "per-path log must beat site block");

        let blocked = core
            .check_attack(
                TEST_IP,
                "GET",
                "/public",
                Some(sqli_query()),
                &headers(),
                None,
                Some(&site),
            )
            .await
            .expect("other paths keep the site block action");
        assert!(matches!(blocked.decision, WafDecision::Block(403, _)));
    }

    #[tokio::test]
    async fn site_paranoia_variant_is_site_scoped() {
        // "http://" keeps the request on the detector path (fast-path prefilter);
        // the SQLi `0x` token is a level-3-only pattern.
        let mut global = AttackDetectionConfig::default();
        global.open_redirect.enabled = false;
        global.rfi.enabled = false;
        let core = test_waf_core_with_attack_config(permissive_ip_rate(), global);
        let mut site = SiteAttackDetectionConfig::default();
        site.paranoia_level = Some(3);
        let query = Some("q=x+http://example.com/0x41");

        let global_result = core
            .check_attack(TEST_IP, "GET", "/files", query, &headers(), None, None)
            .await;
        assert!(
            global_result.is_none(),
            "default paranoia 2 must not match a level-3 pattern"
        );

        let site_result = core
            .check_attack(
                TEST_IP,
                "GET",
                "/files",
                query,
                &headers(),
                None,
                Some(&site),
            )
            .await
            .expect("site paranoia 3 must detect the high pattern");
        assert!(matches!(site_result.decision, WafDecision::Block(403, _)));

        let other_site = SiteAttackDetectionConfig::default();
        let other_result = core
            .check_attack(
                TEST_IP,
                "GET",
                "/files",
                query,
                &headers(),
                None,
                Some(&other_site),
            )
            .await;
        assert!(
            other_result.is_none(),
            "another site must not inherit paranoia 3"
        );
    }

    #[tokio::test]
    async fn site_custom_patterns_are_site_scoped() {
        // The fast-path prefilter needs a token it recognises; the custom
        // pattern itself remains site-only.
        let mut global = AttackDetectionConfig::default();
        global.open_redirect.enabled = false;
        global.rfi.enabled = false;
        let core = test_waf_core_with_attack_config(permissive_ip_rate(), global);
        let mut site = SiteAttackDetectionConfig::default();
        site.sqli.custom_patterns = vec!["http://SITE_ONLY_SQLI_ABC".to_string()];
        let query = Some("q=http://SITE_ONLY_SQLI_ABC");

        let global_result = core
            .check_attack(TEST_IP, "GET", "/search", query, &headers(), None, None)
            .await;
        assert!(
            global_result.is_none(),
            "global detector must not see the site pattern"
        );

        let site_result = core
            .check_attack(
                TEST_IP,
                "GET",
                "/search",
                query,
                &headers(),
                None,
                Some(&site),
            )
            .await
            .expect("site custom pattern must fire");
        assert!(matches!(site_result.decision, WafDecision::Block(403, _)));
    }

    #[tokio::test]
    async fn site_ssrf_override_is_honored() {
        let mut global = AttackDetectionConfig::default();
        global.rfi.enabled = false;
        global.open_redirect.enabled = false;
        global.path_traversal.enabled = false;
        let core = test_waf_core_with_attack_config(permissive_ip_rate(), global);

        let query = Some("target=http://192.168.1.1/secret");
        let global_result = core
            .check_attack(TEST_IP, "GET", "/fetch", query, &headers(), None, None)
            .await
            .expect("global SSRF policy must block private IPs");
        assert!(matches!(global_result.decision, WafDecision::Block(403, _)));

        let mut site = SiteAttackDetectionConfig::default();
        site.ssrf.block_private_ips = Some(false);
        let site_result = core
            .check_attack(
                TEST_IP,
                "GET",
                "/fetch",
                query,
                &headers(),
                None,
                Some(&site),
            )
            .await;
        assert!(
            site_result.is_none(),
            "site block_private_ips = false must be honored"
        );
    }

    #[tokio::test]
    async fn detector_cache_is_bounded_and_invalidated_on_reload() {
        let core = test_waf_core(permissive_ip_rate());

        for index in 0..(SITE_DETECTOR_CACHE_CAPACITY + 6) {
            let mut site = SiteAttackDetectionConfig::default();
            site.sqli.custom_patterns = vec![format!("SITE_CACHE_PATTERN_{index}")];
            let _ = core
                .check_attack(
                    TEST_IP,
                    "GET",
                    "/search",
                    Some("q=benign"),
                    &headers(),
                    None,
                    Some(&site),
                )
                .await;
        }

        assert!(
            core.site_detector_cache.lock().len() <= SITE_DETECTOR_CACHE_CAPACITY,
            "site detector cache must stay bounded"
        );

        core.reload_attack_detector()
            .expect("reload without a rule feed must succeed");
        assert_eq!(core.site_detector_cache.lock().len(), 0);
        assert_eq!(core.attack_config_generation.load(Ordering::SeqCst), 1);
        assert!(core.attack_detector.load().is_some());
    }

    #[tokio::test]
    async fn identical_site_policy_reuses_one_cached_detector() {
        let core = test_waf_core(permissive_ip_rate());
        let mut site = SiteAttackDetectionConfig::default();
        site.paranoia_level = Some(3);

        let _ = core
            .check_attack(
                TEST_IP,
                "GET",
                "/files",
                Some("file=/var/log/syslog"),
                &headers(),
                None,
                Some(&site),
            )
            .await;
        let _ = core
            .check_attack(
                TEST_IP,
                "GET",
                "/files",
                Some("file=/var/log/syslog"),
                &headers(),
                None,
                Some(&site),
            )
            .await;

        assert_eq!(
            core.site_detector_cache.lock().len(),
            1,
            "identical policies share one immutable detector"
        );
    }

    #[tokio::test]
    async fn streaming_scanner_uses_resolved_action() {
        let core = test_waf_core(permissive_ip_rate());
        let log_site = site_with_action("log");
        let mut logged =
            synvoid_http::RequestBodyWaf::streaming_for_path(&core, "/upload", Some(&log_site))
                .expect("streaming scanner");
        assert!(matches!(
            logged.scan_chunk(sqli_query().as_bytes()),
            synvoid_core::streaming_waf::StreamingWafDecision::Continue
        ));

        let block_site = site_with_action("block");
        let mut blocked =
            synvoid_http::RequestBodyWaf::streaming_for_path(&core, "/upload", Some(&block_site))
                .expect("streaming scanner");
        assert!(matches!(
            blocked.scan_chunk(sqli_query().as_bytes()),
            synvoid_core::streaming_waf::StreamingWafDecision::Block(..)
        ));
    }

    #[tokio::test]
    async fn three_benign_header_variants_do_not_escalate() {
        let mut core = test_waf_core(permissive_ip_rate());
        core.violation_tracker = Some(ViolationTracker::new(
            crate::config::ThreatLevelEscalation {
                enabled: true,
                violations_before_block: 3,
                violation_window_secs: 300,
                excluded_ips: Vec::new(),
            },
            None,
            60,
            10,
        ));

        let variants = [
            vec![
                ("accept", "text/html,application/xhtml+xml"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-mode", "navigate"),
                ("cache-control", "max-age=0"),
                ("referer", "https://example.test/a?b=1&c=2"),
            ],
            vec![
                ("accept", "image/avif,image/webp,*/*"),
                ("sec-fetch-dest", "image"),
                ("if-none-match", "\"abc123\""),
                ("range", "bytes=0-1023"),
                ("origin", "https://example.test"),
            ],
            vec![
                ("accept", "application/json"),
                ("priority", "u=0, i"),
                ("dnt", "1"),
                ("te", "trailers"),
                ("cookie", "session=abc; theme=dark"),
            ],
        ];

        for pairs in variants {
            let mut map = http::HeaderMap::new();
            for (name, value) in pairs {
                map.insert(name, value.parse().expect("header value"));
            }
            let decision = core
                .check_request_full(
                    None,
                    TEST_IP,
                    "GET",
                    "/",
                    None,
                    &map,
                    None,
                    Some(NORMAL_UA),
                    None,
                    None,
                    None,
                    None,
                )
                .await;
            assert!(matches!(decision, WafDecision::Pass));
        }

        assert_eq!(
            core.violation_tracker
                .as_ref()
                .expect("tracker")
                .check_violations(TEST_IP),
            0,
            "benign header variants must not accumulate violations"
        );
    }
}

#[cfg(test)]
mod reload_tests {
    //! Phase 01 (finding F1): a configuration reload must change the policy the
    //! serving WAF enforces, and must never clear enforcement state.
    use super::*;
    use crate::waf::ratelimit::RateLimitResult;
    use std::net::Ipv4Addr;

    fn probe_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))
    }

    fn core_from(main: &crate::config::MainConfig) -> WafCore {
        WafCore::new(waf_policy_parts_from(main, None, None).into_core_config())
    }

    async fn decide(core: &WafCore, path: &str) -> WafDecision {
        core.check_request_full(
            None,
            probe_ip(),
            "GET",
            path,
            None,
            &http::HeaderMap::new(),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
    }

    /// The finding itself: a policy edit plus a reload changes the decision the
    /// serving core makes, with no restart.
    #[tokio::test]
    async fn reload_applies_a_blocked_endpoint_without_restart() {
        let mut main = crate::config::MainConfig::default_config();
        let path = "/phase01-reload-probe";
        assert!(
            !main.defaults.blocked.paths.iter().any(|p| p == path),
            "fixture path must not already be blocked by defaults"
        );

        let handle = WafHandle::new(core_from(&main));
        assert!(
            matches!(decide(&handle.load(), path).await, WafDecision::Pass),
            "baseline request must pass before the policy edit"
        );

        main.defaults.blocked.paths.push(path.to_string());
        let previous = handle.load();
        let rebuilt = WafCore::rebuild(waf_policy_parts_from(&main, None, None), &previous).core;
        let generation = handle.store(rebuilt);

        assert_eq!(generation, 1, "one rebuild must advance generation by one");
        assert!(
            matches!(decide(&handle.load(), path).await, WafDecision::Block(..)),
            "the reloaded policy must block the endpoint"
        );
    }

    /// A widened limit applies immediately after a reload.
    #[tokio::test]
    async fn reload_applies_a_new_rate_limit_value() {
        let mut main = crate::config::MainConfig::default_config();
        main.defaults.ratelimit.ip.per_second = 2;
        let handle = WafHandle::new(core_from(&main));

        for _ in 0..2 {
            assert!(matches!(
                handle
                    .load()
                    .rate_limiter
                    .check_rate_limit(None, probe_ip())
                    .await,
                RateLimitResult::Allowed
            ));
        }
        assert!(matches!(
            handle
                .load()
                .rate_limiter
                .check_rate_limit(None, probe_ip())
                .await,
            RateLimitResult::Limited { .. }
        ));

        main.defaults.ratelimit.ip.per_second = 50;
        let previous = handle.load();
        handle.store(WafCore::rebuild(waf_policy_parts_from(&main, None, None), &previous).core);

        assert!(
            matches!(
                handle
                    .load()
                    .rate_limiter
                    .check_rate_limit(None, probe_ip())
                    .await,
                RateLimitResult::Allowed
            ),
            "the widened limit must apply without a restart"
        );
    }

    /// D1: a reload carries enforcement state, so it cannot be used to clear an
    /// active limit.
    #[tokio::test]
    async fn reload_preserves_spent_rate_limit_counters() {
        let mut main = crate::config::MainConfig::default_config();
        main.defaults.ratelimit.ip.per_second = 2;
        let handle = WafHandle::new(core_from(&main));

        for _ in 0..2 {
            let _ = handle
                .load()
                .rate_limiter
                .check_rate_limit(None, probe_ip())
                .await;
        }

        let previous = handle.load();
        handle.store(WafCore::rebuild(waf_policy_parts_from(&main, None, None), &previous).core);

        assert!(
            matches!(
                handle
                    .load()
                    .rate_limiter
                    .check_rate_limit(None, probe_ip())
                    .await,
                RateLimitResult::Limited { .. }
            ),
            "a reload must not clear spent rate-limit counters"
        );
    }

    /// Generation is the operator-visible proof that a reload rebuilt policy.
    ///
    /// `tokio::test` because constructing a `RateLimiterManager` starts its
    /// cleanup task, which requires a reactor.
    #[tokio::test]
    async fn generation_advances_once_per_rebuild() {
        let main = crate::config::MainConfig::default_config();
        let handle = WafHandle::new(core_from(&main));
        assert_eq!(handle.generation(), 0);
        assert_eq!(handle.store(core_from(&main)), 1);
        assert_eq!(handle.store(core_from(&main)), 2);
        assert_eq!(handle.generation(), 2);
    }

    /// Mutation guard for the reload path: if the rebuild+store is removed, the
    /// served core is the same `Arc` and the generation does not move, so this
    /// fails. A repo-level guard belongs to Phase 08.
    #[tokio::test]
    async fn reload_publishes_a_new_core() {
        let main = crate::config::MainConfig::default_config();
        let handle = WafHandle::new(core_from(&main));
        let before = handle.load();
        let generation_before = handle.generation();

        let rebuilt = WafCore::rebuild(waf_policy_parts_from(&main, None, None), &before).core;
        handle.store(rebuilt);

        let after = handle.load();
        assert!(
            !Arc::ptr_eq(&before, &after),
            "the reload path must publish a new core, not keep serving the old one"
        );
        assert_eq!(handle.generation(), generation_before + 1);
    }

    #[tokio::test]
    async fn reload_preserves_the_live_theme_handle() {
        let mut main = crate::config::MainConfig::default_config();
        main.defaults.theme.dark_theme = "Nord".to_string();
        let previous = core_from(&main);
        let live_theme = previous.error_page_manager.theme_handle();
        let rebuilt = WafCore::rebuild(waf_policy_parts_from(&main, None, None), &previous).core;

        assert!(
            Arc::ptr_eq(&live_theme, &rebuilt.error_page_manager.theme_handle()),
            "reload must retain the live theme handle"
        );

        let mut runtime_theme = (*live_theme.load_full()).clone();
        runtime_theme.dark_theme = "Dracula".to_string();
        live_theme.store(Arc::new(runtime_theme));
        assert_eq!(
            rebuilt.error_page_manager.theme().dark_theme,
            "Dracula",
            "theme writes through the pre-reload handle must reach the rebuilt core"
        );
    }

    #[tokio::test]
    async fn reload_preserves_challenge_attempts_without_changing_the_machinery() {
        let mut main = crate::config::MainConfig::default_config();
        main.defaults.bot.challenge_max_attempts = 2;
        let previous = core_from(&main);
        let ip = probe_ip();
        previous.challenge_manager.record_attempt(&ip);
        previous.challenge_manager.record_attempt(&ip);
        assert!(previous.challenge_manager.is_rate_limited(&ip));
        let previous_pow = previous.challenge_manager.pow_difficulty();
        let previous_config = previous.challenge_manager.config().clone();

        // A reload of a file that enables PoW must not silently switch the
        // challenge machinery on: startup owns that decision, and a reload has
        // to look like a restart with the same file.
        main.defaults.pow_challenge.enabled = true;
        main.defaults.bot.js_difficulty = 7;
        let rebuilt = WafCore::rebuild(waf_policy_parts_from(&main, None, None), &previous).core;

        assert!(
            rebuilt.challenge_manager.is_rate_limited(&ip),
            "the previous challenge attempt count must survive the reload"
        );
        assert_eq!(
            rebuilt.challenge_manager.config().pow_enabled,
            previous_config.pow_enabled,
            "a reload must not enable challenge machinery the startup assembly left off"
        );
        assert_eq!(
            rebuilt.challenge_manager.pow_difficulty(),
            previous_pow,
            "a reload must not change challenge difficulty behind the startup config"
        );
    }

    // -----------------------------------------------------------------------
    // R2/R6: the reload input is the file the operator edited, and the outcome
    // can express failure. Every test below drives the real
    // `crate::server::reload_waf_policy`, so removing the disk read, the
    // failure return, the listener diff or the report propagation fails it.
    // -----------------------------------------------------------------------

    fn write_main_toml(dir: &std::path::Path, main: &crate::config::MainConfig) {
        let content = toml::to_string_pretty(main).expect("main config serialises to TOML");
        std::fs::write(dir.join("main.toml"), content).expect("write main.toml");
        std::fs::create_dir_all(dir.join("sites")).expect("create sites dir");
    }

    fn manager_for(
        dir: &std::path::Path,
    ) -> Arc<tokio::sync::RwLock<crate::config::ConfigManager>> {
        Arc::new(tokio::sync::RwLock::new(crate::config::ConfigManager::new(
            dir.to_path_buf(),
        )))
    }

    /// Runtime mesh no longer blocks reload; WAF policy applies and mesh edits
    /// are reported as restart-required instead of refusing the whole reload.
    #[cfg(feature = "mesh")]
    #[tokio::test]
    async fn reload_applies_waf_when_mesh_is_enabled_and_reports_mesh_restart() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut main = crate::config::MainConfig::default_config();
        main.mesh = Some(crate::config::MeshConfig {
            enabled: true,
            ..crate::config::MeshConfig::default()
        });
        write_main_toml(dir.path(), &main);

        let handle = WafHandle::new(core_from(&main));
        let config = manager_for(dir.path());

        let path = "/mesh-on-reload-probe";
        main.defaults.blocked.paths.push(path.to_string());
        write_main_toml(dir.path(), &main);

        let outcome = crate::server::reload_waf_policy(&handle, &config, 1, None).await;

        assert!(
            outcome.waf_rebuilt,
            "WAF policy must reload with runtime mesh"
        );
        assert!(
            outcome.hot_reload_unsupported.is_none(),
            "mesh must not refuse the entire reload"
        );
        let core = handle.load();
        assert!(
            matches!(decide(core.as_ref(), path).await, WafDecision::Block(..)),
            "the edited main.toml must change the decision"
        );

        let mut main2 = main.clone();
        main2.mesh.as_mut().expect("mesh fixture").port = 50052;
        write_main_toml(dir.path(), &main2);

        let outcome2 = crate::server::reload_waf_policy(&handle, &config, 1, None).await;
        assert!(outcome2.waf_rebuilt);
        assert!(
            outcome2
                .restart_required
                .iter()
                .any(|msg| msg.contains("[mesh]")),
            "mesh identity/transport edits must name restart: {:?}",
            outcome2.restart_required
        );
    }

    #[tokio::test]
    async fn reload_reads_main_from_disk() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut main = crate::config::MainConfig::default_config();
        let path = "/phase01-disk-probe";
        assert!(
            !main.defaults.blocked.paths.iter().any(|p| p == path),
            "fixture path must not already be blocked by defaults"
        );
        write_main_toml(dir.path(), &main);

        let handle = WafHandle::new(core_from(&main));
        let config = manager_for(dir.path());
        assert!(
            matches!(decide(&handle.load(), path).await, WafDecision::Pass),
            "baseline request must pass before the file edit"
        );

        main.defaults.blocked.paths.push(path.to_string());
        write_main_toml(dir.path(), &main);

        let outcome = crate::server::reload_waf_policy(&handle, &config, 1, None).await;

        assert!(outcome.waf_rebuilt, "a valid main.toml must apply");
        assert!(
            outcome.main_reloaded,
            "the outcome must say main was re-read"
        );
        assert_eq!(outcome.policy_generation, 1);
        assert!(outcome.failed.is_empty());
        assert!(
            matches!(decide(&handle.load(), path).await, WafDecision::Block(..)),
            "the edited main.toml must change the decision"
        );
    }

    #[tokio::test]
    async fn reload_keeps_the_previous_core_when_main_is_unreadable() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut main = crate::config::MainConfig::default_config();
        let path = "/phase01-blocked-before-break";
        main.defaults.blocked.paths.push(path.to_string());
        write_main_toml(dir.path(), &main);

        let handle = WafHandle::new(core_from(&main));
        let config = manager_for(dir.path());
        let generation = handle.generation();

        std::fs::write(dir.path().join("main.toml"), "this is not = [ valid toml").unwrap();
        let outcome = crate::server::reload_waf_policy(&handle, &config, 1, None).await;

        assert!(!outcome.waf_rebuilt, "an invalid file must not rebuild");
        assert_eq!(
            outcome.policy_generation, generation,
            "a failed reload must not bump the generation"
        );
        assert!(
            outcome
                .failed
                .iter()
                .any(|(file, _)| file.ends_with("main.toml")),
            "the outcome must name the file: {:?}",
            outcome.failed
        );
        assert!(
            matches!(decide(&handle.load(), path).await, WafDecision::Block(..)),
            "the previous core must keep serving"
        );
    }

    #[tokio::test]
    async fn reload_reports_a_listener_change_after_main_reload() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut main = crate::config::MainConfig::default_config();
        write_main_toml(dir.path(), &main);

        let handle = WafHandle::new(core_from(&main));
        let config = manager_for(dir.path());

        main.http.listeners = vec![synvoid_config::HttpListenerConfig {
            name: "phase01-declared".to_string(),
            address: "127.0.0.1".to_string(),
            port: 18099,
            tls: false,
            http2: false,
            http3: false,
            default_site: None,
            ipv6_only: false,
        }];
        write_main_toml(dir.path(), &main);

        let outcome = crate::server::reload_waf_policy(&handle, &config, 1, None).await;

        assert!(outcome.waf_rebuilt);
        assert!(
            outcome
                .restart_required
                .iter()
                .any(|key| key.contains("listener")),
            "a listener edit must be named as restart-required: {:?}",
            outcome.restart_required
        );
    }

    #[tokio::test]
    async fn reload_reports_site_failures_without_hiding_them() {
        let dir = tempfile::TempDir::new().unwrap();
        let main = crate::config::MainConfig::default_config();
        write_main_toml(dir.path(), &main);
        std::fs::write(
            dir.path().join("sites").join("broken.toml"),
            "[site]\ndomains = []\n\n[site.upstream]\ndefault = \"http://localhost:3000\"\n",
        )
        .unwrap();

        let handle = WafHandle::new(core_from(&main));
        let config = manager_for(dir.path());
        let outcome = crate::server::reload_waf_policy(&handle, &config, 1, None).await;

        assert!(
            outcome.waf_rebuilt,
            "one broken site file must not block the policy reload"
        );
        assert_eq!(outcome.policy_generation, 1);
        assert!(
            outcome.failed.iter().any(|(site, _)| site == "broken"),
            "the outcome must name the failed site: {:?}",
            outcome.failed
        );
    }

    #[tokio::test]
    async fn reload_detector_failure_is_reported() {
        // An empty literal pattern matches every request; a detector built
        // from it would deny all traffic. The rebuild must report the refusal
        // rather than install it and log.
        //
        // The pattern is placed in the *policy*, not in the process-global
        // rule feed: the feed is one static shared by every test in this
        // binary, so a parallel test that reloads rules can replace it between
        // the write and the assertion (this test failed exactly that way
        // before). A policy-provided pattern exercises the same
        // `first_unusable_pattern` guard in `reload_attack_detector`.
        let dir = tempfile::TempDir::new().unwrap();
        let main = crate::config::MainConfig::default_config();
        write_main_toml(dir.path(), &main);
        let previous = core_from(&main);

        let mut attack = crate::waf::startup_attack_detection_config(&main);
        attack.sqli.custom_patterns.push(String::new());
        let parts = waf_policy_parts_from(&main, None, Some(attack));

        let rebuilt = WafCore::rebuild(parts, &previous);
        let error = rebuilt
            .detector_error
            .as_deref()
            .expect("the detector failure must reach the outcome");
        assert!(
            error.contains("empty"),
            "the error must name the cause, got: {error}"
        );
    }

    // -----------------------------------------------------------------------
    // R8: the ASN provider is projected from `[geoip]`, and a reload carries
    // per-ASN windows only while the provider source is unchanged.
    // -----------------------------------------------------------------------

    fn geoip_enabled_main(database: Option<&std::path::Path>) -> crate::config::MainConfig {
        let mut main = crate::config::MainConfig::default_config();
        main.geoip.enabled = true;
        main.geoip.database_path = database.map(|path| path.to_string_lossy().into_owned());
        main.defaults.asn_scraping.enabled = true;
        main
    }

    #[tokio::test]
    async fn startup_policy_carries_the_configured_mode() {
        let mut main = crate::config::MainConfig::default_config();
        main.attack_detection.anomaly_scoring.mode = Some(crate::config::AnomalyModeName::Enforce);
        main.attack_detection.anomaly_scoring.threshold = 37;

        let parts = waf_policy_parts_from(&main, None, None);
        let core = WafCore::new(parts.into_core_config());

        assert_eq!(
            core.attack_detection_config
                .load()
                .as_ref()
                .expect("detector config installed")
                .anomaly_scoring
                .resolved_mode(),
            synvoid_waf::attack_detection::AnomalyMode::Enforce
        );
        assert_eq!(core.anomaly_mode_gauge_value(), 2);
        assert_eq!(
            core.attack_detection_config
                .load()
                .as_ref()
                .expect("detector config installed")
                .anomaly_scoring
                .threshold,
            37
        );
    }

    #[test]
    fn waf_policy_parts_from_projects_geoip_enabled_and_path() {
        let dir = tempfile::TempDir::new().unwrap();
        let database = dir.path().join("asn.mmdb");
        std::fs::write(&database, b"database-bytes").unwrap();
        let main = geoip_enabled_main(Some(&database));

        let parts = waf_policy_parts_from(&main, None, None);

        assert!(
            parts.geoip.is_some(),
            "an enabled [geoip] must project a provider into the WAF policy"
        );
        assert_eq!(
            parts.geoip_identity.database_label(),
            format!("{} (not loaded)", database.display()),
            "the projection must record the configured database and that it did not load"
        );
    }

    #[tokio::test]
    async fn configured_but_unloadable_geoip_reports_no_geoip() {
        let dir = tempfile::TempDir::new().unwrap();
        let database = dir.path().join("asn.mmdb");
        // Not a MaxMind database: the geoip crate logs and falls back to an
        // empty reader, so the provider exists but can never resolve an ASN.
        std::fs::write(&database, b"database-bytes").unwrap();
        let main = geoip_enabled_main(Some(&database));

        let core = core_from(&main);
        let expected = format!("{} (not loaded)", database.display());

        assert_eq!(
            core.asn_enforcement_state(),
            "no_geoip",
            "a configured database that did not load must not report `active`"
        );
        assert_eq!(
            core.asn_provider_database().as_deref(),
            Some(expected.as_str()),
            "/health must name the unusable database and say it is not loaded"
        );
    }

    #[tokio::test]
    async fn asn_enabled_without_geoip_still_reports_no_geoip() {
        let mut main = crate::config::MainConfig::default_config();
        main.defaults.asn_scraping.enabled = true;

        let core = core_from(&main);
        let tracker = core.asn_tracker.as_ref().expect("tracker from asn config");

        assert!(!main.geoip.enabled);
        assert_eq!(core.asn_enforcement_state(), "no_geoip");
        assert_eq!(core.asn_provider_database(), None);
        assert_eq!(
            tracker.check_request(probe_ip()),
            AsnCheckResult::NoProvider,
            "the decision stays fail-open with the explicit no-provider result"
        );
    }

    #[tokio::test]
    async fn provider_without_a_database_counts_unknown_asn() {
        let main = geoip_enabled_main(None);

        let core = core_from(&main);
        let tracker = core.asn_tracker.as_ref().expect("tracker from asn config");

        assert_eq!(core.asn_enforcement_state(), "active");
        assert_eq!(core.asn_provider_database().as_deref(), Some("list-only"));
        assert_eq!(
            tracker.check_request(probe_ip()),
            AsnCheckResult::UnknownAsn,
            "a list-only provider must report an unknown ASN, never a silent allow"
        );
    }

    #[tokio::test]
    async fn reload_carries_the_tracker_when_the_provider_is_unchanged() {
        let dir = tempfile::TempDir::new().unwrap();
        let database = dir.path().join("asn.mmdb");
        std::fs::write(&database, b"database-bytes").unwrap();
        let main = geoip_enabled_main(Some(&database));

        let previous = core_from(&main);
        let previous_tracker = previous
            .asn_tracker
            .as_ref()
            .expect("configured tracker")
            .clone();
        previous_tracker.prime_asn_for_test(probe_ip(), 64520);

        let rebuilt = WafCore::rebuild(waf_policy_parts_from(&main, None, None), &previous).core;

        assert!(
            Arc::ptr_eq(
                rebuilt.asn_tracker.as_ref().expect("carried tracker"),
                &previous_tracker
            ),
            "an unchanged provider must not reset per-ASN windows on reload"
        );
    }

    #[tokio::test]
    async fn reload_resets_windows_when_the_provider_source_changes() {
        let dir = tempfile::TempDir::new().unwrap();
        let first = dir.path().join("asn-1.mmdb");
        let second = dir.path().join("asn-2.mmdb");
        std::fs::write(&first, b"database-bytes").unwrap();
        let mut main = geoip_enabled_main(Some(&first));

        let previous = core_from(&main);
        let previous_tracker = previous
            .asn_tracker
            .as_ref()
            .expect("configured tracker")
            .clone();

        // A different configured source is a different provider identity even
        // when neither file parses: the tracker must be rebuilt so windows
        // from the old source cannot leak into the new one.
        std::fs::write(&second, b"database-bytes").unwrap();
        main.geoip.database_path = Some(second.to_string_lossy().into_owned());
        let rebuilt = WafCore::rebuild(waf_policy_parts_from(&main, None, None), &previous).core;

        assert!(
            !Arc::ptr_eq(
                rebuilt.asn_tracker.as_ref().expect("new tracker"),
                &previous_tracker
            ),
            "a changed provider source must rebuild the tracker and reset windows"
        );
    }
}
