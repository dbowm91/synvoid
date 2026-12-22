//! Phase 04: internal assembly stages for `WafCore::new()`.
//!
//! `WafCore` remains root application composition over the canonical
//! `synvoid-waf` engine. Each `assemble_*` helper builds one coherent service
//! group and returns a narrow bundle. The top-level constructor in `mod.rs`
//! only orchestrates these stages in dependency order. No domain logic moves
//! into `synvoid-waf`; no application services move out.

use std::collections::HashSet;
use std::net::IpAddr;
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::sync::Arc;

use crate::config::defaults::{
    AsnScrapingConfig, BlockedDefaults, BotDefaults, CssChallengeDefaults, ErrorPagesDefaults,
    PowChallengeDefaults,
};
use crate::config::limits::RateLimitMemoryConfig;
use crate::config::traffic::{BandwidthConfig, TrafficShapingConfig};
use crate::config::{SuspiciousWordsConfig, UpstreamErrorsConfig};
use crate::geoip::GeoIpManager;
use crate::waf::asn_tracker::{AsnTracker, ProviderIdentity};
use crate::waf::attack_detection::{AttackDetectionConfig, AttackDetector};
use crate::waf::bot::BotDetector;
use crate::waf::endpoints::{EndpointBlockerManager, ErrorPageManager, SensitiveEndpointManager};
use crate::waf::ip_feed::IpFeedManager;
use crate::waf::probe_tracker::{ProbeTracker, SuspiciousWordTracker, UpstreamErrorTracker};
use crate::waf::threat_level::ThreatLevelManager;
use crate::waf::traffic_shaper::{ConnectionLimiter, GlobalTrafficShaper};
use crate::waf::violation_tracker::ViolationTracker;
use crate::waf::{RateLimitConfigStore, RateLimiterManager};
use synvoid_auth::AuthManager;
use synvoid_challenge::{ChallengeConfig, ChallengeManager, ChallengePriority};
use synvoid_config::defaults::CrawlerVerificationMode;
use synvoid_waf::crawler_verify::{
    CachedCrawlerVerifier, CrawlerResolver, CrawlerVerificationSettings, CrawlerVerifier,
    ReverseLookup, ReverseRecord,
};

/// Detector/policy setup: bot detector + endpoint managers + attack detector.
pub(crate) struct DetectorBundle {
    pub bot_detector: BotDetector,
    pub endpoint_blocker: EndpointBlockerManager,
    pub sensitive_endpoint_manager: SensitiveEndpointManager,
    pub error_page_manager: ErrorPageManager,
    pub challenge_manager: ChallengeManager,
    pub attack_detector: Option<Arc<AttackDetector>>,
}

/// Runtime trackers: threat-level + violation escalation.
pub(crate) struct ThreatBundle {
    pub threat_level: Option<Arc<ThreatLevelManager>>,
    pub violation_tracker: Option<Arc<ViolationTracker>>,
}

/// Threat/rule-feed integration: IP feed + probe/suspicious/upstream trackers.
pub(crate) struct FeedTrackerBundle {
    pub ip_feed: Option<Arc<IpFeedManager>>,
    pub probe_tracker: Option<Arc<ProbeTracker>>,
    pub suspicious_word_tracker: Option<Arc<SuspiciousWordTracker>>,
    pub upstream_error_tracker: Option<Arc<UpstreamErrorTracker>>,
}

/// Rate/traffic controls: shaper + connection limiter.
pub(crate) struct TrafficBundle {
    pub traffic_shaper: Option<Arc<GlobalTrafficShaper>>,
    pub connection_limiter: Option<Arc<ConnectionLimiter>>,
    pub asn_tracker: Option<Arc<AsnTracker>>,
}

pub(crate) fn assemble_rate_limiter(
    rate_config: RateLimitConfigStore,
    memory_config: RateLimitMemoryConfig,
) -> RateLimiterManager {
    RateLimiterManager::new(
        rate_config.ip,
        rate_config.global,
        rate_config.cleanup_interval_secs,
        memory_config,
    )
}

pub(crate) fn assemble_threat_services(
    threat_level_config: &Option<crate::config::ThreatLevelConfig>,
    data_dir: &Option<PathBuf>,
) -> ThreatBundle {
    let threat_level = threat_level_config
        .as_ref()
        .map(|config| ThreatLevelManager::new(config.clone(), data_dir.clone(), None));

    let violation_tracker = threat_level_config.as_ref().and_then(|config| {
        if config.escalation.enabled {
            Some(ViolationTracker::new(
                config.escalation.clone(),
                data_dir.clone(),
                config.persist_interval_normal_secs,
                config.persist_interval_attack_secs,
            ))
        } else {
            None
        }
    });

    ThreatBundle {
        threat_level,
        violation_tracker,
    }
}

pub(crate) fn assemble_feed_trackers(
    ip_feed_config: Option<crate::config::IpFeedConfig>,
    probe_config: Option<crate::config::HoneypotProbingDefaults>,
    suspicious_words_config: Option<SuspiciousWordsConfig>,
    upstream_errors_config: Option<UpstreamErrorsConfig>,
    data_dir: &Option<PathBuf>,
) -> FeedTrackerBundle {
    let ip_feed = ip_feed_config.and_then(|config| {
        if config.enabled {
            let manager = IpFeedManager::new(config);
            manager.start_background_fetching();
            Some(manager)
        } else {
            None
        }
    });

    let probe_tracker = probe_config.and_then(|config| {
        if config.enabled {
            let probe_cfg = crate::waf::probe_tracker::ProbeConfig {
                enabled: config.enabled,
                max_endpoints_per_window: config.max_endpoints_per_window,
                window_secs: config.window_secs,
                retention_days: config.retention_days,
                max_records: config.max_records,
                auto_ban_elevated_threat: config.auto_ban_elevated_threat,
                elevated_threat_threshold: config.elevated_threat_threshold,
                elevated_ban_duration: config.elevated_ban_duration,
            };
            Some(ProbeTracker::new(probe_cfg, data_dir.clone()))
        } else {
            None
        }
    });

    let suspicious_word_tracker = suspicious_words_config.and_then(|config| {
        if config.enabled {
            Some(SuspiciousWordTracker::new(config))
        } else {
            None
        }
    });

    let upstream_error_tracker = upstream_errors_config.and_then(|config| {
        if config.enabled {
            Some(UpstreamErrorTracker::new(config))
        } else {
            None
        }
    });

    FeedTrackerBundle {
        ip_feed,
        probe_tracker,
        suspicious_word_tracker,
        upstream_error_tracker,
    }
}

pub(crate) fn assemble_traffic_controls(
    traffic_shaping_config: &Option<TrafficShapingConfig>,
    bandwidth_config: &BandwidthConfig,
    asn_scraping_config: &Option<AsnScrapingConfig>,
    geoip: &Option<Arc<GeoIpManager>>,
    provider_identity: &ProviderIdentity,
) -> TrafficBundle {
    let traffic_shaper = traffic_shaping_config.as_ref().map(|config| {
        Arc::new(GlobalTrafficShaper::new(
            config.global.clone(),
            bandwidth_config.clone(),
        ))
    });

    let connection_limiter = traffic_shaping_config
        .as_ref()
        .map(|config| ConnectionLimiter::new(config.connection_limits.clone()));

    let asn_tracker = asn_scraping_config.as_ref().map(|config| {
        let tracker = Arc::new(AsnTracker::new(
            config.clone(),
            geoip.clone(),
            provider_identity.clone(),
        ));
        if config.enabled {
            if geoip.is_none() {
                tracing::warn!(
                    "ASN scraping enforcement is enabled without a GeoIP provider; lookups cannot resolve, so thresholds cannot fire"
                );
            }
            if tokio::runtime::Handle::try_current().is_ok() {
                // owner: WafCore's AsnTracker generation. The task holds only a
                // Weak handle, so a reload or worker shutdown that drops this
                // tracker ends the loop at the next tick instead of pinning the
                // discarded generation (and its per-ASN windows) alive.
                let tracker = Arc::downgrade(&tracker);
                tokio::spawn(async move {
                    let mut cleanup_timer = tokio::time::interval(std::time::Duration::from_secs(60));
                    loop {
                        cleanup_timer.tick().await;
                        let Some(tracker) = tracker.upgrade() else {
                            break;
                        };
                        // Isolate each sweep so a panic is logged rather than ending the loop.
                        if let Err(error) = tokio::spawn(async move {
                            tracker.cleanup_unique_ips();
                        })
                        .await
                        {
                            tracing::error!("ASN cleanup task panicked: {}", error);
                        }
                    }
                });
            }
        }
        tracker
    });

    TrafficBundle {
        traffic_shaper,
        connection_limiter,
        asn_tracker,
    }
}

/// Project the operator's `[defaults.bot]`, `[defaults.pow_challenge]` and
/// `[defaults.css_challenge]` into the process-global challenge engine.
///
/// The mapping is field-for-field: every value the operator can set is a value
/// the engine reads. Per-site configuration selects which assembled mechanism
/// a request is shown; it never builds a second manager.
///
/// A reload does not re-enter this function: `WafCore::rebuild` keeps the
/// previous manager, so the four `[defaults.bot]` keys read here
/// (`challenge_cookie_name`, `enable_css_honeypot`,
/// `challenge_max_attempts`, `challenge_rate_limit_window_secs`) cannot take
/// effect without a restart. `synvoid_config::bot_challenge_restart_changes`
/// names changes to exactly those keys; a new bot key read here must be added
/// to its projection, and a bot key *not* read here must not be, or a
/// reloadable field would be reported as restart-required.
fn challenge_priority_from_defaults(
    pow: &PowChallengeDefaults,
    css: &CssChallengeDefaults,
    priority: &str,
) -> ChallengePriority {
    match (pow.enabled, css.enabled) {
        (true, false) => ChallengePriority::PowOnly,
        (false, true) => ChallengePriority::CssOnly,
        (false, false) => ChallengePriority::PowThenCss,
        (true, true) => match priority.trim().to_ascii_lowercase().as_str() {
            "css_then_pow" => ChallengePriority::CssThenPow,
            "pow_only" => ChallengePriority::PowOnly,
            "css_only" => ChallengePriority::CssOnly,
            _ => ChallengePriority::PowThenCss,
        },
    }
}

pub(crate) fn challenge_config_from(
    bot: &BotDefaults,
    pow: &PowChallengeDefaults,
    css: &CssChallengeDefaults,
    theme: &crate::theme::ThemeConfig,
    challenge: &crate::config::defaults::ChallengeDefaults,
) -> ChallengeConfig {
    let challenge_priority =
        challenge_priority_from_defaults(pow, css, &challenge.priority);

    ChallengeConfig {
        cookie_name: bot.challenge_cookie_name.clone(),
        pow_enabled: pow.enabled,
        pow_difficulty: pow.difficulty,
        pow_adaptive_difficulty: pow.adaptive_difficulty,
        pow_max_difficulty: pow.max_difficulty,
        pow_window_secs: pow.window_secs,
        pow_timeout_secs: pow.timeout_secs,
        css_enabled: css.enabled,
        css_window_secs: css.challenge_window_secs,
        css_invalid_min: css.invalid_count_min,
        css_invalid_max: css.invalid_count_max,
        css_valid_count: css.valid_count,
        css_asset_path: css.asset_path.clone(),
        css_verification_window_secs: css.verification_window_secs,
        honeypot_enabled: bot.enable_css_honeypot,
        honeypot_paths_per_ip: 5,
        honeypot_ttl_secs: 3600,
        theme: theme.clone(),
        challenge_max_attempts: bot.challenge_max_attempts,
        challenge_rate_limit_window_secs: bot.challenge_rate_limit_window_secs,
        challenge_priority,
        mesh_pow_enabled: false,
        mesh_pow_key_exchange_enabled: false,
        mesh_pow_auditing_enabled: false,
        mesh_id: None,
        mesh_global_node_url: None,
        mesh_audit_urls: Vec::new(),
    }
}

/// Composition-owned crawler identity resolver: PTR, then forward
/// confirmation.
///
/// Runs only on the verifier's background consumer (bounded concurrency,
/// 2 s ceiling, spawn_blocking), never on the request path.
struct DnsCrawlerResolver;

impl CrawlerResolver for DnsCrawlerResolver {
    fn resolve(&self, ip: IpAddr) -> ReverseLookup {
        // Loopback, private, link-local and documentation addresses have no
        // public crawler namespace. Reporting "no answer" keeps internal
        // health checks and test fixtures on today's allow path.
        let ip = normalize_ip(ip);
        if !is_public_address(ip) {
            return ReverseLookup::Failed;
        }

        let name = match reverse_name(ip) {
            Ok(name) => name,
            Err(outcome) => return outcome,
        };
        let name = name.trim_end_matches('.').to_string();
        if name.is_empty() {
            return ReverseLookup::NotFound;
        }

        // Port 0 is only a `ToSocketAddrs` carrier; nothing is connected.
        match (name.as_str(), 0).to_socket_addrs() {
            Ok(addresses) => {
                let forward: Vec<IpAddr> = addresses.map(|address| address.ip()).collect();
                if forward.is_empty() {
                    ReverseLookup::NotFound
                } else {
                    ReverseLookup::Found(ReverseRecord::new(name, forward))
                }
            }
            Err(_) => ReverseLookup::Failed,
        }
    }
}

/// Convert an IPv4-mapped IPv6 address to its canonical IPv4 form.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ipv6) => ipv6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ipv6)),
        ipv4 => ipv4,
    }
}

/// `2001:db8::/32` (TEST-NET-6).
///
/// Written by hand because `Ipv6Addr::is_documentation` is still unstable.
fn is_documentation_v6(address: std::net::Ipv6Addr) -> bool {
    let segments = address.segments();
    segments[0] == 0x2001 && segments[1] == 0x0db8
}

/// Public (forward-resolvable) address test for the crawler resolver.
fn is_public_address(ip: IpAddr) -> bool {
    let ip = normalize_ip(ip);
    !synvoid_core::net::is_restricted_ip(&ip)
        && !matches!(ip, IpAddr::V4(v4) if v4.is_documentation())
        && !matches!(ip, IpAddr::V6(v6) if is_documentation_v6(v6))
}

/// Classify a failed PTR lookup.
///
/// glibc and musl share these `getnameinfo` EAI codes (EAI_AGAIN = -3,
/// EAI_FAIL = -4). Temporary and server failures are "no answer"; every
/// other code means the address publishes no name, which is a definite
/// negative and must not become a free pass for a spoofed UA.
fn classify_ptr_error(code: i32) -> ReverseLookup {
    // EAI_NONAME/EAI_NODATA are the only codes that mean "this address
    // publishes no name". Every other code (temporary failure, overflow,
    // memory, a local system error) is a failure to answer, and a failure to
    // answer must not become a definite negative: `NotFound` challenges the
    // client, so an unanswerable lookup stays `Failed` -> Unknown -> allow.
    const EAI_NONAME: i32 = -2;
    const EAI_NODATA: i32 = -5;
    match code {
        EAI_NONAME | EAI_NODATA => ReverseLookup::NotFound,
        _ => ReverseLookup::Failed,
    }
}

/// Reverse-resolve an address to a host name.
///
/// `std::net::lookup_addr` is still unstable, so this performs the
/// `getnameinfo` call std would make on the caller's behalf.
/// `NI_NAMEREQD` turns "this address publishes no name" into an error
/// instead of a numeric string, which is the distinction the caller needs.
#[cfg(unix)]
fn reverse_name(ip: IpAddr) -> Result<String, ReverseLookup> {
    use std::ffi::CStr;

    let mut host = [0 as libc::c_char; libc::NI_MAXHOST as usize];
    // SAFETY: each branch writes one fully initialised socket address into
    // `storage` and reports its true length; `getnameinfo` only reads it.
    let (storage, length) = unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        let length = match ip {
            IpAddr::V4(v4) => {
                let address = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.octets()),
                    },
                    ..std::mem::zeroed()
                };
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in, address);
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            IpAddr::V6(v6) => {
                let address = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                    sin6_scope_id: 0,
                };
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in6, address);
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        };
        (storage, length)
    };

    // SAFETY: `storage`/`length` describe one initialised socket address, the
    // host buffer is `NI_MAXHOST` bytes, and both out-pointers stay valid for
    // the duration of the call.
    let status = unsafe {
        libc::getnameinfo(
            &storage as *const _ as *const libc::sockaddr,
            length,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if status != 0 {
        return Err(classify_ptr_error(status));
    }

    // SAFETY: `getnameinfo` succeeded, so it wrote a NUL-terminated name.
    let name = unsafe { CStr::from_ptr(host.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    Ok(name)
}

/// Platforms without a stable reverse-resolution path report "no answer".
///
/// Returning `NotFound` would turn every declared crawler into a challenge
/// on such a platform; `Failed` (unknown) keeps today's allow instead.
#[cfg(not(unix))]
fn reverse_name(_ip: IpAddr) -> Result<String, ReverseLookup> {
    Err(ReverseLookup::Failed)
}

/// Build the crawler identity verifier from `[defaults.bot]`.
///
/// `crawler_verification = "allow"` builds nothing: the check is skipped
/// entirely (the documented rollback). The background consumer is started
/// here when a Tokio runtime already exists; `CrawlerVerifier::verify`
/// retries lazily otherwise, so a core assembled before the runtime still
/// starts it on the first request.
pub(crate) fn assemble_crawler_verifier(
    bot_config: &BotDefaults,
) -> Option<Arc<dyn CrawlerVerifier>> {
    if bot_config.crawler_verification == CrawlerVerificationMode::Allow {
        return None;
    }
    let settings = CrawlerVerificationSettings::from_secs(
        bot_config.crawler_cache_secs,
        bot_config.crawler_negative_cache_secs,
    );
    let verifier = CachedCrawlerVerifier::new(Arc::new(DnsCrawlerResolver), settings);
    if !verifier.start_consumer() {
        tracing::debug!(
            "crawler identity verifier has no runtime yet; it will start on the first request"
        );
    }
    Some(Arc::new(verifier))
}

pub(crate) fn assemble_detectors(
    bot_config: &BotDefaults,
    endpoint_config: &BlockedDefaults,
    attack_detection_config: Option<AttackDetectionConfig>,
    error_pages: &ErrorPagesDefaults,
    error_page_theme: crate::theme::ThemeConfig,
    challenge_config: ChallengeConfig,
) -> DetectorBundle {
    // Scraper tarpitting stays on globally (historical behaviour); a site can
    // disable it through `[site.bot] block_scrapers = false`.
    let bot_detector = BotDetector::new(
        bot_config.known_bots_allow.clone(),
        bot_config.ai_crawlers_block.clone(),
        bot_config.scraper_patterns.clone(),
        bot_config.block_ai_crawlers,
    )
    .with_isbot_detection(bot_config.enable_isbot_detection)
    .with_crawler_verification(
        bot_config.crawler_verification,
        assemble_crawler_verifier(bot_config),
    );

    let endpoint_blocker = EndpointBlockerManager::new(
        endpoint_config.paths.clone(),
        endpoint_config.use_regex,
        endpoint_config.block_methods.clone(),
        endpoint_config.block_response_code,
        None,
    );

    let sensitive_endpoint_manager = SensitiveEndpointManager::from_file("honeypot_endpoints.txt");
    // The operator's `[defaults.error_pages]` directory/mode and the global
    // `[defaults.theme]` conversion feed the manager. A relative `directory`
    // resolves against the process working directory, matching the previous
    // hard-coded `"error_pages"` behaviour for default configs.
    let error_page_manager = ErrorPageManager::with_shared_theme(
        &error_pages.directory,
        None,
        error_pages.enabled,
        &error_pages.mode,
        std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(
            error_page_theme,
        ))),
    );
    let challenge_manager = ChallengeManager::new(challenge_config);

    let attack_detector =
        attack_detection_config.map(|config| Arc::new(AttackDetector::new(config)));

    DetectorBundle {
        bot_detector,
        endpoint_blocker,
        sensitive_endpoint_manager,
        error_page_manager,
        challenge_manager,
        attack_detector,
    }
}

pub(crate) fn assemble_whitelist(whitelist: Vec<String>) -> Arc<HashSet<IpAddr>> {
    let mut set = HashSet::new();
    for ip_str in whitelist {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            set.insert(ip);
        }
    }
    Arc::new(set)
}

pub(crate) fn assemble_auth_manager(
    auth_manager: Option<Arc<AuthManager>>,
    data_dir: &Option<PathBuf>,
) -> Arc<AuthManager> {
    auth_manager.unwrap_or_else(|| {
        // Fail-closed (Phase 43 F): a corrupt existing store is a startup
        // error, never a silent empty DB. `try_new` surfaces the cause;
        // expect aborts startup with that context.
        let manager = AuthManager::try_new(
            data_dir.clone().unwrap_or_else(|| PathBuf::from("data")),
            3600,
            3,
            300,
        )
        .expect("corrupt auth store: refusing to start with an empty database");
        Arc::new(manager)
    })
}

/// Generate the 32-byte trust-token HMAC key with an explicit OsRng contract
/// (M-04). Falls back to the thread RNG only if `getrandom` fails.
pub(crate) fn generate_trust_token_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    {
        use rand::{RngCore, TryRngCore};
        if let Err(e) = rand::rngs::OsRng.try_fill_bytes(&mut key) {
            tracing::error!(error = %e, "OsRng failed seeding trust-token key; falling back to thread RNG");
            rand::rng().fill_bytes(&mut key);
        }
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::defaults::{
        BlockedDefaults, BotDefaults, ChallengeDefaults, CssChallengeDefaults, PowChallengeDefaults,
    };
    use crate::config::limits::RateLimitMemoryConfig;

    fn empty_probe() -> Option<crate::config::HoneypotProbingDefaults> {
        None
    }

    fn default_challenge_config() -> ChallengeConfig {
        challenge_config_from(
            &BotDefaults::default(),
            &PowChallengeDefaults::default(),
            &CssChallengeDefaults::default(),
            &crate::theme::ThemeConfig::default(),
            &ChallengeDefaults::default(),
        )
    }

    #[test]
    fn ipv4_mapped_private_address_is_not_public() {
        let mapped: IpAddr = "::ffff:10.20.30.40"
            .parse()
            .expect("mapped private address");
        assert!(!is_public_address(mapped));
    }

    #[test]
    fn challenge_config_from_defaults_maps_every_field() {
        let bot = BotDefaults {
            challenge_cookie_name: "sv_challenge".to_string(),
            challenge_max_attempts: 3,
            challenge_rate_limit_window_secs: 77,
            enable_css_honeypot: false,
            ..BotDefaults::default()
        };
        let pow = PowChallengeDefaults {
            enabled: false,
            difficulty: 9,
            adaptive_difficulty: false,
            max_difficulty: 11,
            timeout_secs: 7,
            window_secs: 99,
            ..PowChallengeDefaults::default()
        };
        let css = CssChallengeDefaults {
            enabled: false,
            invalid_count_min: 5,
            invalid_count_max: 9,
            valid_count: 2,
            asset_path: "/assets".to_string(),
            challenge_window_secs: 42,
            verification_window_secs: 13,
            ..CssChallengeDefaults::default()
        };

        let config = challenge_config_from(
            &bot,
            &pow,
            &css,
            &crate::theme::ThemeConfig::default(),
            &ChallengeDefaults::default(),
        );

        assert_eq!(config.cookie_name, "sv_challenge");
        assert_eq!(config.challenge_max_attempts, 3);
        assert_eq!(config.challenge_rate_limit_window_secs, 77);
        // The trap flag is the bot knob, not the CSS mechanism.
        assert!(!config.honeypot_enabled);
        assert!(!config.pow_enabled);
        assert_eq!(config.pow_difficulty, 9);
        assert!(!config.pow_adaptive_difficulty);
        assert_eq!(config.pow_max_difficulty, 11);
        assert_eq!(config.pow_timeout_secs, 7);
        assert_eq!(config.pow_window_secs, 99);
        assert!(!config.css_enabled);
        assert_eq!(config.css_invalid_min, 5);
        assert_eq!(config.css_invalid_max, 9);
        assert_eq!(config.css_valid_count, 2);
        assert_eq!(config.css_asset_path, "/assets");
        assert_eq!(config.css_window_secs, 42);
        assert_eq!(config.css_verification_window_secs, 13);
        // Both mechanisms disabled: no priority can invent one.
        assert_eq!(config.challenge_priority, ChallengePriority::PowThenCss);
    }

    #[test]
    fn challenge_config_priority_follows_enablement() {
        let bot = BotDefaults::default();
        let both = challenge_config_from(
            &bot,
            &PowChallengeDefaults {
                enabled: true,
                ..Default::default()
            },
            &CssChallengeDefaults {
                enabled: true,
                ..Default::default()
            },
            &crate::theme::ThemeConfig::default(),
            &ChallengeDefaults::default(),
        );
        assert_eq!(both.challenge_priority, ChallengePriority::PowThenCss);
        let css_first = challenge_config_from(
            &bot,
            &PowChallengeDefaults {
                enabled: true,
                ..Default::default()
            },
            &CssChallengeDefaults {
                enabled: true,
                ..Default::default()
            },
            &crate::theme::ThemeConfig::default(),
            &ChallengeDefaults {
                priority: "css_only".to_string(),
            },
        );
        assert_eq!(css_first.challenge_priority, ChallengePriority::CssOnly);
        let pow_only = challenge_config_from(
            &bot,
            &PowChallengeDefaults {
                enabled: true,
                ..Default::default()
            },
            &CssChallengeDefaults {
                enabled: false,
                ..Default::default()
            },
            &crate::theme::ThemeConfig::default(),
            &ChallengeDefaults::default(),
        );
        assert_eq!(pow_only.challenge_priority, ChallengePriority::PowOnly);
        let css_only = challenge_config_from(
            &bot,
            &PowChallengeDefaults {
                enabled: false,
                ..Default::default()
            },
            &CssChallengeDefaults {
                enabled: true,
                ..Default::default()
            },
            &crate::theme::ThemeConfig::default(),
            &ChallengeDefaults::default(),
        );
        assert_eq!(css_only.challenge_priority, ChallengePriority::CssOnly);
    }

    #[test]
    fn disabled_threat_config_yields_no_services() {
        let bundle = assemble_threat_services(&None, &None);
        assert!(bundle.threat_level.is_none());
        assert!(bundle.violation_tracker.is_none());
    }

    #[test]
    fn enabled_threat_config_yields_threat_level() {
        let cfg = crate::config::ThreatLevelConfig::default();
        let bundle = assemble_threat_services(&Some(cfg), &None);
        assert!(bundle.threat_level.is_some());
        // Violation tracker presence follows escalation.enabled; assert the
        // coupling rather than a fixed expectation.
        let cfg2 = crate::config::ThreatLevelConfig::default();
        let expected_violation = cfg2.escalation.enabled;
        assert_eq!(bundle.violation_tracker.is_some(), expected_violation);
    }

    #[test]
    fn disabled_feeds_yield_no_trackers() {
        let bundle = assemble_feed_trackers(None, empty_probe(), None, None, &None);
        assert!(bundle.ip_feed.is_none());
        assert!(bundle.probe_tracker.is_none());
        assert!(bundle.suspicious_word_tracker.is_none());
        assert!(bundle.upstream_error_tracker.is_none());
    }

    #[test]
    fn disabled_traffic_config_yields_no_controls() {
        let bundle = assemble_traffic_controls(
            &None,
            &BandwidthConfig::default(),
            &None,
            &None,
            &ProviderIdentity::default(),
        );
        assert!(bundle.traffic_shaper.is_none());
        assert!(bundle.connection_limiter.is_none());
        assert!(bundle.asn_tracker.is_none());
    }

    #[test]
    fn whitelist_parses_valid_and_skips_invalid() {
        let set = assemble_whitelist(vec![
            "127.0.0.1".to_string(),
            "not-an-ip".to_string(),
            "::1".to_string(),
        ]);
        assert_eq!(set.len(), 2);
    }

    #[tokio::test]
    async fn auth_manager_default_builds_without_panic() {
        let mgr = assemble_auth_manager(None, &None);
        // Manager exists; no further assertion on internals.
        let _ = mgr;
    }

    #[test]
    fn trust_key_is_32_bytes() {
        let key = generate_trust_token_key();
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn detectors_build_with_defaults() {
        let bundle = assemble_detectors(
            &BotDefaults::default(),
            &BlockedDefaults::default(),
            None,
            &ErrorPagesDefaults::default(),
            crate::theme::ThemeConfig::default(),
            default_challenge_config(),
        );
        assert!(bundle.attack_detector.is_none());
        let _ = bundle.bot_detector;
    }

    #[test]
    fn detectors_with_attack_config_yield_detector() {
        let bundle = assemble_detectors(
            &BotDefaults::default(),
            &BlockedDefaults::default(),
            Some(AttackDetectionConfig::default()),
            &ErrorPagesDefaults::default(),
            crate::theme::ThemeConfig::default(),
            default_challenge_config(),
        );
        assert!(bundle.attack_detector.is_some());
    }

    #[test]
    fn rate_limiter_builds_with_memory_config() {
        let cfg = crate::config::MainConfig::default_config();
        let store = RateLimitConfigStore {
            ip: cfg.defaults.ratelimit.ip.clone(),
            global: cfg.defaults.ratelimit.global.clone(),
            cleanup_interval_secs: 0,
        };
        let _limiter = assemble_rate_limiter(store, RateLimitMemoryConfig::default());
    }
}
