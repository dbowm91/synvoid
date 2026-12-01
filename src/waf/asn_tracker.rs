//! ASN-based distributed scraper detection.
//!
//! Detects distributed scraping campaigns where many IPs from the same ASN
//! collectively exceed request thresholds that no single IP would trigger.
//! Uses lock-free `AtomicSlidingWindow` counters per ASN and caches IP→ASN
//! lookups to minimize GeoIP overhead.

use crate::config::defaults::AsnScrapingConfig;
use crate::config::geoip::GeoIpConfig;
use crate::geoip::types::AsnInfo;
use crate::geoip::GeoIpManager;
use dashmap::DashMap;
use parking_lot::RwLock;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use synvoid_rate_limit::{AtomicSlidingWindow, WindowClock};

/// What the GeoIP provider was built from, so a reload can tell whether the
/// provider itself changed.
///
/// `AsnScrapingConfig` carries no database path; the provider source is
/// `[geoip] database_path`. The identity is metadata-only (path, length,
/// mtime) because hashing or parsing the database on every reload would cost
/// more than the ASN windows it protects. A same-length, same-mtime rewrite is
/// therefore invisible until the next metadata change — a recorded limit, not
/// a silent one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProviderIdentity {
    /// Configured path, whether or not a file currently backs it.
    configured_path: Option<PathBuf>,
    /// `(path, length, mtime_secs)` when the database loaded. A file that
    /// exists but does not parse yields `None`, so a repair resets the tracker.
    database: Option<(PathBuf, u64, u64)>,
    block_countries: Vec<String>,
    allow_countries: Vec<String>,
}

impl ProviderIdentity {
    /// Build the identity for a provider.
    ///
    /// `database_loaded` is the provider's own answer
    /// (`GeoIpManager::status().database_loaded`): a file can exist and still
    /// be unparseable, so metadata alone cannot tell a usable database from a
    /// broken one. The file identity is only recorded when it loaded, which
    /// also means a repair changes the identity and resets the ASN windows.
    pub fn from_config(config: &GeoIpConfig, database_loaded: bool) -> Self {
        let configured_path = config.database_path.as_ref().map(PathBuf::from);
        let database = if database_loaded {
            configured_path.as_ref().and_then(|path| {
                let metadata = std::fs::metadata(path).ok()?;
                let mtime = metadata
                    .modified()
                    .ok()
                    .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0);
                Some((path.clone(), metadata.len(), mtime))
            })
        } else {
            None
        };
        Self {
            configured_path,
            database,
            block_countries: normalized_countries(&config.block_countries),
            allow_countries: normalized_countries(&config.allow_countries),
        }
    }

    /// Operator-facing provider source for `/health`: the database path, the
    /// path with `(not loaded)` when the file is missing, or `list-only` when
    /// no path is configured.
    pub fn database_label(&self) -> String {
        match (&self.configured_path, &self.database) {
            (Some(path), Some(_)) => path.display().to_string(),
            (Some(path), None) => format!("{} (not loaded)", path.display()),
            (None, _) => "list-only".to_string(),
        }
    }
}

fn normalized_countries(countries: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = countries
        .iter()
        .map(|country| country.to_uppercase())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

/// Per-ASN sliding window state for request counting and unique IP tracking.
struct AsnWindowState {
    per_minute: AtomicSlidingWindow,
    per_5min: AtomicSlidingWindow,
    per_hour: AtomicSlidingWindow,
    unique_ips: DashMap<u32, u64>,
    violation_count: u32,
    last_violation: Option<u64>,
    organization: String,
}

impl AsnWindowState {
    fn new(organization: String) -> Self {
        Self {
            per_minute: AtomicSlidingWindow::new(60, 60),
            per_5min: AtomicSlidingWindow::new(300, 60),
            per_hour: AtomicSlidingWindow::new(3600, 60),
            unique_ips: DashMap::new(),
            violation_count: 0,
            last_violation: None,
            organization,
        }
    }
}

/// Result of an ASN scraping check.
#[derive(Debug, PartialEq, Eq)]
pub enum AsnCheckResult {
    Pass,
    Blocked { asn: u32, reason: String },
    Disabled,
    NoProvider,
    UnknownAsn,
}

/// ASN-based distributed scraper detector.
///
/// Tracks request volume and unique IP distribution per ASN. When either
/// threshold is exceeded, blocks the requesting IP and
/// optionally announces the block to mesh peers.
pub struct AsnTracker {
    asn_windows: DashMap<u32, AsnWindowState>,
    asn_cache: RwLock<lru_time_cache::LruCache<IpAddr, u32>>,
    config: AsnScrapingConfig,
    geoip: Option<Arc<GeoIpManager>>,
    provider_identity: ProviderIdentity,
    whitelisted_asns: Arc<RwLock<HashSet<u32>>>,
    last_cleanup: parking_lot::Mutex<Instant>,
    clock: WindowClock,
}

impl AsnTracker {
    pub fn new(
        config: AsnScrapingConfig,
        geoip: Option<Arc<GeoIpManager>>,
        provider_identity: ProviderIdentity,
    ) -> Self {
        let whitelisted: HashSet<u32> = config.whitelisted_asns.iter().copied().collect();
        Self {
            asn_windows: DashMap::new(),
            asn_cache: RwLock::new(lru_time_cache::LruCache::with_capacity(config.cache_size)),
            config,
            geoip,
            provider_identity,
            whitelisted_asns: Arc::new(RwLock::new(whitelisted)),
            last_cleanup: parking_lot::Mutex::new(Instant::now()),
            clock: WindowClock::new(),
        }
    }

    /// Check a request against ASN scraping thresholds.
    pub fn check_request(&self, client_ip: IpAddr) -> AsnCheckResult {
        if !self.config.enabled {
            return AsnCheckResult::Disabled;
        }

        let Some(asn) = self.resolve_asn(client_ip) else {
            return if self.has_provider() {
                AsnCheckResult::UnknownAsn
            } else {
                AsnCheckResult::NoProvider
            };
        };
        if self.is_whitelisted(asn) {
            return AsnCheckResult::Pass;
        }

        // Monotonic tick for the sliding windows (Phase 33): wall-clock
        // seconds previously aliased adjacent buckets and could step
        // backwards under NTP corrections. Limits are unchanged.
        let now_ms = self.clock.now_ms();
        let truncated_ip = Self::truncate_ip(client_ip);

        let mut entry = self.asn_windows.entry(asn).or_insert_with(|| {
            let org = self
                .geoip
                .as_ref()
                .and_then(|g| g.get_asn_info(client_ip))
                .map(|info| info.organization)
                .unwrap_or_default();
            AsnWindowState::new(org)
        });

        let minute_count = entry.per_minute.increment_at(now_ms);
        let five_min_count = entry.per_5min.increment_at(now_ms);
        let hour_count = entry.per_hour.increment_at(now_ms);

        entry.unique_ips.insert(truncated_ip, now_ms);
        let unique_count = entry.unique_ips.len() as u32;

        let mut violation_reason = None;

        if minute_count > self.config.requests_per_minute as u64 {
            violation_reason = Some(format!("asn_scraping:volume:minute:{}r/m", minute_count));
        } else if five_min_count > self.config.requests_per_5min as u64 {
            violation_reason = Some(format!("asn_scraping:volume:5min:{}r/5m", five_min_count));
        } else if hour_count > self.config.requests_per_hour as u64 {
            violation_reason = Some(format!("asn_scraping:volume:hour:{}r/h", hour_count));
        } else if unique_count > self.config.unique_ips_threshold {
            violation_reason = Some(format!(
                "asn_scraping:distribution:{}unique_ips",
                unique_count
            ));
        }

        if let Some(reason) = violation_reason {
            entry.violation_count = entry.violation_count.saturating_add(1);
            entry.last_violation = Some(crate::utils::safe_unix_timestamp());

            let ban_duration = self.calculate_ban_duration(entry.violation_count);

            tracing::warn!(
                asn = asn,
                organization = %entry.organization,
                violations = entry.violation_count,
                ban_duration_secs = ban_duration,
                reason = %reason,
                "ASN scraping violation detected"
            );

            crate::metrics::record_attack_type("AsnScraping");

            if self.config.violations_before_block == 0
                || entry.violation_count >= self.config.violations_before_block
            {
                return AsnCheckResult::Blocked { asn, reason };
            }
            return AsnCheckResult::Pass;
        }

        AsnCheckResult::Pass
    }

    /// Get ASN info for an IP, using the cache to avoid repeated lookups.
    fn resolve_asn(&self, ip: IpAddr) -> Option<u32> {
        {
            let cache = self.asn_cache.read();
            if let Some(&asn) = cache.peek(&ip) {
                return Some(asn);
            }
        }

        let geoip = self.geoip.as_ref()?;
        let AsnInfo { asn, .. } = geoip.get_asn_info(ip)?;

        let mut cache = self.asn_cache.write();
        cache.insert(ip, asn);
        Some(asn)
    }

    fn is_whitelisted(&self, asn: u32) -> bool {
        self.whitelisted_asns.read().contains(&asn)
    }

    /// Truncate an IP to a /24 (v4) or first 24 bits (v6) for unique IP tracking.
    fn truncate_ip(ip: IpAddr) -> u32 {
        match ip {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                u32::from_be_bytes([octets[0], octets[1], octets[2], 0])
            }
            IpAddr::V6(v6) => {
                let segments = v6.segments();
                ((segments[0] as u32) << 16) | (segments[1] as u32)
            }
        }
    }

    fn calculate_ban_duration(&self, violation_count: u32) -> u64 {
        let base = self.config.ban_duration_secs;
        if violation_count <= 1 {
            base
        } else {
            const MAX_BAN_SECS: u64 = 30 * 86400;
            let multiplier = 2u64.saturating_pow(violation_count.saturating_sub(1));
            base.saturating_mul(multiplier).min(MAX_BAN_SECS)
        }
    }

    /// Update the ASN whitelist (used by global nodes via mesh NetworkPolicy).
    pub fn update_whitelist(&self, asns: Vec<u32>) {
        let mut whitelist = self.whitelisted_asns.write();
        *whitelist = asns.into_iter().collect();
        tracing::info!(
            count = whitelist.len(),
            "Updated ASN whitelist from mesh policy"
        );
    }

    /// Whether a GeoIP provider is configured for lookups.
    pub fn has_provider(&self) -> bool {
        self.geoip.is_some()
    }

    /// Whether the provider can actually answer an ASN lookup.
    ///
    /// True for a list-only provider (no database path configured) and for a
    /// configured database that loaded. False when a path is configured but
    /// the database did not load: `GeoIpManager::new` still returns a provider
    /// in that case, so `has_provider()` alone would report `active` for a
    /// database that can never resolve an ASN.
    pub fn provider_can_answer(&self) -> bool {
        let Some(manager) = self.geoip.as_ref() else {
            return false;
        };
        let status = manager.status();
        status.database_path.is_none() || status.database_loaded
    }

    /// What the provider was built from; a reload compares this to decide
    /// whether per-ASN windows can be carried.
    pub fn provider_identity(&self) -> &ProviderIdentity {
        &self.provider_identity
    }

    /// Number of ASN windows currently retained.
    pub fn tracked_asn_count(&self) -> usize {
        self.asn_windows.len()
    }

    #[cfg(test)]
    pub(crate) fn prime_asn_for_test(&self, ip: IpAddr, asn: u32) {
        self.asn_cache.write().insert(ip, asn);
    }

    /// Periodic cleanup of stale unique IP entries, throttled to once per minute.
    pub fn cleanup_unique_ips(&self) {
        let mut last = self.last_cleanup.lock();
        if last.elapsed() < Duration::from_secs(60) {
            return;
        }
        *last = Instant::now();
        drop(last);
        self.run_cleanup();
    }

    /// Evict stale unique IP entries without the production throttle.
    fn run_cleanup(&self) {
        let window_secs = self.config.unique_ips_window_secs;
        // Same monotonic baseline as the insert path above; mixing wall-clock
        // here would corrupt expiry magnitudes.
        let now_ms = self.clock.now_ms();
        let cutoff = now_ms.saturating_sub(window_secs.saturating_mul(1000));

        for entry in self.asn_windows.iter_mut() {
            entry
                .unique_ips
                .retain(|_, &mut first_seen| first_seen > cutoff);
        }
        // Drop outer states whose inner maps are now empty to bound growth.
        let empty: Vec<u32> = self
            .asn_windows
            .iter()
            .filter_map(|e| {
                if e.unique_ips.is_empty() {
                    Some(*e.key())
                } else {
                    None
                }
            })
            .collect();
        for asn in empty {
            self.asn_windows.remove(&asn);
        }
        metrics::gauge!("synvoid_waf_asn_tracked_asns").set(self.tracked_asn_count() as f64);
    }

    /// Get the current configuration.
    pub fn config(&self) -> &AsnScrapingConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn provider_identity_distinguishes_loaded_from_unloadable() {
        let dir = tempfile::TempDir::new().unwrap();
        let database = dir.path().join("asn.mmdb");
        std::fs::write(&database, b"database-bytes").unwrap();
        let config = GeoIpConfig {
            enabled: true,
            database_path: Some(database.to_string_lossy().into_owned()),
            ..GeoIpConfig::default()
        };

        let loaded = ProviderIdentity::from_config(&config, true);
        let unloadable = ProviderIdentity::from_config(&config, false);

        assert_eq!(
            loaded.database_label(),
            database.display().to_string(),
            "a loaded database is named by its path"
        );
        assert_eq!(
            unloadable.database_label(),
            format!("{} (not loaded)", database.display()),
            "an existing-but-unparsed database must say it did not load"
        );
        assert_ne!(
            loaded, unloadable,
            "repairing a database must change the identity and reset ASN windows"
        );
    }
    use super::*;

    fn test_config() -> AsnScrapingConfig {
        AsnScrapingConfig {
            enabled: true,
            requests_per_minute: 10,
            requests_per_5min: 50,
            requests_per_hour: 200,
            unique_ips_threshold: 5,
            unique_ips_window_secs: 300,
            violations_before_block: 1,
            ban_duration_secs: 60,
            cache_size: 100,
            whitelisted_asns: vec![],
        }
    }

    fn create_tracker(config: AsnScrapingConfig) -> AsnTracker {
        AsnTracker::new(config, None, ProviderIdentity::default())
    }

    #[test]
    fn test_truncate_ipv4() {
        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        let truncated = AsnTracker::truncate_ip(ip);
        assert_eq!(truncated, 0xCB_00_71_00); // 203.0.113.0
    }

    #[test]
    fn test_truncate_ipv6() {
        let ip: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let truncated = AsnTracker::truncate_ip(ip);
        assert_eq!(truncated, 0x2001_0DB8);
    }

    #[test]
    fn test_ban_duration_escalation() {
        let tracker = create_tracker(test_config());
        assert_eq!(tracker.calculate_ban_duration(1), 60);
        assert_eq!(tracker.calculate_ban_duration(2), 120);
        assert_eq!(tracker.calculate_ban_duration(3), 240);
        assert_eq!(tracker.calculate_ban_duration(4), 480);
    }

    #[test]
    fn test_whitelist_bypass() {
        let mut config = test_config();
        config.whitelisted_asns = vec![15169];
        let tracker = create_tracker(config);
        assert!(tracker.is_whitelisted(15169));
        assert!(!tracker.is_whitelisted(12345));
    }

    #[test]
    fn test_update_whitelist() {
        let tracker = create_tracker(test_config());
        assert!(!tracker.is_whitelisted(13335));
        tracker.update_whitelist(vec![13335, 8075]);
        assert!(tracker.is_whitelisted(13335));
        assert!(tracker.is_whitelisted(8075));
        assert!(!tracker.is_whitelisted(15169));
    }

    #[test]
    fn test_disabled_tracker_passes() {
        let mut config = test_config();
        config.enabled = false;
        let tracker = create_tracker(config);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(tracker.check_request(ip), AsnCheckResult::Disabled);
    }

    #[test]
    fn violations_before_block_escalates_and_zero_blocks_first_breach() {
        let ip: IpAddr = "192.0.2.30".parse().unwrap();
        let mut config = test_config();
        config.requests_per_minute = 0;
        config.violations_before_block = 2;
        let tracker = create_tracker(config);
        tracker.prime_asn_for_test(ip, 64500);
        assert_eq!(tracker.check_request(ip), AsnCheckResult::Pass);
        assert!(matches!(
            tracker.check_request(ip),
            AsnCheckResult::Blocked { asn: 64500, .. }
        ));

        let mut config = test_config();
        config.requests_per_minute = 0;
        config.violations_before_block = 0;
        let tracker = create_tracker(config);
        tracker.prime_asn_for_test(ip, 64501);
        assert!(matches!(
            tracker.check_request(ip),
            AsnCheckResult::Blocked { asn: 64501, .. }
        ));
    }

    #[test]
    fn unavailable_lookup_results_are_distinct() {
        let ip: IpAddr = "192.0.2.31".parse().unwrap();
        let tracker = create_tracker(test_config());
        assert_eq!(tracker.check_request(ip), AsnCheckResult::NoProvider);

        let mut disabled = test_config();
        disabled.enabled = false;
        assert_eq!(
            create_tracker(disabled).check_request(ip),
            AsnCheckResult::Disabled
        );
    }

    #[test]
    fn run_cleanup_evicts_expired_asn_windows() {
        let ip: IpAddr = "192.0.2.32".parse().unwrap();
        let mut config = test_config();
        config.unique_ips_window_secs = 0;
        let tracker = create_tracker(config);
        tracker.prime_asn_for_test(ip, 64502);
        assert_eq!(tracker.check_request(ip), AsnCheckResult::Pass);
        assert_eq!(tracker.tracked_asn_count(), 1);
        tracker
            .asn_windows
            .get_mut(&64502)
            .expect("created ASN state")
            .unique_ips
            .insert(AsnTracker::truncate_ip(ip), 0);
        tracker.run_cleanup();
        assert_eq!(tracker.tracked_asn_count(), 0);
    }

    #[test]
    fn test_asn_state_creation() {
        let state = AsnWindowState::new("Test Org".to_string());
        assert_eq!(state.organization, "Test Org");
        assert_eq!(state.violation_count, 0);
        assert!(state.last_violation.is_none());
    }
}
