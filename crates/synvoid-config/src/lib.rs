//! Configuration types and defaults for SynVoid.
//!
//! Provides strongly-typed configuration structs for all subsystems
//! including site configs, DNS, mesh, admin, and TLS settings.

pub mod admin;
pub mod agent_deploy;
pub mod app_server;
pub mod bandwidth;
pub mod defaults;
pub mod dns;
pub mod geoip;
pub mod honeypot_port;
pub mod http;
pub mod icmp_filter;
pub mod limits;
pub mod listener;
pub mod logging;
pub mod main_config;
pub mod mesh;
pub mod network;
pub mod plugins;
pub mod process;
pub mod protection;
pub mod security;
pub mod server;
pub mod serverless;
pub mod site;
pub mod site_log_paths;
pub mod theme;
pub mod tls;
pub mod traffic;
pub mod tunnel;
pub mod upgrade;
pub mod upload;
pub mod validation;

pub use admin::{AdminConfig, AdminCorsConfig, MetricsConfig};
pub use agent_deploy::{AgentCredentialRecord, AgentDeployConfig, AgentsFile};
pub use app_server::{AppServerConfig, GranianInterface, GranianLogFormat, GranianLogLevel};
pub use bandwidth::{MonthlyResetConfig, MonthlyResetMode};
pub use defaults::{
    AuthDefaults, BlockedDefaults, BotDefaults, CssBlockDefaults, CssChallengeDefaults,
    DefaultsConfig, EndpointRateLimitConfig, ErrorPagesDefaults, GlobalRateLimitConfig,
    HoneypotBlockDefaults, HoneypotDefaults, HoneypotProbingDefaults, IpRateLimitConfig,
    PersistenceConfig, PowBlockDefaults, PowChallengeDefaults, RateLimitDefaults,
    SuspiciousWordsConfig, UpstreamErrorsConfig, WorkerPoolDefaults,
};
#[cfg(feature = "dns")]
pub use dns::{
    DnsConfig, DnsMeshConfig, DnsMode, DnsRateLimitConfig, DnsRateLimitMode, DnsRecordEntry,
    DnsRecordType, DnsSecAlgorithm, DnsSecConfig, DnsSettingsConfig, DnsZoneEntry, DnsZonesConfig,
    QnameLogLevel, QnamePrivacyConfig, QnamePrivacyMode,
};
pub use theme::{
    ThemeBranding, ThemeColors, ThemeConfig, ThemeDefaults, ThemeEffects, ThemeMode, ThemePreset,
    ThemeRestriction, ThemeScheme, ThemeSpacing,
};

pub use defaults::{
    GlobalRateLimitConfig as MainGlobalRateLimitConfig, IpRateLimitConfig as MainIpRateLimitConfig,
};
pub use http::{Http3Config, HttpConfig, TokioConfig};
pub use limits::{
    BlocklistLimitsConfig as DenyListLimitsConfig, ProxyLimitsConfig, RateLimitMemoryConfig,
};
pub use listener::{
    normalize_http_listeners, validate_listener_declarations, HttpListenerConfig, HttpListenerPlan,
    ListenerId,
};
pub use logging::{
    ElasticsearchConfig, LogExporterConfig, LoggingConfig, LokiConfig, RequestBodyLoggingConfig,
};
pub use main_config::{
    AnomalyModeName, MainAnomalyScoringConfig, MainAttackDetectionConfig, MainConfig,
};
pub use network::{
    TarpitDefaults, TcpDefaults, TcpProtocolConfig, TcpSocketConfig, UdpDefaults,
    UdpProtocolConfig, UdpSocketConfig,
};
pub use plugins::{PluginConfig, WasmPluginGlobalConfig, WasmPluginInstanceConfig};
pub use process::{
    OverseerConfig, ProcessManagerConfig, SupervisorConfig, SupervisorConfigBuilder,
};
pub use protection::{
    IpFeedConfig, MimesConfig, RuleFeedConfig, ThreatIntelligenceConfig, ThreatLevelBanDurations,
    ThreatLevelConfig, ThreatLevelEscalation, ThreatLevelGlobalLimits, YaraRuleFeedConfig,
    YaraRulesMeshConfig,
};
pub use security::{MainSecurityConfig, MainStaticConfig, WorkerSandboxMode};
pub use server::{FallbackConfig, ServerConfig};
pub use serverless::{FunctionDefinition, ServerlessConfig};
pub use tls::{AcmeChallengeType, AcmeConfig, ClientAuthConfig, TlsConfig};
pub use traffic::{
    ConnectionLimitsConfig, GlobalTrafficShapingConfig, SiteConnectionDefaults,
    SiteTrafficShapingDefaults, TrafficShapingConfig, TrafficShapingDefaults,
};
pub use tunnel::{
    PortMappingConfig, QuicVpnAccessConfig, QuicVpnClientConfig, TunnelConfig,
    TunnelQuicClientConfig, TunnelQuicConfig, TunnelQuicPeerConfig, TunnelQuicServerConfig,
    TunnelVpnConfig, VpnAccessLevel, WireGuardPeerConfig,
};
pub use upgrade::UpgradeConfig;
pub use upload::{UploadAllowedTypesDefaults, UploadDefaults, YARA_EXECUTION_MODES};
pub use validation::{parse_size_string, validate_honeypot_port, ConfigValidationError};

pub use mesh::{
    MeshCompressionConfig, MeshConfig, MeshImageProtectionConfig, MeshLocalUpstream,
    MeshMinificationConfig, MeshNodeRole, MeshPeerConfig, MeshRoutingConfig, MeshSeedNode,
    MeshServicePolicy, MeshSupervisionConfig, MeshTlsConfig, MeshUpstreamConfig, MeshUpstreamPeer,
};
pub use site::{
    SiteBasicAuthConfig, SiteConfig, SiteCookieConfig, SiteCorsConfig, SiteGeoipConfig, SiteInfo,
    SiteProxyConfig, SiteSecurityConfig, SiteSecurityHeadersConfig, SiteTarpitConfig,
    SiteUpstreamConfig, SiteUpstreamTlsConfig, UpstreamConfig,
};

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub type ConfigHandle = Arc<MainConfig>;

/// Owns the parsed main configuration and site map.
///
/// `Clone` exists for reload comparison: the reload path snapshots the
/// configuration before re-reading it so startup-only tables can be diffed.
#[derive(Clone)]
pub struct ConfigManager {
    pub main: MainConfig,
    pub sites: HashMap<String, SiteConfig>,
    pub sites_dir: PathBuf,
    pub config_dir: PathBuf,
    site_filenames: HashMap<String, PathBuf>,
}

impl ConfigManager {
    pub fn new(config_dir: PathBuf) -> Self {
        Self {
            main: MainConfig::default_config(),
            sites: HashMap::new(),
            sites_dir: config_dir.join("sites"),
            config_dir,
            site_filenames: HashMap::new(),
        }
    }

    pub fn load_main<P: AsRef<Path>>(
        &mut self,
        path: P,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.main = MainConfig::from_file(path)?;
        Ok(())
    }

    pub fn load_site<P: AsRef<Path>>(
        &mut self,
        path: P,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let config = SiteConfig::from_file(&path)?;
        let site_id = config.site_id();
        // Reject a second site on the same `[logging] path` before it enters
        // the table (corrective phase 04, decision D-C4 = A): two writers on
        // one file interleave lines. The check needs the assembled table, so
        // it lives in `site_log_paths`, not in per-site validation.
        if config.logging.has_own_path() {
            let mut candidate = self.sites.clone();
            candidate.insert(site_id.clone(), config.clone());
            if let Some(message) = crate::site_log_paths::first_duplicate_site_log_path(&candidate)
            {
                return Err(message.into());
            }
        }
        self.sites.insert(site_id.clone(), config);
        self.site_filenames
            .insert(site_id.clone(), path.as_ref().to_path_buf());
        Ok(site_id)
    }

    pub fn discover_sites(&mut self) -> Vec<(String, Result<SiteConfig, String>)> {
        let mut results = Vec::new();

        if !self.sites_dir.exists() {
            if let Err(e) = std::fs::create_dir_all(&self.sites_dir) {
                tracing::warn!("Could not create sites directory: {}", e);
            } else {
                tracing::warn!(
                    "Sites directory {} did not exist and was created; 0 sites loaded — check config_path for typos",
                    self.sites_dir.display()
                );
            }
            return results;
        }

        let entries = match std::fs::read_dir(&self.sites_dir) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::warn!("Could not read sites directory: {}", e);
                return results;
            }
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map(|e| e == "toml").unwrap_or(false) {
                let filename = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown")
                    .to_string();

                match SiteConfig::from_file(&path) {
                    Ok(config) => {
                        let site_id = config.site_id();
                        let config_for_results = config.clone();
                        self.sites.insert(site_id.clone(), config);
                        self.site_filenames.insert(site_id.clone(), path.clone());
                        results.push((site_id, Ok(config_for_results)));
                        tracing::info!("Loaded site config: {}", filename);
                    }
                    Err(e) => {
                        let error_msg = format!("Failed to load {}: {}", filename, e);
                        tracing::warn!("{}", error_msg);
                        results.push((filename, Err(error_msg)));
                    }
                }
            }
        }

        // Two sites declaring one `[logging] path` are rejected rather than
        // served: per-site validation cannot see the collision, and two
        // writers on one file interleave lines and overwrite each other's
        // rotated segments (corrective phase 04, decision D-C4 = A). Both
        // sites leave the table and are reported, so a reload cannot
        // silently pick a winner.
        for duplicate in crate::site_log_paths::duplicate_site_log_paths(&self.sites) {
            let message = duplicate.message();
            tracing::error!("{}", message);
            for site_id in &duplicate.sites {
                self.sites.remove(site_id);
                self.site_filenames.remove(site_id);
                match results
                    .iter_mut()
                    .find(|(id, _)| id.as_str() == site_id.as_str())
                {
                    Some((_, result)) => *result = Err(message.clone()),
                    None => results.push((site_id.clone(), Err(message.clone()))),
                }
            }
        }

        results
    }

    pub fn get_site(&self, domain: &str) -> Option<&SiteConfig> {
        self.sites.values().find(|site| {
            site.site
                .domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(domain))
        })
    }

    pub fn reload_site(&mut self, domain: &str) -> Result<(), String> {
        if let Some(site) = self.sites.get(domain) {
            let site_id = site.site_id();
            let path =
                self.site_filenames.get(&site_id).cloned().ok_or_else(|| {
                    format!("No filename found for site {}, cannot reload", domain)
                })?;

            if path.exists() {
                match SiteConfig::from_file(&path) {
                    Ok(new_config) => {
                        // The table must keep exactly one writer per path
                        // (corrective phase 04, decision D-C4 = A).
                        let mut candidate = self.sites.clone();
                        candidate.insert(site_id.clone(), new_config.clone());
                        if let Some(message) =
                            crate::site_log_paths::first_duplicate_site_log_path(&candidate)
                        {
                            return Err(message);
                        }
                        self.sites.insert(site_id.clone(), new_config);
                        tracing::info!("Reloaded site: {}", site_id);
                        Ok(())
                    }
                    Err(e) => Err(format!("Failed to reload site {}: {}", site_id, e)),
                }
            } else {
                Err(format!("Site config file not found at {}", path.display()))
            }
        } else {
            Err(format!("Site {} not found", domain))
        }
    }

    pub fn reload_all(&mut self) -> Vec<(String, Result<(), String>)> {
        let mut results = Vec::new();
        let domains: Vec<String> = self.sites.keys().cloned().collect();

        for domain in domains {
            let result = self.reload_site(&domain);
            results.push((domain, result));
        }

        results
    }

    /// Re-read `main.toml` and every site file from disk.
    ///
    /// `main.toml` is parsed and validated into a temporary value first: a
    /// parse or validation failure leaves `self.main` and every site exactly as
    /// they were, so a caller can keep serving the previous policy and report
    /// the failure. On success the sites are re-read through
    /// [`Self::discover_sites`], which picks up added files and re-parses the
    /// existing ones; its per-file outcomes are folded into the report instead
    /// of dropped.
    ///
    /// `discover_sites` only ever inserts, so the pass then reconciles the
    /// sites it already knew about:
    ///
    /// - A site whose file disappeared is reported as a failure and removed, so
    ///   it stops serving its last parsed copy.
    /// - A site file whose first domain changed is re-keyed: the old site id is
    ///   removed instead of continuing to serve the pre-change policy. The new
    ///   site is not a failure, because discovery already loaded it.
    /// - A site whose file still parses keeps its id and is replaced by the
    ///   configuration that was just read.
    pub fn reload_from_disk(&mut self) -> Result<ReloadReport, ReloadError> {
        let main_path = self.config_dir.join("main.toml");
        let parsed = MainConfig::from_file(&main_path).map_err(|error| ReloadError {
            path: main_path.clone(),
            message: error.to_string(),
        })?;
        // `from_file` validates today; validating explicitly keeps a reload at
        // least as strict as `PUT /config/main`, which validates separately.
        parsed.validate().map_err(|error| ReloadError {
            path: main_path.clone(),
            message: error.to_string(),
        })?;
        self.main = parsed;

        // `discover_sites` only inserts, so removals need the pre-discovery map.
        // Sorting the snapshot keeps the removal order, and therefore the
        // report, stable between runs.
        let mut known: Vec<(String, PathBuf)> = self
            .site_filenames
            .iter()
            .map(|(site_id, path)| (site_id.clone(), path.clone()))
            .collect();
        known.sort_by(|a, b| a.0.cmp(&b.0));

        let discovered = self.discover_sites();
        let mut sites: Vec<(String, Result<(), String>)> = discovered
            .into_iter()
            .map(|(id, result)| (id, result.map(|_| ())))
            .collect();

        for (site_id, path) in known {
            if !path.exists() {
                // A site id that discovery re-bound to another file was
                // refreshed, not lost; removing it here would discard the
                // configuration that was just loaded.
                if self.site_filenames.get(&site_id) != Some(&path) {
                    continue;
                }
                self.sites.remove(&site_id);
                self.site_filenames.remove(&site_id);
                sites.push((
                    site_id,
                    Err(format!("Site config file not found at {}", path.display())),
                ));
                continue;
            }

            // The file is still there but now declares a different first
            // domain, so discovery inserted a new site id for it.
            let rekeyed = self
                .site_filenames
                .iter()
                .any(|(current_id, current_path)| current_id != &site_id && current_path == &path);
            if rekeyed {
                self.sites.remove(&site_id);
                self.site_filenames.remove(&site_id);
                tracing::info!(
                    "Site {} was re-keyed by {}; dropping the stale entry",
                    site_id,
                    path.display()
                );
            }
        }

        let discovered_count = sites.len();
        Ok(ReloadReport {
            sites,
            discovered: discovered_count,
        })
    }
}

/// Names the configuration tables that are read once at startup and cannot be
/// applied by a reload.
///
/// Each table is compared whole, so a field added to one of these structs is
/// caught by this diff instead of being silently ignored. The startup-only
/// structures are: listener bindings, the TCP/UDP flood protectors and socket
/// options, the global connection semaphore, the `[defaults.theme]` seed for
/// the live theme handle (which survives reloads and is edited at runtime
/// through `PUT /theme`), and the `[defaults.pow_challenge]` /
/// `[defaults.css_challenge]` machinery, of which only live attempt state
/// survives a reload. `[defaults.bot]` is the exception: the table is mostly
/// reloadable (it feeds the bot detector that a reload rebuilds), so only the
/// four keys that feed the same challenge engine are compared — see
/// [`bot_challenge_restart_changes`].
/// Per-site TLS client-auth and minimum-version changes that require a
/// restart, each entry naming the site (audit finding M3, design B).
///
/// [`restart_required_diff`] returns `Vec<&'static str>` — a shape fixed by the
/// reload outcome type in the root crate — so it cannot carry a runtime site
/// name. This companion carries the names, and `restart_required_diff` pushes a
/// single static entry whenever this returns anything.
pub fn tls_client_auth_restart_changes(
    before: &ConfigManager,
    after: &ConfigManager,
) -> Vec<String> {
    fn snapshot<T: serde::Serialize>(value: &T) -> Option<toml::Value> {
        toml::Value::try_from(value).ok()
    }

    let mut changes = Vec::new();
    for (site_id, site) in &after.sites {
        match before.sites.get(site_id) {
            Some(previous) => {
                if snapshot(&previous.tls.client_auth) != snapshot(&site.tls.client_auth) {
                    changes.push(format!(
                        "site `{site_id}`: [tls.client_auth] changed; restart the worker to apply it"
                    ));
                }
                if snapshot(&previous.tls.min_version) != snapshot(&site.tls.min_version) {
                    changes.push(format!(
                        "site `{site_id}`: [tls.min_version] changed; restart the worker to apply it"
                    ));
                }
            }
            // A site added by this reload gets its policy at the next startup;
            // only a site that actually asks for client auth is worth naming.
            None if site.tls.client_auth.enabled || site.tls.min_version.is_some() => {
                changes.push(format!(
                    "site `{site_id}`: [tls] added with a handshake policy; restart the worker to apply it"
                ));
            }
            None => {}
        }
    }
    for (site_id, site) in &before.sites {
        if !after.sites.contains_key(site_id) && site.tls.client_auth.enabled {
            changes.push(format!(
                "site `{site_id}`: removed while [tls.client_auth] was enabled; restart the worker to drop its listener policy"
            ));
        }
    }
    changes
}

/// The four `[defaults.bot]` keys that feed the process-global challenge
/// engine.
///
/// `challenge_config_from` in the root composition (`src/waf/assembly.rs`)
/// copies exactly these keys into `ChallengeConfig`, which is assembled once at
/// startup; `WafCore::rebuild` keeps the previous manager across a reload. The
/// rest of `[defaults.bot]` feeds the bot detector, which *is* rebuilt from the
/// new configuration, so a change there does apply on reload. Comparing this
/// projection rather than the whole table is therefore what keeps a live
/// bot-detector edit from being reported as restart-required (audit finding
/// C7, decision D-C6 = A).
///
/// The crate boundary forbids `synvoid-config` from depending on
/// `synvoid-waf`, so the projection is spelled out here. Each field is pinned
/// by a test in `tests/bot_challenge_reload_truth.rs`; dropping one from the
/// struct fails that test rather than silently losing the key from the report.
#[derive(Debug, PartialEq, Eq)]
struct BotChallengeProjection<'a> {
    challenge_cookie_name: &'a str,
    challenge_max_attempts: u32,
    enable_css_honeypot: bool,
    challenge_rate_limit_window_secs: u64,
}

impl<'a> BotChallengeProjection<'a> {
    fn of(defaults: &'a BotDefaults) -> Self {
        Self {
            challenge_cookie_name: defaults.challenge_cookie_name.as_str(),
            challenge_max_attempts: defaults.challenge_max_attempts,
            enable_css_honeypot: defaults.enable_css_honeypot,
            challenge_rate_limit_window_secs: defaults.challenge_rate_limit_window_secs,
        }
    }
}

/// Names the `[defaults.bot]` change when a key that feeds the startup-assembled
/// challenge engine differs between the serving configuration and a reload.
///
/// A reload reports success and keeps the previous `ChallengeManager`, so
/// without this entry an operator who tightens
/// `challenge_max_attempts` (or renames the cookie, or changes the rate
/// window) would be told the new policy is in force while the old one keeps
/// running.
///
/// Only the four fields of [`BotChallengeProjection`] are compared: every other
/// `[defaults.bot]` key is applied by the reload, and naming the whole table
/// would produce a false restart-required notice for them.
pub fn bot_challenge_restart_changes(
    before: &ConfigManager,
    after: &ConfigManager,
) -> Vec<&'static str> {
    if BotChallengeProjection::of(&before.main.defaults.bot)
        == BotChallengeProjection::of(&after.main.defaults.bot)
    {
        return Vec::new();
    }
    vec!["[defaults.bot] challenge settings changed; restart the worker to apply them"]
}

pub fn restart_required_diff(before: &ConfigManager, after: &ConfigManager) -> Vec<&'static str> {
    fn snapshot<T: serde::Serialize>(value: &T) -> Option<toml::Value> {
        toml::Value::try_from(value).ok()
    }

    let mut required = Vec::new();
    if normalize_http_listeners(&before.main, &before.sites).ok()
        != normalize_http_listeners(&after.main, &after.sites).ok()
    {
        required.push("http listener configuration changed; restart the worker to apply it");
    }
    if snapshot(&before.main.tcp) != snapshot(&after.main.tcp) {
        required.push("[tcp] flood and socket settings changed; restart the worker to apply them");
    }
    if snapshot(&before.main.udp) != snapshot(&after.main.udp) {
        required.push("[udp] rate and socket settings changed; restart the worker to apply them");
    }
    if snapshot(&before.main.traffic_shaping.connection_limits)
        != snapshot(&after.main.traffic_shaping.connection_limits)
    {
        required.push("connection limits changed; restart the worker to apply them");
    }
    if snapshot(&before.main.defaults.theme) != snapshot(&after.main.defaults.theme) {
        required.push(
            "[defaults.theme] changed; restart the worker to apply it, or use PUT /theme at runtime",
        );
    }
    // The challenge machinery is assembled once at startup; a reload carries
    // only live attempt/honeypot state, so an edit here needs a restart to
    // take effect rather than appearing applied.
    if snapshot(&before.main.defaults.pow_challenge) != snapshot(&after.main.defaults.pow_challenge)
    {
        required.push("[defaults.pow_challenge] changed; restart the worker to apply it");
    }
    if snapshot(&before.main.defaults.css_challenge) != snapshot(&after.main.defaults.css_challenge)
    {
        required.push("[defaults.css_challenge] changed; restart the worker to apply it");
    }
    // Four `[defaults.bot]` keys feed that same engine
    // (`challenge_config_from`); the rest of the table is rebuilt on reload, so
    // only the projection is compared (audit finding C7).
    required.extend(bot_challenge_restart_changes(before, after));
    // M3 designs B and C: the client verifier and protocol floor are fields of
    // the `ServerConfig` a listener builds at startup, so a change here needs a
    // restart rather than appearing applied.
    if !tls_client_auth_restart_changes(before, after).is_empty() {
        required.push(
            "per-site TLS client authentication or minimum version changed; restart the worker to apply it (the affected site names are logged)",
        );
    }
    if mesh_restart_required_diff(before, after) {
        required.push(
            "[mesh] configuration changed; restart the worker to apply mesh identity, transport, and trust state",
        );
    }
    required
}

/// Whether `[mesh]` changed in a way that requires a process restart.
///
/// Runtime mesh owns node identity, transport sockets, Raft/DHT handles, and
/// trust material. A reload may still apply WAF policy, site tables, and
/// routing, but mesh runtime state is startup-bound.
#[cfg(feature = "mesh")]
pub fn mesh_restart_required_diff(before: &ConfigManager, after: &ConfigManager) -> bool {
    fn mesh_snapshot(cfg: &ConfigManager) -> Option<toml::Value> {
        cfg.main
            .mesh
            .as_ref()
            .and_then(|mesh| toml::Value::try_from(mesh).ok())
    }

    let before_enabled = before
        .main
        .mesh
        .as_ref()
        .map(|m| m.enabled)
        .unwrap_or(false);
    let after_enabled = after.main.mesh.as_ref().map(|m| m.enabled).unwrap_or(false);
    if !before_enabled && !after_enabled {
        return false;
    }
    mesh_snapshot(before) != mesh_snapshot(after)
}

#[cfg(not(feature = "mesh"))]
pub fn mesh_restart_required_diff(_before: &ConfigManager, _after: &ConfigManager) -> bool {
    false
}

/// Outcome of [`ConfigManager::reload_from_disk`]: the per-site results plus
/// the number of site files considered on this pass.
#[derive(Debug, Default)]
pub struct ReloadReport {
    pub sites: Vec<(String, Result<(), String>)>,
    pub discovered: usize,
}

impl ReloadReport {
    /// Failed sites as `(site, message)`, the shape the reload outcome carries
    /// to the admin response.
    pub fn failures(&self) -> Vec<(String, String)> {
        self.sites
            .iter()
            .filter_map(|(id, result)| match result {
                Ok(()) => None,
                Err(error) => Some((id.clone(), error.clone())),
            })
            .collect()
    }

    pub fn is_clean(&self) -> bool {
        self.sites.iter().all(|(_, result)| result.is_ok())
    }
}

/// Failure to re-read `main.toml`.
///
/// The previous configuration stays in effect; the caller must not report a
/// new policy generation or a successful reload.
#[derive(Debug, Clone)]
pub struct ReloadError {
    pub path: PathBuf,
    pub message: String,
}

impl std::fmt::Display for ReloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.message)
    }
}

impl std::error::Error for ReloadError {}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SITE_TOML: &str = r#"
[site]
domains = ["example.com"]

[site.upstream]
default = "http://localhost:3000"
"#;

    const VALID_SITE_TOML_2: &str = r#"
[site]
domains = ["other.com"]

[site.upstream]
default = "http://localhost:3001"
"#;

    const INVALID_SITE_TOML: &str = r#"
[site]
domains = []

[site.upstream]
default = "http://localhost:3000"
"#;

    #[test]
    fn test_config_manager_new() {
        let dir = tempfile::TempDir::new().unwrap();
        let manager = ConfigManager::new(dir.path().to_path_buf());
        assert!(manager.sites.is_empty());
        assert_eq!(manager.config_dir, dir.path());
    }

    #[test]
    fn test_discover_sites_empty_dir() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        let results = manager.discover_sites();
        assert!(results.is_empty());
        // Sites dir should have been created
        assert!(dir.path().join("sites").exists());
    }

    #[test]
    fn test_discover_sites_with_configs() {
        let dir = tempfile::TempDir::new().unwrap();
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();

        std::fs::write(sites_dir.join("example.com.toml"), VALID_SITE_TOML).unwrap();
        std::fs::write(sites_dir.join("other.com.toml"), VALID_SITE_TOML_2).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        let results = manager.discover_sites();

        assert_eq!(results.len(), 2);
        for (_, result) in &results {
            assert!(result.is_ok());
        }
        assert_eq!(manager.sites.len(), 2);
    }

    #[test]
    fn test_discover_sites_skips_non_toml() {
        let dir = tempfile::TempDir::new().unwrap();
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();

        std::fs::write(sites_dir.join("example.com.toml"), VALID_SITE_TOML).unwrap();
        std::fs::write(sites_dir.join("readme.txt"), "not a config").unwrap();
        std::fs::write(sites_dir.join(".DS_Store"), "").unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        let results = manager.discover_sites();

        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_discover_sites_invalid_config() {
        let dir = tempfile::TempDir::new().unwrap();
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();

        std::fs::write(sites_dir.join("bad.toml"), INVALID_SITE_TOML).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        let results = manager.discover_sites();

        assert_eq!(results.len(), 1);
        assert!(results[0].1.is_err());
        assert!(manager.sites.is_empty());
    }

    #[test]
    fn test_load_site() {
        let dir = tempfile::TempDir::new().unwrap();
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();

        let site_path = sites_dir.join("example.com.toml");
        std::fs::write(&site_path, VALID_SITE_TOML).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        let site_id = manager.load_site(&site_path).unwrap();
        assert_eq!(site_id, "example.com");
        assert!(manager.get_site("example.com").is_some());
    }

    #[test]
    fn test_get_site_nonexistent() {
        let dir = tempfile::TempDir::new().unwrap();
        let manager = ConfigManager::new(dir.path().to_path_buf());
        assert!(manager.get_site("nonexistent.com").is_none());
    }

    #[test]
    fn test_reload_site() {
        let dir = tempfile::TempDir::new().unwrap();
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();

        std::fs::write(sites_dir.join("example.com.toml"), VALID_SITE_TOML).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        manager.discover_sites();

        let result = manager.reload_site("example.com");
        assert!(result.is_ok());
    }

    #[test]
    fn test_reload_site_not_found() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        let result = manager.reload_site("nonexistent.com");
        assert!(result.is_err());
    }

    #[test]
    fn test_reload_all() {
        let dir = tempfile::TempDir::new().unwrap();
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();

        std::fs::write(sites_dir.join("example.com.toml"), VALID_SITE_TOML).unwrap();
        std::fs::write(sites_dir.join("other.com.toml"), VALID_SITE_TOML_2).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        manager.discover_sites();

        let results = manager.reload_all();
        assert_eq!(results.len(), 2);
        for (_, result) in &results {
            assert!(result.is_ok());
        }
    }

    #[test]
    fn test_site_config_from_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("test.toml");
        std::fs::write(&path, VALID_SITE_TOML).unwrap();

        let config = SiteConfig::from_file(&path).unwrap();
        assert_eq!(config.site.domains, vec!["example.com"]);
    }

    #[test]
    fn test_site_config_site_id() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("test.toml");
        std::fs::write(&path, VALID_SITE_TOML).unwrap();

        let config = SiteConfig::from_file(&path).unwrap();
        assert_eq!(config.site_id(), "example.com");
    }

    #[test]
    fn test_site_config_validation_empty_domains() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("bad.toml");
        std::fs::write(&path, INVALID_SITE_TOML).unwrap();

        let result = SiteConfig::from_file(&path);
        assert!(result.is_err());
    }

    #[test]
    fn test_site_config_from_file_not_found() {
        let result = SiteConfig::from_file("/nonexistent/path.toml");
        assert!(result.is_err());
    }

    fn write_main_toml(dir: &Path) {
        let content =
            toml::to_string_pretty(&MainConfig::default_config()).expect("default config to TOML");
        std::fs::write(dir.join("main.toml"), content).unwrap();
    }

    #[test]
    fn reload_from_disk_reads_main_and_discovers_sites() {
        let dir = tempfile::TempDir::new().unwrap();
        write_main_toml(dir.path());
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();
        std::fs::write(sites_dir.join("example.com.toml"), VALID_SITE_TOML).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        let report = manager.reload_from_disk().expect("valid main.toml");
        assert!(report.is_clean(), "fixture sites must load: {report:?}");
        assert_eq!(report.discovered, 1);
        assert!(manager.sites.contains_key("example.com"));

        let mut edited = MainConfig::default_config();
        edited.defaults.ratelimit.ip.per_second = 7;
        std::fs::write(
            dir.path().join("main.toml"),
            toml::to_string_pretty(&edited).unwrap(),
        )
        .unwrap();

        manager.reload_from_disk().expect("edited main.toml");
        assert_eq!(
            manager.main.defaults.ratelimit.ip.per_second, 7,
            "reload must read the file, not rebuild from the in-memory copy"
        );
    }

    #[test]
    fn reload_from_disk_leaves_main_intact_on_parse_error() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut edited = MainConfig::default_config();
        edited.defaults.ratelimit.ip.per_second = 7;
        std::fs::write(
            dir.path().join("main.toml"),
            toml::to_string_pretty(&edited).unwrap(),
        )
        .unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        manager.reload_from_disk().expect("valid main.toml");
        assert_eq!(manager.main.defaults.ratelimit.ip.per_second, 7);

        std::fs::write(dir.path().join("main.toml"), "this is not = [ valid toml").unwrap();
        let error = manager
            .reload_from_disk()
            .expect_err("invalid main.toml must fail");
        assert_eq!(error.path, dir.path().join("main.toml"));
        assert!(!error.message.is_empty());
        assert_eq!(
            manager.main.defaults.ratelimit.ip.per_second, 7,
            "a failed parse must not replace the serving configuration"
        );
    }

    #[test]
    fn reload_from_disk_discovers_new_site_files() {
        let dir = tempfile::TempDir::new().unwrap();
        write_main_toml(dir.path());
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        let report = manager.reload_from_disk().expect("valid main.toml");
        assert_eq!(report.discovered, 0);

        std::fs::write(sites_dir.join("new.example.toml"), VALID_SITE_TOML).unwrap();
        let report = manager.reload_from_disk().expect("valid main.toml");
        assert_eq!(report.discovered, 1);
        assert!(manager.sites.contains_key("example.com"));
    }

    #[test]
    fn restart_required_names_flood_and_connection_changes() {
        let dir = tempfile::TempDir::new().unwrap();
        write_main_toml(dir.path());
        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        manager.reload_from_disk().expect("valid main.toml");
        let before = manager.clone();

        let mut tcp_changed = before.clone();
        tcp_changed.main.tcp.syn_rate_per_ip =
            tcp_changed.main.tcp.syn_rate_per_ip.saturating_add(1);
        let names = restart_required_diff(&before, &tcp_changed);
        assert!(
            names.iter().any(|name| name.contains("[tcp]")),
            "a flood-threshold edit must be named: {names:?}"
        );

        let mut connections_changed = before.clone();
        let limits = &mut connections_changed.main.traffic_shaping.connection_limits;
        limits.max_connections = limits.max_connections.saturating_add(1);
        let names = restart_required_diff(&before, &connections_changed);
        assert!(
            names.iter().any(|name| name.contains("connection limits")),
            "a connection-cap edit must be named: {names:?}"
        );

        let mut challenge_changed = before.clone();
        challenge_changed.main.defaults.pow_challenge.enabled =
            !challenge_changed.main.defaults.pow_challenge.enabled;
        let names = restart_required_diff(&before, &challenge_changed);
        assert!(
            names
                .iter()
                .any(|name| name.contains("[defaults.pow_challenge]")),
            "challenge machinery is startup-only and must be named: {names:?}"
        );

        // A per-request rate limit is live policy, not startup-only state; a
        // reload applies it, so it must not be reported as restart-required.
        let mut live_changed = before.clone();
        live_changed.main.defaults.ratelimit.ip.per_second = live_changed
            .main
            .defaults
            .ratelimit
            .ip
            .per_second
            .saturating_add(1);
        let names = restart_required_diff(&before, &live_changed);
        assert!(
            names.is_empty(),
            "a live rate limit must not be restart-required: {names:?}"
        );
    }
    /// M3 designs B and C: a handshake policy is baked into the `ServerConfig`
    /// built at startup, so changing it is restart-required — and the site name
    /// has to travel with the report rather than being lost in a static string.
    #[test]
    fn client_auth_change_is_named_restart_required() {
        let dir = tempfile::TempDir::new().unwrap();
        write_main_toml(dir.path());
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();
        std::fs::write(sites_dir.join("example.com.toml"), VALID_SITE_TOML).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        manager.reload_from_disk().expect("valid main.toml");
        let before = manager.clone();
        assert!(before.sites.contains_key("example.com"));

        let mut secured = before.clone();
        let site = secured
            .sites
            .get_mut("example.com")
            .expect("the fixture site is loaded");
        site.tls.client_auth.enabled = true;
        site.tls.client_auth.ca_cert_path = Some("/etc/synvoid/client-ca.pem".to_string());

        let changes = tls_client_auth_restart_changes(&before, &secured);
        assert_eq!(
            changes.len(),
            1,
            "one changed policy, one entry: {changes:?}"
        );
        assert!(
            changes[0].contains("site `example.com`"),
            "the report must name the site: {changes:?}"
        );
        assert!(
            changes[0].contains("[tls.client_auth]"),
            "the report must name the section: {changes:?}"
        );
        assert!(
            changes[0].contains("restart the worker"),
            "the report must say what to do: {changes:?}"
        );
        let names = restart_required_diff(&before, &secured);
        assert!(
            names
                .iter()
                .any(|name| name.contains("client authentication")),
            "client auth is startup-only and must be restart-required: {names:?}"
        );

        // The protocol floor is a separate startup-only knob with its own entry.
        let mut floored = before.clone();
        floored
            .sites
            .get_mut("example.com")
            .expect("the fixture site is loaded")
            .tls
            .min_version = Some("tls13".to_string());
        let changes = tls_client_auth_restart_changes(&before, &floored);
        assert_eq!(changes.len(), 1, "one changed knob, one entry: {changes:?}");
        assert!(
            changes[0].contains("[tls.min_version]"),
            "the floor must be reported under its own section: {changes:?}"
        );

        // Dropping a site that demanded mTLS leaves a listener policy behind,
        // so the removal is restart-required too rather than silently ignored.
        let mut dropped = secured.clone();
        dropped.sites.remove("example.com");
        let changes = tls_client_auth_restart_changes(&secured, &dropped);
        assert_eq!(changes.len(), 1, "one removed site, one entry: {changes:?}");
        assert!(
            changes[0].contains("site `example.com`") && changes[0].contains("removed"),
            "the removal must name the site: {changes:?}"
        );

        // A live knob must stay live: nothing here is startup-only.
        let mut live = before.clone();
        live.main.defaults.ratelimit.ip.per_second =
            live.main.defaults.ratelimit.ip.per_second.saturating_add(1);
        assert!(
            tls_client_auth_restart_changes(&before, &live).is_empty(),
            "an unchanged handshake policy must not be reported"
        );
    }

    /// M3 designs B and C: the new `[tls]` surface parses from TOML, and
    /// `client_auth.require` defaults to refusing an anonymous client so that
    /// adding the key does not weaken an existing mTLS deployment.
    #[test]
    fn site_tls_handshake_policy_parses_from_toml() {
        let parsed = SiteConfig::from_toml_str(
            r#"
[site]
domains = ["example.com"]

[site.upstream]
default = "http://localhost:3000"

[tls]
min_version = "tls13"

[tls.client_auth]
enabled = true
ca_cert_path = "/etc/synvoid/client-ca.pem"
"#,
        )
        .expect("the handshake policy section must parse");

        assert!(parsed.tls.client_auth.enabled);
        assert_eq!(
            parsed.tls.client_auth.ca_cert_path.as_deref(),
            Some("/etc/synvoid/client-ca.pem")
        );
        assert!(
            parsed.tls.client_auth.require,
            "an omitted require must keep refusing anonymous clients"
        );
        assert_eq!(parsed.tls.min_version.as_deref(), Some("tls13"));

        // The default site, which has no `[tls]` section, must inherit the
        // process policy rather than pinning one of its own.
        let plain = SiteConfig::from_toml_str(VALID_SITE_TOML).expect("the base fixture parses");
        assert!(
            plain.tls.is_inherited(),
            "a site with no [tls] section must inherit the global policy"
        );

        // `[site]` is only the domain/upstream table and unknown keys there are
        // ignored, so the design note is a prose spelling, not a TOML path.
        // Pin it: an operator who copies `[site.tls]` verbatim must not believe
        // mTLS is on when the handshake never asks for a certificate.
        let nested = SiteConfig::from_toml_str(
            r#"
[site]
domains = ["example.com"]

[site.upstream]
default = "http://localhost:3000"

[site.tls.client_auth]
enabled = true
ca_cert_path = "/etc/synvoid/client-ca.pem"
"#,
        )
        .expect("an unknown key under [site] is ignored, not rejected");
        assert!(
            nested.tls.is_inherited(),
            "[site.tls] is not a TOML path; the policy table is root-level [tls]"
        );
    }

    #[test]
    fn reload_from_disk_reports_a_removed_site_file() {
        let dir = tempfile::TempDir::new().unwrap();
        write_main_toml(dir.path());
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();
        let site_path = sites_dir.join("example.com.toml");
        std::fs::write(&site_path, VALID_SITE_TOML).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        manager.reload_from_disk().expect("valid main.toml");
        assert!(manager.sites.contains_key("example.com"));
        std::fs::remove_file(&site_path).unwrap();

        let report = manager.reload_from_disk().expect("valid main.toml");
        let failures = report.failures();
        assert_eq!(failures.len(), 1, "a vanished site file must be reported");
        assert_eq!(failures[0].0, "example.com");
        assert!(failures[0].1.contains("not found"));
        assert!(
            !manager.sites.contains_key("example.com"),
            "a vanished site file must stop serving, not keep its last parsed copy"
        );
        assert!(
            manager.get_site("example.com").is_none(),
            "no stale site may keep answering for the removed domain"
        );

        let report = manager.reload_from_disk().expect("valid main.toml");
        assert!(
            report.failures().is_empty(),
            "a site dropped by an earlier reload must not be reported again: {:?}",
            report.failures()
        );
        assert_eq!(report.discovered, 0);
    }

    #[test]
    fn reload_from_disk_rekeys_a_renamed_site() {
        let dir = tempfile::TempDir::new().unwrap();
        write_main_toml(dir.path());
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();
        let site_path = sites_dir.join("example.com.toml");
        std::fs::write(&site_path, VALID_SITE_TOML).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        manager.reload_from_disk().expect("valid main.toml");
        assert!(manager.get_site("example.com").is_some());

        std::fs::write(
            &site_path,
            r#"
[site]
domains = ["renamed.example"]

[site.upstream]
default = "http://localhost:3000"
"#,
        )
        .unwrap();

        let report = manager.reload_from_disk().expect("valid main.toml");
        assert!(
            manager.get_site("example.com").is_none(),
            "the old domain must not keep serving the pre-rename policy"
        );
        assert!(
            manager.get_site("renamed.example").is_some(),
            "the renamed site must be served under its new id"
        );
        assert!(
            !manager.sites.contains_key("example.com"),
            "the stale site id must be removed, not merely shadowed"
        );
        assert_eq!(report.discovered, 1);
        assert!(
            report.failures().is_empty(),
            "a re-key is not a failure; discovery already reported the new site: {:?}",
            report.failures()
        );
    }

    #[test]
    fn reload_from_disk_keeps_sites_whose_file_still_parses() {
        let dir = tempfile::TempDir::new().unwrap();
        write_main_toml(dir.path());
        let sites_dir = dir.path().join("sites");
        std::fs::create_dir_all(&sites_dir).unwrap();
        std::fs::write(sites_dir.join("example.com.toml"), VALID_SITE_TOML).unwrap();

        let mut manager = ConfigManager::new(dir.path().to_path_buf());
        manager.reload_from_disk().expect("valid main.toml");

        let report = manager.reload_from_disk().expect("valid main.toml");
        assert!(
            report.is_clean(),
            "an unchanged site file must not be reported as failed: {:?}",
            report.failures()
        );
        assert_eq!(report.discovered, 1);
        assert_eq!(
            manager.sites.len(),
            1,
            "an unchanged site must not duplicate"
        );
        assert!(manager.get_site("example.com").is_some());
    }
}
