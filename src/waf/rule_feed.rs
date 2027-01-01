use crate::config::RuleFeedConfig;
use crate::http_client::{operator_lane_client, EggfetchUpstreamClient};
use crate::utils::is_newer_version;
use base64::Engine;
use chrono::DateTime;
use ed25519_dalek::{Signature as Ed25519Signature, Verifier, VerifyingKey};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use std::future::Future;
#[cfg(test)]
use std::pin::Pin;

use std::sync::LazyLock;

const PLACEHOLDER_KEY: &str = "DEFAULT_EMBEDDED_PUBLIC_KEY_PLACEHOLDER";

#[derive(Debug, Clone)]
pub struct AppliedGeneration {
    pub version: String,
    pub rule_count: usize,
    pub applied_at: u64,
    pub patterns: Vec<crate::process::ipc::RulePatternData>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyError {
    NoPending,
    Superseded {
        expected: String,
        expected_digest: String,
        actual: Option<String>,
        actual_digest: Option<String>,
    },
    Persistence(String),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPending => write!(f, "No rules are pending"),
            Self::Superseded {
                expected,
                expected_digest,
                actual,
                actual_digest,
            } => write!(
                f,
                "Pending rule generation {expected} ({expected_digest}) was superseded by {} ({})",
                actual.as_deref().unwrap_or("no pending generation"),
                actual_digest.as_deref().unwrap_or("no digest")
            ),
            Self::Persistence(error) => write!(f, "Failed to persist applied rules: {error}"),
        }
    }
}

impl std::error::Error for ApplyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    NoChange { current: Option<String> },
    Fetched { version: String, applied: bool },
}

#[cfg(test)]
type TestFetchFuture = Pin<Box<dyn Future<Output = Result<ParsedRules, String>> + Send>>;
#[cfg(test)]
type TestFetchFn = Arc<dyn Fn(String) -> TestFetchFuture + Send + Sync>;

/// Decode Ed25519 key/signature material. Canonical encoding is
/// `URL_SAFE_NO_PAD` per repo standard (mesh/DHT data); `STANDARD` is
/// accepted as a fallback with a warning for interop with older producers.
fn decode_b64_compat(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    match URL_SAFE_NO_PAD.decode(input) {
        Ok(bytes) => Ok(bytes),
        Err(first_err) => match STANDARD.decode(input) {
            Ok(bytes) => {
                tracing::warn!(
                    "Rule-feed base64 input used STANDARD variant instead of canonical URL_SAFE_NO_PAD; accepting for interop"
                );
                Ok(bytes)
            }
            Err(_) => Err(first_err),
        },
    }
}

use dashmap::DashMap;

/// Serializes tests that mutate the process-global pattern store.
///
/// The store is a process static shared by every test in this binary, so a
/// test that clears it can erase another test's fixture between its write and
/// its assertion. Every mutating test takes this lock.
#[cfg(test)]
pub(crate) static TEST_FEED_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

static RULE_PATTERN_STORE: LazyLock<DashMap<String, GlobalRulePatterns>> =
    LazyLock::new(DashMap::new);

pub fn get_global_patterns() -> GlobalRulePatterns {
    RULE_PATTERN_STORE
        .get("global")
        .map(|r| r.value().clone())
        .unwrap_or_default()
}

pub fn get_site_patterns(site_id: Option<&str>) -> GlobalRulePatterns {
    let site_id = site_id.unwrap_or("global");
    RULE_PATTERN_STORE
        .get(site_id)
        .map(|r| r.value().clone())
        .unwrap_or_else(get_global_patterns)
}

#[derive(Default, Clone)]
pub struct GlobalRulePatterns {
    pub sqli: Option<Vec<String>>,
    pub xss: Option<Vec<String>>,
    pub cmd_injection: Option<Vec<String>>,
    pub path_traversal: Option<Vec<String>>,
    pub ssrf: Option<Vec<String>>,
    pub ssti: Option<Vec<String>>,
    pub open_redirect: Option<Vec<String>>,
    pub xxe: Option<Vec<String>>,
    pub rfi: Option<Vec<String>>,
    pub ldap_injection: Option<Vec<String>>,
    pub xpath_injection: Option<Vec<String>>,
    pub jwt: Option<Vec<String>>,
}

impl GlobalRulePatterns {
    pub fn update_from_rule_set(&mut self, rules: &RuleSet) {
        if let Some(ref sqli) = rules.sqli {
            if let Some(ref patterns) = sqli.patterns {
                self.sqli = Some(patterns.clone());
            }
        }
        if let Some(ref xss) = rules.xss {
            if let Some(ref patterns) = xss.patterns {
                self.xss = Some(patterns.clone());
            }
        }
        if let Some(ref cmd) = rules.cmd_injection {
            if let Some(ref patterns) = cmd.patterns {
                self.cmd_injection = Some(patterns.clone());
            }
        }
        if let Some(ref pt) = rules.path_traversal {
            if let Some(ref patterns) = pt.patterns {
                self.path_traversal = Some(patterns.clone());
            }
        }
        if let Some(ref ssrf) = rules.ssrf {
            if let Some(ref patterns) = ssrf.patterns {
                self.ssrf = Some(patterns.clone());
            }
        }
        if let Some(ref ssti) = rules.ssti {
            if let Some(ref patterns) = ssti.patterns {
                self.ssti = Some(patterns.clone());
            }
        }
        if let Some(ref or) = rules.open_redirect {
            if let Some(ref patterns) = or.patterns {
                self.open_redirect = Some(patterns.clone());
            }
        }
        if let Some(ref xxe) = rules.xxe {
            if let Some(ref patterns) = xxe.patterns {
                self.xxe = Some(patterns.clone());
            }
        }
        if let Some(ref rfi) = rules.rfi {
            if let Some(ref patterns) = rfi.patterns {
                self.rfi = Some(patterns.clone());
            }
        }
        if let Some(ref ldap) = rules.ldap_injection {
            if let Some(ref patterns) = ldap.patterns {
                self.ldap_injection = Some(patterns.clone());
            }
        }
        if let Some(ref xpath) = rules.xpath_injection {
            if let Some(ref patterns) = xpath.patterns {
                self.xpath_injection = Some(patterns.clone());
            }
        }
        if let Some(ref jwt) = rules.jwt {
            if let Some(ref patterns) = jwt.patterns {
                self.jwt = Some(patterns.clone());
            }
        }
    }
}

pub fn clear_global_patterns() {
    RULE_PATTERN_STORE.remove("global");
}

pub fn update_patterns_for_category(category: &str, patterns: Vec<String>) {
    update_site_patterns_for_category("global", category, patterns);
}

pub fn update_site_patterns_for_category(site_id: &str, category: &str, patterns: Vec<String>) {
    let mut store = RULE_PATTERN_STORE.entry(site_id.to_string()).or_default();
    macro_rules! set_cat {
        ($name:expr, $field:ident) => {
            if category == $name {
                store.$field = Some(patterns);
                return;
            }
        };
    }
    set_cat!("sqli", sqli);
    set_cat!("xss", xss);
    set_cat!("cmd_injection", cmd_injection);
    set_cat!("path_traversal", path_traversal);
    set_cat!("ssrf", ssrf);
    set_cat!("ssti", ssti);
    set_cat!("open_redirect", open_redirect);
    set_cat!("xxe", xxe);
    set_cat!("rfi", rfi);
    set_cat!("ldap_injection", ldap_injection);
    set_cat!("xpath_injection", xpath_injection);
    set_cat!("jwt", jwt);
}

pub fn get_custom_patterns_for_category(category: &str, site_id: Option<&str>) -> Vec<String> {
    let patterns = get_site_patterns(site_id);
    macro_rules! get_cat {
        ($name:expr, $field:ident) => {
            if category == $name {
                return patterns.$field.clone().unwrap_or_default();
            }
        };
    }
    get_cat!("sqli", sqli);
    get_cat!("xss", xss);
    get_cat!("cmd_injection", cmd_injection);
    get_cat!("path_traversal", path_traversal);
    get_cat!("ssrf", ssrf);
    get_cat!("ssti", ssti);
    get_cat!("open_redirect", open_redirect);
    get_cat!("xxe", xxe);
    get_cat!("rfi", rfi);
    get_cat!("ldap_injection", ldap_injection);
    get_cat!("xpath_injection", xpath_injection);
    get_cat!("jwt", jwt);
    Vec::new()
}

pub fn get_merged_patterns(
    category: &str,
    default_patterns: &[&'static str],
    config_custom: &[String],
    site_id: Option<&str>,
) -> Vec<String> {
    let mut result: Vec<String> = default_patterns.iter().map(|s| s.to_string()).collect();

    result.extend(config_custom.iter().cloned());

    let feed_patterns = get_custom_patterns_for_category(category, site_id);
    result.extend(feed_patterns.iter().cloned());

    result
}

pub fn has_custom_patterns(category: &str, site_id: Option<&str>) -> bool {
    let patterns = get_site_patterns(site_id);
    macro_rules! has_cat {
        ($name:expr, $field:ident) => {
            if category == $name {
                return patterns.$field.is_some();
            }
        };
    }
    has_cat!("sqli", sqli);
    has_cat!("xss", xss);
    has_cat!("cmd_injection", cmd_injection);
    has_cat!("path_traversal", path_traversal);
    has_cat!("ssrf", ssrf);
    has_cat!("ssti", ssti);
    has_cat!("open_redirect", open_redirect);
    has_cat!("xxe", xxe);
    has_cat!("rfi", rfi);
    has_cat!("ldap_injection", ldap_injection);
    has_cat!("xpath_injection", xpath_injection);
    has_cat!("jwt", jwt);
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleFeedResponse {
    pub version: String,
    #[serde(default)]
    pub previous_version: Option<String>,
    pub timestamp: String,
    pub signature: String,
    pub rules: RuleSet,
    #[serde(default)]
    pub changelog: Vec<ChangelogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleSet {
    #[serde(default)]
    pub sqli: Option<RuleCategory>,
    #[serde(default)]
    pub xss: Option<RuleCategory>,
    #[serde(default)]
    pub cmd_injection: Option<RuleCategory>,
    #[serde(default)]
    pub path_traversal: Option<RuleCategory>,
    #[serde(default)]
    pub ssrf: Option<RuleCategory>,
    #[serde(default)]
    pub ssti: Option<RuleCategory>,
    #[serde(default)]
    pub open_redirect: Option<RuleCategory>,
    #[serde(default)]
    pub xxe: Option<RuleCategory>,
    #[serde(default)]
    pub rfi: Option<RuleCategory>,
    #[serde(default)]
    pub ldap_injection: Option<RuleCategory>,
    #[serde(default)]
    pub xpath_injection: Option<RuleCategory>,
    #[serde(default)]
    pub jwt: Option<RuleCategory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCategory {
    pub enabled: bool,
    #[serde(default)]
    pub threshold: Option<u32>,
    #[serde(default)]
    pub patterns: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogEntry {
    #[serde(rename = "type")]
    pub entry_type: String,
    #[serde(default)]
    pub rule: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedRules {
    pub version: String,
    pub timestamp: u64,
    #[serde(default)]
    pub applied_at: Option<u64>,
    /// SHA-256 of the version and canonical IPC pattern projection.
    #[serde(default)]
    pub digest_sha256: Option<String>,
    pub rules: RuleSet,
    pub changelog: Vec<ChangelogEntry>,
}

/// Identity binds the rule-feed version to the canonical pattern projection
/// that is actually delivered through IPC. The conversion's stable category
/// order and serde JSON encoding make the hash deterministic across fetches.
fn generation_digest(version: &str, rules: &RuleSet) -> String {
    let patterns = convert_rules_to_ipc_patterns(rules);
    let bytes = serde_json::to_vec(&(version, patterns))
        .expect("rule-feed IPC pattern projection is JSON serializable");
    synvoid_upload::compute_sha256(&bytes)
}

pub struct RuleFeedManager {
    pub(crate) config: RuleFeedConfig,
    client: EggfetchUpstreamClient,
    current_version: Arc<RwLock<Option<String>>>,
    applied_digest: Arc<RwLock<Option<String>>>,
    pub(crate) downloaded_rules: Arc<RwLock<Option<ParsedRules>>>,
    last_update: Arc<RwLock<u64>>,
    last_check: Arc<RwLock<u64>>,
    last_error: Arc<RwLock<Option<String>>>,
    last_changelog: Arc<RwLock<Vec<ChangelogEntry>>>,
    refresh_guard: tokio::sync::Mutex<()>,
    embedded_public_key: VerifyingKey,
    #[allow(clippy::type_complexity)]
    pub(crate) on_apply_callback: Arc<
        RwLock<
            Option<Box<dyn Fn(String, Vec<crate::process::ipc::RulePatternData>) + Send + Sync>>,
        >,
    >,
    #[cfg(test)]
    test_fetch: RwLock<Option<TestFetchFn>>,
    #[cfg(test)]
    before_apply_validate: RwLock<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl RuleFeedManager {
    pub fn new(config: RuleFeedConfig) -> Result<Arc<Self>, String> {
        let embedded_public_key = match config.public_key.as_deref().filter(|k| !k.is_empty()) {
            Some(key) => Self::parse_embedded_key(key)?,
            None => {
                return Err(
                    "RULE FEED SECURITY VIOLATION: No rule feed public key configured. Set \
                     [waf.rule_feed.public_key] in the TOML config to a valid base64-encoded \
                     32-byte Ed25519 verifying key."
                        .to_string(),
                );
            }
        };

        let manager = Arc::new(Self {
            config,
            // Phase 60: operator-plane lane via the entitled facade.
            client: operator_lane_client(),
            current_version: Arc::new(RwLock::new(None)),
            applied_digest: Arc::new(RwLock::new(None)),
            downloaded_rules: Arc::new(RwLock::new(None)),
            last_update: Arc::new(RwLock::new(0)),
            last_check: Arc::new(RwLock::new(0)),
            last_error: Arc::new(RwLock::new(None)),
            last_changelog: Arc::new(RwLock::new(Vec::new())),
            refresh_guard: tokio::sync::Mutex::new(()),
            embedded_public_key,
            on_apply_callback: Arc::new(RwLock::new(None)),
            #[cfg(test)]
            test_fetch: RwLock::new(None),
            #[cfg(test)]
            before_apply_validate: RwLock::new(None),
        });

        // Try to load rules from disk on startup
        if let Err(e) = manager.load_from_disk() {
            tracing::debug!("No existing rules loaded from disk: {}", e);
        }

        Ok(manager)
    }

    pub fn save_to_disk(&self, rules: &ParsedRules) -> Result<(), String> {
        let Some(ref storage_dir) = self.config.storage_dir else {
            return Ok(());
        };

        let dir = Path::new(storage_dir);
        if !dir.exists() {
            fs::create_dir_all(dir).map_err(|e| format!("Failed to create storage dir: {}", e))?;
        }

        let file_path = dir.join("rules.json");

        let json = serde_json::to_string_pretty(rules)
            .map_err(|e| format!("Failed to serialize rules: {}", e))?;

        fs::write(file_path, json).map_err(|e| format!("Failed to write rules to disk: {}", e))?;

        Ok(())
    }

    pub fn load_from_disk(&self) -> Result<(), String> {
        let Some(ref storage_dir) = self.config.storage_dir else {
            return Err("No storage directory configured".to_string());
        };

        let file_path = Path::new(storage_dir).join("rules.json");
        if !file_path.exists() {
            return Err("Rules file not found".to_string());
        }

        let json =
            fs::read_to_string(file_path).map_err(|e| format!("Failed to read rules: {}", e))?;
        let rules: ParsedRules =
            serde_json::from_str(&json).map_err(|e| format!("Failed to parse rules: {}", e))?;

        // Apply loaded rules
        apply_rule_set_to_detection(&rules.rules, None);

        *self.current_version.write() = Some(rules.version.clone());
        *self.applied_digest.write() = rules.digest_sha256.clone();
        *self.last_update.write() = rules.applied_at.unwrap_or(rules.timestamp);

        tracing::info!(
            "Loaded rule version {} from disk persistence",
            rules.version
        );

        Ok(())
    }

    pub fn set_on_apply_callback<F>(&self, callback: F)
    where
        F: Fn(String, Vec<crate::process::ipc::RulePatternData>) + Send + Sync + 'static,
    {
        *self.on_apply_callback.write() = Some(Box::new(callback));
    }

    fn parse_embedded_key(key_str: &str) -> Result<VerifyingKey, String> {
        if key_str == PLACEHOLDER_KEY {
            return Err(
                "RULE FEED SECURITY VIOLATION: Public key still set to placeholder value. \
                 Set [waf.rule_feed.public_key] in the TOML config to a valid \
                 base64-encoded 32-byte Ed25519 verifying key. Refusing to start with \
                 insecure default."
                    .to_string(),
            );
        }

        // If a real base64-encoded 32-byte Ed25519 public key is provided, use it
        if let Ok(bytes) = decode_b64_compat(key_str) {
            if bytes.len() == 32 {
                let Ok(arr) = <[u8; 32]>::try_from(&bytes[..]) else {
                    return Err(
                        "RULE FEED SECURITY VIOLATION: Invalid embedded Ed25519 public key length. \
                         Set [waf.rule_feed.public_key] in the TOML config to a base64-encoded \
                         32-byte Ed25519 verifying key. Refusing to start."
                            .to_string(),
                    );
                };
                if let Ok(key) = VerifyingKey::from_bytes(&arr) {
                    return Ok(key);
                }
            }
        }

        Err(
            "RULE FEED SECURITY VIOLATION: No valid embedded Ed25519 public key configured. \
             Set [waf.rule_feed.public_key] in the TOML config to a base64-encoded \
             32-byte Ed25519 verifying key. Refusing to start."
                .to_string(),
        )
    }

    pub fn start_background_fetching(self: &Arc<Self>) {
        if !self.config.enabled {
            tracing::info!("Rule feed is disabled");
            return;
        }

        let self_clone = Arc::clone(self);

        tokio::spawn(async move {
            loop {
                let worker = Arc::clone(&self_clone);
                if let Err(e) = tokio::spawn(async move {
                    // `refresh` reports failure through the returned `Err` and
                    // through `last_error`; dropping the value here would make
                    // a permanently failing feed indistinguishable from a
                    // healthy one in the logs. `last_check` still advances
                    // (Phase 05), so the log line is the operator's signal.
                    match worker.refresh().await {
                        Ok(outcome) => {
                            tracing::debug!(?outcome, "Rule feed refresh completed");
                        }
                        Err(error) => {
                            tracing::warn!(error = %error, "Rule feed refresh failed");
                        }
                    }
                })
                .await
                {
                    tracing::error!("Rule feed refresh task panicked: {}", e);
                }

                let interval =
                    Duration::from_secs(self_clone.config.update_interval_hours as u64 * 3600);
                tokio::time::sleep(interval).await;
            }
        });
    }

    pub async fn refresh(&self) -> Result<CheckOutcome, String> {
        let _refresh = self.refresh_guard.lock().await;
        *self.last_check.write() = now_timestamp();

        tracing::info!("Checking for rule updates from {}", self.config.url);

        let fetch_result = self.fetch_rules(&self.config.url).await;
        match fetch_result {
            Ok(rules) => {
                *self.last_error.write() = None;
                let current = self.current_version.read().clone();
                let current_str = current.as_deref().unwrap_or("none");
                let fetched_digest = rules
                    .digest_sha256
                    .clone()
                    .unwrap_or_else(|| generation_digest(&rules.version, &rules.rules));
                let applied_digest = self.applied_digest.read().clone();
                let same_identity = current.as_deref() == Some(rules.version.as_str())
                    && applied_digest.as_deref() == Some(fetched_digest.as_str());

                if same_identity {
                    tracing::info!("Rule version {} and digest are unchanged", rules.version);
                    return Ok(CheckOutcome::NoChange { current });
                }
                if current.as_deref() == Some(rules.version.as_str()) {
                    tracing::info!(
                        version = %rules.version,
                        old_digest = ?applied_digest,
                        new_digest = %fetched_digest,
                        "Fetched republished rule generation with unchanged version"
                    );
                } else if !self.config.allow_downgrade
                    && !is_newer_version(&rules.version, current_str)
                {
                    tracing::info!(
                        "Rule version {} is not newer than current {}",
                        rules.version,
                        current_str
                    );
                    return Ok(CheckOutcome::NoChange { current });
                }

                let mut rules = rules;
                rules.digest_sha256 = Some(fetched_digest);
                let version = rules.version.clone();
                let changelog = rules.changelog.clone();
                *self.downloaded_rules.write() = Some(rules);
                *self.last_changelog.write() = changelog;
                let applied = if self.config.auto_apply {
                    match self.apply_pending(None) {
                        Ok(_) => true,
                        Err(error) => {
                            let error = error.to_string();
                            *self.last_error.write() = Some(error.clone());
                            return Err(error);
                        }
                    }
                } else {
                    false
                };

                Ok(CheckOutcome::Fetched { version, applied })
            }
            Err(error) => {
                *self.last_error.write() = Some(error.clone());
                Err(error)
            }
        }
    }

    async fn fetch_rules(&self, url: &str) -> Result<ParsedRules, String> {
        #[cfg(test)]
        {
            // Bind the clone before awaiting. Holding a `parking_lot` read
            // guard across `.await` makes this future non-`Send`, which breaks
            // every caller that spawns it (the periodic refresh task and the
            // axum handler both do).
            let test_fetch = self.test_fetch.read().clone();
            if let Some(fetch) = test_fetch {
                return fetch(url.to_string()).await;
            }
        }

        let response = self
            .client
            .get_with_timeout(url, Duration::from_secs(30))
            .await
            .map_err(|e| format!("Request failed: {}", e))?;

        if !response.status.is_success() {
            return Err(format!("HTTP error: {}", response.status));
        }

        self.decode_verified_response(&response.body)
    }

    fn decode_verified_response(&self, body: &[u8]) -> Result<ParsedRules, String> {
        let body_str = String::from_utf8_lossy(body);
        let feed_response: RuleFeedResponse =
            serde_json::from_str(&body_str).map_err(|e| format!("Failed to parse JSON: {}", e))?;

        let timestamp = Self::parse_timestamp(&feed_response.timestamp)
            .map_err(|e| format!("Invalid timestamp: {}", e))?;

        let payload_for_sig = Self::create_payload_for_signature(&feed_response);

        self.verify_signature(&payload_for_sig, &feed_response.signature)?;

        let version = feed_response.version;
        let rules = feed_response.rules;
        let digest_sha256 = generation_digest(&version, &rules);
        let parsed = ParsedRules {
            version,
            timestamp,
            applied_at: None,
            digest_sha256: Some(digest_sha256),
            rules,
            changelog: feed_response.changelog,
        };

        Ok(parsed)
    }

    fn parse_timestamp(ts: &str) -> Result<u64, String> {
        if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
            return Ok(dt.timestamp() as u64);
        }

        if let Ok(t) = ts.parse::<u64>() {
            return Ok(t);
        }

        Err("Invalid timestamp format".to_string())
    }

    fn create_payload_for_signature(response: &RuleFeedResponse) -> String {
        let mut sig_payload = response.clone();
        sig_payload.signature = String::new();
        serde_json::to_string(&sig_payload).unwrap_or_default()
    }

    fn verify_signature(&self, payload: &str, signature_b64: &str) -> Result<(), String> {
        let signature_bytes = decode_b64_compat(signature_b64)
            .map_err(|e| format!("Invalid signature encoding: {}", e))?;

        if signature_bytes.len() != 64 {
            return Err(format!(
                "Invalid signature length: {}",
                signature_bytes.len()
            ));
        }

        let signature = Ed25519Signature::from_slice(&signature_bytes)
            .map_err(|e| format!("Invalid signature: {}", e))?;

        let payload_bytes = payload.as_bytes();

        if self
            .embedded_public_key
            .verify(payload_bytes, &signature)
            .is_err()
        {
            return Err("Signature verification failed".to_string());
        }

        Ok(())
    }

    fn apply_pending(&self, site_id: Option<&str>) -> Result<AppliedGeneration, ApplyError> {
        let pending = self
            .downloaded_rules
            .read()
            .clone()
            .ok_or(ApplyError::NoPending)?;
        let version = pending.version.clone();
        let digest = pending
            .digest_sha256
            .clone()
            .unwrap_or_else(|| generation_digest(&pending.version, &pending.rules));
        let patterns = convert_rules_to_ipc_patterns(&pending.rules);
        let rule_count = patterns
            .iter()
            .map(|category| category.patterns.len())
            .sum();
        let applied_at = now_timestamp();

        #[cfg(test)]
        if let Some(before_validate) = self.before_apply_validate.read().as_ref() {
            before_validate();
        }

        let mut pending_slot = self.downloaded_rules.write();
        let actual = pending_slot.as_ref().map(|rules| rules.version.clone());
        let actual_digest = pending_slot.as_ref().map(|rules| {
            rules
                .digest_sha256
                .clone()
                .unwrap_or_else(|| generation_digest(&rules.version, &rules.rules))
        });
        if actual.as_deref() != Some(version.as_str())
            || actual_digest.as_deref() != Some(digest.as_str())
        {
            return Err(ApplyError::Superseded {
                expected: version,
                expected_digest: digest,
                actual,
                actual_digest,
            });
        }

        let mut persisted = pending.clone();
        persisted.digest_sha256 = Some(digest.clone());
        persisted.applied_at = Some(applied_at);
        self.save_to_disk(&persisted)
            .map_err(ApplyError::Persistence)?;

        apply_rule_set_to_detection(&pending.rules, site_id);
        *self.current_version.write() = Some(pending.version.clone());
        *self.applied_digest.write() = Some(digest.clone());
        *self.last_update.write() = applied_at;
        *pending_slot = None;
        *self.last_error.write() = None;

        tracing::info!("Applied rule version {}", pending.version);

        drop(pending_slot);
        if let Some(callback) = self.on_apply_callback.read().as_ref() {
            callback(pending.version.clone(), patterns.clone());
        }

        Ok(AppliedGeneration {
            version: pending.version,
            rule_count,
            applied_at,
            patterns,
        })
    }

    pub fn get_current_version(&self) -> Option<String> {
        self.current_version.read().clone()
    }

    pub fn get_last_update(&self) -> u64 {
        *self.last_update.read()
    }

    pub fn get_last_check(&self) -> u64 {
        *self.last_check.read()
    }

    pub fn get_pending_version(&self) -> Option<String> {
        self.downloaded_rules
            .read()
            .as_ref()
            .map(|rules| rules.version.clone())
    }

    pub fn get_last_error(&self) -> Option<String> {
        self.last_error.read().clone()
    }

    pub fn has_pending_update(&self) -> bool {
        self.get_pending_version().is_some()
    }

    pub async fn discard_pending(&self) -> Option<String> {
        let _refresh = self.refresh_guard.lock().await;
        self.downloaded_rules
            .write()
            .take()
            .map(|rules| rules.version)
    }
}

fn now_timestamp() -> u64 {
    crate::utils::safe_unix_timestamp()
}

fn apply_rule_set_to_detection(rules: &RuleSet, site_id: Option<&str>) {
    let site_id = site_id.unwrap_or("global");
    let mut patterns = RULE_PATTERN_STORE.entry(site_id.to_string()).or_default();
    patterns.update_from_rule_set(rules);

    tracing::debug!("Updated pattern store for site: {}", site_id);

    if let Some(ref sqli) = rules.sqli {
        tracing::debug!("Applying SQLi rules: enabled={}", sqli.enabled);
    }
    if let Some(ref xss) = rules.xss {
        tracing::debug!("Applying XSS rules: enabled={}", xss.enabled);
    }
    if let Some(ref cmd) = rules.cmd_injection {
        tracing::debug!("Applying cmd_injection rules: enabled={}", cmd.enabled);
    }
    if let Some(ref pt) = rules.path_traversal {
        tracing::debug!("Applying path_traversal rules: enabled={}", pt.enabled);
    }
    if let Some(ref ssrf) = rules.ssrf {
        tracing::debug!("Applying ssrf rules: enabled={}", ssrf.enabled);
    }
    if let Some(ref ssti) = rules.ssti {
        tracing::debug!("Applying ssti rules: enabled={}", ssti.enabled);
    }
    if let Some(ref or) = rules.open_redirect {
        tracing::debug!("Applying open_redirect rules: enabled={}", or.enabled);
    }
}

pub struct RuleFeedManagerForWaf {
    pub(crate) inner: Arc<RuleFeedManager>,
}

impl RuleFeedManagerForWaf {
    pub fn set_on_apply_callback<F>(&self, callback: F)
    where
        F: Fn(String, Vec<crate::process::ipc::RulePatternData>) + Send + Sync + 'static,
    {
        self.inner.set_on_apply_callback(callback);
    }
}

fn convert_rules_to_ipc_patterns(rules: &RuleSet) -> Vec<crate::process::ipc::RulePatternData> {
    let mut patterns = Vec::new();

    macro_rules! push_if_present {
        ($field:ident, $category:expr) => {
            if let Some(ref rule) = rules.$field {
                if let Some(ref p) = rule.patterns {
                    patterns.push(crate::process::ipc::RulePatternData {
                        category: $category.to_string(),
                        patterns: p.clone(),
                    });
                }
            }
        };
    }

    push_if_present!(sqli, "sqli");
    push_if_present!(xss, "xss");
    push_if_present!(path_traversal, "path_traversal");
    push_if_present!(rfi, "rfi");
    push_if_present!(ssrf, "ssrf");
    push_if_present!(ssti, "ssti");
    push_if_present!(cmd_injection, "cmd_injection");
    push_if_present!(xxe, "xxe");
    push_if_present!(jwt, "jwt");
    push_if_present!(ldap_injection, "ldap_injection");
    push_if_present!(xpath_injection, "xpath_injection");
    push_if_present!(open_redirect, "open_redirect");

    patterns
}

impl RuleFeedManagerForWaf {
    pub fn new(config: RuleFeedConfig) -> Result<Arc<Self>, String> {
        Ok(Arc::new(Self {
            inner: RuleFeedManager::new(config)?,
        }))
    }

    pub fn start_background_fetching(self: &Arc<Self>) {
        self.inner.start_background_fetching();
    }

    pub fn get_current_version(&self) -> Option<String> {
        self.inner.get_current_version()
    }

    pub fn get_last_update(&self) -> u64 {
        self.inner.get_last_update()
    }

    pub fn get_last_check(&self) -> u64 {
        self.inner.get_last_check()
    }

    pub fn get_pending_version(&self) -> Option<String> {
        self.inner.get_pending_version()
    }

    pub fn get_last_error(&self) -> Option<String> {
        self.inner.get_last_error()
    }

    pub fn has_pending_update(&self) -> bool {
        self.inner.has_pending_update()
    }

    pub async fn check_for_updates(&self) -> Result<CheckOutcome, String> {
        self.inner.refresh().await
    }

    pub async fn apply_pending(
        &self,
        site_id: Option<&str>,
    ) -> Result<AppliedGeneration, ApplyError> {
        let _refresh = self.inner.refresh_guard.lock().await;
        self.inner.apply_pending(site_id)
    }

    pub async fn discard_pending(&self) -> Option<String> {
        self.inner.discard_pending().await
    }

    pub fn get_changelog(&self) -> Vec<ChangelogEntry> {
        self.inner.last_changelog.read().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn test_manager(auto_apply: bool, storage_dir: Option<String>) -> Arc<RuleFeedManager> {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let public_key = base64::engine::general_purpose::STANDARD
            .encode(signing_key.verifying_key().as_bytes());
        RuleFeedManager::new(RuleFeedConfig {
            public_key: Some(public_key),
            auto_apply,
            storage_dir,
            ..RuleFeedConfig::default()
        })
        .unwrap()
    }

    fn parsed_rules(version: &str, pattern: &str) -> ParsedRules {
        let rules = RuleSet {
            sqli: Some(RuleCategory {
                enabled: true,
                threshold: None,
                patterns: Some(vec![pattern.to_string()]),
            }),
            ..RuleSet::default()
        };
        ParsedRules {
            version: version.to_string(),
            timestamp: 1_700_000_000,
            applied_at: None,
            digest_sha256: Some(generation_digest(version, &rules)),
            rules,
            changelog: Vec::new(),
        }
    }

    fn set_test_fetch(manager: &RuleFeedManager, result: Result<ParsedRules, String>) {
        let fetch: TestFetchFn = Arc::new(move |_url| {
            let result = result.clone();
            Box::pin(async move { result })
        });
        *manager.test_fetch.write() = Some(fetch);
    }

    fn set_current(manager: &RuleFeedManager, version: &str, last_update: u64) {
        *manager.current_version.write() = Some(version.to_string());
        *manager.last_update.write() = last_update;
    }

    fn set_current_with_rules(manager: &RuleFeedManager, version: &str, pattern: &str) {
        let rules = parsed_rules(version, pattern);
        *manager.current_version.write() = Some(version.to_string());
        *manager.applied_digest.write() = Some(generation_digest(version, &rules.rules));
    }

    #[tokio::test]
    async fn manual_apply_records_and_returns_applied_generation() {
        let manager = test_manager(false, None);
        set_current(&manager, "v1", 1);
        *manager.downloaded_rules.write() = Some(parsed_rules("v2", "manual-v2"));
        let callback_result = Arc::new(parking_lot::Mutex::new(None));
        let callback_capture = Arc::clone(&callback_result);
        manager.set_on_apply_callback(move |version, patterns| {
            *callback_capture.lock() = Some((version, patterns));
        });

        let applied = manager.apply_pending(Some("phase05_manual_apply")).unwrap();

        assert_eq!(applied.version, "v2");
        assert_eq!(manager.get_current_version().as_deref(), Some("v2"));
        assert_eq!(applied.applied_at, manager.get_last_update());
        assert!(applied.applied_at > 1);
        let callback = callback_result.lock().take().unwrap();
        assert_eq!(callback.0, applied.version);
        assert_eq!(callback.1.len(), applied.patterns.len());
        assert_eq!(callback.1[0].category, applied.patterns[0].category);
        assert_eq!(callback.1[0].patterns, vec!["manual-v2"]);
        assert!(!manager.has_pending_update());
    }

    #[tokio::test]
    async fn check_no_change_reports_installed_version_without_update() {
        let manager = test_manager(false, None);
        set_current(&manager, "v1", 10);
        *manager.applied_digest.write() = Some(generation_digest(
            "v1",
            &parsed_rules("v1", "current-v1").rules,
        ));
        set_test_fetch(&manager, Ok(parsed_rules("v1", "current-v1")));

        let outcome = manager.refresh().await.unwrap();

        assert_eq!(
            outcome,
            CheckOutcome::NoChange {
                current: Some("v1".to_string())
            }
        );
        assert!(!manager.has_pending_update());
        assert!(manager.get_last_check() > 0);
    }

    #[tokio::test]
    async fn check_reports_pending_version_when_auto_apply_is_disabled() {
        let manager = test_manager(false, None);
        set_current(&manager, "v1", 10);
        set_test_fetch(&manager, Ok(parsed_rules("v2", "pending-v2")));

        let outcome = manager.refresh().await.unwrap();

        assert_eq!(
            outcome,
            CheckOutcome::Fetched {
                version: "v2".to_string(),
                applied: false
            }
        );
        assert_eq!(manager.get_pending_version().as_deref(), Some("v2"));
        assert_eq!(manager.get_current_version().as_deref(), Some("v1"));
    }

    #[tokio::test]
    async fn same_version_republish_is_fetched_not_ignored() {
        let manager = test_manager(false, None);
        set_current_with_rules(&manager, "v2", "old-pattern");
        set_test_fetch(&manager, Ok(parsed_rules("v2", "republished-pattern")));

        let outcome = manager
            .refresh()
            .await
            .expect("republished version fetches");

        assert_eq!(
            outcome,
            CheckOutcome::Fetched {
                version: "v2".to_string(),
                applied: false,
            }
        );
        let pending = manager
            .downloaded_rules
            .read()
            .clone()
            .expect("pending rules");
        assert_eq!(
            pending.rules.sqli.unwrap().patterns.unwrap(),
            vec!["republished-pattern"]
        );
        assert_ne!(
            manager.applied_digest.read().as_deref(),
            pending.digest_sha256.as_deref()
        );
    }

    #[tokio::test]
    async fn concurrent_refreshes_apply_each_serialized_generation() {
        let manager = test_manager(true, None);
        set_current(&manager, "v1", 10);
        let call_count = Arc::new(AtomicUsize::new(0));
        let fetch_count = Arc::clone(&call_count);
        let fetch: TestFetchFn = Arc::new(move |_url| {
            let index = fetch_count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if index == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok(parsed_rules("v2", "generation-v2"))
                } else {
                    Ok(parsed_rules("v3", "generation-v3"))
                }
            })
        });
        *manager.test_fetch.write() = Some(fetch);
        let applied = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let applied_capture = Arc::clone(&applied);
        manager.set_on_apply_callback(move |version, patterns| {
            applied_capture.lock().push((version, patterns));
        });

        let (first, second) = tokio::join!(manager.refresh(), manager.refresh());

        assert!(matches!(first, Ok(CheckOutcome::Fetched { .. })));
        assert!(matches!(second, Ok(CheckOutcome::Fetched { .. })));
        assert_eq!(manager.get_current_version().as_deref(), Some("v3"));
        let generations = applied.lock();
        assert_eq!(generations.len(), 2);
        assert_eq!(generations[0].0, "v2");
        assert_eq!(generations[0].1[0].patterns, vec!["generation-v2"]);
        assert_eq!(generations[1].0, "v3");
        assert_eq!(generations[1].1[0].patterns, vec!["generation-v3"]);
    }

    #[test]
    fn same_version_republish_supersedes_an_in_flight_apply() {
        let manager = test_manager(false, None);
        set_current(&manager, "v1", 10);
        *manager.downloaded_rules.write() = Some(parsed_rules("v2", "generation-v2"));
        *manager.before_apply_validate.write() = Some(Box::new({
            let manager = Arc::clone(&manager);
            move || {
                *manager.downloaded_rules.write() =
                    Some(parsed_rules("v2", "republished-generation-v2"));
            }
        }));

        let result = manager.apply_pending(None);

        assert!(matches!(
            result,
            Err(ApplyError::Superseded {
                expected,
                expected_digest,
                actual: Some(actual),
                actual_digest: Some(actual_digest),
            }) if expected == "v2"
                && actual == "v2"
                && expected_digest != actual_digest
        ));
        let pending = manager.downloaded_rules.read();
        assert_eq!(
            pending
                .as_ref()
                .unwrap()
                .rules
                .sqli
                .as_ref()
                .unwrap()
                .patterns
                .as_ref()
                .unwrap(),
            &vec!["republished-generation-v2".to_string()]
        );
        assert_eq!(manager.get_current_version().as_deref(), Some("v1"));
        assert_eq!(manager.get_last_update(), 10);
    }

    #[tokio::test]
    async fn auto_apply_reports_applied_and_clears_pending() {
        let manager = test_manager(true, None);
        set_current(&manager, "v1", 10);
        set_test_fetch(&manager, Ok(parsed_rules("v2", "auto-v2")));

        let outcome = manager.refresh().await.unwrap();

        assert_eq!(
            outcome,
            CheckOutcome::Fetched {
                version: "v2".to_string(),
                applied: true
            }
        );
        assert_eq!(manager.get_current_version().as_deref(), Some("v2"));
        assert!(!manager.has_pending_update());
    }

    #[test]
    fn applied_digest_survives_manager_reconstruction() {
        let storage = tempfile::tempdir().unwrap();
        let storage_dir = storage.path().to_string_lossy().into_owned();
        let manager = test_manager(false, Some(storage_dir.clone()));
        *manager.downloaded_rules.write() = Some(parsed_rules("v2", "persisted-v2"));

        manager.apply_pending(None).unwrap();
        let digest = manager
            .applied_digest
            .read()
            .clone()
            .expect("applied digest");
        let restored = test_manager(false, Some(storage_dir));

        assert_eq!(restored.get_current_version().as_deref(), Some("v2"));
        assert_eq!(
            restored.applied_digest.read().as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(
            get_custom_patterns_for_category("sqli", None),
            vec!["persisted-v2"]
        );
    }

    #[tokio::test]
    async fn older_persisted_snapshot_without_digest_forces_refetch() {
        let storage = tempfile::tempdir().unwrap();
        let storage_dir = storage.path().to_string_lossy().into_owned();
        let old_snapshot = serde_json::json!({
            "version": "v2",
            "timestamp": 1700000000u64,
            "applied_at": 1700000001u64,
            "rules": {"sqli": {"enabled": true, "patterns": ["old-snapshot"]}},
            "changelog": []
        });
        std::fs::write(
            storage.path().join("rules.json"),
            serde_json::to_vec(&old_snapshot).unwrap(),
        )
        .unwrap();
        let manager = test_manager(false, Some(storage_dir));
        assert_eq!(manager.get_current_version().as_deref(), Some("v2"));
        assert!(manager.applied_digest.read().is_none());
        set_test_fetch(&manager, Ok(parsed_rules("v2", "same-version-refetch")));

        let outcome = manager.refresh().await.expect("missing digest refetches");

        assert!(matches!(
            outcome,
            CheckOutcome::Fetched { version, applied: false } if version == "v2"
        ));
        assert!(manager
            .downloaded_rules
            .read()
            .as_ref()
            .unwrap()
            .digest_sha256
            .is_some());
    }

    #[tokio::test]
    async fn discard_during_refresh_is_serialized() {
        let manager = test_manager(true, None);
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
        *manager.before_apply_validate.write() = Some(Box::new({
            let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
            let release_rx = Arc::clone(&release_rx);
            move || {
                if let Some(sender) = entered_tx.lock().unwrap().take() {
                    let _ = sender.send(());
                }
                if let Some(receiver) = release_rx.lock().unwrap().take() {
                    let _ = receiver.recv();
                }
            }
        }));
        set_current_with_rules(&manager, "v1", "old");
        set_test_fetch(&manager, Ok(parsed_rules("v2", "new")));

        let refreshing = {
            let manager = Arc::clone(&manager);
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("refresh runtime")
                    .block_on(manager.refresh())
            })
        };
        entered_rx.await.expect("refresh reaches before-apply seam");
        let discarding = {
            let manager = Arc::clone(&manager);
            tokio::spawn(async move { manager.discard_pending().await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        release_tx.send(()).expect("release blocked apply");

        let refresh_result = tokio::task::spawn_blocking(move || {
            refreshing.join().expect("refresh thread completes")
        })
        .await
        .expect("join refresh task");
        assert!(
            refresh_result.is_ok(),
            "discard must not interleave inside refresh critical section: {refresh_result:?}"
        );
        assert_eq!(discarding.await.expect("discard completes"), None);
        assert_eq!(manager.get_current_version().as_deref(), Some("v2"));
    }

    #[tokio::test]
    async fn failed_fetch_records_error_without_mutating_active_generation() {
        let manager = test_manager(false, None);
        set_current(&manager, "v1", 10);
        set_test_fetch(&manager, Err("parse failure".to_string()));

        let result = manager.refresh().await;

        assert_eq!(result.unwrap_err(), "parse failure");
        assert_eq!(manager.get_current_version().as_deref(), Some("v1"));
        assert_eq!(manager.get_last_update(), 10);
        assert_eq!(manager.get_last_error().as_deref(), Some("parse failure"));
        assert!(manager.get_last_check() > 0);
    }

    #[test]
    fn test_is_newer_version_basic() {
        assert!(crate::utils::is_newer_version("2.0.0", "1.0.0"));
        assert!(crate::utils::is_newer_version("1.1.0", "1.0.0"));
        assert!(crate::utils::is_newer_version("1.0.1", "1.0.0"));
        assert!(!crate::utils::is_newer_version("1.0.0", "2.0.0"));
        assert!(!crate::utils::is_newer_version("1.0.0", "1.1.0"));
        assert!(!crate::utils::is_newer_version("1.0.0", "1.0.1"));
    }

    #[test]
    fn test_is_newer_version_equal() {
        assert!(!crate::utils::is_newer_version("1.0.0", "1.0.0"));
    }

    #[test]
    fn test_is_newer_version_from_none() {
        assert!(crate::utils::is_newer_version("0.0.1", "none"));
        assert!(crate::utils::is_newer_version("10.0.0", "none"));
    }

    #[test]
    fn test_is_newer_version_different_lengths() {
        assert!(crate::utils::is_newer_version("1.0.0.1", "1.0.0"));
        assert!(crate::utils::is_newer_version("2.0", "1.9.9"));
        assert!(!crate::utils::is_newer_version("1.0", "1.0.1"));
    }

    #[test]
    fn test_base64_decode_valid() {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode("SGVsbG8=")
            .unwrap();
        assert_eq!(decoded, b"Hello");
    }

    #[test]
    fn test_base64_decode_no_padding() {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode("SGVsbG8gV29ybGQ=")
            .unwrap();
        assert_eq!(decoded, b"Hello World");
    }

    #[test]
    fn test_base64_decode_invalid_char() {
        assert!(base64::engine::general_purpose::STANDARD
            .decode("!invalid!")
            .is_err());
    }

    #[test]
    fn test_base64_decode_with_newlines() {
        let input = "SGVs\nbG8="
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(input)
            .unwrap();
        assert_eq!(decoded, b"Hello");
    }

    #[test]
    fn test_parse_timestamp_rfc3339() {
        let ts = RuleFeedManager::parse_timestamp("2025-01-15T12:00:00Z").unwrap();
        assert!(ts > 0);
    }

    #[test]
    fn test_parse_timestamp_unix() {
        let ts = RuleFeedManager::parse_timestamp("1700000000").unwrap();
        assert_eq!(ts, 1700000000);
    }

    #[test]
    fn test_parse_timestamp_invalid() {
        assert!(RuleFeedManager::parse_timestamp("not-a-timestamp").is_err());
    }

    #[test]
    fn test_convert_rules_to_ipc_patterns_roundtrip() {
        let rules = RuleSet {
            sqli: Some(RuleCategory {
                enabled: true,
                threshold: Some(5),
                patterns: Some(vec!["' OR 1=1".to_string(), "UNION SELECT".to_string()]),
            }),
            xss: Some(RuleCategory {
                enabled: true,
                threshold: Some(3),
                patterns: Some(vec!["<script>".to_string()]),
            }),
            cmd_injection: None,
            path_traversal: None,
            ssrf: None,
            ssti: None,
            open_redirect: None,
            xxe: None,
            rfi: None,
            ldap_injection: None,
            xpath_injection: None,
            jwt: None,
        };

        let ipc_patterns = convert_rules_to_ipc_patterns(&rules);
        assert_eq!(ipc_patterns.len(), 2);

        let sqli = ipc_patterns.iter().find(|p| p.category == "sqli").unwrap();
        assert_eq!(sqli.patterns, vec!["' OR 1=1", "UNION SELECT"]);

        let xss = ipc_patterns.iter().find(|p| p.category == "xss").unwrap();
        assert_eq!(xss.patterns, vec!["<script>"]);
    }

    #[test]
    fn test_convert_rules_to_ipc_patterns_empty() {
        let rules = RuleSet::default();
        let ipc_patterns = convert_rules_to_ipc_patterns(&rules);
        assert!(ipc_patterns.is_empty());
    }

    #[test]
    fn test_global_rule_patterns_update_from_rule_set() {
        let mut patterns = GlobalRulePatterns::default();
        let rules = RuleSet {
            sqli: Some(RuleCategory {
                enabled: true,
                threshold: None,
                patterns: Some(vec!["pat1".to_string(), "pat2".to_string()]),
            }),
            ..RuleSet::default()
        };
        patterns.update_from_rule_set(&rules);
        assert_eq!(
            patterns.sqli,
            Some(vec!["pat1".to_string(), "pat2".to_string()])
        );
        assert!(patterns.xss.is_none());
    }

    #[test]
    fn test_global_rule_patterns_update_preserves_none() {
        let mut patterns = GlobalRulePatterns::default();
        let rules = RuleSet {
            sqli: Some(RuleCategory {
                enabled: true,
                threshold: None,
                patterns: None, // no patterns, should set to None
            }),
            ..RuleSet::default()
        };
        patterns.update_from_rule_set(&rules);
        assert!(patterns.sqli.is_none());
    }

    #[test]
    fn test_update_and_get_custom_patterns() {
        let _guard = TEST_FEED_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        clear_global_patterns();

        update_patterns_for_category("sqli", vec!["custom1".to_string()]);
        assert!(has_custom_patterns("sqli", None));
        assert!(!has_custom_patterns("xss", None));

        let retrieved = get_custom_patterns_for_category("sqli", None);
        assert_eq!(retrieved, vec!["custom1"]);

        let empty = get_custom_patterns_for_category("xss", None);
        assert!(empty.is_empty());

        clear_global_patterns();
        assert!(!has_custom_patterns("sqli", None));
    }

    #[test]
    fn test_get_merged_patterns() {
        let site_id = "test_merged_patterns";
        update_site_patterns_for_category(site_id, "sqli", vec!["feed_pattern".to_string()]);

        let defaults = vec!["default1", "default2"];
        let config_custom = vec!["config1".to_string()];
        let merged = get_merged_patterns("sqli", &defaults, &config_custom, Some(site_id));

        assert!(merged.iter().any(|s| s == "default1"));
        assert!(merged.iter().any(|s| s == "default2"));
        assert!(merged.iter().any(|s| s == "config1"));
        assert!(merged.iter().any(|s| s == "feed_pattern"));

        RULE_PATTERN_STORE.remove(site_id);
    }

    #[test]
    fn test_parse_embedded_key_invalid() {
        let result = RuleFeedManager::parse_embedded_key("DEFAULT_EMBEDDED_PUBLIC_KEY_PLACEHOLDER");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("RULE FEED SECURITY VIOLATION"));
    }

    #[test]
    fn test_parse_embedded_key_valid_base64() {
        // Generate a real Ed25519 key, encode as base64, and verify parse works
        use ed25519_dalek::SigningKey;
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let key_bytes = verifying_key.as_bytes();

        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        let parsed = RuleFeedManager::parse_embedded_key(&encoded).unwrap();
        assert_eq!(parsed.as_bytes(), verifying_key.as_bytes());
    }

    #[test]
    fn test_create_payload_for_signature() {
        let response = RuleFeedResponse {
            version: "1.0.0".to_string(),
            previous_version: None,
            timestamp: "2025-01-01T00:00:00Z".to_string(),
            signature: "somesig".to_string(),
            rules: RuleSet::default(),
            changelog: vec![],
        };
        let payload = RuleFeedManager::create_payload_for_signature(&response);
        // Signature field should be empty in payload
        assert!(payload.contains(r#""signature":""#));
        assert!(payload.contains(r#""version":"1.0.0""#));
        // Original signature should NOT be in payload
        assert!(!payload.contains("somesig"));
    }

    #[test]
    fn controlled_legacy_feed_authentication() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::Signer;

        let manager = test_manager(false, None);
        let key = SigningKey::from_bytes(&[42u8; 32]);
        let canonical = include_str!("fixtures/rule_feed_canonical.json");
        let mut feed: RuleFeedResponse = serde_json::from_str(canonical).unwrap();
        assert_eq!(
            RuleFeedManager::create_payload_for_signature(&feed),
            canonical
        );

        let signature = key.sign(canonical.as_bytes());
        feed.signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        let wire = serde_json::to_vec(&feed).unwrap();
        let verified = manager.decode_verified_response(&wire).unwrap();
        assert_eq!(verified.version, "2.0.0");
        assert_eq!(verified.timestamp, 1_700_000_000);
        assert_eq!(
            verified.rules.sqli.unwrap().patterns.unwrap(),
            vec!["fixture-rule"]
        );

        feed.version = "3.0.0".to_string();
        assert!(manager
            .decode_verified_response(&serde_json::to_vec(&feed).unwrap())
            .is_err());
        feed.version = "2.0.0".to_string();
        feed.signature = URL_SAFE_NO_PAD.encode([0u8; 4627]);
        assert!(manager
            .decode_verified_response(&serde_json::to_vec(&feed).unwrap())
            .is_err());
        feed.signature.clear();
        assert!(manager
            .decode_verified_response(&serde_json::to_vec(&feed).unwrap())
            .is_err());
        let other = SigningKey::from_bytes(&[43u8; 32]);
        feed.signature = URL_SAFE_NO_PAD.encode(other.sign(canonical.as_bytes()).to_bytes());
        assert!(manager
            .decode_verified_response(&serde_json::to_vec(&feed).unwrap())
            .is_err());
    }

    #[test]
    fn test_multi_category_pattern_merge() {
        // This tests the same merge logic used by reload_attack_detector
        let site_id = "test_multi_category";

        // Simulate patterns from rule feed for multiple categories
        update_site_patterns_for_category(
            site_id,
            "path_traversal",
            vec!["../custom_traversal".to_string()],
        );
        update_site_patterns_for_category(site_id, "rfi", vec!["evil_include".to_string()]);
        update_site_patterns_for_category(
            site_id,
            "cmd_injection",
            vec!["; custom_cmd".to_string()],
        );

        // ssti and xxe have no feed patterns
        assert!(has_custom_patterns("path_traversal", Some(site_id)));
        assert!(has_custom_patterns("rfi", Some(site_id)));
        assert!(has_custom_patterns("cmd_injection", Some(site_id)));
        assert!(!has_custom_patterns("ssti", Some(site_id)));
        assert!(!has_custom_patterns("xxe", Some(site_id)));

        // Simulate the merge that reload_attack_detector does
        let categories = [
            ("path_traversal", vec!["config_traversal".to_string()]),
            ("rfi", vec!["config_rfi".to_string()]),
            ("cmd_injection", vec![]),
            ("ssti", vec!["config_ssti".to_string()]),
            ("xxe", vec![]),
        ];

        for (category, config_patterns) in &categories {
            let feed_patterns = get_custom_patterns_for_category(category, Some(site_id));
            let mut merged = config_patterns.clone();
            merged.extend(feed_patterns);

            match *category {
                "path_traversal" => {
                    assert!(merged.contains(&"config_traversal".to_string()));
                    assert!(merged.contains(&"../custom_traversal".to_string()));
                }
                "rfi" => {
                    assert!(merged.contains(&"config_rfi".to_string()));
                    assert!(merged.contains(&"evil_include".to_string()));
                }
                "cmd_injection" => {
                    assert!(merged.contains(&"; custom_cmd".to_string()));
                    assert_eq!(merged.len(), 1); // config was empty, only feed
                }
                "ssti" => {
                    assert!(merged.contains(&"config_ssti".to_string()));
                    assert_eq!(merged.len(), 1); // no feed patterns
                }
                "xxe" => {
                    assert!(merged.is_empty()); // neither config nor feed
                }
                _ => {}
            }
        }

        RULE_PATTERN_STORE.remove(site_id);
    }
}
