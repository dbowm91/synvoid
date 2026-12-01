use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteBotConfig {
    #[serde(default)]
    pub inherit: Option<bool>,
    #[serde(default)]
    pub block_ai_crawlers: Option<bool>,
    /// Whether a scraper UA is tarpitted for this site. None inherits the
    /// global policy; the global default is on.
    #[serde(default)]
    pub block_scrapers: Option<bool>,
    /// AI crawler UA tokens for this site. Some **replaces** the shipped list
    /// for the site; it never extends it.
    #[serde(default)]
    pub ai_crawlers_block: Option<Vec<String>>,
    /// Scraper UA patterns for this site. Some replaces the shipped list.
    #[serde(default)]
    pub scraper_patterns: Option<Vec<String>>,
    /// Paths exempt from the Challenge and Tarpit classes. Exact match, or a
    /// prefix ending on a path-segment boundary. The Block class (for example
    /// a confirmed AI crawler) is never exempted.
    #[serde(default)]
    pub exempt_paths: Option<Vec<String>>,
    /// HTTP methods exempt from the Challenge and Tarpit classes (for
    /// example HEAD for a health check). Empty by default: nothing is
    /// hardcoded.
    #[serde(default)]
    pub exempt_methods: Option<Vec<String>>,
    #[serde(default)]
    pub enable_css_honeypot: Option<bool>,
    #[serde(default)]
    pub enable_js_challenge: Option<bool>,
    #[serde(default)]
    pub challenge_type: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteProbeConfig {
    #[serde(default)]
    pub inherit: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub suspicious_words_enabled: Option<bool>,
    #[serde(default)]
    pub upstream_errors_enabled: Option<bool>,
    #[serde(default)]
    pub upstream_errors_auto_ban: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteTarpitConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub inherit: Option<bool>,
    #[serde(default)]
    pub max_depth: Option<u32>,
    #[serde(default)]
    pub links_per_page: Option<u32>,
    #[serde(default)]
    pub response_delay_ms: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteCssChallengeConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub invalid_count_min: Option<u32>,
    #[serde(default)]
    pub invalid_count_max: Option<u32>,
    #[serde(default)]
    pub valid_count: Option<u32>,
    #[serde(default)]
    pub asset_path: Option<String>,
    #[serde(default)]
    pub verification_window_secs: Option<u32>,
    #[serde(default)]
    pub block: Option<SiteCssBlockConfig>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteCssBlockConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub ban_duration: Option<String>,
}
