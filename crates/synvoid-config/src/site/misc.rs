use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::validation::ConfigValidationError;

/// How a per-site access log is rotated (audit finding M3, design A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SiteLogRotation {
    /// The file grows without bound; rotation is the operator's job (logrotate).
    #[default]
    None,
    /// Roll over at UTC midnight.
    Daily,
    /// Roll over once the file reaches [`SiteLoggingConfig::resolved_max_size_mb`].
    Size,
}

impl SiteLogRotation {
    pub fn as_str(self) -> &'static str {
        match self {
            SiteLogRotation::None => "none",
            SiteLogRotation::Daily => "daily",
            SiteLogRotation::Size => "size",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" => Some(SiteLogRotation::None),
            "daily" => Some(SiteLogRotation::Daily),
            "size" => Some(SiteLogRotation::Size),
            _ => None,
        }
    }
}

/// `[logging]` — per-site access-log destination and retention.
///
/// Root-level in the site file, like every other site table; the design note
/// spells it `[site.logging]`, which names this same table.
///
/// Every field added for M3 is `#[serde(default)]` and resolves to today's
/// behaviour: a site with no `path` keeps writing to the global sink, and a
/// site that sets nothing else is never rotated by this process.
#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteLoggingConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub format: Option<String>,
    /// Dedicated access-log file for this site. Absent means "use the global
    /// sink", which is exactly the pre-M3 behaviour.
    #[serde(default)]
    pub path: Option<String>,
    /// `"none"` (default) | `"daily"` | `"size"`.
    #[serde(default)]
    pub rotate: Option<String>,
    /// Threshold for `rotate = "size"`. Defaults to 256 MiB.
    #[serde(default)]
    pub max_size_mb: Option<u64>,
    /// Rotated files retained per site. Defaults to 7.
    #[serde(default)]
    pub keep: Option<u32>,
}

/// Default `max_size_mb` for `rotate = "size"`.
pub const DEFAULT_SITE_LOG_MAX_SIZE_MB: u64 = 256;

/// Default number of rotated files retained per site.
pub const DEFAULT_SITE_LOG_KEEP: u32 = 7;

/// Default per-site access-log format when the site does not name one.
pub const DEFAULT_SITE_LOG_FORMAT: &str = "combined";

impl SiteLoggingConfig {
    /// The configured path, trimmed, or `None` when this site has no sink of
    /// its own.
    pub fn own_path(&self) -> Option<&str> {
        self.path
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty())
    }

    /// Whether this site writes to a file of its own.
    pub fn has_own_path(&self) -> bool {
        self.own_path().is_some()
    }

    /// The effective rotation policy; unset means no in-process rotation.
    pub fn resolved_rotate(&self) -> SiteLogRotation {
        self.rotate
            .as_deref()
            .and_then(SiteLogRotation::parse)
            .unwrap_or(SiteLogRotation::None)
    }

    pub fn resolved_max_size_mb(&self) -> u64 {
        match self.max_size_mb {
            Some(0) | None => DEFAULT_SITE_LOG_MAX_SIZE_MB,
            Some(value) => value,
        }
    }

    pub fn resolved_keep(&self) -> u32 {
        match self.keep {
            Some(0) | None => DEFAULT_SITE_LOG_KEEP,
            Some(value) => value,
        }
    }

    pub fn resolved_format(&self) -> &str {
        self.format
            .as_deref()
            .map(str::trim)
            .filter(|format| !format.is_empty())
            .unwrap_or(DEFAULT_SITE_LOG_FORMAT)
    }

    /// Reject the values that would otherwise fail silently at runtime.
    ///
    /// Rotation is a startup-only decision (design A), so a typo here is a
    /// config error rather than a file that quietly never rotates.
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if let Some(rotate) = self.rotate.as_deref().map(str::trim) {
            if !rotate.is_empty() && SiteLogRotation::parse(rotate).is_none() {
                return Err(ConfigValidationError {
                    field: "site.logging.rotate".to_string(),
                    message: format!(
                        "unknown rotation policy \"{}\"; expected one of: none, daily, size",
                        rotate
                    ),
                });
            }
        }
        if self.rotate.as_deref().and_then(SiteLogRotation::parse) == Some(SiteLogRotation::Size)
            && self.max_size_mb == Some(0)
        {
            return Err(ConfigValidationError {
                field: "site.logging.max_size_mb".to_string(),
                message: "rotate = \"size\" needs a non-zero max_size_mb".to_string(),
            });
        }
        if self.keep == Some(0) {
            return Err(ConfigValidationError {
                field: "site.logging.keep".to_string(),
                message: "keep must be at least 1; rotated files would be deleted immediately"
                    .to_string(),
            });
        }
        if self.path.is_some() && self.own_path().is_none() {
            return Err(ConfigValidationError {
                field: "site.logging.path".to_string(),
                message: "path is set but empty; omit it to use the global sink".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteWorkerPoolConfig {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub workers: Option<usize>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteImageRightsConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default = "default_rights_level")]
    pub level: Option<String>,
    #[serde(default = "default_rights_intensity")]
    pub intensity: Option<f32>,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default = "default_max_dimension")]
    pub max_dimension: Option<u32>,
    #[serde(default = "default_jpeg_quality")]
    pub jpeg_quality: Option<u8>,
    #[serde(default)]
    pub whitelist_patterns: Option<Vec<String>>,
    #[serde(default)]
    pub edge_only: Option<bool>,
}

/// Deprecated compatibility alias. Use `SiteImageRightsConfig`.
pub type SiteImagePoisonConfig = SiteImageRightsConfig;

fn default_rights_level() -> Option<String> {
    Some("standard".to_string())
}

fn default_rights_intensity() -> Option<f32> {
    Some(0.5)
}

fn default_max_dimension() -> Option<u32> {
    Some(4096)
}

fn default_jpeg_quality() -> Option<u8> {
    Some(85)
}
