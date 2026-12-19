use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::validation::{parse_size_string, ConfigValidationError};

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema, ToSchema)]
pub struct UploadDefaults {
    #[serde(default = "default_upload_enabled")]
    pub enabled: bool,
    #[serde(default = "default_max_size")]
    pub max_size: String,
    #[serde(default = "default_memory_threshold")]
    pub memory_threshold: String,
    #[serde(default = "default_scan_with_yara")]
    pub scan_with_yara: bool,
    #[serde(default = "default_yara_failure_policy")]
    pub yara_failure_policy: String,
    #[serde(default = "default_sandbox_enabled")]
    pub sandbox_enabled: bool,
    #[serde(default = "default_sandbox_dir")]
    pub sandbox_dir: String,
    #[serde(default = "default_quarantine_dir")]
    pub quarantine_dir: String,
    #[serde(default)]
    pub yara_rules_dir: Option<String>,
    /// YARA execution lane: `in_process` (default), `jail`, or `cpu_offload`.
    ///
    /// Selection is validated: an unknown value fails configuration
    /// validation instead of silently falling back to the in-process engine.
    #[serde(default = "default_yara_execution")]
    pub yara_execution: String,
    #[serde(default = "default_yara_timeout_ms")]
    pub yara_timeout_ms: u64,
    #[serde(default = "default_archive_max_depth")]
    pub archive_max_depth: u32,
    #[serde(default = "default_archive_max_size")]
    pub archive_max_size: u64,
    #[serde(default)]
    pub allowed_types: UploadAllowedTypesDefaults,
    /// Large file scan mode: `full`, `windowed`, or `header_only`.
    #[serde(default = "default_yara_large_file_scan_mode")]
    pub yara_large_file_scan_mode: String,
    /// Window size in bytes for windowed scanning. Default: 1 MiB.
    #[serde(default = "default_yara_window_size_bytes")]
    pub yara_window_size_bytes: u64,
    /// Maximum number of windows for windowed scanning. Default: 8.
    #[serde(default = "default_yara_max_window_count")]
    pub yara_max_window_count: u32,
    /// Maximum offset for magic marker probing in windowed mode. Default: 16 MiB.
    #[serde(default = "default_yara_magic_scan_limit_bytes")]
    pub yara_magic_scan_limit_bytes: u64,
    /// Maximum concurrent YARA scan tasks. Default: 4.
    #[serde(default = "default_yara_max_concurrent_scans")]
    pub yara_max_concurrent_scans: u32,
    /// Maximum queued YARA scan requests before rejecting. Default: 64.
    #[serde(default = "default_yara_max_queued_scans")]
    pub yara_max_queued_scans: u32,
    /// Timeout in ms to wait for a scan permit before rejecting. Default: 1000.
    #[serde(default = "default_yara_queue_timeout_ms")]
    pub yara_queue_timeout_ms: u64,
    /// Maximum number of YARA rule files to load from a directory. Default: 256.
    #[serde(default = "default_yara_max_rule_files")]
    pub yara_max_rule_files: u32,
    /// Maximum aggregate source bytes for YARA rules loaded from a directory. Default: 8 MiB.
    #[serde(default = "default_yara_max_rule_source_bytes")]
    pub yara_max_rule_source_bytes: u64,
    /// Whether to allow symlinks when loading YARA rules from a directory. Default: false.
    #[serde(default = "default_yara_allow_rule_symlinks")]
    pub yara_allow_rule_symlinks: bool,

    /// Enable archive inspection for ZIP uploads. Default: false.
    #[serde(default = "default_archive_inspection_enabled")]
    pub archive_inspection_enabled: bool,

    /// Maximum number of entries allowed in an archive. Default: 1000.
    #[serde(default = "default_archive_max_entries")]
    pub archive_max_entries: u32,

    /// Maximum total uncompressed bytes across all archive entries. Default: 512 MiB.
    #[serde(default = "default_archive_max_total_uncompressed_bytes")]
    pub archive_max_total_uncompressed_bytes: u64,

    /// Maximum uncompressed bytes for a single archive entry. Default: 100 MiB.
    #[serde(default = "default_archive_max_entry_uncompressed_bytes")]
    pub archive_max_entry_uncompressed_bytes: u64,

    /// Maximum compression ratio (uncompressed / compressed). Default: 100.0.
    #[serde(default = "default_archive_max_compression_ratio")]
    pub archive_max_compression_ratio: f64,

    /// Maximum number of nested archives within an archive. Default: 5.
    #[serde(default = "default_archive_max_nested_archives")]
    pub archive_max_nested_archives: u32,
}

impl Default for UploadDefaults {
    fn default() -> Self {
        Self {
            enabled: true,
            max_size: "100MB".to_string(),
            memory_threshold: "10MB".to_string(),
            scan_with_yara: true,
            yara_failure_policy: "quarantine_on_error".to_string(),
            sandbox_enabled: true,
            sandbox_dir: "/var/lib/synvoid/sandbox".to_string(),
            quarantine_dir: "/var/lib/synvoid/quarantine".to_string(),
            yara_rules_dir: None,
            yara_execution: "in_process".to_string(),
            yara_timeout_ms: 30000,
            archive_max_depth: 3,
            archive_max_size: 100 * 1024 * 1024,
            allowed_types: UploadAllowedTypesDefaults::default(),
            yara_large_file_scan_mode: "full".to_string(),
            yara_window_size_bytes: 1048576,
            yara_max_window_count: 8,
            yara_magic_scan_limit_bytes: 16 * 1024 * 1024,
            yara_max_concurrent_scans: 4,
            yara_max_queued_scans: 64,
            yara_queue_timeout_ms: 1000,
            yara_max_rule_files: 256,
            yara_max_rule_source_bytes: 8 * 1024 * 1024,
            yara_allow_rule_symlinks: false,
            archive_inspection_enabled: false,
            archive_max_entries: 1000,
            archive_max_total_uncompressed_bytes: 512 * 1024 * 1024,
            archive_max_entry_uncompressed_bytes: 100 * 1024 * 1024,
            archive_max_compression_ratio: 100.0,
            archive_max_nested_archives: 5,
        }
    }
}

impl UploadDefaults {
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        // Execution-lane selection is validated regardless of `enabled`: an
        // unknown mode is a typo that must never be silently ignored.
        if !YARA_EXECUTION_MODES.contains(&self.yara_execution.trim()) {
            return Err(ConfigValidationError {
                field: "defaults.upload.yara_execution".to_string(),
                message: format!(
                    "unknown YARA execution mode '{}'; expected one of: {}",
                    self.yara_execution,
                    YARA_EXECUTION_MODES.join(", ")
                ),
            });
        }
        if self.enabled {
            if self.yara_large_file_scan_mode == "strict_full" && !self.scan_with_yara {
                return Err(ConfigValidationError {
                    field: "defaults.upload.scan_with_yara".to_string(),
                    message: "strict_full requires scan_with_yara = true".to_string(),
                });
            }
            if let Err(e) = parse_size_string(&self.max_size) {
                return Err(ConfigValidationError {
                    field: "defaults.upload.max_size".to_string(),
                    message: format!("Invalid size format: {}. Use format like '100MB', '1GB'", e),
                });
            }
            if let Err(e) = parse_size_string(&self.memory_threshold) {
                return Err(ConfigValidationError {
                    field: "defaults.upload.memory_threshold".to_string(),
                    message: format!("Invalid size format: {}", e),
                });
            }
            if self.scan_with_yara {
                if let Some(ref dir) = self.yara_rules_dir {
                    // Relative paths resolve against the configuration
                    // directory (see [`Self::resolved_rules_dir`]), which this
                    // layer does not know. Only absolute paths can be checked
                    // here; the startup helper validates the resolved path and
                    // fails worker startup when the rules cannot be loaded.
                    if std::path::Path::new(dir).is_absolute()
                        && !std::path::Path::new(dir).exists()
                    {
                        return Err(ConfigValidationError {
                            field: "defaults.upload.yara_rules_dir".to_string(),
                            message: format!("YARA rules directory not found: {}", dir),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolve `yara_rules_dir` against the configuration directory.
    ///
    /// Absolute paths are returned unchanged; relative paths are joined to
    /// `config_dir` so a service unit with a different working directory
    /// resolves the same rules the supervisor validated. `None` stays `None`
    /// (bundled defaults). This is the only supported way to turn the
    /// configured string into a path: the process CWD is never consulted.
    pub fn resolved_rules_dir(&self, config_dir: &std::path::Path) -> Option<std::path::PathBuf> {
        self.yara_rules_dir.as_ref().map(|dir| {
            let path = std::path::Path::new(dir);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                config_dir.join(path)
            }
        })
    }
}

/// Accepted `[defaults.upload] yara_execution` values.
pub const YARA_EXECUTION_MODES: &[&str] = &["in_process", "jail", "cpu_offload"];

fn default_upload_enabled() -> bool {
    true
}
fn default_max_size() -> String {
    "100MB".to_string()
}
fn default_memory_threshold() -> String {
    "10MB".to_string()
}
fn default_scan_with_yara() -> bool {
    true
}
fn default_yara_failure_policy() -> String {
    "quarantine_on_error".to_string()
}
fn default_sandbox_enabled() -> bool {
    true
}
fn default_sandbox_dir() -> String {
    "/var/lib/synvoid/sandbox".to_string()
}
fn default_quarantine_dir() -> String {
    "/var/lib/synvoid/quarantine".to_string()
}
fn default_yara_timeout_ms() -> u64 {
    30000
}

fn default_yara_execution() -> String {
    "in_process".to_string()
}

fn default_archive_max_depth() -> u32 {
    3
}

fn default_archive_max_size() -> u64 {
    100 * 1024 * 1024
}

fn default_yara_large_file_scan_mode() -> String {
    "full".to_string()
}

fn default_yara_window_size_bytes() -> u64 {
    1048576
}

fn default_yara_max_window_count() -> u32 {
    8
}

fn default_yara_magic_scan_limit_bytes() -> u64 {
    16 * 1024 * 1024
}
fn default_yara_max_concurrent_scans() -> u32 {
    4
}
fn default_yara_max_queued_scans() -> u32 {
    64
}
fn default_yara_queue_timeout_ms() -> u64 {
    1000
}
fn default_yara_max_rule_files() -> u32 {
    256
}
fn default_yara_max_rule_source_bytes() -> u64 {
    8 * 1024 * 1024
}
fn default_yara_allow_rule_symlinks() -> bool {
    false
}

fn default_archive_inspection_enabled() -> bool {
    false
}

fn default_archive_max_entries() -> u32 {
    1000
}

fn default_archive_max_total_uncompressed_bytes() -> u64 {
    512 * 1024 * 1024
}

fn default_archive_max_entry_uncompressed_bytes() -> u64 {
    100 * 1024 * 1024
}

fn default_archive_max_compression_ratio() -> f64 {
    100.0
}

fn default_archive_max_nested_archives() -> u32 {
    5
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema, ToSchema)]
pub struct UploadAllowedTypesDefaults {
    #[serde(default = "default_allowed_types_mode")]
    pub mode: String,
    #[serde(default = "default_allowed_mime_types")]
    pub mime_types: Vec<String>,
}

impl Default for UploadAllowedTypesDefaults {
    fn default() -> Self {
        Self {
            mode: "allowlist".to_string(),
            mime_types: default_allowed_mime_types(),
        }
    }
}

fn default_allowed_types_mode() -> String {
    "allowlist".to_string()
}

fn default_allowed_mime_types() -> Vec<String> {
    vec![
        "image/jpeg".to_string(),
        "image/png".to_string(),
        "image/gif".to_string(),
        "image/webp".to_string(),
        "image/avif".to_string(),
        "image/bmp".to_string(),
        "image/svg+xml".to_string(),
        "video/mp4".to_string(),
        "video/webm".to_string(),
        "video/mpeg".to_string(),
        "video/quicktime".to_string(),
        "audio/mpeg".to_string(),
        "audio/ogg".to_string(),
        "audio/wav".to_string(),
        "audio/flac".to_string(),
        "audio/aac".to_string(),
        "application/pdf".to_string(),
        "application/msword".to_string(),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_string(),
        "application/vnd.ms-excel".to_string(),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string(),
        "application/vnd.ms-powerpoint".to_string(),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation".to_string(),
        "application/vnd.oasis.opendocument.text".to_string(),
        "application/vnd.oasis.opendocument.spreadsheet".to_string(),
        "application/vnd.oasis.opendocument.presentation".to_string(),
        "application/rtf".to_string(),
        "text/plain".to_string(),
        "text/csv".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults_with(mutate: impl FnOnce(&mut UploadDefaults)) -> UploadDefaults {
        let mut defaults = UploadDefaults::default();
        mutate(&mut defaults);
        defaults
    }

    #[test]
    fn yara_execution_defaults_to_in_process() {
        let defaults = UploadDefaults::default();
        assert_eq!(defaults.yara_execution, "in_process");
        // A config file with no `[defaults.upload]` section must still parse
        // to the documented default.
        let parsed: UploadDefaults = toml::from_str("").expect("empty table parses");
        assert_eq!(parsed.yara_execution, "in_process");
        parsed.validate().expect("default is valid");
    }

    #[test]
    fn strict_full_requires_enabled_scanning() {
        let mut defaults: UploadDefaults = toml::from_str(
            "enabled = true\nscan_with_yara = false\nyara_large_file_scan_mode = 'strict_full'",
        )
        .expect("strict scan settings parse");
        let error = defaults.validate().expect_err("strict scan needs YARA");
        assert_eq!(error.field, "defaults.upload.scan_with_yara");
        defaults.scan_with_yara = true;
        defaults.validate().expect("strict scan with YARA is valid");
    }

    #[test]
    fn yara_execution_rejects_unknown_values() {
        let defaults = defaults_with(|d| d.yara_execution = "jailed".to_string());
        let err = defaults.validate().expect_err("unknown mode must fail");
        assert_eq!(err.field, "defaults.upload.yara_execution");
        assert!(err.message.contains("jailed"));
        assert!(err.message.contains("cpu_offload"));

        // A typo must fail even when uploads are disabled: the lane selection
        // is never silently ignored.
        let disabled = defaults_with(|d| {
            d.enabled = false;
            d.yara_execution = "jailed".to_string();
        });
        assert!(disabled.validate().is_err());
    }

    #[test]
    fn yara_execution_accepts_every_documented_mode() {
        for mode in YARA_EXECUTION_MODES {
            let defaults = defaults_with(|d| d.yara_execution = (*mode).to_string());
            defaults.validate().expect("documented mode is valid");
        }
    }

    #[test]
    fn resolved_rules_dir_joins_relative_paths_to_config_dir() {
        let config_dir = std::path::Path::new("/etc/synvoid");

        let relative = defaults_with(|d| d.yara_rules_dir = Some("rules".to_string()));
        assert_eq!(
            relative.resolved_rules_dir(config_dir),
            Some(std::path::PathBuf::from("/etc/synvoid/rules"))
        );

        let absolute = defaults_with(|d| d.yara_rules_dir = Some("/opt/yara/rules".to_string()));
        assert_eq!(
            absolute.resolved_rules_dir(config_dir),
            Some(std::path::PathBuf::from("/opt/yara/rules"))
        );

        let none = defaults_with(|d| d.yara_rules_dir = None);
        assert_eq!(none.resolved_rules_dir(config_dir), None);
    }

    #[test]
    fn relative_rules_dir_is_not_validated_against_process_cwd() {
        // Relative paths are resolved (and validated) by the startup helper
        // against the config directory, not the worker CWD.
        let defaults =
            defaults_with(|d| d.yara_rules_dir = Some("definitely-not-a-real-dir-xyz".to_string()));
        defaults
            .validate()
            .expect("relative paths are validated after resolution");
    }

    #[test]
    fn absolute_rules_dir_must_exist() {
        let defaults = defaults_with(|d| {
            d.yara_rules_dir = Some("/definitely/not/a/real/dir/xyz".to_string())
        });
        let err = defaults.validate().expect_err("absolute path must exist");
        assert_eq!(err.field, "defaults.upload.yara_rules_dir");
    }
}
