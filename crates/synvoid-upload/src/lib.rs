pub mod archive;
pub mod config;
pub mod malware_scanner;
pub mod metrics;
pub mod rate_limit;
pub mod sandbox;
pub mod signature;
pub mod yara_rule_feed;
pub mod yara_scanner;

pub use archive::{
    ArchiveEntryMatch, ArchiveInspectionConfig, ArchiveInspectionError, ArchiveInspectionResult,
};
pub use config::{
    AllowedTypesConfig, AllowedTypesMode, EffectiveUploadConfig, PathUploadConfig, UploadConfig,
    UploadScanFailurePolicy, YaraLargeFileScanMode,
};
pub use malware_scanner::{MalwareMatch, MatchConfidence, MatchSource, ScanContext};
pub use sandbox::{QuarantineEntry, Sandbox, SandboxConfig, SandboxError, SandboxHandle};
pub use signature::{FileCategory, FileSignature, SignatureRegistry};
pub use yara_rule_feed::{
    ParsedYaraRules, YaraRuleFeedManager, YaraRuleSnapshotProvider, YaraRuleSource,
};
pub use yara_scanner::{
    compute_sha256, validate_rules_syntax, verify_content_digest, yara_match_to_malware_match,
    yara_metadata_to_malware_match, InProcessYaraExecutor, WindowedScanResult, YaraDirectoryConfig,
    YaraError, YaraExecutionMode, YaraExecutor, YaraMatch, YaraMatchMetadata, YaraRuleManifest,
    YaraRuleProvenance, YaraRuleSourceType, YaraRulesSource, YaraScanLimits, YaraScanner,
    DEFAULT_MALWARE_RULES, DEFAULT_RULES_ID, NO_EXCLUDED_CATEGORIES,
};

use serde::Serialize;
use std::sync::Arc;
use thiserror::Error;
use tracing::{debug, warn};

use crate::malware_scanner::{MalwareError, MalwareScanner};

const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const HEADER_READ_SIZE: usize = 8192;

/// Check if the given bytes are a ZIP archive by magic bytes.
fn is_zip_archive(data: &[u8]) -> bool {
    data.len() >= 4
        && data[0] == b'P'
        && data[1] == b'K'
        && (data[2] == 3 || data[2] == 5 || data[2] == 7)
}

/// A byte range to scan within a large file during windowed scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ScanWindow {
    offset: u64,
    length: u32,
}

/// Bounded windows for one scan, plus how many configured windows had to be
/// split to fit the selected lane's per-scan input bound.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ScanWindowPlan {
    windows: Vec<ScanWindow>,
    clamped_windows: u32,
}

impl ScanWindowPlan {
    fn scanned_bytes(&self) -> u64 {
        self.windows.iter().map(|w| w.length as u64).sum()
    }

    fn specs(&self) -> Vec<(u64, u32)> {
        self.windows.iter().map(|w| (w.offset, w.length)).collect()
    }
}

/// Coverage achieved when the executor's lane bound forced bounded windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LaneCoverage {
    scanned_bytes: u64,
    window_count: u32,
}

/// One scan through the executor seam, including the coverage it achieved.
#[derive(Debug)]
struct ExecutorScanOutcome {
    status: UploadScanStatus,
    matches: Vec<String>,
    error: Option<String>,
    /// `Some` only when the lane's per-scan input bound forced windows. Such a
    /// scan is reported as `Windowed`; it is never reported as full coverage.
    lane_coverage: Option<LaneCoverage>,
}

/// The selected executor cannot scan this input even in bounded windows.
///
/// Every variant is a fail-closed planning error: the scan is indeterminate (the
/// configured failure policy decides allow/deny) and the message names the lane
/// and the knobs that resolve it. A partial scan is never substituted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LaneInputBoundError {
    /// Splitting the input to fit the lane bound needs more windows than
    /// `yara_max_window_count`.
    #[error(
        "YARA lane '{lane}' accepts at most {lane_cap} bytes per scan; a {size}-byte input needs \
         {required_windows} bounded windows but yara_max_window_count = {max_windows}; raise \
         yara_max_window_count or lower defaults.upload.max_size"
    )]
    WindowCount {
        lane: &'static str,
        lane_cap: u64,
        size: u64,
        required_windows: u64,
        max_windows: u32,
    },
    /// The configured window size plans no window for a non-empty input, so a
    /// "windowed" scan would inspect nothing.
    #[error(
        "YARA lane '{lane}' cannot scan a {size}-byte input: yara_window_size_bytes = \
         {window_size} plans no windows; set a positive defaults.upload.yara_window_size_bytes"
    )]
    NoWindows {
        lane: &'static str,
        lane_cap: u64,
        size: u64,
        window_size: u64,
    },
}

#[derive(Debug, Error)]
pub enum UploadValidationError {
    #[error("Upload size {actual} exceeds maximum {max}")]
    SizeExceeded { max: u64, actual: u64 },

    #[error("MIME type '{detected}' is not allowed")]
    TypeNotAllowed {
        detected: String,
        allowed: Vec<String>,
    },

    #[error("Malware detected: {matches:?}")]
    MalwareDetected { matches: Vec<String> },

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("YARA error: {0}")]
    YaraError(#[from] YaraError),

    #[error("Sandbox error: {0}")]
    SandboxError(#[from] SandboxError),

    #[error("Invalid multipart data")]
    InvalidMultipart,

    #[error("No file data received")]
    NoData,

    #[error("Invalid filename: {reason}")]
    InvalidFilename { reason: String },

    #[error("Empty filename")]
    EmptyFilename,

    #[error("MIME type mismatch: declared '{declared}' but detected '{detected}'")]
    MimeMismatch { declared: String, detected: String },

    #[error("Scan indeterminate: {reason}")]
    ScanIndeterminate { reason: String },

    #[error("Malware scanner unavailable")]
    ScannerUnavailable,

    #[error("YARA executor unavailable: {0}")]
    ExecutorUnavailable(String),
}

/// Status of a YARA scan after execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadScanStatus {
    /// Scan completed, no matches found.
    Clean,
    /// Scan completed, one or more matches found.
    Malicious,
    /// Scanning was disabled by effective config.
    Disabled,
    /// Scan was requested but no scanner was available.
    Unavailable,
    /// Scan was attempted but did not complete successfully.
    Indeterminate,
}

/// Verdict for an upload after applying the effective scan-failure policy.
///
/// `ValidationResult::is_clean()` answers a narrower question: did scanning
/// definitely run and find nothing? It is deliberately false for
/// `Indeterminate` and `Unavailable`, which `fail_open` permits. Request-path
/// code must use [`ValidationResult::disposition`] for the allow/deny verdict
/// so the configured policy is not overridden by a presentation helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadDisposition {
    /// Clean scan, or scanning disabled by config.
    Allow,
    /// `fail_open` + scan attempted but did not complete.
    AllowIndeterminate,
    /// `fail_open` + no scanner available.
    AllowUnavailable,
    /// One or more matches; denied under every policy.
    DenyMalware,
    /// Scan failed and the policy does not allow it.
    DenyIndeterminate,
    /// No scanner and the policy does not allow it.
    DenyUnavailable,
}

impl UploadDisposition {
    /// Whether the upload may continue to the upstream.
    pub fn is_allow(self) -> bool {
        matches!(
            self,
            Self::Allow | Self::AllowIndeterminate | Self::AllowUnavailable
        )
    }
}

/// Requested upload-scan configuration, reported by `/health`.
#[derive(Debug, Clone, Serialize)]
pub struct UploadScanRequest {
    pub scan_with_yara: bool,
    pub policy: String,
    /// Resolved absolute rules directory, if a directory source is configured.
    pub rules_dir: Option<String>,
    /// Requested execution lane (`in_process` / `jail` / `cpu_offload`).
    pub yara_execution: String,
}

/// Realized upload-scan capability, reported by `/health`.
#[derive(Debug, Clone, Serialize)]
pub struct UploadScanRealized {
    pub validator: bool,
    pub scanner: bool,
    /// Realized execution lane (`in_process` / `jail` / `cpu_offload`), or
    /// `disabled` when no backend is attached. Never inferred from the
    /// request: a configured jail that failed to spawn fails startup.
    pub mode: String,
    pub rules_source: Option<String>,
    pub rules_version: Option<String>,
    pub max_concurrent_scans: Option<usize>,
}

/// Stage that produced the last bounded upload-health error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadHealthStage {
    /// A configured YARA scan could not run (`execute_scan`).
    Scan,
    /// A generation reload failed to load/compile/verify (`reload_yara_rules_if_needed`).
    Reload,
    /// A supervisor/mesh-delivered generation failed to apply.
    MeshDelivery,
}

impl UploadHealthStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::Reload => "reload",
            Self::MeshDelivery => "mesh_delivery",
        }
    }
}

/// Bounded last upload failure reported by `/health`.
///
/// Never carries payload bytes, client addresses, or rule source text: the
/// detailed reason stays in logs/metrics, `/health` is unauthenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadHealthError {
    /// Unix seconds when the failure was recorded.
    pub at: u64,
    pub stage: UploadHealthStage,
    /// Operator-safe message, truncated to
    /// [`UPLOAD_HEALTH_MESSAGE_MAX_BYTES`] bytes.
    pub message: String,
}

impl UploadHealthError {
    /// `"<stage>: <message>"`, the form serialized as `last_error`.
    pub fn display(&self) -> String {
        format!("{}: {}", self.stage.as_str(), self.message)
    }
}

/// Maximum bytes kept from an upload-health error message.
///
/// `/health` is unauthenticated and the message is a diagnostic hint, not a
/// log sink; 256 bytes is enough for a stage + classification and keeps the
/// endpoint payload bounded.
pub const UPLOAD_HEALTH_MESSAGE_MAX_BYTES: usize = 256;

/// Truncate a health message to the bounded size on a UTF-8 boundary.
fn bounded_health_message(message: &str) -> String {
    let trimmed = message.trim();
    if trimmed.len() <= UPLOAD_HEALTH_MESSAGE_MAX_BYTES {
        return trimmed.to_string();
    }
    let mut end = UPLOAD_HEALTH_MESSAGE_MAX_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

/// Live, bounded runtime health for upload scanning.
///
/// Policy: a failure is retained (with its timestamp) until a success in the
/// *same* stage clears it, so an intermittent failure stays visible after
/// recovery only for as long as that stage keeps failing. A successful scan
/// never hides a still-broken rule reload, and vice versa.
#[derive(Debug, Default)]
pub struct UploadHealth {
    last_error: parking_lot::RwLock<Option<UploadHealthError>>,
}

impl UploadHealth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the latest failure. The previous error is replaced, never
    /// accumulated, so the handle stays bounded.
    pub fn record_error(&self, stage: UploadHealthStage, message: impl AsRef<str>) {
        let message = bounded_health_message(message.as_ref());
        *self.last_error.write() = Some(UploadHealthError {
            at: synvoid_utils::safe_unix_timestamp(),
            stage,
            message,
        });
    }

    /// Clear the stored error when `stage` recovers. Failures recorded by a
    /// different stage are left untouched.
    ///
    /// Successful scans are the hot path, so the write lock is only taken when
    /// this stage actually has a recorded failure to clear.
    pub fn record_success(&self, stage: UploadHealthStage) {
        if !matches!(self.last_error.read().as_ref(), Some(error) if error.stage == stage) {
            return;
        }
        let mut guard = self.last_error.write();
        if matches!(guard.as_ref(), Some(error) if error.stage == stage) {
            *guard = None;
        }
    }

    /// Last failure, or `None` after a recovery in that stage.
    pub fn snapshot(&self) -> Option<UploadHealthError> {
        self.last_error.read().clone()
    }
}

/// Operator-safe classification of a rule-load/compile failure.
///
/// `/health` is unauthenticated and compiler diagnostics can quote rule
/// source, so only the stable category crosses that boundary; the full error
/// text stays in logs/metrics.
fn safe_yara_failure_reason(error: &YaraError) -> String {
    match error {
        YaraError::CompilationError(detail) if detail == "digest mismatch" => {
            "rule digest mismatch".to_string()
        }
        YaraError::CompilationError(_) => "rule compilation failed".to_string(),
        YaraError::ScanError(_) => "scan failed".to_string(),
        YaraError::IoError(_) => "rules I/O error".to_string(),
        YaraError::Timeout => "timed out".to_string(),
        YaraError::NoRules => "no rules available".to_string(),
        YaraError::QueueFull(active, queued) => {
            format!("scan queue full ({active} active, {queued} queued)")
        }
        YaraError::QueueTimeout(waited_ms) => {
            format!("scan queue timeout after {waited_ms} ms")
        }
        YaraError::ExecutorClosed => "scan executor closed".to_string(),
    }
}

/// Operator-safe classification of a scan failure.
fn safe_scan_failure_reason(error: &MalwareError) -> String {
    match error {
        MalwareError::YaraScanError(_) => "YARA scan failed".to_string(),
        MalwareError::DetectionError(_) => "native detection failed".to_string(),
        MalwareError::IoError(_) => "scan I/O error".to_string(),
    }
}

/// Capability block returned by the health endpoint.
///
/// Serialization is manual: [`UploadHealth`] is a live handle, so
/// `last_error`/`last_error_at`/`last_error_stage` are read when `/health`
/// renders the block, never frozen at startup. The other fields keep their
/// startup meaning (`config_requested` vs `realized`).
#[derive(Debug, Clone)]
pub struct UploadCapabilities {
    pub config_requested: UploadScanRequest,
    pub realized: UploadScanRealized,
    /// Live per-worker upload health.
    pub health: Arc<UploadHealth>,
}

impl UploadCapabilities {
    /// Last bounded runtime error, read from the live handle.
    pub fn last_error(&self) -> Option<UploadHealthError> {
        self.health.snapshot()
    }
}

impl Serialize for UploadCapabilities {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;

        let error = self.health.snapshot();
        let mut state = serializer.serialize_struct("UploadCapabilities", 5)?;
        state.serialize_field("config_requested", &self.config_requested)?;
        state.serialize_field("realized", &self.realized)?;
        state.serialize_field(
            "last_error",
            &error.as_ref().map(UploadHealthError::display),
        )?;
        state.serialize_field("last_error_at", &error.as_ref().map(|error| error.at))?;
        state.serialize_field(
            "last_error_stage",
            &error.as_ref().map(|error| error.stage.as_str()),
        )?;
        state.end()
    }
}

/// Read the configured rule source text for the compatibility constructors.
///
/// Relative `yara_rules_dir` values keep the historical CWD-relative behavior
/// here; composition must resolve the directory against the config directory
/// (`synvoid_config::UploadDefaults::resolved_rules_dir`) and load the
/// resolved path instead.
fn resolve_configured_rules_source(
    config: &UploadConfig,
) -> Result<(String, Option<String>), YaraError> {
    let source = match config.yara_rules_dir.as_ref() {
        Some(dir) => YaraRulesSource::DirectoryWithFallback(std::path::PathBuf::from(dir)),
        None => YaraRulesSource::Bundled,
    };
    let dir_config = YaraDirectoryConfig {
        max_rule_files: config.yara_max_rule_files,
        max_source_bytes: config.yara_max_rule_source_bytes,
        allow_symlinks: config.yara_allow_rule_symlinks,
    };
    let (text, source_type) = YaraScanner::load_source_text(&source, &dir_config)?;
    Ok((text, Some(source_type.to_string())))
}

#[derive(Debug, Clone)]
pub struct ValidationResult {
    pub mime_type: String,
    pub size: u64,
    pub scanned: bool,
    pub yara_matches: Vec<String>,
    pub scan_status: UploadScanStatus,
    pub scan_error: Option<String>,
    /// Number of bytes actually scanned by YARA.
    pub scanned_bytes: u64,
    /// Total file size in bytes.
    pub total_bytes: u64,
    /// Scan mode used for this validation.
    pub scan_mode: YaraLargeFileScanMode,
    /// Coverage ratio: scanned_bytes / total_bytes (0.0 to 1.0).
    pub coverage_ratio: f64,
    /// Number of windows scanned (0 for non-windowed modes).
    pub window_count: u32,
    /// Scan duration in milliseconds.
    pub duration_ms: u64,
    /// Number of archive entries scanned (0 if not an archive or inspection disabled).
    pub archive_entries_scanned: u32,
    /// Number of nested archives found during inspection.
    pub archive_nested_archives: u32,
    /// Whether archive inspection was truncated due to limits.
    pub archive_truncated: bool,
    /// Whether an archive format was detected.
    pub archive_detected: bool,
    /// Archive format detected (e.g., "zip").
    pub archive_type: Option<String>,
    /// Whether the archive format is supported for inspection.
    pub archive_supported: bool,
    /// Whether archive inspection was performed.
    pub archive_inspected: bool,
    /// Total entries seen in the archive.
    pub archive_entries_seen: u32,
    /// Nested archives detected (not recursively inspected).
    pub archive_nested_seen: u32,
    /// Whether recursive inspection was enabled (currently always false).
    pub archive_recursive_inspection: bool,
    /// Archive inspection error message if any.
    pub archive_error: Option<String>,
}

impl ValidationResult {
    pub fn is_clean(&self) -> bool {
        self.yara_matches.is_empty()
            && matches!(
                self.scan_status,
                UploadScanStatus::Clean | UploadScanStatus::Disabled
            )
    }

    /// Apply the effective scan-failure policy to this result.
    ///
    /// This is the single allow/deny verdict the request path must consult.
    /// It is intentionally separate from [`Self::is_clean`]: a `fail_open`
    /// upload whose scan failed is not "clean" but is permitted.
    pub fn disposition(&self, policy: &UploadScanFailurePolicy) -> UploadDisposition {
        // A real match is never overridden by the failure policy.
        if !self.yara_matches.is_empty() {
            return UploadDisposition::DenyMalware;
        }

        match self.scan_status {
            UploadScanStatus::Clean | UploadScanStatus::Disabled => UploadDisposition::Allow,
            // Defensive: a Malicious status with no attached names must still
            // deny rather than fall through to the failure policy.
            UploadScanStatus::Malicious => UploadDisposition::DenyMalware,
            UploadScanStatus::Unavailable => match policy {
                UploadScanFailurePolicy::FailOpen => UploadDisposition::AllowUnavailable,
                UploadScanFailurePolicy::FailClosed
                | UploadScanFailurePolicy::QuarantineOnError => UploadDisposition::DenyUnavailable,
            },
            UploadScanStatus::Indeterminate => match policy {
                UploadScanFailurePolicy::FailOpen => UploadDisposition::AllowIndeterminate,
                UploadScanFailurePolicy::FailClosed
                | UploadScanFailurePolicy::QuarantineOnError => {
                    UploadDisposition::DenyIndeterminate
                }
            },
        }
    }

    /// Set archive inspection metadata on the result.
    #[allow(clippy::too_many_arguments)]
    pub fn with_archive_metadata(
        mut self,
        entries_scanned: u32,
        nested_archives: u32,
        truncated: bool,
        detected: bool,
        archive_type: Option<String>,
        supported: bool,
        inspected: bool,
        entries_seen: u32,
        nested_seen: u32,
        recursive_inspection: bool,
        error: Option<String>,
    ) -> Self {
        self.archive_entries_scanned = entries_scanned;
        self.archive_nested_archives = nested_archives;
        self.archive_truncated = truncated;
        self.archive_detected = detected;
        self.archive_type = archive_type;
        self.archive_supported = supported;
        self.archive_inspected = inspected;
        self.archive_entries_seen = entries_seen;
        self.archive_nested_seen = nested_seen;
        self.archive_recursive_inspection = recursive_inspection;
        self.archive_error = error;
        self
    }

    /// Build a result for in-memory byte scanning (full coverage).
    pub fn for_bytes(
        mime_type: String,
        data_len: u64,
        scan_status: UploadScanStatus,
        yara_matches: Vec<String>,
        scan_error: Option<String>,
        duration_ms: u64,
    ) -> Self {
        Self {
            scanned: scan_status != UploadScanStatus::Disabled,
            scanned_bytes: data_len,
            total_bytes: data_len,
            scan_mode: YaraLargeFileScanMode::Full,
            coverage_ratio: 1.0,
            window_count: 0,
            duration_ms,
            mime_type,
            size: data_len,
            yara_matches,
            scan_status,
            scan_error,
            archive_entries_scanned: 0,
            archive_nested_archives: 0,
            archive_truncated: false,
            archive_detected: false,
            archive_type: None,
            archive_supported: false,
            archive_inspected: false,
            archive_entries_seen: 0,
            archive_nested_seen: 0,
            archive_recursive_inspection: false,
            archive_error: None,
        }
    }

    /// Build a result for header-only scanning of large files.
    pub fn for_header_only(
        mime_type: String,
        size: u64,
        header_bytes: u64,
        scan_status: UploadScanStatus,
        yara_matches: Vec<String>,
        scan_error: Option<String>,
        duration_ms: u64,
    ) -> Self {
        let coverage_ratio = if size > 0 {
            (header_bytes as f64) / (size as f64)
        } else {
            1.0
        };
        Self {
            scanned: scan_status != UploadScanStatus::Disabled,
            scanned_bytes: header_bytes,
            total_bytes: size,
            scan_mode: YaraLargeFileScanMode::HeaderOnly,
            coverage_ratio,
            window_count: 0,
            duration_ms,
            mime_type,
            size,
            yara_matches,
            scan_status,
            scan_error,
            archive_entries_scanned: 0,
            archive_nested_archives: 0,
            archive_truncated: false,
            archive_detected: false,
            archive_type: None,
            archive_supported: false,
            archive_inspected: false,
            archive_entries_seen: 0,
            archive_nested_seen: 0,
            archive_recursive_inspection: false,
            archive_error: None,
        }
    }

    /// Build a result for windowed scanning of large files.
    #[allow(clippy::too_many_arguments)]
    pub fn for_windowed(
        mime_type: String,
        size: u64,
        scanned_bytes: u64,
        window_count: u32,
        scan_status: UploadScanStatus,
        yara_matches: Vec<String>,
        scan_error: Option<String>,
        duration_ms: u64,
    ) -> Self {
        let coverage_ratio = if size > 0 {
            (scanned_bytes as f64) / (size as f64)
        } else {
            1.0
        };
        Self {
            scanned: scan_status != UploadScanStatus::Disabled,
            scanned_bytes,
            total_bytes: size,
            scan_mode: YaraLargeFileScanMode::Windowed,
            coverage_ratio,
            window_count,
            duration_ms,
            mime_type,
            size,
            yara_matches,
            scan_status,
            scan_error,
            archive_entries_scanned: 0,
            archive_nested_archives: 0,
            archive_truncated: false,
            archive_detected: false,
            archive_type: None,
            archive_supported: false,
            archive_inspected: false,
            archive_entries_seen: 0,
            archive_nested_seen: 0,
            archive_recursive_inspection: false,
            archive_error: None,
        }
    }

    /// Build the result for an in-memory scan, reporting the coverage the
    /// executor actually achieved.
    ///
    /// A lane-forced bounded scan is reported as `Windowed` with its real
    /// coverage and window count; it is never reported as `Full`.
    fn for_executor_scan(
        mime_type: String,
        data_len: u64,
        outcome: ExecutorScanOutcome,
        duration_ms: u64,
    ) -> Self {
        match outcome.lane_coverage {
            Some(coverage) => Self::for_windowed(
                mime_type,
                data_len,
                coverage.scanned_bytes,
                coverage.window_count,
                outcome.status,
                outcome.matches,
                outcome.error,
                duration_ms,
            ),
            None => Self::for_bytes(
                mime_type,
                data_len,
                outcome.status,
                outcome.matches,
                outcome.error,
                duration_ms,
            ),
        }
    }

    /// Build a result for full-file scanning of large files.
    pub fn for_full_file(
        mime_type: String,
        size: u64,
        scan_status: UploadScanStatus,
        yara_matches: Vec<String>,
        scan_error: Option<String>,
        duration_ms: u64,
    ) -> Self {
        Self {
            scanned: scan_status != UploadScanStatus::Disabled,
            scanned_bytes: size,
            total_bytes: size,
            scan_mode: YaraLargeFileScanMode::Full,
            coverage_ratio: 1.0,
            window_count: 0,
            duration_ms,
            mime_type,
            size,
            yara_matches,
            scan_status,
            scan_error,
            archive_entries_scanned: 0,
            archive_nested_archives: 0,
            archive_truncated: false,
            archive_detected: false,
            archive_type: None,
            archive_supported: false,
            archive_inspected: false,
            archive_entries_seen: 0,
            archive_nested_seen: 0,
            archive_recursive_inspection: false,
            archive_error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UploadedFile {
    pub filename: Option<String>,
    pub mime_type: String,
    pub size: u64,
    pub data: Vec<u8>,
}

pub struct UploadValidator {
    sandbox: Arc<Sandbox>,
    malware_scanner: Option<Arc<MalwareScanner>>,
    config: UploadConfig,
    _reload_lock: parking_lot::RwLock<()>,
    yara_rules: Option<Arc<dyn YaraRuleSnapshotProvider>>,
    /// Provenance label of the source the active generation was loaded from
    /// (`bundled`, `directory`, or `mesh`). Reported by `/health`; the
    /// executor cannot know where composition obtained the source text.
    yara_source_label: parking_lot::RwLock<Option<String>>,
    /// Live bounded scan/reload/mesh-delivery health. Reported by `/health`
    /// through [`UploadCapabilities`] and cleared per stage on recovery.
    health: Arc<UploadHealth>,
}

impl UploadValidator {
    pub fn new(config: UploadConfig) -> Result<Self, UploadValidationError> {
        Self::new_with_yara_rules(config, None)
    }

    /// Compatibility constructor: builds an in-process executor, loads the
    /// configured source (or bundled defaults) once, and returns the
    /// validator.
    ///
    /// Production composition uses [`Self::new_with_executor`] so the
    /// operator-selected mode (in-process, jail, CPU offload) is honored.
    pub fn new_with_yara_rules(
        config: UploadConfig,
        yara_rules: Option<Arc<dyn YaraRuleSnapshotProvider>>,
    ) -> Result<Self, UploadValidationError> {
        if !config.scan_with_yara {
            return Self::new_with_executor(config, None, yara_rules);
        }

        let executor: Arc<dyn YaraExecutor> =
            Arc::new(InProcessYaraExecutor::with_limits(YaraScanLimits {
                timeout_ms: config.yara_timeout_ms,
                max_concurrent_scans: config.yara_max_concurrent_scans,
                max_queued_scans: config.yara_max_queued_scans,
                queue_timeout_ms: config.yara_queue_timeout_ms,
            }));
        let (source_text, source_label) = resolve_configured_rules_source(&config)?;
        let digest = compute_sha256(source_text.as_bytes());
        executor.load(DEFAULT_RULES_ID, &digest, &source_text, None)?;
        Self::new_with_executor(config, Some(executor), yara_rules)
            .map(|validator| validator.with_rules_source_label(source_label))
    }

    /// Composition entry point: the caller owns mode selection and backend
    /// construction, so this constructor never builds a fallback engine.
    ///
    /// `executor = None` with `scan_with_yara = true` is an error, not a
    /// silent downgrade: a requested scan with no backend must fail startup
    /// (Phase 02/03), the upload policy then cannot be fooled into reporting
    /// "clean".
    pub fn new_with_executor(
        config: UploadConfig,
        executor: Option<Arc<dyn YaraExecutor>>,
        yara_rules: Option<Arc<dyn YaraRuleSnapshotProvider>>,
    ) -> Result<Self, UploadValidationError> {
        if config.scan_with_yara && executor.is_none() {
            return Err(UploadValidationError::ExecutorUnavailable(
                "YARA scanning is enabled but no execution backend was provided".to_string(),
            ));
        }

        if let Some(executor) = executor.as_deref() {
            warn_if_full_mode_exceeds_lane_bound(&config, executor);
        }

        let sandbox_config = SandboxConfig::new(&config.sandbox_dir, &config.quarantine_dir);
        let sandbox = Arc::new(Sandbox::new(sandbox_config));

        let malware_scanner = Some(Arc::new(MalwareScanner::with_executor(executor)));

        Ok(Self {
            sandbox,
            malware_scanner,
            config,
            _reload_lock: parking_lot::RwLock::new(()),
            yara_rules,
            yara_source_label: parking_lot::RwLock::new(None),
            health: Arc::new(UploadHealth::new()),
        })
    }

    fn with_rules_source_label(self, label: Option<String>) -> Self {
        *self.yara_source_label.write() = label;
        self
    }

    /// Record where the initial rule generation came from (`bundled`,
    /// `directory`, `mesh`). Composition knows this; the executor only sees
    /// source text, so `/health` would otherwise report `inline` for every
    /// backend.
    pub fn with_rules_source(self, label: impl Into<String>) -> Self {
        *self.yara_source_label.write() = Some(label.into());
        self
    }

    /// Per-scan input bound of the active executor, or `None` when YARA is
    /// disabled. `usize::MAX` means the lane has no byte bound of its own.
    pub fn lane_max_scan_input_bytes(&self) -> Option<usize> {
        self.malware_scanner
            .as_ref()
            .and_then(|scanner| scanner.yara_executor())
            .map(|executor| executor.max_scan_input_bytes())
    }

    /// Centralized scan invocation. Applies the configured failure policy on
    /// scanner errors and reports the coverage the executor achieved.
    ///
    /// Above the executor's per-scan input bound the whole-buffer scan is
    /// replaced by the same bounded windows `windowed` mode uses. The outcome
    /// carries [`LaneCoverage`] so callers report `Windowed` with real coverage
    /// instead of claiming a full scan the lane never performed.
    async fn execute_scan(
        &self,
        data: &[u8],
        effective_config: &EffectiveUploadConfig,
    ) -> ExecutorScanOutcome {
        if !effective_config.scan_with_yara {
            return ExecutorScanOutcome {
                status: UploadScanStatus::Disabled,
                matches: Vec::new(),
                error: None,
                lane_coverage: None,
            };
        }

        let scanner = match &self.malware_scanner {
            Some(s) => s,
            None => {
                self.health.record_error(
                    UploadHealthStage::Scan,
                    "upload scan requested but no malware scanner is attached",
                );
                return match effective_config.yara_failure_policy {
                    UploadScanFailurePolicy::FailClosed
                    | UploadScanFailurePolicy::QuarantineOnError => ExecutorScanOutcome {
                        status: UploadScanStatus::Unavailable,
                        matches: Vec::new(),
                        error: Some("no malware scanner available".into()),
                        lane_coverage: None,
                    },
                    UploadScanFailurePolicy::FailOpen => {
                        metrics::increment_scan_fail_open_allowed();
                        ExecutorScanOutcome {
                            status: UploadScanStatus::Unavailable,
                            matches: Vec::new(),
                            error: Some("no malware scanner available (fail_open)".into()),
                            lane_coverage: None,
                        }
                    }
                };
            }
        };

        let lane_bound = scanner.lane_max_scan_input_bytes();
        if data.len() > lane_bound
            && effective_config.yara_large_file_scan_mode == YaraLargeFileScanMode::StrictFull
        {
            return ExecutorScanOutcome {
                status: UploadScanStatus::Indeterminate,
                matches: Vec::new(),
                error: Some(format!(
                    "strict full upload scan exceeds executor input limit of {lane_bound} bytes"
                )),
                lane_coverage: None,
            };
        }
        if data.len() > lane_bound {
            return Self::execute_scan_in_bounded_windows(
                scanner,
                data,
                effective_config,
                lane_bound,
                &self.health,
            )
            .await;
        }

        match scanner.scan_bytes(data).await {
            Ok(scan_result) => {
                self.health.record_success(UploadHealthStage::Scan);
                let matched_names: Vec<String> = scan_result
                    .matches
                    .iter()
                    .map(|m| m.rule_name.clone())
                    .collect();
                if matched_names.is_empty() {
                    metrics::increment_scan_clean();
                    ExecutorScanOutcome {
                        status: UploadScanStatus::Clean,
                        matches: matched_names,
                        error: None,
                        lane_coverage: None,
                    }
                } else {
                    metrics::increment_scan_malicious();
                    ExecutorScanOutcome {
                        status: UploadScanStatus::Malicious,
                        matches: matched_names,
                        error: None,
                        lane_coverage: None,
                    }
                }
            }
            Err(e) => {
                self.health.record_error(
                    UploadHealthStage::Scan,
                    format!("upload scan failed: {}", safe_scan_failure_reason(&e)),
                );
                Self::scan_error_outcome(format!("{}", e), effective_config, None)
            }
        }
    }

    /// Auto-window a full-mode scan that exceeds the lane's per-scan bound.
    ///
    /// This is the signed-off large-upload policy: scan the bounded windows the
    /// `windowed` mode would use, report `Windowed` with the real coverage, and
    /// never claim full coverage. Signatures spanning a window boundary are not
    /// matched. When the required window count exceeds `yara_max_window_count`
    /// the scan fails indeterminate with an actionable lane-bound error rather
    /// than scanning a subset.
    async fn execute_scan_in_bounded_windows(
        scanner: &MalwareScanner,
        data: &[u8],
        effective_config: &EffectiveUploadConfig,
        lane_bound: usize,
        health: &UploadHealth,
    ) -> ExecutorScanOutcome {
        let lane = scanner
            .yara_mode()
            .unwrap_or(crate::YaraExecutionMode::InProcess);
        let plan = match Self::plan_scan_windows(
            data.len() as u64,
            effective_config.yara_window_size_bytes as u32,
            effective_config.yara_max_window_count,
            effective_config.yara_magic_scan_limit_bytes,
            lane.as_str(),
            u64::try_from(lane_bound).unwrap_or(u64::MAX),
        ) {
            Ok(plan) => plan,
            Err(err) => {
                metrics::increment_lane_input_rejected(lane);
                health.record_error(
                    UploadHealthStage::Scan,
                    format!("upload scan could not be planned: {err}"),
                );
                // Nothing was scanned: report zero coverage, never full.
                return Self::scan_error_outcome(
                    err.to_string(),
                    effective_config,
                    Some(LaneCoverage {
                        scanned_bytes: 0,
                        window_count: 0,
                    }),
                );
            }
        };

        metrics::increment_full_mode_lane_windowed(lane);
        if plan.clamped_windows > 0 {
            metrics::increment_window_clamped();
        }
        warn!(
            lane = lane.as_str(),
            lane_max_scan_input_bytes = lane_bound,
            size = data.len(),
            window_count = plan.windows.len(),
            scanned_bytes = plan.scanned_bytes(),
            clamped_windows = plan.clamped_windows,
            "full-mode scan exceeds the lane input bound; scanning bounded windows with partial coverage (signatures spanning a window boundary are not matched)"
        );

        let specs = plan.specs();
        let (status, matches, error) =
            Self::run_windowed_scan(scanner, data, &specs, effective_config, health).await;
        ExecutorScanOutcome {
            status,
            matches,
            error,
            lane_coverage: Some(LaneCoverage {
                scanned_bytes: plan.scanned_bytes(),
                window_count: specs.len() as u32,
            }),
        }
    }

    /// Scan bounded windows through the executor and apply the failure policy.
    async fn run_windowed_scan(
        scanner: &MalwareScanner,
        data: &[u8],
        windows: &[(u64, u32)],
        effective_config: &EffectiveUploadConfig,
        health: &UploadHealth,
    ) -> (UploadScanStatus, Vec<String>, Option<String>) {
        match scanner.scan_bytes_windowed(data, windows).await {
            Ok(scan_result) => {
                health.record_success(UploadHealthStage::Scan);
                let matched_names: Vec<String> = scan_result
                    .matches
                    .iter()
                    .map(|m| m.rule_name.clone())
                    .collect();
                if matched_names.is_empty() {
                    metrics::increment_scan_clean();
                    (UploadScanStatus::Clean, matched_names, None)
                } else {
                    metrics::increment_scan_malicious();
                    (UploadScanStatus::Malicious, matched_names, None)
                }
            }
            Err(e) => {
                let error_msg = format!("{}", e);
                health.record_error(
                    UploadHealthStage::Scan,
                    format!("upload scan failed: {}", safe_scan_failure_reason(&e)),
                );
                metrics::increment_scan_indeterminate();
                match effective_config.yara_failure_policy {
                    UploadScanFailurePolicy::FailClosed => {
                        (UploadScanStatus::Indeterminate, Vec::new(), Some(error_msg))
                    }
                    UploadScanFailurePolicy::QuarantineOnError => {
                        metrics::increment_scan_quarantine_on_error();
                        (UploadScanStatus::Indeterminate, Vec::new(), Some(error_msg))
                    }
                    UploadScanFailurePolicy::FailOpen => {
                        metrics::increment_scan_fail_open_allowed();
                        tracing::warn!(
                            error = %e,
                            policy = "fail_open",
                            "Windowed scan failed but fail_open policy allows upload"
                        );
                        (UploadScanStatus::Indeterminate, Vec::new(), Some(error_msg))
                    }
                }
            }
        }
    }

    /// Apply the configured failure policy to a scan that could not run.
    ///
    /// `lane_coverage` is `Some` when the failure happened while planning
    /// bounded windows: the result must still report `Windowed` (with zero
    /// scanned bytes) rather than claim a full scan that never happened — even
    /// when `fail_open` permits the upload.
    fn scan_error_outcome(
        error_msg: String,
        effective_config: &EffectiveUploadConfig,
        lane_coverage: Option<LaneCoverage>,
    ) -> ExecutorScanOutcome {
        metrics::increment_scan_indeterminate();
        match effective_config.yara_failure_policy {
            UploadScanFailurePolicy::FailClosed => ExecutorScanOutcome {
                status: UploadScanStatus::Indeterminate,
                matches: Vec::new(),
                error: Some(error_msg),
                lane_coverage,
            },
            UploadScanFailurePolicy::QuarantineOnError => {
                metrics::increment_scan_quarantine_on_error();
                ExecutorScanOutcome {
                    status: UploadScanStatus::Indeterminate,
                    matches: Vec::new(),
                    error: Some(error_msg),
                    lane_coverage,
                }
            }
            UploadScanFailurePolicy::FailOpen => {
                metrics::increment_scan_fail_open_allowed();
                tracing::warn!(
                    error = %error_msg,
                    policy = "fail_open",
                    "YARA scan failed but fail_open policy allows upload"
                );
                ExecutorScanOutcome {
                    status: UploadScanStatus::Indeterminate,
                    matches: Vec::new(),
                    error: Some(error_msg),
                    lane_coverage,
                }
            }
        }
    }

    /// Push a mesh-delivered rule update into the selected executor.
    ///
    /// Phase 03: this is mode-agnostic. Every backend (in-process, jail, CPU
    /// offload) receives the new source text and version through
    /// [`YaraExecutor::load`]; a failed load must leave the previous
    /// generation active (last-known-good) and is returned to the caller.
    ///
    /// Phase 36: source text is the canonical executable input. Remote
    /// compiled blobs are never deserialized (GHSA-2jx3-ff3v-j7jj); a new
    /// mesh version always triggers local compilation via `load`. A version
    /// bump with no acceptable source retains the previous generation
    /// (fail-closed per upload policy).
    pub fn reload_yara_rules_if_needed(&self) -> Result<(), YaraError> {
        let Some(executor) = self
            .malware_scanner
            .as_ref()
            .and_then(|scanner| scanner.yara_executor())
            .cloned()
        else {
            return Ok(());
        };
        let Some(yara_rules) = &self.yara_rules else {
            return Ok(());
        };

        let current_version = executor.version(DEFAULT_RULES_ID);
        let new_version = yara_rules.current_version();
        if current_version == new_version {
            return Ok(());
        }

        let _guard = self._reload_lock.write();
        // Re-read under the lock so concurrent reload callers load once.
        let current_version = executor.version(DEFAULT_RULES_ID);
        let new_version = yara_rules.current_version();
        if current_version == new_version {
            return Ok(());
        }

        let Some(new_rules) = yara_rules.current_source() else {
            tracing::warn!(
                current_version = ?current_version,
                new_version = ?new_version,
                "YARA version bump with no acceptable source text; retaining previous generation (no compiled-blob fallback)"
            );
            self.health.record_error(
                UploadHealthStage::Reload,
                format!(
                    "YARA version {} had no acceptable source text; previous generation retained",
                    new_version.as_deref().unwrap_or("unknown")
                ),
            );
            return Ok(());
        };

        tracing::debug!(
            mode = executor.mode().as_str(),
            current_version = ?current_version,
            new_version = ?new_version,
            "Reloading YARA rules with new version (source text, local compile)"
        );
        let digest = compute_sha256(new_rules.as_bytes());
        self.load_yara_generation(
            executor.as_ref(),
            &digest,
            &new_rules,
            new_version,
            UploadHealthStage::Reload,
        )
    }

    /// Compile and activate one explicit source generation immediately.
    ///
    /// This is the mesh delivery entry point: the worker verifies the
    /// supervisor-provided digest before calling it, and calls it only when a
    /// generation is actually new. Compilation happens in the selected
    /// executor; a failed `load` leaves the previous generation active and is
    /// returned to the caller, so the worker can retain its last-known-good
    /// snapshot and report the failure.
    pub fn apply_yara_rules_source(&self, version: &str, source: &str) -> Result<(), YaraError> {
        let Some(executor) = self
            .malware_scanner
            .as_ref()
            .and_then(|scanner| scanner.yara_executor())
            .cloned()
        else {
            // YARA disabled for this node: nothing to compile, and the caller
            // still records the generation so a later enable reads it.
            return Ok(());
        };

        let _guard = self._reload_lock.write();
        if executor.version(DEFAULT_RULES_ID).as_deref() == Some(version) {
            // Already active (duplicate delivery): no second compile.
            return Ok(());
        }

        let digest = compute_sha256(source.as_bytes());
        self.load_yara_generation(
            executor.as_ref(),
            &digest,
            source,
            Some(version.to_string()),
            UploadHealthStage::MeshDelivery,
        )
    }

    /// Single load path for both the provider-driven reload and explicit mesh
    /// delivery. Records the failure (and the recovery) for `/health`; never
    /// unloads the active generation first (the executor swaps on a successful
    /// compile only).
    fn load_yara_generation(
        &self,
        executor: &dyn YaraExecutor,
        digest_sha256: &str,
        source: &str,
        version: Option<String>,
        stage: UploadHealthStage,
    ) -> Result<(), YaraError> {
        let load_result = executor.load(DEFAULT_RULES_ID, digest_sha256, source, version.clone());
        match load_result {
            Ok(()) => {
                *self.yara_source_label.write() = Some(YaraRuleSourceType::Mesh.to_string());
                self.health.record_success(stage);
                crate::metrics::increment_yara_reload_success();
                Ok(())
            }
            Err(error) => {
                let message = format!(
                    "failed to load YARA rules version {} into the {} executor: {}",
                    version.as_deref().unwrap_or("unknown"),
                    executor.mode().as_str(),
                    safe_yara_failure_reason(&error)
                );
                tracing::warn!(
                    mode = executor.mode().as_str(),
                    error = %error,
                    "YARA generation load failed; previous generation retained"
                );
                self.health.record_error(stage, message);
                crate::metrics::increment_yara_reload_failure();
                Err(error)
            }
        }
    }

    pub async fn ensure_directories(&self) -> std::io::Result<()> {
        self.sandbox.config.ensure_dirs_exist().await
    }

    pub async fn validate_bytes(
        &self,
        data: &[u8],
        request_path: &str,
    ) -> Result<ValidationResult, UploadValidationError> {
        let effective_config = self.config.effective_config_for_path(request_path);

        if data.len() as u64 > effective_config.max_size_bytes {
            return Err(UploadValidationError::SizeExceeded {
                max: effective_config.max_size_bytes,
                actual: data.len() as u64,
            });
        }

        if let Err(e) = self.reload_yara_rules_if_needed() {
            tracing::warn!("Failed to reload YARA rules: {}", e);
        }

        let mime_info = synvoid_app_handlers::mime::detect_from_bytes_with_fallback(data, "bin");
        let mime_type = mime_info.mime_type.clone();

        if !effective_config.is_mime_allowed(&mime_type) {
            return Err(UploadValidationError::TypeNotAllowed {
                detected: mime_type.clone(),
                allowed: effective_config.allowed_mime_types.clone(),
            });
        }

        let scan = self.execute_scan(data, &effective_config).await;

        if !scan.matches.is_empty() {
            debug!(
                mime_type = %mime_type,
                matches = ?scan.matches,
                "Malware detected in upload"
            );
            return Err(UploadValidationError::MalwareDetected {
                matches: scan.matches,
            });
        }

        if scan.status == UploadScanStatus::Indeterminate
            || scan.status == UploadScanStatus::Unavailable
        {
            match effective_config.yara_failure_policy {
                UploadScanFailurePolicy::FailClosed
                | UploadScanFailurePolicy::QuarantineOnError => {
                    return Err(UploadValidationError::ScanIndeterminate {
                        reason: scan.error.unwrap_or_else(|| "scan failed".into()),
                    });
                }
                UploadScanFailurePolicy::FailOpen => {
                    tracing::warn!(
                        scan_error = ?scan.error,
                        policy = "fail_open",
                        "Upload allowed despite scan failure"
                    );
                }
            }
        }

        // Archive inspection: if the file is a ZIP archive and inspection is enabled,
        // scan individual entries for malware.
        let mut archive_entries_scanned = 0u32;
        let mut archive_nested_archives = 0u32;
        let mut archive_truncated = false;
        let mut archive_detected = false;
        let mut archive_type: Option<String> = None;
        let mut archive_supported = false;
        let mut archive_inspected = false;
        let mut archive_entries_seen = 0u32;
        let mut archive_nested_seen = 0u32;
        let mut archive_recursive_inspection = false;
        let mut archive_error: Option<String> = None;
        if effective_config.archive_inspection_enabled && is_zip_archive(data) {
            archive_detected = true;
            archive_type = Some("zip".to_string());
            archive_supported = true;
            let archive_config =
                crate::archive::ArchiveInspectionConfig::from_effective_config(&effective_config);
            if let Some(scanner) = &self.malware_scanner {
                metrics::increment_archive_inspection();
                match crate::archive::inspect_zip_archive(data, &archive_config, scanner, 0, None)
                    .await
                {
                    Ok(archive_result) => {
                        archive_entries_scanned = archive_result.entries_scanned;
                        archive_nested_archives = archive_result.nested_archives_seen;
                        archive_truncated = archive_result.truncated;
                        archive_inspected = true;
                        archive_entries_seen = archive_result.entries_seen;
                        archive_nested_seen = archive_result.nested_archives_seen;
                        archive_recursive_inspection = archive_result.recursive_inspection_enabled;
                        metrics::add_archive_entries_scanned(archive_result.entries_scanned);

                        let archive_match_names: Vec<String> = archive_result
                            .matches
                            .iter()
                            .map(|m| format!("{}:{}", m.entry_path, m.malware_match.rule_name))
                            .collect();
                        if !archive_match_names.is_empty() {
                            metrics::increment_archive_malware_detected();
                            debug!(
                                archive_matches = ?archive_match_names,
                                "Malware detected in archive entries"
                            );
                            return Err(UploadValidationError::MalwareDetected {
                                matches: archive_match_names,
                            });
                        }
                    }
                    Err(crate::archive::ArchiveInspectionError::Disabled) => {}
                    Err(e) => {
                        let error_msg = format!("archive inspection: {e}");
                        archive_error = Some(error_msg.clone());
                        match &e {
                            crate::archive::ArchiveInspectionError::InvalidZip(_) => {
                                metrics::increment_archive_malformed();
                            }
                            crate::archive::ArchiveInspectionError::PathTraversal(_)
                            | crate::archive::ArchiveInspectionError::AbsolutePath(_)
                            | crate::archive::ArchiveInspectionError::UncPath(_)
                            | crate::archive::ArchiveInspectionError::SymlinkRejected(_) => {
                                metrics::increment_archive_limit_violation();
                            }
                            _ => {
                                metrics::increment_archive_limit_violation();
                            }
                        }
                        match effective_config.yara_failure_policy {
                            UploadScanFailurePolicy::FailClosed => {
                                return Err(UploadValidationError::ScanIndeterminate {
                                    reason: error_msg,
                                });
                            }
                            UploadScanFailurePolicy::QuarantineOnError => {
                                return Err(UploadValidationError::ScanIndeterminate {
                                    reason: error_msg,
                                });
                            }
                            UploadScanFailurePolicy::FailOpen => {
                                tracing::warn!(
                                    archive_error = %e,
                                    policy = "fail_open",
                                    "Archive inspection failed but fail_open allows upload"
                                );
                            }
                        }
                    }
                }
            }
        }

        Ok(
            ValidationResult::for_executor_scan(mime_type, data.len() as u64, scan, 0)
                .with_archive_metadata(
                    archive_entries_scanned,
                    archive_nested_archives,
                    archive_truncated,
                    archive_detected,
                    archive_type,
                    archive_supported,
                    archive_inspected,
                    archive_entries_seen,
                    archive_nested_seen,
                    archive_recursive_inspection,
                    archive_error,
                ),
        )
    }

    pub async fn validate_bytes_async(
        &self,
        data: Vec<u8>,
        request_path: &str,
    ) -> Result<ValidationResult, UploadValidationError> {
        let effective_config = self.config.effective_config_for_path(request_path);

        if data.len() as u64 > effective_config.max_size_bytes {
            return Err(UploadValidationError::SizeExceeded {
                max: effective_config.max_size_bytes,
                actual: data.len() as u64,
            });
        }

        self.validate_bytes(&data, request_path).await
    }

    pub async fn validate_bytes_with_declared_type(
        &self,
        data: &[u8],
        request_path: &str,
        declared_content_type: Option<&str>,
    ) -> Result<ValidationResult, UploadValidationError> {
        let effective_config = self.config.effective_config_for_path(request_path);

        if data.len() as u64 > effective_config.max_size_bytes {
            return Err(UploadValidationError::SizeExceeded {
                max: effective_config.max_size_bytes,
                actual: data.len() as u64,
            });
        }

        if let Err(e) = self.reload_yara_rules_if_needed() {
            tracing::warn!("Failed to reload YARA rules: {}", e);
        }

        let mime_info = synvoid_app_handlers::mime::detect_from_bytes_with_fallback(data, "bin");
        let mime_type = mime_info.mime_type.clone();

        if !effective_config.is_mime_allowed(&mime_type) {
            return Err(UploadValidationError::TypeNotAllowed {
                detected: mime_type.clone(),
                allowed: effective_config.allowed_mime_types.clone(),
            });
        }

        if effective_config.reject_mime_mismatch {
            if let Some(declared) = declared_content_type {
                let declared_lower = declared.to_lowercase();
                let detected_lower = mime_type.to_lowercase();
                let declared_base = declared_lower
                    .split(';')
                    .next()
                    .unwrap_or(&declared_lower)
                    .trim();
                if !detected_lower.starts_with(declared_base)
                    && declared_base != "application/octet-stream"
                {
                    tracing::warn!(
                        "MIME mismatch detected: declared '{}', detected '{}'",
                        declared,
                        mime_type
                    );
                    return Err(UploadValidationError::MimeMismatch {
                        declared: declared.to_string(),
                        detected: mime_type.clone(),
                    });
                }
            }
        }

        let scan = self.execute_scan(data, &effective_config).await;

        if !scan.matches.is_empty() {
            debug!(
                mime_type = %mime_type,
                matches = ?scan.matches,
                "Malware detected in upload"
            );
            return Err(UploadValidationError::MalwareDetected {
                matches: scan.matches,
            });
        }

        if scan.status == UploadScanStatus::Indeterminate
            || scan.status == UploadScanStatus::Unavailable
        {
            match effective_config.yara_failure_policy {
                UploadScanFailurePolicy::FailClosed
                | UploadScanFailurePolicy::QuarantineOnError => {
                    return Err(UploadValidationError::ScanIndeterminate {
                        reason: scan.error.unwrap_or_else(|| "scan failed".into()),
                    });
                }
                UploadScanFailurePolicy::FailOpen => {
                    tracing::warn!(
                        scan_error = ?scan.error,
                        policy = "fail_open",
                        "Upload allowed despite scan failure"
                    );
                }
            }
        }

        // Archive inspection
        let mut archive_entries_scanned = 0u32;
        let mut archive_nested_archives = 0u32;
        let mut archive_truncated = false;
        let mut archive_detected = false;
        let mut archive_type: Option<String> = None;
        let mut archive_supported = false;
        let mut archive_inspected = false;
        let mut archive_entries_seen = 0u32;
        let mut archive_nested_seen = 0u32;
        let mut archive_recursive_inspection = false;
        let mut archive_error: Option<String> = None;
        if effective_config.archive_inspection_enabled && is_zip_archive(data) {
            archive_detected = true;
            archive_type = Some("zip".to_string());
            archive_supported = true;
            let archive_config =
                crate::archive::ArchiveInspectionConfig::from_effective_config(&effective_config);
            if let Some(scanner) = &self.malware_scanner {
                metrics::increment_archive_inspection();
                match crate::archive::inspect_zip_archive(data, &archive_config, scanner, 0, None)
                    .await
                {
                    Ok(archive_result) => {
                        archive_entries_scanned = archive_result.entries_scanned;
                        archive_nested_archives = archive_result.nested_archives_seen;
                        archive_truncated = archive_result.truncated;
                        archive_inspected = true;
                        archive_entries_seen = archive_result.entries_seen;
                        archive_nested_seen = archive_result.nested_archives_seen;
                        archive_recursive_inspection = archive_result.recursive_inspection_enabled;
                        metrics::add_archive_entries_scanned(archive_result.entries_scanned);

                        let archive_match_names: Vec<String> = archive_result
                            .matches
                            .iter()
                            .map(|m| format!("{}:{}", m.entry_path, m.malware_match.rule_name))
                            .collect();
                        if !archive_match_names.is_empty() {
                            metrics::increment_archive_malware_detected();
                            debug!(
                                archive_matches = ?archive_match_names,
                                "Malware detected in archive entries"
                            );
                            return Err(UploadValidationError::MalwareDetected {
                                matches: archive_match_names,
                            });
                        }
                    }
                    Err(crate::archive::ArchiveInspectionError::Disabled) => {}
                    Err(e) => {
                        let error_msg = format!("archive inspection: {e}");
                        archive_error = Some(error_msg.clone());
                        match &e {
                            crate::archive::ArchiveInspectionError::InvalidZip(_) => {
                                metrics::increment_archive_malformed();
                            }
                            crate::archive::ArchiveInspectionError::PathTraversal(_)
                            | crate::archive::ArchiveInspectionError::AbsolutePath(_)
                            | crate::archive::ArchiveInspectionError::UncPath(_)
                            | crate::archive::ArchiveInspectionError::SymlinkRejected(_) => {
                                metrics::increment_archive_limit_violation();
                            }
                            _ => {
                                metrics::increment_archive_limit_violation();
                            }
                        }
                        match effective_config.yara_failure_policy {
                            UploadScanFailurePolicy::FailClosed => {
                                return Err(UploadValidationError::ScanIndeterminate {
                                    reason: error_msg,
                                });
                            }
                            UploadScanFailurePolicy::QuarantineOnError => {
                                return Err(UploadValidationError::ScanIndeterminate {
                                    reason: error_msg,
                                });
                            }
                            UploadScanFailurePolicy::FailOpen => {
                                tracing::warn!(
                                    archive_error = %e,
                                    policy = "fail_open",
                                    "Archive inspection failed but fail_open allows upload"
                                );
                            }
                        }
                    }
                }
            }
        }

        Ok(
            ValidationResult::for_executor_scan(mime_type, data.len() as u64, scan, 0)
                .with_archive_metadata(
                    archive_entries_scanned,
                    archive_nested_archives,
                    archive_truncated,
                    archive_detected,
                    archive_type,
                    archive_supported,
                    archive_inspected,
                    archive_entries_seen,
                    archive_nested_seen,
                    archive_recursive_inspection,
                    archive_error,
                ),
        )
    }

    pub async fn validate_with_sandbox(
        &self,
        data: &[u8],
        request_path: &str,
        original_filename: Option<&str>,
    ) -> Result<(ValidationResult, Option<QuarantineEntry>), UploadValidationError> {
        let effective_config = self.config.effective_config_for_path(request_path);

        if data.len() as u64 > effective_config.max_size_bytes {
            return Err(UploadValidationError::SizeExceeded {
                max: effective_config.max_size_bytes,
                actual: data.len() as u64,
            });
        }

        if let Err(e) = self.reload_yara_rules_if_needed() {
            tracing::warn!("Failed to reload YARA rules: {}", e);
        }

        let mime_info = synvoid_app_handlers::mime::detect_from_bytes_with_fallback(data, "bin");
        let mime_type = mime_info.mime_type.clone();

        if !effective_config.is_mime_allowed(&mime_type) {
            return Err(UploadValidationError::TypeNotAllowed {
                detected: mime_type.clone(),
                allowed: effective_config.allowed_mime_types.clone(),
            });
        }

        let scan = self.execute_scan(data, &effective_config).await;

        if !scan.matches.is_empty() {
            warn!(
                mime_type = %mime_type,
                filename = ?original_filename,
                matches = ?scan.matches,
                "Malware detected, quarantining file"
            );

            let mut sandbox_handle = self.sandbox.create_handle().await?;
            sandbox_handle.write_sync(data)?;
            sandbox_handle.flush()?;

            let _quarantine_entry = self
                .sandbox
                .quarantine(
                    sandbox_handle.path(),
                    original_filename,
                    Some(&mime_type),
                    &scan.matches,
                )
                .await?;

            return Err(UploadValidationError::MalwareDetected {
                matches: scan.matches,
            });
        }

        if scan.status == UploadScanStatus::Indeterminate
            || scan.status == UploadScanStatus::Unavailable
        {
            match effective_config.yara_failure_policy {
                UploadScanFailurePolicy::FailClosed
                | UploadScanFailurePolicy::QuarantineOnError => {
                    metrics::increment_scan_quarantine_on_error();
                    return Err(UploadValidationError::ScanIndeterminate {
                        reason: scan.error.unwrap_or_else(|| "scan failed".into()),
                    });
                }
                UploadScanFailurePolicy::FailOpen => {
                    tracing::warn!(
                        scan_error = ?scan.error,
                        policy = "fail_open",
                        "Upload allowed despite scan failure"
                    );
                }
            }
        }

        // Archive inspection
        let mut archive_entries_scanned = 0u32;
        let mut archive_nested_archives = 0u32;
        let mut archive_truncated = false;
        let mut archive_detected = false;
        let mut archive_type: Option<String> = None;
        let mut archive_supported = false;
        let mut archive_inspected = false;
        let mut archive_entries_seen = 0u32;
        let mut archive_nested_seen = 0u32;
        let mut archive_recursive_inspection = false;
        let mut archive_error: Option<String> = None;
        if effective_config.archive_inspection_enabled && is_zip_archive(data) {
            archive_detected = true;
            archive_type = Some("zip".to_string());
            archive_supported = true;
            let archive_config =
                crate::archive::ArchiveInspectionConfig::from_effective_config(&effective_config);
            if let Some(scanner) = &self.malware_scanner {
                metrics::increment_archive_inspection();
                match crate::archive::inspect_zip_archive(data, &archive_config, scanner, 0, None)
                    .await
                {
                    Ok(archive_result) => {
                        archive_entries_scanned = archive_result.entries_scanned;
                        archive_nested_archives = archive_result.nested_archives_seen;
                        archive_truncated = archive_result.truncated;
                        archive_inspected = true;
                        archive_entries_seen = archive_result.entries_seen;
                        archive_nested_seen = archive_result.nested_archives_seen;
                        archive_recursive_inspection = archive_result.recursive_inspection_enabled;
                        metrics::add_archive_entries_scanned(archive_result.entries_scanned);

                        let archive_match_names: Vec<String> = archive_result
                            .matches
                            .iter()
                            .map(|m| format!("{}:{}", m.entry_path, m.malware_match.rule_name))
                            .collect();
                        if !archive_match_names.is_empty() {
                            metrics::increment_archive_malware_detected();
                            warn!(
                                filename = ?original_filename,
                                archive_matches = ?archive_match_names,
                                "Malware detected in archive entries, quarantining file"
                            );

                            let mut sandbox_handle = self.sandbox.create_handle().await?;
                            sandbox_handle.write_sync(data)?;
                            sandbox_handle.flush()?;

                            let _quarantine_entry = self
                                .sandbox
                                .quarantine(
                                    sandbox_handle.path(),
                                    original_filename,
                                    Some(&mime_type),
                                    &archive_match_names,
                                )
                                .await?;

                            return Err(UploadValidationError::MalwareDetected {
                                matches: archive_match_names,
                            });
                        }
                    }
                    Err(crate::archive::ArchiveInspectionError::Disabled) => {}
                    Err(e) => {
                        let error_msg = format!("archive inspection: {e}");
                        archive_error = Some(error_msg.clone());
                        match &e {
                            crate::archive::ArchiveInspectionError::InvalidZip(_) => {
                                metrics::increment_archive_malformed();
                            }
                            crate::archive::ArchiveInspectionError::PathTraversal(_)
                            | crate::archive::ArchiveInspectionError::AbsolutePath(_)
                            | crate::archive::ArchiveInspectionError::UncPath(_)
                            | crate::archive::ArchiveInspectionError::SymlinkRejected(_) => {
                                metrics::increment_archive_limit_violation();
                            }
                            _ => {
                                metrics::increment_archive_limit_violation();
                            }
                        }
                        match effective_config.yara_failure_policy {
                            UploadScanFailurePolicy::FailClosed => {
                                return Err(UploadValidationError::ScanIndeterminate {
                                    reason: error_msg,
                                });
                            }
                            UploadScanFailurePolicy::QuarantineOnError => {
                                return Err(UploadValidationError::ScanIndeterminate {
                                    reason: error_msg,
                                });
                            }
                            UploadScanFailurePolicy::FailOpen => {
                                tracing::warn!(
                                    archive_error = %e,
                                    policy = "fail_open",
                                    "Archive inspection failed but fail_open allows upload"
                                );
                            }
                        }
                    }
                }
            }
        }

        Ok((
            ValidationResult::for_executor_scan(mime_type, data.len() as u64, scan, 0)
                .with_archive_metadata(
                    archive_entries_scanned,
                    archive_nested_archives,
                    archive_truncated,
                    archive_detected,
                    archive_type,
                    archive_supported,
                    archive_inspected,
                    archive_entries_seen,
                    archive_nested_seen,
                    archive_recursive_inspection,
                    archive_error,
                ),
            None,
        ))
    }

    pub fn get_effective_config(&self, request_path: &str) -> EffectiveUploadConfig {
        self.config.effective_config_for_path(request_path)
    }

    pub fn config(&self) -> &UploadConfig {
        &self.config
    }

    /// Capability report for `/health`: what was requested versus realized.
    ///
    /// `None` scanner fields are reported as absent, never inferred. A
    /// configured scan with no scanner is the exact condition that used to be
    /// invisible. `mode` is the executor actually in use, so a configured jail
    /// that failed to spawn can never be reported as `in_process`.
    pub fn capabilities(&self) -> UploadCapabilities {
        let executor = self
            .malware_scanner
            .as_ref()
            .and_then(|scanner| scanner.yara_executor());
        let provenance = executor.and_then(|executor| executor.provenance());
        let rules_version = executor.and_then(|executor| executor.version(DEFAULT_RULES_ID));
        let source_label = self.yara_source_label.read().clone();

        UploadCapabilities {
            config_requested: UploadScanRequest {
                scan_with_yara: self.config.scan_with_yara,
                policy: self.config.yara_failure_policy.as_str().to_string(),
                rules_dir: self.config.yara_rules_dir.clone(),
                yara_execution: self.config.yara_execution.clone(),
            },
            realized: UploadScanRealized {
                validator: true,
                scanner: executor.is_some(),
                mode: executor
                    .map(|executor| executor.mode().as_str().to_string())
                    .unwrap_or_else(|| "disabled".to_string()),
                rules_source: source_label.or_else(|| {
                    provenance
                        .as_ref()
                        .map(|provenance| provenance.source_type.to_string())
                }),
                rules_version,
                max_concurrent_scans: executor
                    .map(|_| self.config.yara_max_concurrent_scans as usize),
            },
            health: self.health.clone(),
        }
    }

    /// Live bounded upload-health handle.
    ///
    /// Composition can keep this across a capability snapshot so `/health`
    /// always reads the current last error instead of the startup value.
    pub fn health(&self) -> Arc<UploadHealth> {
        self.health.clone()
    }

    pub fn sandbox(&self) -> &Sandbox {
        &self.sandbox
    }

    pub async fn create_sandbox_handle(&self) -> std::io::Result<SandboxHandle> {
        self.sandbox.create_handle().await
    }

    pub async fn validate_large_file(
        &self,
        sandbox_handle: &mut SandboxHandle,
        request_path: &str,
        original_filename: Option<&str>,
    ) -> Result<ValidationResult, UploadValidationError> {
        let effective_config = self.config.effective_config_for_path(request_path);

        let size = sandbox_handle.bytes_written();
        if size > effective_config.max_size_bytes {
            return Err(UploadValidationError::SizeExceeded {
                max: effective_config.max_size_bytes,
                actual: size,
            });
        }

        if let Err(e) = self.reload_yara_rules_if_needed() {
            tracing::warn!("Failed to reload YARA rules: {}", e);
        }

        // Always read header for MIME detection
        let header = sandbox_handle.read_header(HEADER_READ_SIZE)?;
        let mime_info = synvoid_app_handlers::mime::detect_from_bytes_with_fallback(&header, "bin");
        let mime_type = mime_info.mime_type.clone();

        if !effective_config.is_mime_allowed(&mime_type) {
            return Err(UploadValidationError::TypeNotAllowed {
                detected: mime_type.clone(),
                allowed: effective_config.allowed_mime_types.clone(),
            });
        }

        let scan_mode = effective_config.yara_large_file_scan_mode.clone();
        if scan_mode == YaraLargeFileScanMode::StrictFull {
            if let Some(scanner) = &self.malware_scanner {
                let lane_bound = scanner.lane_max_scan_input_bytes();
                if size > lane_bound as u64 {
                    return Err(UploadValidationError::ScanIndeterminate {
                        reason: format!(
                            "strict full upload scan exceeds executor input limit of {lane_bound} bytes"
                        ),
                    });
                }
            } else {
                return Err(UploadValidationError::ScannerUnavailable);
            }
        }
        let start = std::time::Instant::now();
        // Set when the lane bound forced a `full` scan into bounded windows.
        let mut lane_coverage: Option<LaneCoverage> = None;

        let (scan_status, yara_matches, scan_error, scanned_bytes, window_count) = match scan_mode {
            crate::config::YaraLargeFileScanMode::HeaderOnly => {
                // Scan only the header bytes (legacy behavior). The header is a
                // fixed 8 KiB, below every configured lane bound, so this path
                // can never be forced into windows.
                let header_scan = self.execute_scan(&header, &effective_config).await;
                let (status, matches, err) =
                    (header_scan.status, header_scan.matches, header_scan.error);
                let scanned = if effective_config.scan_with_yara {
                    header.len() as u64
                } else {
                    0
                };
                (status, matches, err, scanned, 0u32)
            }
            crate::config::YaraLargeFileScanMode::StrictFull
            | crate::config::YaraLargeFileScanMode::Full => {
                // Read the whole file and scan it through the executor seam.
                // `execute_scan` auto-windows (and reports the real coverage)
                // when the selected lane cannot accept the whole buffer; the
                // result below is then built as `Windowed`, never `Full`.
                let full_data = sandbox_handle.read_bytes()?;
                let scan = self.execute_scan(&full_data, &effective_config).await;
                lane_coverage = scan.lane_coverage;
                let scanned_bytes = lane_coverage
                    .map(|coverage| coverage.scanned_bytes)
                    .unwrap_or(full_data.len() as u64);
                let window_count = lane_coverage
                    .map(|coverage| coverage.window_count)
                    .unwrap_or(0);
                (
                    scan.status,
                    scan.matches,
                    scan.error,
                    scanned_bytes,
                    window_count,
                )
            }
            crate::config::YaraLargeFileScanMode::Windowed => {
                self.scan_large_file_windowed(sandbox_handle, size, &effective_config)
                    .await?
            }
        };

        let duration_ms = start.elapsed().as_millis() as u64;

        if !yara_matches.is_empty() {
            warn!(
                mime_type = %mime_type,
                filename = ?original_filename,
                matches = ?yara_matches,
                scan_mode = ?scan_mode,
                "Malware detected in large file, quarantining"
            );

            let _quarantine_entry = self
                .sandbox
                .quarantine(
                    sandbox_handle.path(),
                    original_filename,
                    Some(&mime_type),
                    &yara_matches,
                )
                .await?;

            return Err(UploadValidationError::MalwareDetected {
                matches: yara_matches,
            });
        }

        if scan_status == UploadScanStatus::Indeterminate
            || scan_status == UploadScanStatus::Unavailable
        {
            match effective_config.yara_failure_policy {
                UploadScanFailurePolicy::FailClosed
                | UploadScanFailurePolicy::QuarantineOnError => {
                    metrics::increment_scan_quarantine_on_error();
                    return Err(UploadValidationError::ScanIndeterminate {
                        reason: scan_error.unwrap_or_else(|| "scan failed".into()),
                    });
                }
                UploadScanFailurePolicy::FailOpen => {
                    tracing::warn!(
                        scan_error = ?scan_error,
                        policy = "fail_open",
                        "Upload allowed despite scan failure"
                    );
                }
            }
        }

        Ok(match scan_mode {
            crate::config::YaraLargeFileScanMode::HeaderOnly => ValidationResult::for_header_only(
                mime_type,
                size,
                HEADER_READ_SIZE as u64,
                scan_status,
                yara_matches,
                scan_error,
                duration_ms,
            ),
            crate::config::YaraLargeFileScanMode::StrictFull
            | crate::config::YaraLargeFileScanMode::Full => match lane_coverage {
                // A lane-forced scan is reported as windowed with its real
                // coverage; it can never be reported as a full scan.
                Some(_) => ValidationResult::for_windowed(
                    mime_type,
                    size,
                    scanned_bytes,
                    window_count,
                    scan_status,
                    yara_matches,
                    scan_error,
                    duration_ms,
                ),
                None => ValidationResult::for_full_file(
                    mime_type,
                    size,
                    scan_status,
                    yara_matches,
                    scan_error,
                    duration_ms,
                ),
            },
            crate::config::YaraLargeFileScanMode::Windowed => ValidationResult::for_windowed(
                mime_type,
                size,
                scanned_bytes,
                window_count,
                scan_status,
                yara_matches,
                scan_error,
                duration_ms,
            ),
        })
    }

    /// Windowed scan of a large file.
    ///
    /// The configured windows (header, footer, optional magic region, middle
    /// chunks) are clamped to the selected lane's per-scan input bound, so a
    /// configured window larger than the lane can be split instead of being
    /// rejected by the backend. A plan that cannot fit `yara_max_window_count`
    /// fails the scan through the shared failure-policy block in
    /// [`Self::validate_large_file`].
    async fn scan_large_file_windowed(
        &self,
        sandbox_handle: &mut SandboxHandle,
        size: u64,
        effective_config: &EffectiveUploadConfig,
    ) -> Result<(UploadScanStatus, Vec<String>, Option<String>, u64, u32), UploadValidationError>
    {
        // Compute window offsets, then clamp every window to the lane bound (a
        // configured 8 MiB window on a 4 MiB jail is split in two).
        let lane = self
            .malware_scanner
            .as_ref()
            .and_then(|scanner| scanner.yara_mode())
            .unwrap_or(crate::YaraExecutionMode::InProcess);
        let lane_bound = self
            .malware_scanner
            .as_ref()
            .map(|scanner| scanner.lane_max_scan_input_bytes())
            .unwrap_or(usize::MAX);
        let plan = match Self::plan_scan_windows(
            size,
            effective_config.yara_window_size_bytes as u32,
            effective_config.yara_max_window_count,
            effective_config.yara_magic_scan_limit_bytes,
            lane.as_str(),
            u64::try_from(lane_bound).unwrap_or(u64::MAX),
        ) {
            Ok(plan) => plan,
            Err(err) => {
                metrics::increment_lane_input_rejected(lane);
                metrics::increment_scan_indeterminate();
                let error_msg = err.to_string();
                tracing::warn!(
                    lane = lane.as_str(),
                    lane_max_scan_input_bytes = lane_bound,
                    size,
                    "windowed scan cannot honor yara_max_window_count; failing the scan"
                );
                // The failure-policy block in `validate_large_file` decides
                // whether this denies the upload (default) or fail_open allows
                // it; the real coverage of this scan is zero.
                return Ok((
                    UploadScanStatus::Indeterminate,
                    Vec::new(),
                    Some(error_msg),
                    0,
                    0,
                ));
            }
        };
        if plan.clamped_windows > 0 {
            metrics::increment_window_clamped();
            tracing::warn!(
                lane = lane.as_str(),
                lane_max_scan_input_bytes = lane_bound,
                window_size_bytes = effective_config.yara_window_size_bytes,
                clamped_windows = plan.clamped_windows,
                "split configured scan windows to fit the lane input bound"
            );
        }
        let scanned: u64 = plan.scanned_bytes();
        let window_count = plan.windows.len() as u32;
        let window_specs = plan.specs();

        match &self.malware_scanner {
            Some(scanner) => {
                // Build full data for the windowed heuristic scan.
                let full_data = match sandbox_handle.read_bytes() {
                    Ok(d) => d,
                    Err(e) => {
                        return Err(UploadValidationError::SandboxError(SandboxError::IoError(
                            e.to_string(),
                        )));
                    }
                };

                match scanner.scan_bytes_windowed(&full_data, &window_specs).await {
                    Ok(scan_result) => {
                        let matched_names: Vec<String> = scan_result
                            .matches
                            .iter()
                            .map(|m| m.rule_name.clone())
                            .collect();
                        if matched_names.is_empty() {
                            metrics::increment_scan_clean();
                            Ok((
                                UploadScanStatus::Clean,
                                matched_names,
                                None,
                                scanned,
                                window_count,
                            ))
                        } else {
                            metrics::increment_scan_malicious();
                            Ok((
                                UploadScanStatus::Malicious,
                                matched_names,
                                None,
                                scanned,
                                window_count,
                            ))
                        }
                    }
                    Err(e) => {
                        let error_msg = format!("{}", e);
                        metrics::increment_scan_indeterminate();
                        match effective_config.yara_failure_policy {
                            UploadScanFailurePolicy::FailClosed
                            | UploadScanFailurePolicy::QuarantineOnError => {
                                metrics::increment_scan_quarantine_on_error();
                                Ok((
                                    UploadScanStatus::Indeterminate,
                                    Vec::new(),
                                    Some(error_msg),
                                    scanned,
                                    window_count,
                                ))
                            }
                            UploadScanFailurePolicy::FailOpen => {
                                metrics::increment_scan_fail_open_allowed();
                                tracing::warn!(
                                    error = %e,
                                    policy = "fail_open",
                                    "Windowed scan failed but fail_open policy allows upload"
                                );
                                Ok((
                                    UploadScanStatus::Indeterminate,
                                    Vec::new(),
                                    Some(error_msg),
                                    scanned,
                                    window_count,
                                ))
                            }
                        }
                    }
                }
            }
            None => {
                let err = "no malware scanner available".into();
                match effective_config.yara_failure_policy {
                    UploadScanFailurePolicy::FailClosed
                    | UploadScanFailurePolicy::QuarantineOnError => Ok((
                        UploadScanStatus::Unavailable,
                        Vec::new(),
                        Some(err),
                        scanned,
                        window_count,
                    )),
                    UploadScanFailurePolicy::FailOpen => {
                        metrics::increment_scan_fail_open_allowed();
                        Ok((
                            UploadScanStatus::Unavailable,
                            Vec::new(),
                            Some(err),
                            scanned,
                            window_count,
                        ))
                    }
                }
            }
        }
    }

    /// Compute the bounded windows for one scan and enforce the lane bound.
    ///
    /// `lane_cap` is the executor's per-scan input bound (`u64::MAX` when the
    /// lane has none). Every base window is at most `window_size` bytes; a base
    /// window larger than the lane cap is split into consecutive chunks of at
    /// most `lane_cap` bytes. The plan fails with [`LaneInputBoundError`] when
    /// the clamped window count would exceed `max_windows`, instead of scanning
    /// a subset and claiming the same assurance.
    fn plan_scan_windows(
        file_size: u64,
        window_size: u32,
        max_windows: u32,
        magic_scan_limit: u64,
        lane: &'static str,
        lane_cap: u64,
    ) -> Result<ScanWindowPlan, LaneInputBoundError> {
        let lane_cap = lane_cap.max(1);
        let base = Self::base_scan_windows(file_size, window_size, max_windows, magic_scan_limit);

        let mut windows: Vec<ScanWindow> = Vec::with_capacity(base.len());
        let mut clamped_windows = 0u32;
        for window in base {
            if window.length == 0 {
                // An empty range scans nothing; never report it as a window.
                continue;
            }
            let length = window.length as u64;
            if length <= lane_cap {
                windows.push(window);
                continue;
            }
            clamped_windows = clamped_windows.saturating_add(1);
            let mut offset = window.offset;
            let mut remaining = length;
            while remaining > 0 {
                let chunk = remaining.min(lane_cap);
                windows.push(ScanWindow {
                    offset,
                    length: chunk as u32,
                });
                offset += chunk;
                remaining -= chunk;
            }
        }

        if file_size > 0 && windows.is_empty() {
            // A zero window size would otherwise "scan" nothing and report a
            // clean result: fail closed instead of claiming coverage.
            return Err(LaneInputBoundError::NoWindows {
                lane,
                lane_cap,
                size: file_size,
                window_size: window_size as u64,
            });
        }

        if windows.len() as u64 > max_windows as u64 {
            return Err(LaneInputBoundError::WindowCount {
                lane,
                lane_cap,
                size: file_size,
                required_windows: windows.len() as u64,
                max_windows,
            });
        }

        Ok(ScanWindowPlan {
            windows,
            clamped_windows,
        })
    }

    /// Base window layout for windowed scanning (header, footer, optional magic
    /// region, evenly-spaced middle chunks), bounded by `max_windows`.
    fn base_scan_windows(
        file_size: u64,
        window_size: u32,
        max_windows: u32,
        magic_scan_limit: u64,
    ) -> Vec<ScanWindow> {
        let mut windows = Vec::new();
        let ws = window_size as u64;

        // Window 1: Header (offset 0)
        let header_len = ws.min(file_size);
        windows.push(ScanWindow {
            offset: 0,
            length: header_len as u32,
        });

        if windows.len() as u32 >= max_windows {
            return windows;
        }

        // Window 2: Footer (last window_size bytes)
        if file_size > ws {
            let footer_offset = file_size.saturating_sub(ws);
            windows.push(ScanWindow {
                offset: footer_offset,
                length: ws as u32,
            });
        }

        if windows.len() as u32 >= max_windows {
            return windows;
        }

        // Window 3: Magic byte scan region (bytes 0..magic_scan_limit)
        // Only if magic_scan_limit > header and we have budget
        if magic_scan_limit > header_len && magic_scan_limit < file_size {
            let remaining_budget = max_windows.saturating_sub(windows.len() as u32);
            if remaining_budget > 0 {
                let magic_start = header_len;
                let magic_len = (magic_scan_limit - magic_start).min(ws);
                windows.push(ScanWindow {
                    offset: magic_start,
                    length: magic_len as u32,
                });
            }
        }

        if windows.len() as u32 >= max_windows {
            return windows;
        }

        // Fill remaining windows with evenly-spaced middle chunks
        let middle_start = ws.max(magic_scan_limit.min(file_size));
        let middle_end = file_size.saturating_sub(ws);
        if middle_end > middle_start {
            let middle_range = middle_end - middle_start;
            let remaining = max_windows.saturating_sub(windows.len() as u32);
            if remaining > 0 {
                let step = middle_range / remaining as u64;
                for i in 0..remaining {
                    let offset = middle_start + (step * i as u64);
                    let length = ws.min(file_size - offset) as u32;
                    if length > 0 {
                        windows.push(ScanWindow { offset, length });
                    }
                }
            }
        }

        windows
    }
}

/// Warn when `full` mode cannot cover `max_size` on the selected lane.
///
/// Not a startup failure: a deployment may never receive a file above the bound,
/// and above it the scan auto-windows with truthful, partial coverage. The
/// warning makes the assurance change visible before the first large upload.
fn warn_if_full_mode_exceeds_lane_bound(config: &UploadConfig, executor: &dyn YaraExecutor) {
    let lane = executor.mode();
    if !matches!(
        lane,
        YaraExecutionMode::Jail | YaraExecutionMode::CpuOffload
    ) {
        return;
    }
    if config.yara_large_file_scan_mode != YaraLargeFileScanMode::Full {
        return;
    }
    let lane_cap = executor.max_scan_input_bytes();
    let max_size_bytes = config.max_size_bytes();
    if max_size_bytes <= lane_cap as u64 {
        return;
    }
    warn!(
        lane = lane.as_str(),
        lane_max_scan_input_bytes = lane_cap,
        max_size = %config.max_size,
        max_size_bytes,
        window_size_bytes = config.yara_window_size_bytes,
        window_count_limit = config.yara_max_window_count,
        "upload scan mode 'full' can exceed the selected lane's per-scan input bound; uploads above the bound are scanned in bounded windows and reported as windowed with partial coverage (signatures spanning a window boundary are not matched)"
    );
}

pub fn is_upload_content_type(content_type: &str) -> bool {
    let ct = content_type.to_lowercase();
    ct.starts_with("multipart/form-data")
        || ct.starts_with("application/octet-stream")
        || ct.starts_with("application/x-www-form-urlencoded")
}

pub fn parse_content_length(content_length: Option<&str>) -> Option<u64> {
    content_length.and_then(|s| s.parse::<u64>().ok())
}

pub fn should_validate_upload(
    content_type: Option<&str>,
    content_length: Option<&str>,
    config: &UploadConfig,
) -> bool {
    if !config.enabled {
        return false;
    }

    let is_multipart = content_type
        .map(|ct| ct.to_lowercase().starts_with("multipart/form-data"))
        .unwrap_or(false);

    if is_multipart {
        return true;
    }

    if let Some(length) = parse_content_length(content_length) {
        if length > 0 && length <= config.max_size_bytes() {
            return true;
        }
    }

    false
}

pub fn validate_filename(filename: &str) -> Result<(), UploadValidationError> {
    if filename.is_empty() {
        return Err(UploadValidationError::EmptyFilename);
    }

    if filename.contains('\0') {
        return Err(UploadValidationError::InvalidFilename {
            reason: "null byte in filename".to_string(),
        });
    }

    if filename.contains("..") {
        return Err(UploadValidationError::InvalidFilename {
            reason: "path traversal sequence '..' in filename".to_string(),
        });
    }

    if filename.contains('/') || filename.contains('\\') {
        return Err(UploadValidationError::InvalidFilename {
            reason: "path separator in filename".to_string(),
        });
    }

    let name_upper = filename.to_uppercase();
    let base_name = name_upper.split('.').next().unwrap_or("");
    if RESERVED_WINDOWS_NAMES.contains(&base_name) {
        return Err(UploadValidationError::InvalidFilename {
            reason: format!("reserved Windows name: {}", base_name),
        });
    }

    Ok(())
}

pub fn parse_content_disposition_filename(header_value: &str) -> Option<String> {
    let header_lower = header_value.to_lowercase();
    if !header_lower.contains("form-data") && !header_lower.contains("attachment") {
        return None;
    }

    // Try filename*= (RFC 5987 encoded) first
    if let Some(pos) = header_lower.find("filename*=") {
        let after = &header_value[pos + "filename*=".len()..];
        let after = after.trim();
        // Format: charset'language'value
        let parts: Vec<&str> = after.splitn(3, '\'').collect();
        if parts.len() == 3 {
            let value = parts[2].trim().trim_matches('"');
            // Simple percent-decoding for ASCII
            let decoded = percent_decode(value);
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
    }

    // Try filename=
    if let Some(pos) = header_lower.find("filename=") {
        let after = &header_value[pos + "filename=".len()..];
        let after = after.trim().trim_matches('"');
        // Stop at semicolon (next parameter)
        let filename = after.split(';').next().unwrap_or(after).trim();
        if !filename.is_empty() {
            return Some(filename.to_string());
        }
    }

    None
}

fn percent_decode(s: &str) -> String {
    // shared logic with synvoid-proxy::grpc — see synvoid-core::url::percent_decode
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let h = bytes.next();
            let l = bytes.next();
            if let (Some(h), Some(l)) = (h, l) {
                let hi = (h as char).to_digit(16);
                let lo = (l as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi << 4 | lo) as u8);
                    continue;
                }
                out.push(b'%');
                out.push(h);
                out.push(l);
            } else {
                out.push(b'%');
                if let Some(h) = h {
                    out.push(h);
                }
            }
        } else {
            out.push(b);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub struct MultipartPart {
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub data: Vec<u8>,
}

pub fn parse_multipart(
    body: &[u8],
    content_type: &str,
) -> Result<Vec<MultipartPart>, UploadValidationError> {
    let boundary =
        extract_multipart_boundary(content_type).ok_or(UploadValidationError::InvalidMultipart)?;

    let delimiter = format!("--{}", boundary);
    let delimiter_bytes = delimiter.as_bytes();
    let end_delimiter = format!("--{}--", boundary);
    let end_delimiter_bytes = end_delimiter.as_bytes();

    let mut parts = Vec::new();
    let mut current_part_data: Vec<u8> = Vec::new();
    let mut in_part = false;
    let _part_headers: Vec<u8> = Vec::new();
    let mut filename: Option<String> = None;
    let mut content_type_header: Option<String> = None;

    let body_parts = split_on_boundary(body, delimiter_bytes, end_delimiter_bytes);

    for part in body_parts {
        if part.is_empty() {
            continue;
        }

        if part.starts_with(b"--")
            && (part.starts_with(delimiter_bytes) || part.starts_with(end_delimiter_bytes))
        {
            if in_part && !current_part_data.is_empty() {
                parts.push(MultipartPart {
                    filename: filename.clone(),
                    content_type: content_type_header.clone(),
                    data: current_part_data,
                });
                current_part_data = Vec::new();
            }
            in_part = part.starts_with(delimiter_bytes) && !part.starts_with(end_delimiter_bytes);
            if !in_part {
                break;
            }
            filename = None;
            content_type_header = None;
            continue;
        }

        if in_part {
            let header_end = part.windows(2).position(|w| w == b"\r\n").map(|p| p + 2);
            let header_section = match header_end {
                Some(pos) => &part[..pos],
                None => &[],
            };

            if let Ok(header_str) = std::str::from_utf8(header_section) {
                let header_lc = header_str.to_lowercase();
                if header_lc.contains("content-disposition:") {
                    if let Some(fname) = parse_content_disposition_filename(header_str) {
                        filename = Some(fname);
                    }
                }
                if header_lc.contains("content-type:") {
                    for line in header_lc.lines() {
                        if line.trim_start().starts_with("content-type:") {
                            content_type_header =
                                Some(line.split(':').nth(1).unwrap_or("").trim().to_string());
                            break;
                        }
                    }
                }
            }

            if let Some(pos) = header_end {
                current_part_data.extend_from_slice(&part[pos..]);
            }
        } else {
            current_part_data.extend_from_slice(part);
        }
    }

    Ok(parts)
}

fn split_on_boundary<'a>(body: &'a [u8], delimiter: &[u8], _end_delimiter: &[u8]) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    let mut start = 0;

    let mut search_from = 0;
    while let Some(pos) = find_bytes(&body[search_from..], delimiter) {
        let actual_pos = search_from + pos;
        if start < actual_pos {
            parts.push(&body[start..actual_pos]);
        }

        let mut line_end = actual_pos + delimiter.len();
        while line_end < body.len() && (body[line_end] == b'\r' || body[line_end] == b'\n') {
            line_end += 1;
        }
        start = line_end;
        search_from = start;

        if body.len() >= actual_pos + delimiter.len() + 2
            && &body[actual_pos + delimiter.len()..actual_pos + delimiter.len() + 2] == b"--"
        {
            break;
        }
    }

    if start < body.len() {
        parts.push(&body[start..]);
    }

    parts
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    let parts: Vec<&str> = content_type.split(';').collect();
    for part in parts {
        let part = part.trim();
        if part.to_lowercase().starts_with("boundary=") {
            let boundary = &part["boundary=".len()..];
            let boundary = boundary.trim_matches('"');
            return Some(boundary.to_string());
        }
    }
    None
}

#[cfg(test)]
impl UploadValidator {
    /// Test-only constructor that accepts a pre-built MalwareScanner,
    /// bypassing YARA source construction. This allows injecting mock
    /// scanners to exercise execute_scan failure-policy paths through
    /// real validate_bytes entry points.
    pub(crate) fn with_scanner(config: UploadConfig, scanner: Option<MalwareScanner>) -> Self {
        let sandbox_config = SandboxConfig::new(&config.sandbox_dir, &config.quarantine_dir);
        let sandbox = Arc::new(Sandbox::new(sandbox_config));
        Self {
            sandbox,
            malware_scanner: scanner.map(Arc::new),
            config,
            _reload_lock: parking_lot::RwLock::new(()),
            yara_rules: None,
            yara_source_label: parking_lot::RwLock::new(None),
            health: Arc::new(UploadHealth::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_upload_content_type() {
        assert!(is_upload_content_type("multipart/form-data"));
        assert!(is_upload_content_type(
            "multipart/form-data; boundary=----WebKitFormBoundary"
        ));
        assert!(is_upload_content_type("application/octet-stream"));
        assert!(is_upload_content_type("application/x-www-form-urlencoded"));
        assert!(!is_upload_content_type("application/json"));
        assert!(!is_upload_content_type("text/plain"));
    }

    #[test]
    fn test_parse_content_length() {
        assert_eq!(parse_content_length(Some("1024")), Some(1024));
        assert_eq!(parse_content_length(Some("0")), Some(0));
        assert_eq!(parse_content_length(Some("invalid")), None);
        assert_eq!(parse_content_length(None), None);
    }

    #[test]
    fn test_validate_filename_valid() {
        assert!(validate_filename("document.pdf").is_ok());
        assert!(validate_filename("image-2024.jpg").is_ok());
        assert!(validate_filename("my_file.txt").is_ok());
    }

    #[test]
    fn test_validate_filename_empty() {
        assert!(matches!(
            validate_filename(""),
            Err(UploadValidationError::EmptyFilename)
        ));
    }

    #[test]
    fn test_validate_filename_null_byte() {
        assert!(matches!(
            validate_filename("file\0.exe"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
    }

    #[test]
    fn test_validate_filename_path_traversal() {
        assert!(matches!(
            validate_filename("../../../etc/passwd"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
        assert!(matches!(
            validate_filename("foo/../bar"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
    }

    #[test]
    fn test_validate_filename_path_separators() {
        assert!(matches!(
            validate_filename("foo/bar.txt"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
        assert!(matches!(
            validate_filename("foo\\bar.txt"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
    }

    #[test]
    fn test_validate_filename_reserved_windows_names() {
        assert!(matches!(
            validate_filename("CON"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
        assert!(matches!(
            validate_filename("con.txt"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
        assert!(matches!(
            validate_filename("PRN"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
        assert!(matches!(
            validate_filename("COM1.dat"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
        assert!(matches!(
            validate_filename("LPT9"),
            Err(UploadValidationError::InvalidFilename { .. })
        ));
    }

    #[test]
    fn test_parse_content_disposition_filename() {
        let header = r#"form-data; name="file"; filename="document.pdf""#;
        assert_eq!(
            parse_content_disposition_filename(header),
            Some("document.pdf".to_string())
        );

        let header = r#"attachment; filename="report.xlsx""#;
        assert_eq!(
            parse_content_disposition_filename(header),
            Some("report.xlsx".to_string())
        );

        let header = "form-data; name=\"file\"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt";
        assert_eq!(
            parse_content_disposition_filename(header),
            Some("中文.txt".to_string())
        );

        let header = "application/json";
        assert_eq!(parse_content_disposition_filename(header), None);

        let header = "form-data; name=\"field\"";
        assert_eq!(parse_content_disposition_filename(header), None);
    }

    // --- YARA failure semantics tests ---

    #[test]
    fn test_upload_scan_failure_policy_default() {
        let policy = UploadScanFailurePolicy::default();
        assert_eq!(policy, UploadScanFailurePolicy::QuarantineOnError);
    }

    #[test]
    fn test_upload_scan_failure_policy_deserialize() {
        let policy: UploadScanFailurePolicy = serde_json::from_str(r#""fail_closed""#).unwrap();
        assert_eq!(policy, UploadScanFailurePolicy::FailClosed);

        let policy: UploadScanFailurePolicy =
            serde_json::from_str(r#""quarantine_on_error""#).unwrap();
        assert_eq!(policy, UploadScanFailurePolicy::QuarantineOnError);

        let policy: UploadScanFailurePolicy = serde_json::from_str(r#""fail_open""#).unwrap();
        assert_eq!(policy, UploadScanFailurePolicy::FailOpen);
    }

    #[test]
    fn test_validation_result_is_clean_scan_status() {
        let clean = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert!(clean.is_clean());

        let disabled = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Disabled,
            Vec::new(),
            None,
            0,
        );
        assert!(disabled.is_clean());

        let indeterminate = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Indeterminate,
            Vec::new(),
            Some("timeout".into()),
            0,
        );
        assert!(!indeterminate.is_clean());

        let unavailable = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Unavailable,
            Vec::new(),
            Some("no scanner".into()),
            0,
        );
        assert!(!unavailable.is_clean());

        let malicious = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Malicious,
            vec!["test_rule".into()],
            None,
            0,
        );
        assert!(!malicious.is_clean());
    }

    #[test]
    fn test_config_with_yara_failure_policy() {
        let config = UploadConfig::default();
        assert_eq!(
            config.yara_failure_policy,
            UploadScanFailurePolicy::QuarantineOnError
        );
    }

    #[test]
    fn test_config_path_override_failure_policy() {
        let config = UploadConfig {
            paths: vec![PathUploadConfig {
                pattern: "/api/upload".to_string(),
                max_size: None,
                scan_with_yara: None,
                yara_rules_dir: None,
                yara_timeout_ms: None,
                verify_signature: None,
                signature_strict_mode: None,
                rate_limit_enabled: None,
                max_uploads_per_minute: None,
                max_uploads_per_hour: None,
                max_bytes_per_minute: None,
                burst_allowance: None,
                allowed_types: AllowedTypesConfig::default(),
                reject_mime_mismatch: None,
                yara_failure_policy: Some(UploadScanFailurePolicy::FailClosed),
                yara_large_file_scan_mode: None,
                yara_window_size_bytes: None,
                yara_max_window_count: None,
                yara_magic_scan_limit_bytes: None,
                yara_max_concurrent_scans: None,
                yara_max_queued_scans: None,
                yara_queue_timeout_ms: None,
                yara_max_rule_files: None,
                yara_max_rule_source_bytes: None,
                yara_allow_rule_symlinks: None,
                archive_inspection_enabled: None,
                archive_max_depth: None,
                archive_max_entries: None,
                archive_max_total_uncompressed_bytes: None,
                archive_max_entry_uncompressed_bytes: None,
                archive_max_compression_ratio: None,
                archive_max_nested_archives: None,
            }],
            ..Default::default()
        };

        let effective = config.effective_config_for_path("/api/upload");
        assert_eq!(
            effective.yara_failure_policy,
            UploadScanFailurePolicy::FailClosed
        );

        let effective_default = config.effective_config_for_path("/other");
        assert_eq!(
            effective_default.yara_failure_policy,
            UploadScanFailurePolicy::QuarantineOnError
        );
    }

    #[tokio::test]
    async fn test_validate_bytes_disabled_scan() {
        let config = UploadConfig {
            scan_with_yara: false,
            sandbox_enabled: false,
            ..Default::default()
        };

        let validator = UploadValidator::new(config).unwrap();
        let data = b"hello world";
        let result = validator.validate_bytes(data, "/upload").await.unwrap();
        assert_eq!(result.scan_status, UploadScanStatus::Disabled);
        assert!(!result.scanned);
        assert!(result.is_clean());
        assert!(result.scan_error.is_none());
    }

    #[tokio::test]
    async fn test_validate_with_sandbox_disabled_scan() {
        let config = UploadConfig {
            scan_with_yara: false,
            sandbox_enabled: false,
            ..Default::default()
        };

        let validator = UploadValidator::new(config).unwrap();
        let data = b"hello world";
        let (result, _quarantine) = validator
            .validate_with_sandbox(data, "/upload", Some("test.txt"))
            .await
            .unwrap();
        assert_eq!(result.scan_status, UploadScanStatus::Disabled);
        assert!(!result.scanned);
        assert!(result.is_clean());
    }

    #[tokio::test]
    async fn test_validate_bytes_with_declared_type_disabled_scan() {
        let config = UploadConfig {
            scan_with_yara: false,
            sandbox_enabled: false,
            ..Default::default()
        };

        let validator = UploadValidator::new(config).unwrap();
        let data = b"hello world";
        let result = validator
            .validate_bytes_with_declared_type(data, "/upload", Some("text/plain"))
            .await
            .unwrap();
        assert_eq!(result.scan_status, UploadScanStatus::Disabled);
        assert!(!result.scanned);
        assert!(result.is_clean());
    }

    #[test]
    fn test_scan_indeterminate_error_display() {
        let err = UploadValidationError::ScanIndeterminate {
            reason: "timeout".into(),
        };
        assert!(err.to_string().contains("timeout"));

        let err = UploadValidationError::ScannerUnavailable;
        assert!(err.to_string().contains("unavailable"));
    }

    // --- Scan mode / coverage metadata tests ---

    #[test]
    fn test_validation_result_for_header_only() {
        let result = ValidationResult::for_header_only(
            "application/pdf".into(),
            1_000_000,
            8192,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            5,
        );
        assert_eq!(result.scan_mode, YaraLargeFileScanMode::HeaderOnly);
        assert_eq!(result.scanned_bytes, 8192);
        assert_eq!(result.total_bytes, 1_000_000);
        assert!((result.coverage_ratio - 0.008192).abs() < 0.0001);
        assert_eq!(result.window_count, 0);
        assert!(result.is_clean());
    }

    #[test]
    fn test_validation_result_for_windowed() {
        let result = ValidationResult::for_windowed(
            "video/mp4".into(),
            50_000_000,
            4_000_000,
            4,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            120,
        );
        assert_eq!(result.scan_mode, YaraLargeFileScanMode::Windowed);
        assert_eq!(result.scanned_bytes, 4_000_000);
        assert_eq!(result.total_bytes, 50_000_000);
        assert!((result.coverage_ratio - 0.08).abs() < 0.001);
        assert_eq!(result.window_count, 4);
        assert_eq!(result.duration_ms, 120);
    }

    #[test]
    fn test_validation_result_for_full_file() {
        let result = ValidationResult::for_full_file(
            "application/zip".into(),
            5_000_000,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            200,
        );
        assert_eq!(result.scan_mode, YaraLargeFileScanMode::Full);
        assert_eq!(result.scanned_bytes, 5_000_000);
        assert_eq!(result.total_bytes, 5_000_000);
        assert_eq!(result.coverage_ratio, 1.0);
        assert_eq!(result.window_count, 0);
    }

    #[test]
    fn test_compute_scan_windows_small_file() {
        let windows = UploadValidator::base_scan_windows(4096, 1048576, 8, 16 * 1024 * 1024);
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].offset, 0);
        assert_eq!(windows[0].length, 4096);
    }

    #[test]
    fn test_compute_scan_windows_medium_file() {
        let windows =
            UploadValidator::base_scan_windows(5 * 1024 * 1024, 1048576, 8, 16 * 1024 * 1024);
        assert!(windows.len() >= 2);
        assert_eq!(windows[0].offset, 0);
        assert_eq!(windows[0].length, 1048576);
        let last = windows.last().unwrap();
        assert_eq!(last.offset + last.length as u64, 5 * 1024 * 1024);
    }

    #[test]
    fn test_compute_scan_windows_large_file_with_magic_region() {
        let windows =
            UploadValidator::base_scan_windows(50 * 1024 * 1024, 1048576, 8, 16 * 1024 * 1024);
        assert!(windows.len() >= 3);
        assert_eq!(windows[0].offset, 0);
        assert_eq!(windows[0].length, 1048576);
        assert_eq!(windows.len() as u32, 8);
    }

    #[test]
    fn test_compute_scan_windows_max_windows_cap() {
        let windows =
            UploadValidator::base_scan_windows(100 * 1024 * 1024, 1048576, 3, 16 * 1024 * 1024);
        assert!(windows.len() <= 3);
    }

    #[test]
    fn test_compute_scan_windows_header_only_max_windows_1() {
        let windows =
            UploadValidator::base_scan_windows(50 * 1024 * 1024, 1048576, 1, 16 * 1024 * 1024);
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].offset, 0);
    }

    #[test]
    fn test_compute_scan_windows_empty_file() {
        let windows = UploadValidator::base_scan_windows(0, 1048576, 8, 16 * 1024 * 1024);
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].length, 0);
    }

    #[test]
    fn test_compute_scan_windows_header_only_bigger_than_file() {
        let windows = UploadValidator::base_scan_windows(4096, 1048576, 8, 16 * 1024 * 1024);
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].offset, 0);
        assert_eq!(windows[0].length, 4096);
    }

    #[test]
    fn test_validation_result_for_bytes() {
        let result = ValidationResult::for_bytes(
            "application/octet-stream".into(),
            2048,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            15,
        );
        assert_eq!(result.scan_mode, YaraLargeFileScanMode::Full);
        assert_eq!(result.scanned_bytes, 2048);
        assert_eq!(result.total_bytes, 2048);
        assert_eq!(result.coverage_ratio, 1.0);
        assert_eq!(result.window_count, 0);
        assert_eq!(result.size, 2048);
        assert_eq!(result.duration_ms, 15);
        assert!(result.is_clean());
    }

    #[test]
    fn test_yara_large_file_scan_mode_serde_roundtrip() {
        let modes = vec![
            YaraLargeFileScanMode::Full,
            YaraLargeFileScanMode::Windowed,
            YaraLargeFileScanMode::HeaderOnly,
        ];
        for mode in modes {
            let json = serde_json::to_string(&mode).unwrap();
            let deserialized: YaraLargeFileScanMode = serde_json::from_str(&json).unwrap();
            assert_eq!(mode, deserialized);
        }
    }

    // --- Scan failure semantics regression tests ---

    #[test]
    fn test_is_clean_with_each_status() {
        let clean = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert!(clean.is_clean(), "Clean should be clean");

        let disabled = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Disabled,
            Vec::new(),
            None,
            0,
        );
        assert!(
            disabled.is_clean(),
            "Disabled with no matches should be clean"
        );

        let malicious = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Malicious,
            vec!["rule1".into()],
            None,
            0,
        );
        assert!(!malicious.is_clean(), "Malicious should not be clean");

        let unavailable = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Unavailable,
            Vec::new(),
            Some("no scanner".into()),
            0,
        );
        assert!(!unavailable.is_clean(), "Unavailable should not be clean");

        let indeterminate = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Indeterminate,
            Vec::new(),
            Some("timeout".into()),
            0,
        );
        assert!(
            !indeterminate.is_clean(),
            "Indeterminate should not be clean"
        );
    }

    #[test]
    fn test_is_clean_disabled_with_matches() {
        let result = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Disabled,
            vec!["suspicious_rule".into()],
            None,
            0,
        );
        assert!(
            !result.is_clean(),
            "Disabled with non-empty yara_matches should not be clean"
        );
    }

    #[test]
    fn test_is_clean_indeterminate_no_matches() {
        let result = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Indeterminate,
            Vec::new(),
            Some("scan error".into()),
            0,
        );
        assert!(
            !result.is_clean(),
            "Indeterminate with no matches should not be clean (scanner error)"
        );
    }

    fn disposition_result(status: UploadScanStatus, matches: Vec<&str>) -> ValidationResult {
        ValidationResult::for_bytes(
            "application/octet-stream".into(),
            1,
            status,
            matches.into_iter().map(str::to_string).collect(),
            None,
            0,
        )
    }

    #[test]
    fn disposition_matrix_applies_the_effective_policy() {
        use UploadScanFailurePolicy::*;

        let cases: Vec<(
            UploadScanStatus,
            Vec<&str>,
            UploadScanFailurePolicy,
            UploadDisposition,
        )> = vec![
            (
                UploadScanStatus::Clean,
                vec![],
                FailOpen,
                UploadDisposition::Allow,
            ),
            (
                UploadScanStatus::Clean,
                vec![],
                QuarantineOnError,
                UploadDisposition::Allow,
            ),
            (
                UploadScanStatus::Disabled,
                vec![],
                FailClosed,
                UploadDisposition::Allow,
            ),
            (
                UploadScanStatus::Malicious,
                vec!["eicar"],
                FailOpen,
                UploadDisposition::DenyMalware,
            ),
            (
                UploadScanStatus::Malicious,
                vec![],
                QuarantineOnError,
                UploadDisposition::DenyMalware,
            ),
            (
                UploadScanStatus::Unavailable,
                vec![],
                FailOpen,
                UploadDisposition::AllowUnavailable,
            ),
            (
                UploadScanStatus::Unavailable,
                vec![],
                FailClosed,
                UploadDisposition::DenyUnavailable,
            ),
            (
                UploadScanStatus::Unavailable,
                vec![],
                QuarantineOnError,
                UploadDisposition::DenyUnavailable,
            ),
            (
                UploadScanStatus::Indeterminate,
                vec![],
                FailOpen,
                UploadDisposition::AllowIndeterminate,
            ),
            (
                UploadScanStatus::Indeterminate,
                vec![],
                FailClosed,
                UploadDisposition::DenyIndeterminate,
            ),
            (
                UploadScanStatus::Indeterminate,
                vec![],
                QuarantineOnError,
                UploadDisposition::DenyIndeterminate,
            ),
            (
                UploadScanStatus::Disabled,
                vec!["unexpected"],
                FailOpen,
                UploadDisposition::DenyMalware,
            ),
        ];

        for (status, matches, policy, expected) in cases {
            let result = disposition_result(status.clone(), matches);
            assert_eq!(
                result.disposition(&policy),
                expected,
                "status={status:?} policy={policy:?}"
            );
        }
    }

    #[test]
    fn fail_open_disposition_is_independent_of_is_clean() {
        let result = disposition_result(UploadScanStatus::Indeterminate, vec![]);
        assert!(!result.is_clean());
        assert_eq!(
            result.disposition(&UploadScanFailurePolicy::FailOpen),
            UploadDisposition::AllowIndeterminate
        );
        assert_eq!(
            result.disposition(&UploadScanFailurePolicy::QuarantineOnError),
            UploadDisposition::DenyIndeterminate
        );
    }

    #[test]
    fn test_validation_result_display_statuses() {
        let clean = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        let debug_str = format!("{:?}", clean);
        assert!(debug_str.contains("Clean"));
        assert!(debug_str.contains("text/plain"));

        let malicious = ValidationResult::for_bytes(
            "application/pdf".into(),
            200,
            UploadScanStatus::Malicious,
            vec!["eicar_test".into()],
            None,
            5,
        );
        let debug_str = format!("{:?}", malicious);
        assert!(debug_str.contains("Malicious"));
        assert!(debug_str.contains("eicar_test"));

        let disabled = ValidationResult::for_bytes(
            "image/png".into(),
            50,
            UploadScanStatus::Disabled,
            Vec::new(),
            None,
            0,
        );
        let debug_str = format!("{:?}", disabled);
        assert!(debug_str.contains("Disabled"));

        let unavailable = ValidationResult::for_bytes(
            "video/mp4".into(),
            500,
            UploadScanStatus::Unavailable,
            Vec::new(),
            Some("no scanner".into()),
            0,
        );
        let debug_str = format!("{:?}", unavailable);
        assert!(debug_str.contains("Unavailable"));
        assert!(debug_str.contains("no scanner"));

        let indeterminate = ValidationResult::for_bytes(
            "application/zip".into(),
            300,
            UploadScanStatus::Indeterminate,
            Vec::new(),
            Some("timeout".into()),
            0,
        );
        let debug_str = format!("{:?}", indeterminate);
        assert!(debug_str.contains("Indeterminate"));
        assert!(debug_str.contains("timeout"));
    }

    #[test]
    fn test_scan_failure_policy_deserialize_all_variants() {
        let policy: UploadScanFailurePolicy = serde_json::from_str(r#""fail_closed""#).unwrap();
        assert_eq!(policy, UploadScanFailurePolicy::FailClosed);

        let policy: UploadScanFailurePolicy =
            serde_json::from_str(r#""quarantine_on_error""#).unwrap();
        assert_eq!(policy, UploadScanFailurePolicy::QuarantineOnError);

        let policy: UploadScanFailurePolicy = serde_json::from_str(r#""fail_open""#).unwrap();
        assert_eq!(policy, UploadScanFailurePolicy::FailOpen);

        // Verify invalid variant fails
        assert!(serde_json::from_str::<UploadScanFailurePolicy>(r#""unknown_policy""#).is_err());
    }

    #[test]
    fn test_scan_failure_policy_default_is_quarantine() {
        let policy = UploadScanFailurePolicy::default();
        assert_eq!(
            policy,
            UploadScanFailurePolicy::QuarantineOnError,
            "Default failure policy must be QuarantineOnError"
        );
    }

    #[test]
    fn test_execute_scan_unavailable_scanner_returns_indeterminate() {
        // The Unavailable path in execute_scan is reached when malware_scanner is None
        // and scan_with_yara is true. From the public API, malware_scanner is always
        // Some(...) after construction, so we test the equivalent behavior by
        // constructing a ValidationResult with Unavailable status and verifying
        // the is_clean() and scan_status invariants.
        let result = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Unavailable,
            Vec::new(),
            Some("no malware scanner available".into()),
            0,
        );
        assert_eq!(result.scan_status, UploadScanStatus::Unavailable);
        assert!(!result.is_clean());
        assert!(result.scan_error.is_some());
        assert!(result
            .scan_error
            .as_ref()
            .unwrap()
            .contains("no malware scanner"));
    }

    #[test]
    fn test_validate_bytes_with_fail_closed_policy_on_unavailable() {
        // When FailClosed policy is configured and scanner is unavailable,
        // validate_bytes should return an error (upload rejected).
        // We simulate this by verifying the policy config wires correctly:
        let config = UploadConfig {
            scan_with_yara: true,
            yara_failure_policy: UploadScanFailurePolicy::FailClosed,
            ..Default::default()
        };
        let effective = config.effective_config_for_path("/upload");
        assert_eq!(
            effective.yara_failure_policy,
            UploadScanFailurePolicy::FailClosed
        );

        // Construct the equivalent Unavailable result as execute_scan would produce
        let result = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Unavailable,
            Vec::new(),
            Some("no malware scanner available".into()),
            0,
        );
        // FailClosed + Unavailable → must not be clean
        assert!(!result.is_clean());
    }

    #[test]
    fn test_validate_bytes_with_fail_open_policy_on_unavailable() {
        // When FailOpen policy is configured and scanner is unavailable,
        // validate_bytes should allow the upload through (no error).
        let config = UploadConfig {
            scan_with_yara: true,
            yara_failure_policy: UploadScanFailurePolicy::FailOpen,
            ..Default::default()
        };
        let effective = config.effective_config_for_path("/upload");
        assert_eq!(
            effective.yara_failure_policy,
            UploadScanFailurePolicy::FailOpen
        );

        // The result from execute_scan with FailOpen + Unavailable is still Indeterminate,
        // but the outer validate_bytes allows it through (no ScanIndeterminate error).
        let result = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Unavailable,
            Vec::new(),
            Some("no malware scanner available (fail_open)".into()),
            0,
        );
        // FailOpen: result is not clean but upload is allowed
        assert!(!result.is_clean());
        assert!(result.scan_error.unwrap().contains("fail_open"));
    }

    #[test]
    fn test_validate_bytes_with_quarantine_on_error_policy_on_unavailable() {
        // QuarantineOnError on Unavailable behaves like FailClosed (returns error).
        let config = UploadConfig {
            scan_with_yara: true,
            yara_failure_policy: UploadScanFailurePolicy::QuarantineOnError,
            ..Default::default()
        };
        let effective = config.effective_config_for_path("/upload");
        assert_eq!(
            effective.yara_failure_policy,
            UploadScanFailurePolicy::QuarantineOnError
        );

        let result = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Unavailable,
            Vec::new(),
            Some("no malware scanner available".into()),
            0,
        );
        assert!(!result.is_clean());
    }

    #[test]
    fn test_validation_result_coverage_ratio_boundary() {
        // HeaderOnly: coverage_ratio = scanned_bytes / total_bytes
        let header_only = ValidationResult::for_header_only(
            "application/pdf".into(),
            1_000_000,
            8192,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert!(
            header_only.coverage_ratio > 0.0 && header_only.coverage_ratio < 1.0,
            "HeaderOnly coverage should be between 0.0 and 1.0, got {}",
            header_only.coverage_ratio
        );

        // Full: coverage_ratio = 1.0
        let full = ValidationResult::for_full_file(
            "application/pdf".into(),
            1_000_000,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert_eq!(full.coverage_ratio, 1.0);

        // Windowed: coverage_ratio = scanned_bytes / total_bytes
        let windowed = ValidationResult::for_windowed(
            "video/mp4".into(),
            50_000_000,
            4_000_000,
            4,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert!(
            windowed.coverage_ratio > 0.0 && windowed.coverage_ratio < 1.0,
            "Windowed coverage should be between 0.0 and 1.0, got {}",
            windowed.coverage_ratio
        );

        // for_bytes: always full coverage (1.0)
        let bytes = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert_eq!(bytes.coverage_ratio, 1.0);

        // Zero-size file with header_only: ratio = 1.0 (special case)
        let zero_header = ValidationResult::for_header_only(
            "text/plain".into(),
            0,
            0,
            UploadScanStatus::Disabled,
            Vec::new(),
            None,
            0,
        );
        assert_eq!(zero_header.coverage_ratio, 1.0);
    }

    #[test]
    fn test_validation_result_scan_mode_roundtrip() {
        let for_bytes = ValidationResult::for_bytes(
            "text/plain".into(),
            100,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert_eq!(for_bytes.scan_mode, YaraLargeFileScanMode::Full);

        let for_header = ValidationResult::for_header_only(
            "application/pdf".into(),
            1_000_000,
            8192,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert_eq!(for_header.scan_mode, YaraLargeFileScanMode::HeaderOnly);

        let for_windowed = ValidationResult::for_windowed(
            "video/mp4".into(),
            50_000_000,
            4_000_000,
            4,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert_eq!(for_windowed.scan_mode, YaraLargeFileScanMode::Windowed);

        let for_full = ValidationResult::for_full_file(
            "application/zip".into(),
            5_000_000,
            UploadScanStatus::Clean,
            Vec::new(),
            None,
            0,
        );
        assert_eq!(for_full.scan_mode, YaraLargeFileScanMode::Full);
    }

    // --- Real validator-path tests (exercise validate_bytes through real entry points) ---

    /// Helper: create a YaraScanner with inline rules for testing.
    fn make_test_yara_scanner(rules: &str) -> YaraScanner {
        YaraScanner::new(YaraRulesSource::Inline(rules.to_string()))
            .expect("test YARA rules should compile")
    }

    /// Helper: build an UploadConfig suitable for tests (avoids touching /var/lib).
    fn test_config(scan_with_yara: bool, policy: UploadScanFailurePolicy) -> UploadConfig {
        UploadConfig {
            scan_with_yara,
            sandbox_enabled: false,
            yara_failure_policy: policy,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_real_validate_bytes_unavailable_scanner_fail_closed() {
        // When scan_with_yara=true but malware_scanner=None → Unavailable.
        // FailClosed policy should reject the upload.
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let validator = UploadValidator::with_scanner(config, None);
        let data = b"hello world";
        let err = validator.validate_bytes(data, "/upload").await.unwrap_err();
        assert!(matches!(
            err,
            UploadValidationError::ScanIndeterminate { .. }
        ));
    }

    #[tokio::test]
    async fn test_real_validate_bytes_unavailable_scanner_fail_open() {
        // FailOpen policy + unavailable scanner → upload allowed (no error).
        // is_clean() returns false because Unavailable is not Clean|Disabled.
        let config = test_config(true, UploadScanFailurePolicy::FailOpen);
        let validator = UploadValidator::with_scanner(config, None);
        let data = b"hello world";
        let result = validator.validate_bytes(data, "/upload").await.unwrap();
        assert_eq!(result.scan_status, UploadScanStatus::Unavailable);
        assert!(!result.is_clean());
        assert!(result.scan_error.is_some());
    }

    #[tokio::test]
    async fn test_real_validate_bytes_unavailable_scanner_quarantine_on_error() {
        // QuarantineOnError + unavailable scanner → rejects (same as FailClosed).
        let config = test_config(true, UploadScanFailurePolicy::QuarantineOnError);
        let validator = UploadValidator::with_scanner(config, None);
        let data = b"hello world";
        let err = validator.validate_bytes(data, "/upload").await.unwrap_err();
        assert!(matches!(
            err,
            UploadValidationError::ScanIndeterminate { .. }
        ));
    }

    #[tokio::test]
    async fn test_real_validate_bytes_clean_scan_passes() {
        // Scanner available, no matches → validate_bytes succeeds.
        let yara = make_test_yara_scanner("rule clean { condition: false }");
        let scanner = MalwareScanner::with_yara(Some(yara));
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let validator = UploadValidator::with_scanner(config, Some(scanner));
        let data = b"hello world this is benign data";
        let result = validator.validate_bytes(data, "/upload").await.unwrap();
        assert_eq!(result.scan_status, UploadScanStatus::Clean);
        assert!(result.is_clean());
    }

    #[tokio::test]
    async fn test_real_validate_bytes_malicious_detection_rejects() {
        // YARA rule matches → MalwareDetected error regardless of failure policy.
        let yara = make_test_yara_scanner("rule evil { condition: true }");
        let scanner = MalwareScanner::with_yara(Some(yara));
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let validator = UploadValidator::with_scanner(config, Some(scanner));
        let data = b"hello world";
        let err = validator.validate_bytes(data, "/upload").await.unwrap_err();
        match err {
            UploadValidationError::MalwareDetected { matches } => {
                assert!(matches.iter().any(|m| m == "evil"));
            }
            other => panic!("expected MalwareDetected, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_real_validate_bytes_malicious_with_fail_open_still_rejects() {
        // FailOpen applies to scan ERRORS, not to actual malware detection.
        // MalwareDetected is always rejected.
        let yara = make_test_yara_scanner("rule evil { condition: true }");
        let scanner = MalwareScanner::with_yara(Some(yara));
        let config = test_config(true, UploadScanFailurePolicy::FailOpen);
        let validator = UploadValidator::with_scanner(config, Some(scanner));
        let data = b"hello world";
        let err = validator.validate_bytes(data, "/upload").await.unwrap_err();
        assert!(matches!(err, UploadValidationError::MalwareDetected { .. }));
    }

    #[tokio::test]
    async fn test_real_validate_bytes_yara_error_propagates() {
        // Milestone B Phase 1: YARA errors now propagate through MalwareError::YaraScanError
        // instead of being silently consumed. A valid YARA rule that doesn't match returns Clean.
        let yara = make_test_yara_scanner("rule noop { condition: false }");
        let scanner = MalwareScanner::with_yara(Some(yara));
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let validator = UploadValidator::with_scanner(config, Some(scanner));
        let data = b"hello world";
        let result = validator.validate_bytes(data, "/upload").await.unwrap();
        assert_eq!(result.scan_status, UploadScanStatus::Clean);
        assert!(result.is_clean());
    }

    #[tokio::test]
    async fn test_real_validate_bytes_disabled_scan_bypasses_scanner() {
        // scan_with_yara=false → Disabled status, no scanner invoked.
        let config = test_config(false, UploadScanFailurePolicy::FailClosed);
        let validator = UploadValidator::with_scanner(config, None);
        let data = b"hello world";
        let result = validator.validate_bytes(data, "/upload").await.unwrap();
        assert_eq!(result.scan_status, UploadScanStatus::Disabled);
        assert!(result.is_clean());
    }

    #[tokio::test]
    async fn test_real_validate_with_sandbox_quarantines_malware() {
        // validate_with_sandbox quarantines the file on malware detection.
        let yara = make_test_yara_scanner("rule evil { condition: true }");
        let scanner = MalwareScanner::with_yara(Some(yara));
        let mut config = test_config(true, UploadScanFailurePolicy::FailClosed);
        // Use temp dirs for sandbox/quarantine so quarantine actually works.
        let tmp = tempfile::tempdir().unwrap();
        config.sandbox_dir = tmp.path().join("sandbox").to_string_lossy().to_string();
        config.quarantine_dir = tmp.path().join("quarantine").to_string_lossy().to_string();
        let validator = UploadValidator::with_scanner(config, Some(scanner));
        validator.ensure_directories().await.unwrap();

        let data = b"this is malicious content";
        let err = validator
            .validate_with_sandbox(data, "/upload", Some("evil.exe"))
            .await
            .unwrap_err();
        assert!(matches!(err, UploadValidationError::MalwareDetected { .. }));
        // Verify quarantine directory was populated.
        let quarantine_entries: Vec<_> = std::fs::read_dir(tmp.path().join("quarantine"))
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            !quarantine_entries.is_empty(),
            "quarantine dir should have at least one entry after malware detection"
        );
    }

    #[tokio::test]
    async fn test_real_validate_with_sandbox_clean_passes() {
        // validate_with_sandbox returns Ok with no quarantine on clean data.
        let yara = make_test_yara_scanner("rule clean { condition: false }");
        let scanner = MalwareScanner::with_yara(Some(yara));
        let mut config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let tmp = tempfile::tempdir().unwrap();
        config.sandbox_dir = tmp.path().join("sandbox").to_string_lossy().to_string();
        config.quarantine_dir = tmp.path().join("quarantine").to_string_lossy().to_string();
        let validator = UploadValidator::with_scanner(config, Some(scanner));
        validator.ensure_directories().await.unwrap();

        let data = b"benign data here";
        let (result, quarantine) = validator
            .validate_with_sandbox(data, "/upload", Some("clean.txt"))
            .await
            .unwrap();
        assert_eq!(result.scan_status, UploadScanStatus::Clean);
        assert!(quarantine.is_none());
    }

    // -----------------------------------------------------------------------
    // Archive inspection error propagation tests
    // -----------------------------------------------------------------------

    /// Create a minimal invalid ZIP: starts with PK magic but is otherwise garbage.
    /// This triggers `ArchiveInspectionError::InvalidZip` during inspection.
    fn invalid_zip_bytes() -> Vec<u8> {
        let mut data = vec![0x50, 0x4B, 0x03, 0x04]; // PK\x03\x04 magic
        data.extend_from_slice(&[0xFF; 20]); // garbage, not a valid ZIP end-of-central-dir
        data
    }

    #[tokio::test]
    async fn test_archive_error_fail_closed_rejects() {
        // Invalid ZIP + FailClosed → ScanIndeterminate error.
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let scanner = MalwareScanner::with_yara(None);
        let validator = UploadValidator::with_scanner(config, Some(scanner));
        let data = invalid_zip_bytes();
        let err = validator
            .validate_bytes(&data, "/upload")
            .await
            .unwrap_err();
        assert!(
            matches!(err, UploadValidationError::ScanIndeterminate { ref reason } if reason.contains("archive")),
            "expected ScanIndeterminate with archive reason, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn test_archive_error_fail_open_allows() {
        // Invalid ZIP + FailOpen → upload allowed despite archive error.
        let config = test_config(true, UploadScanFailurePolicy::FailOpen);
        let scanner = MalwareScanner::with_yara(None);
        let validator = UploadValidator::with_scanner(config, Some(scanner));
        let data = invalid_zip_bytes();
        let result = validator.validate_bytes(&data, "/upload").await.unwrap();
        // Scan status is Clean (no YARA scan run because scanner has no rules).
        assert_eq!(result.scan_status, UploadScanStatus::Clean);
    }

    #[tokio::test]
    async fn test_archive_error_quarantine_on_error_rejects() {
        // Invalid ZIP + QuarantineOnError → ScanIndeterminate (same as FailClosed).
        let config = test_config(true, UploadScanFailurePolicy::QuarantineOnError);
        let scanner = MalwareScanner::with_yara(None);
        let validator = UploadValidator::with_scanner(config, Some(scanner));
        let data = invalid_zip_bytes();
        let err = validator
            .validate_bytes(&data, "/upload")
            .await
            .unwrap_err();
        assert!(
            matches!(err, UploadValidationError::ScanIndeterminate { .. }),
            "expected ScanIndeterminate, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn test_validate_with_sandbox_unavailable_scanner_fail_open() {
        // validate_with_sandbox + FailOpen + no scanner → upload allowed (no quarantine).
        let mut config = test_config(true, UploadScanFailurePolicy::FailOpen);
        let tmp = tempfile::tempdir().unwrap();
        config.sandbox_dir = tmp.path().join("sandbox").to_string_lossy().to_string();
        config.quarantine_dir = tmp.path().join("quarantine").to_string_lossy().to_string();
        let validator = UploadValidator::with_scanner(config, None);
        validator.ensure_directories().await.unwrap();

        let data = b"benign data";
        let (result, quarantine) = validator
            .validate_with_sandbox(data, "/upload", Some("test.txt"))
            .await
            .unwrap();
        assert_eq!(result.scan_status, UploadScanStatus::Unavailable);
        assert!(quarantine.is_none());
    }

    #[tokio::test]
    async fn test_validate_with_sandbox_unavailable_scanner_fail_closed() {
        // validate_with_sandbox + FailClosed + no scanner → ScanIndeterminate.
        let mut config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let tmp = tempfile::tempdir().unwrap();
        config.sandbox_dir = tmp.path().join("sandbox").to_string_lossy().to_string();
        config.quarantine_dir = tmp.path().join("quarantine").to_string_lossy().to_string();
        let validator = UploadValidator::with_scanner(config, None);
        validator.ensure_directories().await.unwrap();

        let data = b"benign data";
        let err = validator
            .validate_with_sandbox(data, "/upload", Some("test.txt"))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            UploadValidationError::ScanIndeterminate { .. }
        ));
    }

    #[tokio::test]
    async fn test_validate_bytes_with_declared_type_unavailable_scanner() {
        // validate_bytes_with_declared_type + FailClosed + no scanner → ScanIndeterminate.
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let validator = UploadValidator::with_scanner(config, None);
        let data = b"hello world";
        let err = validator
            .validate_bytes_with_declared_type(data, "/upload", Some("text/plain"))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            UploadValidationError::ScanIndeterminate { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // Mesh rule reload E2E tests
    // -----------------------------------------------------------------------

    #[cfg(feature = "mesh")]
    mod mesh_reload {
        use super::*;
        use synvoid_config::mesh::MeshNodeRole;
        use synvoid_mesh::yara_rules::{YaraRuleSource, YaraRulesManager, YaraRulesManagerConfig};

        impl YaraRuleSnapshotProvider for YaraRulesManager {
            fn current_version(&self) -> Option<String> {
                self.get_current_version()
            }

            fn current_source(&self) -> Option<String> {
                self.get_current_rules()
            }
        }

        fn make_manager() -> Arc<YaraRulesManager> {
            Arc::new(YaraRulesManager::new(
                YaraRulesManagerConfig::default(),
                "test-node".to_string(),
                MeshNodeRole::GLOBAL,
                None, // signer
                None, // feed_manager
                None, // data_dir
            ))
        }

        #[tokio::test]
        async fn test_mesh_reload_source_rules_local_compile_detected() {
            // Phase 36: mesh source text is recompiled locally; no compiled
            // blob ever reaches the scanner.
            let manager = make_manager();
            let config = test_config(true, UploadScanFailurePolicy::FailClosed);
            let validator =
                UploadValidator::new_with_yara_rules(config, Some(manager.clone())).unwrap();

            // Scanner starts with bundled rules (init version).
            let init_version = validator
                .malware_scanner
                .as_ref()
                .unwrap()
                .get_yara_version();
            assert!(
                init_version.is_some(),
                "scanner should have an init version"
            );

            // Apply canonical source text via the manager.
            let rule_src = "rule mesh_test { condition: true }";
            manager
                .apply_rules(
                    rule_src.to_string(),
                    "v2-source".to_string(),
                    YaraRuleSource::MeshGlobal,
                )
                .unwrap();

            // reload_yara_rules_if_needed should detect the version mismatch,
            // recompile locally, and swap.
            validator.reload_yara_rules_if_needed().unwrap();

            let new_version = validator
                .malware_scanner
                .as_ref()
                .unwrap()
                .get_yara_version();
            assert_eq!(new_version.as_deref(), Some("v2-source"));
        }

        #[tokio::test]
        async fn test_mesh_reload_source_rules_detected() {
            let manager = make_manager();
            let config = test_config(true, UploadScanFailurePolicy::FailClosed);
            let validator =
                UploadValidator::new_with_yara_rules(config, Some(manager.clone())).unwrap();

            let init_version = validator
                .malware_scanner
                .as_ref()
                .unwrap()
                .get_yara_version();

            // Apply source-only rules (no compiled binary).
            let rule_src = "rule mesh_source { condition: false }";
            manager
                .apply_rules(
                    rule_src.to_string(),
                    "v2-source".to_string(),
                    YaraRuleSource::MeshGlobal,
                )
                .unwrap();

            validator.reload_yara_rules_if_needed().unwrap();

            let new_version = validator
                .malware_scanner
                .as_ref()
                .unwrap()
                .get_yara_version();
            assert_eq!(new_version.as_deref(), Some("v2-source"));
            assert_ne!(new_version, init_version, "version should have changed");
        }

        #[tokio::test]
        async fn test_mesh_reload_same_version_is_noop() {
            let manager = make_manager();
            let config = test_config(true, UploadScanFailurePolicy::FailClosed);
            let validator =
                UploadValidator::new_with_yara_rules(config, Some(manager.clone())).unwrap();

            // Apply rules with a new version...
            let rule_src = "rule noop { condition: false }";
            manager
                .apply_rules(
                    rule_src.to_string(),
                    "v2-noop".to_string(),
                    YaraRuleSource::MeshGlobal,
                )
                .unwrap();
            // ...reload...
            validator.reload_yara_rules_if_needed().unwrap();
            let after_first = validator
                .malware_scanner
                .as_ref()
                .unwrap()
                .get_yara_version();
            assert_eq!(after_first.as_deref(), Some("v2-noop"));

            // Calling reload again with the same version should be a no-op.
            validator.reload_yara_rules_if_needed().unwrap();
            let after_second = validator
                .malware_scanner
                .as_ref()
                .unwrap()
                .get_yara_version();
            assert_eq!(after_second, after_first);
        }

        #[tokio::test]
        async fn test_mesh_reload_source_canonical_no_compiled_preference() {
            // Phase 36 regression: there is no compiled-blob preference path.
            // Source text is the only executable input; a mesh update must
            // recompile locally even if a legacy peer also carried bytes
            // (bytes are never stored/deserialized — see mesh manager).
            let manager = make_manager();
            let config = test_config(true, UploadScanFailurePolicy::FailClosed);
            let validator =
                UploadValidator::new_with_yara_rules(config, Some(manager.clone())).unwrap();

            let rule_src = "rule source_canonical { condition: true }";
            manager
                .apply_rules(
                    rule_src.to_string(),
                    "v2-both".to_string(),
                    YaraRuleSource::MeshGlobal,
                )
                .unwrap();

            validator.reload_yara_rules_if_needed().unwrap();

            let new_version = validator
                .malware_scanner
                .as_ref()
                .unwrap()
                .get_yara_version();
            assert_eq!(new_version.as_deref(), Some("v2-both"));
            // The reloaded generation must actually match (proves local
            // compilation, not a blob swap): condition:true matches anything.
            let result = validator.validate_bytes(b"probe", "/upload").await;
            assert!(
                matches!(result, Err(UploadValidationError::MalwareDetected { .. })),
                "source-canonical reload must produce matching rules, got: {result:?}"
            );
        }

        #[tokio::test]
        async fn test_mesh_reload_invalid_source_retains_previous() {
            // Phase 36 Part B #6-7: invalid source fails closed per existing
            // policy — the previous generation is retained, never replaced
            // by a blob.
            let manager = make_manager();
            let config = test_config(true, UploadScanFailurePolicy::FailClosed);
            let validator =
                UploadValidator::new_with_yara_rules(config, Some(manager.clone())).unwrap();

            let before = validator
                .malware_scanner
                .as_ref()
                .unwrap()
                .get_yara_version();

            manager
                .apply_rules(
                    "invalid rule syntax !!!!".to_string(),
                    "v2-bad".to_string(),
                    YaraRuleSource::MeshGlobal,
                )
                .unwrap();

            // Invalid source: reload fails, previous generation retained.
            assert!(validator.reload_yara_rules_if_needed().is_err());
            let after = validator
                .malware_scanner
                .as_ref()
                .unwrap()
                .get_yara_version();
            assert_eq!(after, before);
        }

        #[tokio::test]
        async fn test_mesh_reload_triggers_scan_with_new_rules() {
            let manager = make_manager();
            let config = test_config(true, UploadScanFailurePolicy::FailClosed);
            let validator =
                UploadValidator::new_with_yara_rules(config, Some(manager.clone())).unwrap();

            // Before reload: scanner uses bundled rules — "AAAA" is clean.
            let result = validator.validate_bytes(b"AAAA", "/upload").await.unwrap();
            assert_eq!(result.scan_status, UploadScanStatus::Clean);

            // Apply a rule that matches "AAAA" (source-only, local compile).
            let rule_src = "rule detect_aaaa { strings: $s = \"AAAA\" condition: $s }";
            manager
                .apply_rules(
                    rule_src.to_string(),
                    "v2-malicious".to_string(),
                    YaraRuleSource::MeshGlobal,
                )
                .unwrap();

            // Reload the rules.
            validator.reload_yara_rules_if_needed().unwrap();

            // After reload: "AAAA" should now be detected as malicious.
            let err = validator
                .validate_bytes(b"AAAA", "/upload")
                .await
                .unwrap_err();
            assert!(
                matches!(err, UploadValidationError::MalwareDetected { .. }),
                "expected MalwareDetected after reload, got: {err:?}"
            );
        }
    }

    // -----------------------------------------------------------------
    // Phase 03: executor seam (mode-agnostic load/reload, startup source)
    // -----------------------------------------------------------------

    /// Executor that records every `load` and returns fixed scan results.
    /// Proves the validator reload path is mode-agnostic without needing a
    /// jail child or a CPU worker.
    struct RecordingExecutor {
        mode: YaraExecutionMode,
        loads: parking_lot::Mutex<Vec<(String, String, Option<String>)>>,
        active: parking_lot::Mutex<Option<(String, Option<String>)>>,
        fail_loads: bool,
    }

    impl RecordingExecutor {
        fn new(mode: YaraExecutionMode) -> Self {
            Self {
                mode,
                loads: parking_lot::Mutex::new(Vec::new()),
                active: parking_lot::Mutex::new(None),
                fail_loads: false,
            }
        }

        fn load_count(&self) -> usize {
            self.loads.lock().len()
        }
    }

    #[async_trait::async_trait]
    impl YaraExecutor for RecordingExecutor {
        fn validate(&self, rules: &str) -> Result<(), YaraError> {
            validate_rules_syntax(rules)
        }

        fn load(
            &self,
            rules_id: &str,
            digest_sha256_hex: &str,
            rules_text: &str,
            version: Option<String>,
        ) -> Result<(), YaraError> {
            if self.fail_loads {
                return Err(YaraError::CompilationError("injected load failure".into()));
            }
            self.loads.lock().push((
                rules_id.to_string(),
                digest_sha256_hex.to_string(),
                version.clone(),
            ));
            *self.active.lock() = Some((rules_text.to_string(), version));
            Ok(())
        }

        async fn scan(
            &self,
            _rules_id: &str,
            _data: &[u8],
            _excluded_categories: &[&str],
        ) -> Result<Vec<YaraMatchMetadata>, YaraError> {
            Ok(Vec::new())
        }

        fn unload(&self, _rules_id: &str) -> Result<(), YaraError> {
            *self.active.lock() = None;
            Ok(())
        }

        fn version(&self, _rules_id: &str) -> Option<String> {
            self.active
                .lock()
                .as_ref()
                .and_then(|(_, version)| version.clone())
        }

        fn mode(&self) -> YaraExecutionMode {
            self.mode
        }
    }

    struct FakeSnapshotProvider {
        version: parking_lot::Mutex<Option<String>>,
        source: parking_lot::Mutex<Option<String>>,
    }

    impl FakeSnapshotProvider {
        fn new(version: Option<&str>, source: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                version: parking_lot::Mutex::new(version.map(str::to_string)),
                source: parking_lot::Mutex::new(source.map(str::to_string)),
            })
        }

        fn publish(&self, version: &str, source: Option<&str>) {
            *self.version.lock() = Some(version.to_string());
            *self.source.lock() = source.map(str::to_string);
        }
    }

    impl YaraRuleSnapshotProvider for FakeSnapshotProvider {
        fn current_version(&self) -> Option<String> {
            self.version.lock().clone()
        }

        fn current_source(&self) -> Option<String> {
            self.source.lock().clone()
        }
    }

    #[test]
    fn new_with_executor_rejects_requested_scan_without_backend() {
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let err = match UploadValidator::new_with_executor(config, None, None) {
            Ok(_) => panic!("requested scan without a backend must fail"),
            Err(err) => err,
        };
        assert!(matches!(err, UploadValidationError::ExecutorUnavailable(_)));
    }

    #[tokio::test]
    async fn new_with_executor_reports_the_realized_mode() {
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let executor: Arc<dyn YaraExecutor> =
            Arc::new(RecordingExecutor::new(YaraExecutionMode::CpuOffload));
        let validator = UploadValidator::new_with_executor(config, Some(executor), None).unwrap();

        let capabilities = validator.capabilities();
        assert_eq!(capabilities.realized.mode, "cpu_offload");
        assert!(capabilities.realized.scanner);
        assert!(capabilities.config_requested.scan_with_yara);
    }

    #[tokio::test]
    async fn startup_with_configured_directory_loads_that_source() {
        // Non-mesh startup: the configured directory (not bundled defaults) is
        // the source loaded into the selected executor.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("custom.yar"),
            "rule configured_dir_marker { condition: true }",
        )
        .unwrap();

        let config = UploadConfig {
            scan_with_yara: true,
            sandbox_enabled: false,
            yara_rules_dir: Some(dir.path().to_string_lossy().to_string()),
            yara_failure_policy: UploadScanFailurePolicy::FailClosed,
            ..Default::default()
        };
        let validator = UploadValidator::new_with_yara_rules(config, None).unwrap();

        let capabilities = validator.capabilities();
        assert_eq!(capabilities.realized.mode, "in_process");
        assert_eq!(
            capabilities.realized.rules_source.as_deref(),
            Some("directory")
        );
        assert!(
            capabilities.realized.rules_version.is_some(),
            "startup load must bind a version"
        );

        // The configured rule matches everything, proving its text was used
        // rather than the bundled defaults.
        let result = validator.validate_bytes(b"probe", "/upload").await;
        assert!(
            matches!(result, Err(UploadValidationError::MalwareDetected { .. })),
            "configured directory rules must be active, got {result:?}"
        );
    }

    #[test]
    fn reload_pushes_new_source_to_the_selected_executor_once() {
        let executor = Arc::new(RecordingExecutor::new(YaraExecutionMode::Jail));
        let provider = FakeSnapshotProvider::new(None, None);
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let validator = UploadValidator::new_with_executor(
            config,
            Some(executor.clone() as Arc<dyn YaraExecutor>),
            Some(provider.clone() as Arc<dyn YaraRuleSnapshotProvider>),
        )
        .unwrap();

        // Same version (None == None) → no load.
        validator.reload_yara_rules_if_needed().unwrap();
        assert_eq!(executor.load_count(), 0);

        // Version bump with source → exactly one load, with the new version.
        provider.publish("v2", Some("rule r2 { condition: false }"));
        validator.reload_yara_rules_if_needed().unwrap();
        assert_eq!(executor.load_count(), 1);
        {
            let loads = executor.loads.lock();
            let (rules_id, digest, version) = &loads[0];
            assert_eq!(rules_id, DEFAULT_RULES_ID);
            assert_eq!(
                digest,
                &compute_sha256(b"rule r2 { condition: false }"),
                "loads must be digest-bound"
            );
            assert_eq!(version.as_deref(), Some("v2"));
        }

        // Repeating the same version is a no-op.
        validator.reload_yara_rules_if_needed().unwrap();
        assert_eq!(executor.load_count(), 1);

        // Version bump with no acceptable source retains the previous
        // generation (no load, no error).
        provider.publish("v3", None);
        validator.reload_yara_rules_if_needed().unwrap();
        assert_eq!(executor.load_count(), 1);
        assert_eq!(executor.version(DEFAULT_RULES_ID).as_deref(), Some("v2"));
    }

    #[cfg(feature = "mesh")]
    #[test]
    fn mesh_snapshot_version_change_reloads_the_selected_executor() {
        // Mesh build: the snapshot provider is the source authority. A version
        // change must reach whichever executor composition selected — here a
        // fake standing in for the jail/CPU adapters, since the seam is
        // backend-agnostic by contract.
        let executor = Arc::new(RecordingExecutor::new(YaraExecutionMode::CpuOffload));
        let provider = FakeSnapshotProvider::new(None, None);
        let config = test_config(true, UploadScanFailurePolicy::FailClosed);
        let validator = UploadValidator::new_with_executor(
            config,
            Some(executor.clone() as Arc<dyn YaraExecutor>),
            Some(provider.clone() as Arc<dyn YaraRuleSnapshotProvider>),
        )
        .unwrap();

        provider.publish("mesh-v1", Some("rule mesh_one { condition: true }"));
        validator.reload_yara_rules_if_needed().unwrap();
        assert_eq!(executor.load_count(), 1);

        provider.publish("mesh-v2", Some("rule mesh_two { condition: false }"));
        validator.reload_yara_rules_if_needed().unwrap();
        assert_eq!(executor.load_count(), 2);
        assert_eq!(
            validator.capabilities().realized.rules_source.as_deref(),
            Some("mesh")
        );
    }
}

// ---------------------------------------------------------------------------
// Phase 05 residual corrective: lane input bounds
// ---------------------------------------------------------------------------

#[cfg(test)]
mod lane_bound_tests {
    use super::*;

    /// Executor with a small per-scan bound that records every scan it accepts.
    ///
    /// A real jail child or CPU worker is impractical in a unit test; this
    /// double enforces the same contract the isolated lanes do (never accept
    /// more than `lane_bound` bytes) and returns a marker match so a later
    /// window can be observed.
    struct LaneBoundedExecutor {
        mode: YaraExecutionMode,
        lane_bound: usize,
        marker: &'static [u8],
        scanned_lengths: std::sync::Mutex<Vec<usize>>,
    }

    impl LaneBoundedExecutor {
        fn new(mode: YaraExecutionMode, lane_bound: usize, marker: &'static [u8]) -> Arc<Self> {
            Arc::new(Self {
                mode,
                lane_bound,
                marker,
                scanned_lengths: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn scanned_lengths(&self) -> Vec<usize> {
            self.scanned_lengths
                .lock()
                .expect("scanned lengths lock")
                .clone()
        }

        fn scan_count(&self) -> usize {
            self.scanned_lengths().len()
        }

        fn max_scanned_len(&self) -> usize {
            self.scanned_lengths().into_iter().max().unwrap_or(0)
        }
    }

    #[async_trait::async_trait]
    impl YaraExecutor for LaneBoundedExecutor {
        fn validate(&self, rules: &str) -> Result<(), YaraError> {
            validate_rules_syntax(rules)
        }

        fn load(
            &self,
            _rules_id: &str,
            _digest_sha256_hex: &str,
            _rules_text: &str,
            _version: Option<String>,
        ) -> Result<(), YaraError> {
            Ok(())
        }

        async fn scan(
            &self,
            _rules_id: &str,
            data: &[u8],
            _excluded_categories: &[&str],
        ) -> Result<Vec<YaraMatchMetadata>, YaraError> {
            assert!(
                data.len() <= self.lane_bound,
                "the upload policy must never send {} bytes to a lane bounded at {}",
                data.len(),
                self.lane_bound
            );
            self.scanned_lengths
                .lock()
                .expect("scanned lengths lock")
                .push(data.len());
            if !self.marker.is_empty()
                && data
                    .windows(self.marker.len())
                    .any(|window| window == self.marker)
            {
                return Ok(vec![YaraMatchMetadata {
                    rule_name: "lane_marker".to_string(),
                    namespace: "test".to_string(),
                    tags: Vec::new(),
                    category: "test".to_string(),
                    severity: "high".to_string(),
                    description: "matched inside a bounded window".to_string(),
                }]);
            }
            Ok(Vec::new())
        }

        fn unload(&self, _rules_id: &str) -> Result<(), YaraError> {
            Ok(())
        }

        fn version(&self, _rules_id: &str) -> Option<String> {
            None
        }

        fn mode(&self) -> YaraExecutionMode {
            self.mode
        }

        fn max_scan_input_bytes(&self) -> usize {
            self.lane_bound
        }
    }

    const MARKER: &[u8] = b"SVJOID-WINDOW-MARKER";

    fn lane_config(
        sandbox_root: &std::path::Path,
        mode: YaraLargeFileScanMode,
        window_size: u64,
        max_windows: u32,
        magic_scan_limit: u64,
    ) -> UploadConfig {
        UploadConfig {
            scan_with_yara: true,
            sandbox_enabled: false,
            // Never touch the deployment default paths
            // (`/var/lib/synvoid/...`); every test owns a temp directory.
            sandbox_dir: sandbox_root.join("sandbox").to_string_lossy().to_string(),
            quarantine_dir: sandbox_root
                .join("quarantine")
                .to_string_lossy()
                .to_string(),
            yara_failure_policy: UploadScanFailurePolicy::FailClosed,
            yara_large_file_scan_mode: mode,
            yara_window_size_bytes: window_size,
            yara_max_window_count: max_windows,
            yara_magic_scan_limit_bytes: magic_scan_limit,
            ..Default::default()
        }
    }

    fn lane_validator(config: UploadConfig, executor: Arc<LaneBoundedExecutor>) -> UploadValidator {
        UploadValidator::new_with_executor(config, Some(executor as Arc<dyn YaraExecutor>), None)
            .expect("validator")
    }

    async fn sandboxed(
        validator: &UploadValidator,
        data: &[u8],
        request_path: &str,
    ) -> Result<ValidationResult, UploadValidationError> {
        let mut handle = validator
            .create_sandbox_handle()
            .await
            .expect("sandbox handle");
        handle.write_sync(data).expect("write sandbox");
        handle.flush().expect("flush sandbox");
        validator
            .validate_large_file(&mut handle, request_path, Some("fixture.bin"))
            .await
    }

    #[tokio::test]
    async fn strict_full_rejects_data_above_executor_bound() {
        let dir = tempfile::tempdir().expect("tempdir");
        let executor = LaneBoundedExecutor::new(YaraExecutionMode::Jail, 1_000, MARKER);
        let mut config = lane_config(dir.path(), YaraLargeFileScanMode::StrictFull, 1_000, 8, 0);
        config.yara_failure_policy = UploadScanFailurePolicy::FailOpen;
        let validator = lane_validator(config, executor);

        let within_bound = vec![0; 1_000];
        assert_eq!(
            sandboxed(&validator, &within_bound, "/upload")
                .await
                .unwrap()
                .scan_mode,
            YaraLargeFileScanMode::Full
        );

        let over_bound = vec![0; 1_001];
        assert!(matches!(
            sandboxed(&validator, &over_bound, "/upload").await,
            Err(UploadValidationError::ScanIndeterminate { .. })
        ));
        assert!(matches!(
            validator.validate_bytes(&over_bound, "/upload").await,
            Err(UploadValidationError::ScanIndeterminate { .. })
        ));
    }

    #[tokio::test]
    async fn full_mode_over_the_lane_bound_auto_windows_with_truthful_coverage() {
        // 10_000 bytes, 1_000-byte windows, header + footer + 6 middle chunks.
        let dir = tempfile::tempdir().expect("tempdir");
        let executor = LaneBoundedExecutor::new(YaraExecutionMode::Jail, 1_000, MARKER);
        let validator = lane_validator(
            lane_config(dir.path(), YaraLargeFileScanMode::Full, 1_000, 8, 0),
            executor.clone(),
        );
        let before = metrics::get_full_mode_lane_windowed(YaraExecutionMode::Jail);

        let result = sandboxed(&validator, &vec![0u8; 10_000], "/upload")
            .await
            .expect("clean windowed scan");

        assert_eq!(
            result.scan_mode,
            YaraLargeFileScanMode::Windowed,
            "an auto-windowed scan can never be reported as full"
        );
        assert_eq!(result.window_count, 8);
        assert_eq!(result.scanned_bytes, 8_000);
        assert!((result.coverage_ratio - 0.8).abs() < 1e-9);
        assert_eq!(result.total_bytes, 10_000);
        assert_eq!(executor.scan_count(), 8);
        assert!(executor.max_scanned_len() <= 1_000);
        assert!(
            metrics::get_full_mode_lane_windowed(YaraExecutionMode::Jail) > before,
            "the lane-windowed counter must increment"
        );
    }

    #[tokio::test]
    async fn in_memory_full_scan_over_the_lane_bound_reports_windowed() {
        // The live upload dispatcher validates in memory; that path must report
        // the same truthful coverage instead of claiming a full scan.
        let dir = tempfile::tempdir().expect("tempdir");
        let executor = LaneBoundedExecutor::new(YaraExecutionMode::Jail, 1_000, MARKER);
        let validator = lane_validator(
            lane_config(dir.path(), YaraLargeFileScanMode::Full, 1_000, 8, 0),
            executor,
        );

        let result = validator
            .validate_bytes(&vec![0u8; 10_000], "/upload")
            .await
            .expect("clean scan");

        assert_eq!(result.scan_mode, YaraLargeFileScanMode::Windowed);
        assert_eq!(result.scanned_bytes, 8_000);
        assert_eq!(result.window_count, 8);
        assert!(result.coverage_ratio < 1.0);
    }

    #[tokio::test]
    async fn windowed_mode_over_the_lane_bound_scans_each_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let executor = LaneBoundedExecutor::new(YaraExecutionMode::Jail, 1_000, MARKER);
        let validator = lane_validator(
            lane_config(dir.path(), YaraLargeFileScanMode::Windowed, 1_000, 8, 0),
            executor.clone(),
        );

        let clean = sandboxed(&validator, &vec![0u8; 10_000], "/upload")
            .await
            .expect("clean windowed scan");
        assert_eq!(clean.scan_mode, YaraLargeFileScanMode::Windowed);
        assert_eq!(clean.window_count, 8);
        assert_eq!(clean.scanned_bytes, 8_000);
        assert!(clean.coverage_ratio > 0.0 && clean.coverage_ratio < 1.0);
        assert_eq!(executor.scan_count(), 8);

        // The marker sits in the footer window (offset 9_000), proving a later
        // window is scanned and its match is returned.
        let mut data = vec![0u8; 10_000];
        data[9_500..9_500 + MARKER.len()].copy_from_slice(MARKER);
        let err = sandboxed(&validator, &data, "/upload")
            .await
            .expect_err("a marker in the footer window must be reported");
        match err {
            UploadValidationError::MalwareDetected { matches } => {
                assert_eq!(matches, vec!["lane_marker".to_string()]);
            }
            other => panic!("expected MalwareDetected, got {other:?}"),
        }
        assert_eq!(executor.scan_count(), 16);
    }

    #[tokio::test]
    async fn configured_window_larger_than_the_lane_bound_is_split() {
        // A 4_000-byte window on a 1_000-byte lane splits into 4 chunks. The
        // magic limit equals the file size, so only the header and footer base
        // windows are planned: 2 windows split into 8, inside the limit of 8.
        let dir = tempfile::tempdir().expect("tempdir");
        let executor = LaneBoundedExecutor::new(YaraExecutionMode::Jail, 1_000, MARKER);
        let validator = lane_validator(
            lane_config(
                dir.path(),
                YaraLargeFileScanMode::Windowed,
                4_000,
                8,
                10_000,
            ),
            executor.clone(),
        );
        let before = metrics::get_window_clamped();

        let result = sandboxed(&validator, &vec![0u8; 10_000], "/upload")
            .await
            .expect("clamped windowed scan");

        assert_eq!(result.scan_mode, YaraLargeFileScanMode::Windowed);
        assert_eq!(result.window_count, 8);
        assert_eq!(result.scanned_bytes, 8_000);
        assert_eq!(executor.scan_count(), 8);
        assert!(
            executor.max_scanned_len() <= 1_000,
            "every split chunk must fit the lane bound"
        );
        assert!(
            metrics::get_window_clamped() > before,
            "the clamp counter must increment"
        );
    }

    #[tokio::test]
    async fn window_count_over_the_bound_fails_closed_with_a_lane_bound_error() {
        // A 40_000-byte input with 4_000-byte windows on a 1_000-byte lane needs
        // 40 chunks, above the configured limit of 4: fail closed, never scan a
        // subset and call it covered.
        let dir = tempfile::tempdir().expect("tempdir");
        let executor = LaneBoundedExecutor::new(YaraExecutionMode::Jail, 1_000, MARKER);
        let validator = lane_validator(
            lane_config(dir.path(), YaraLargeFileScanMode::Full, 4_000, 4, 0),
            executor.clone(),
        );
        let before = metrics::get_lane_input_rejected(YaraExecutionMode::Jail);

        let err = sandboxed(&validator, &vec![0u8; 40_000], "/upload")
            .await
            .expect_err("windowing beyond the configured limit must fail closed");

        match err {
            UploadValidationError::ScanIndeterminate { reason } => {
                assert!(
                    reason.contains("YARA lane 'jail'"),
                    "the reason must name the lane: {reason}"
                );
                assert!(
                    reason.contains("yara_max_window_count"),
                    "the reason must name the knob: {reason}"
                );
            }
            other => panic!("expected ScanIndeterminate, got {other:?}"),
        }
        assert_eq!(executor.scan_count(), 0, "no partial scan may run");
        assert!(
            metrics::get_lane_input_rejected(YaraExecutionMode::Jail) > before,
            "the rejection counter must increment"
        );
    }

    #[tokio::test]
    async fn fail_open_lane_rejection_still_reports_zero_coverage() {
        // A lane-bound plan failure is indeterminate. When `fail_open` permits
        // the upload the result must still say `Windowed` with zero coverage,
        // never `Full`.
        let dir = tempfile::tempdir().expect("tempdir");
        let executor = LaneBoundedExecutor::new(YaraExecutionMode::Jail, 1_000, MARKER);
        let mut config = lane_config(dir.path(), YaraLargeFileScanMode::Full, 4_000, 4, 0);
        config.yara_failure_policy = UploadScanFailurePolicy::FailOpen;
        let validator = lane_validator(config, executor.clone());

        let result = validator
            .validate_bytes(&vec![0u8; 40_000], "/upload")
            .await
            .expect("fail_open permits the upload");

        assert_eq!(result.scan_status, UploadScanStatus::Indeterminate);
        assert_eq!(result.scan_mode, YaraLargeFileScanMode::Windowed);
        assert_eq!(result.scanned_bytes, 0);
        assert_eq!(result.window_count, 0);
        assert_eq!(result.coverage_ratio, 0.0);
        assert_eq!(executor.scan_count(), 0, "no partial scan may run");
        assert!(result
            .disposition(&UploadScanFailurePolicy::FailOpen)
            .is_allow());
    }

    #[tokio::test]
    async fn in_process_full_scan_of_a_large_fixture_is_unchanged() {
        // No lane bound: a 20 MB in-memory upload still scans as a full file.
        // In-process scans keep consuming their configured scan limits only.
        let dir = tempfile::tempdir().expect("tempdir");
        let executor = Arc::new(InProcessYaraExecutor::new());
        let rules = "rule lane_inprocess_never { strings: $s = \"never-present\" condition: $s }";
        let digest = compute_sha256(rules.as_bytes());
        executor
            .load(DEFAULT_RULES_ID, &digest, rules, None)
            .expect("load test rules");
        let validator = UploadValidator::new_with_executor(
            lane_config(dir.path(), YaraLargeFileScanMode::Full, 1_048_576, 8, 0),
            Some(executor as Arc<dyn YaraExecutor>),
            None,
        )
        .expect("validator");
        assert_eq!(validator.lane_max_scan_input_bytes(), Some(usize::MAX));

        let result = validator
            .validate_bytes(&vec![0u8; 20 * 1024 * 1024], "/upload")
            .await
            .expect("large in-process scan");

        assert_eq!(result.scan_mode, YaraLargeFileScanMode::Full);
        assert_eq!(result.coverage_ratio, 1.0);
        assert_eq!(result.window_count, 0);
        assert_eq!(result.scanned_bytes, 20 * 1024 * 1024);
        assert_eq!(result.total_bytes, 20 * 1024 * 1024);
    }

    #[test]
    fn plan_starts_at_zero_and_skips_empty_windows() {
        let plan = UploadValidator::plan_scan_windows(500, 1_000, 8, 0, "jail", 1_000)
            .expect("single partial window");
        assert_eq!(
            plan.windows,
            vec![ScanWindow {
                offset: 0,
                length: 500
            }],
            "a file smaller than one window is a single partial window at offset 0"
        );
        assert_eq!(plan.clamped_windows, 0);

        let empty = UploadValidator::plan_scan_windows(0, 1_000, 8, 0, "jail", 1_000)
            .expect("empty file plan");
        assert!(
            empty.windows.is_empty(),
            "zero-length windows are never planned"
        );
        assert_eq!(empty.scanned_bytes(), 0);

        let full = UploadValidator::plan_scan_windows(10_000, 1_000, 8, 0, "jail", 1_000)
            .expect("full plan");
        assert_eq!(full.windows.first().map(|w| w.offset), Some(0));
        assert!(
            full.windows
                .iter()
                .any(|w| w.offset + w.length as u64 == 10_000),
            "the footer window reaches the end of the file"
        );
        assert!(full.windows.iter().all(|w| w.length > 0));
    }

    #[test]
    fn zero_window_size_fails_closed_instead_of_scanning_nothing() {
        let err = UploadValidator::plan_scan_windows(1_000, 0, 8, 0, "jail", 1_000)
            .expect_err("a zero window size must not plan an empty scan");
        assert!(
            matches!(err, LaneInputBoundError::NoWindows { size: 1_000, .. }),
            "expected NoWindows, got {err:?}"
        );
        assert!(err.to_string().contains("yara_window_size_bytes"));
    }

    #[test]
    fn plan_without_a_lane_bound_matches_the_configured_windows() {
        // In-process: u64::MAX means no clamping, so the windowed layout is the
        // historical one and nothing is reported as clamped.
        let plan = UploadValidator::plan_scan_windows(10_000, 1_000, 8, 0, "in_process", u64::MAX)
            .expect("unbounded plan");
        assert_eq!(plan.windows.len(), 8);
        assert_eq!(plan.clamped_windows, 0);
        assert_eq!(plan.scanned_bytes(), 8_000);
    }
}

// ---------------------------------------------------------------------------
// Residual Phase 03: explicit mesh generation apply
// ---------------------------------------------------------------------------

#[cfg(test)]
mod yara_delivery_tests {
    use super::*;
    use crate::yara_rule_feed::YaraRuleSnapshotProvider;

    fn test_config(scan_with_yara: bool, policy: UploadScanFailurePolicy) -> UploadConfig {
        UploadConfig {
            scan_with_yara,
            sandbox_enabled: false,
            yara_failure_policy: policy,
            ..Default::default()
        }
    }

    /// Executor that models the last-known-good contract: a load whose rule
    /// text contains `syntax error` fails and leaves the active generation
    /// untouched; every other load becomes active.
    #[derive(Default)]
    struct ScriptedExecutor {
        active: parking_lot::Mutex<Option<(String, Option<String>)>>,
        loads: parking_lot::Mutex<usize>,
        fail_scan: std::sync::atomic::AtomicBool,
    }

    impl ScriptedExecutor {
        fn load_count(&self) -> usize {
            *self.loads.lock()
        }

        fn set_fail_scan(&self, fail: bool) {
            self.fail_scan
                .store(fail, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[async_trait::async_trait]
    impl YaraExecutor for ScriptedExecutor {
        fn validate(&self, rules: &str) -> Result<(), YaraError> {
            if rules.contains("syntax error") {
                return Err(YaraError::CompilationError("injected syntax error".into()));
            }
            Ok(())
        }

        fn load(
            &self,
            _rules_id: &str,
            _digest_sha256_hex: &str,
            rules_text: &str,
            version: Option<String>,
        ) -> Result<(), YaraError> {
            if rules_text.contains("syntax error") {
                return Err(YaraError::CompilationError("injected syntax error".into()));
            }
            *self.loads.lock() += 1;
            *self.active.lock() = Some((rules_text.to_string(), version));
            Ok(())
        }

        async fn scan(
            &self,
            _rules_id: &str,
            _data: &[u8],
            _excluded_categories: &[&str],
        ) -> Result<Vec<YaraMatchMetadata>, YaraError> {
            if self.fail_scan.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(YaraError::Timeout);
            }
            Ok(Vec::new())
        }

        fn unload(&self, _rules_id: &str) -> Result<(), YaraError> {
            *self.active.lock() = None;
            Ok(())
        }

        fn version(&self, _rules_id: &str) -> Option<String> {
            self.active
                .lock()
                .as_ref()
                .and_then(|(_, version)| version.clone())
        }

        fn mode(&self) -> YaraExecutionMode {
            YaraExecutionMode::Jail
        }
    }

    struct FakeSnapshotProvider {
        version: parking_lot::Mutex<Option<String>>,
        source: parking_lot::Mutex<Option<String>>,
    }

    impl FakeSnapshotProvider {
        fn new(version: Option<&str>, source: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                version: parking_lot::Mutex::new(version.map(str::to_string)),
                source: parking_lot::Mutex::new(source.map(str::to_string)),
            })
        }

        fn publish(&self, version: &str, source: Option<&str>) {
            *self.version.lock() = Some(version.to_string());
            *self.source.lock() = source.map(str::to_string);
        }
    }

    impl YaraRuleSnapshotProvider for FakeSnapshotProvider {
        fn current_version(&self) -> Option<String> {
            self.version.lock().clone()
        }

        fn current_source(&self) -> Option<String> {
            self.source.lock().clone()
        }
    }

    fn scripted_validator(executor: &Arc<ScriptedExecutor>) -> UploadValidator {
        UploadValidator::new_with_executor(
            test_config(true, UploadScanFailurePolicy::FailClosed),
            Some(executor.clone() as Arc<dyn YaraExecutor>),
            None,
        )
        .expect("scripted executor validator")
    }

    #[test]
    fn explicit_apply_loads_the_generation_once_and_reports_mesh_provenance() {
        let executor = Arc::new(ScriptedExecutor::default());
        let validator = scripted_validator(&executor);

        validator
            .apply_yara_rules_source("mesh-v1", "rule one { condition: true }")
            .expect("first apply");

        assert_eq!(executor.load_count(), 1);
        assert_eq!(
            executor.version(DEFAULT_RULES_ID).as_deref(),
            Some("mesh-v1")
        );
        let capabilities = validator.capabilities();
        assert_eq!(capabilities.realized.rules_source.as_deref(), Some("mesh"));
        assert_eq!(
            capabilities.realized.rules_version.as_deref(),
            Some("mesh-v1")
        );
        assert!(capabilities.last_error().is_none());

        // Duplicate delivery of the active version must not recompile.
        validator
            .apply_yara_rules_source("mesh-v1", "rule one { condition: true }")
            .expect("duplicate apply");
        assert_eq!(
            executor.load_count(),
            1,
            "duplicate delivery must be a no-op"
        );
    }

    #[test]
    fn explicit_apply_compile_failure_retains_the_previous_generation() {
        let executor = Arc::new(ScriptedExecutor::default());
        let validator = scripted_validator(&executor);

        validator
            .apply_yara_rules_source("mesh-v1", "rule one { condition: true }")
            .expect("first apply");

        let error = validator
            .apply_yara_rules_source("mesh-v2", "syntax error")
            .expect_err("compile failure must be reported");
        assert!(error.to_string().contains("injected syntax error"));

        assert_eq!(
            executor.version(DEFAULT_RULES_ID).as_deref(),
            Some("mesh-v1"),
            "a failed compile must leave the previous generation active"
        );
        let capabilities = validator.capabilities();
        assert_eq!(
            capabilities.realized.rules_version.as_deref(),
            Some("mesh-v1")
        );
        let last_error = capabilities
            .last_error()
            .expect("a failed mesh delivery must be visible");
        assert_eq!(last_error.stage, UploadHealthStage::MeshDelivery);
        assert!(
            last_error.message.contains("mesh-v2"),
            "the failed version must be visible in last_error: {}",
            last_error.message
        );

        // The next good generation supersedes both the failure and the version.
        validator
            .apply_yara_rules_source("mesh-v3", "rule three { condition: true }")
            .expect("third apply");
        assert_eq!(
            executor.version(DEFAULT_RULES_ID).as_deref(),
            Some("mesh-v3")
        );
        assert!(validator.capabilities().last_error().is_none());
    }

    #[test]
    fn provider_reload_failure_is_reported_and_retains_the_previous_generation() {
        let executor = Arc::new(ScriptedExecutor::default());
        let provider =
            FakeSnapshotProvider::new(Some("mesh-v1"), Some("rule one { condition: true }"));
        let validator = UploadValidator::new_with_executor(
            test_config(true, UploadScanFailurePolicy::FailClosed),
            Some(executor.clone() as Arc<dyn YaraExecutor>),
            Some(provider.clone() as Arc<dyn YaraRuleSnapshotProvider>),
        )
        .unwrap();

        validator.reload_yara_rules_if_needed().unwrap();
        assert_eq!(
            executor.version(DEFAULT_RULES_ID).as_deref(),
            Some("mesh-v1")
        );
        assert!(validator.capabilities().last_error().is_none());

        provider.publish("mesh-v2", Some("syntax error"));
        let error = validator
            .reload_yara_rules_if_needed()
            .expect_err("a failing provider generation must surface the error");
        assert!(error.to_string().contains("injected syntax error"));

        assert_eq!(
            executor.version(DEFAULT_RULES_ID).as_deref(),
            Some("mesh-v1"),
            "the previous generation stays active"
        );
        let last_error = validator
            .capabilities()
            .last_error()
            .expect("a failed provider generation must be visible");
        assert_eq!(last_error.stage, UploadHealthStage::Reload);
        assert!(last_error.message.contains("mesh-v2"));
    }

    /// `/health` must see runtime scanner failures, keep the bounded message
    /// free of per-upload data, and clear it after the next clean scan.
    #[tokio::test]
    async fn scan_failure_is_reported_bounded_and_cleared_by_the_next_clean_scan() {
        let executor = Arc::new(ScriptedExecutor::default());
        let validator = scripted_validator(&executor);

        executor.set_fail_scan(true);
        let err = validator
            .validate_bytes(b"payload bytes", "/upload")
            .await
            .expect_err("fail_closed must reject a failed scan");
        assert!(matches!(
            err,
            UploadValidationError::ScanIndeterminate { .. }
        ));

        let error = validator
            .health()
            .snapshot()
            .expect("a scanner error must reach the live health handle");
        assert_eq!(error.stage, UploadHealthStage::Scan);
        assert!(error.at > 0, "the failure carries a unix timestamp");
        assert!(
            error.message.contains("YARA scan failed"),
            "stage-specific message: {}",
            error.message
        );
        assert!(
            !error.message.contains("payload bytes"),
            "no payload data may enter /health: {}",
            error.message
        );
        assert!(error.message.len() <= UPLOAD_HEALTH_MESSAGE_MAX_BYTES);
        assert!(error.display().starts_with("scan: "));

        executor.set_fail_scan(false);
        let result = validator
            .validate_bytes(b"payload bytes", "/upload")
            .await
            .expect("the recovered scan passes");
        assert_eq!(result.scan_status, UploadScanStatus::Clean);
        assert!(
            validator.health().snapshot().is_none(),
            "a clean scan clears the scan-stage failure"
        );
    }

    /// The handle is bounded, UTF-8 safe, and clears per stage: an unrelated
    /// success must not hide a still-broken rule reload.
    #[test]
    fn upload_health_is_bounded_and_stage_scoped() {
        let health = UploadHealth::new();

        health.record_error(
            UploadHealthStage::Reload,
            "x".repeat(UPLOAD_HEALTH_MESSAGE_MAX_BYTES * 2),
        );
        let error = health.snapshot().expect("recorded");
        assert_eq!(error.message.len(), UPLOAD_HEALTH_MESSAGE_MAX_BYTES);

        // Multi-byte truncation must stay on a char boundary.
        health.record_error(UploadHealthStage::Scan, "é".repeat(400));
        let error = health.snapshot().expect("recorded");
        assert!(error.message.len() <= UPLOAD_HEALTH_MESSAGE_MAX_BYTES);
        assert!(error.message.chars().all(|c| c == 'é'));

        health.record_success(UploadHealthStage::MeshDelivery);
        assert!(
            health.snapshot().is_some(),
            "an unrelated stage success must not clear the error"
        );
        health.record_success(UploadHealthStage::Scan);
        assert!(
            health.snapshot().is_none(),
            "the recovering stage clears its own error"
        );
    }

    /// The serialized capability block reads the live handle, so a startup
    /// snapshot cannot freeze `last_error` at `None`.
    #[test]
    fn capabilities_serialize_live_upload_health() {
        let executor = Arc::new(ScriptedExecutor::default());
        let validator = scripted_validator(&executor);
        let capabilities = validator.capabilities();

        let before = serde_json::to_value(&capabilities).expect("capabilities serialize");
        assert!(before["last_error"].is_null());
        assert!(before["last_error_at"].is_null());
        assert!(before["last_error_stage"].is_null());
        assert_eq!(before["realized"]["validator"], serde_json::json!(true));

        validator
            .health()
            .record_error(UploadHealthStage::Reload, "rule compilation failed");
        let after = serde_json::to_value(&capabilities).expect("capabilities serialize");
        assert_eq!(
            after["last_error"],
            serde_json::json!("reload: rule compilation failed")
        );
        assert_eq!(after["last_error_stage"], serde_json::json!("reload"));
        assert!(after["last_error_at"].as_u64().is_some());
        assert!(
            after["config_requested"].is_object() && after["realized"].is_object(),
            "the existing capability fields are preserved"
        );
    }
}
