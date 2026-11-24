//! Narrow YARA execution contract (Phase 26 Part B, extended by Phase 03).
//!
//! Orchestration (upload policy, mesh distribution, jail transport) programs
//! against [`YaraExecutor`]; only the execution boundary implements it with
//! `yara-x`. No file paths, command execution, or Wasmtime handles cross this
//! interface.
//!
//! Phase 03 makes this the single seam for the three selectable execution
//! modes. [`YaraExecutionMode`] is introspection only: selecting a mode and
//! constructing the backend belongs to composition (`src/sandbox/`), never to
//! this crate, so `synvoid-yara` keeps no dependency on IPC or process
//! supervision.

use crate::engine::{YaraError, YaraMatch, YaraRuleProvenance, YaraScanLimits};
use async_trait::async_trait;

/// Stable identifier used by default for the single upload rule set.
///
/// The upload path loads exactly one generation at a time; jail/CPU backends
/// bound their registry by this id. Extra ids are allowed by the contract but
/// are not produced by the upload lane.
pub const DEFAULT_RULES_ID: &str = "upload";

/// Realized YARA execution mode, reported by `/health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YaraExecutionMode {
    /// Rules compiled and scanned inside the calling process (default).
    InProcess,
    /// Rules compiled and scanned in the supervised YARA jail child.
    Jail,
    /// Rules compiled and scanned by the CPU offload worker.
    CpuOffload,
}

impl YaraExecutionMode {
    /// Stable lowercase name used by configuration, logs, and health output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InProcess => "in_process",
            Self::Jail => "jail",
            Self::CpuOffload => "cpu_offload",
        }
    }

    /// Parse the operator-facing name. Unknown values are rejected so a typo
    /// can never silently select the default engine.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "in_process" => Some(Self::InProcess),
            "jail" => Some(Self::Jail),
            "cpu_offload" => Some(Self::CpuOffload),
            _ => None,
        }
    }

    /// All modes, for validation and exhaustive tests.
    pub const ALL: &'static [YaraExecutionMode] = &[
        YaraExecutionMode::InProcess,
        YaraExecutionMode::Jail,
        YaraExecutionMode::CpuOffload,
    ];
}

impl std::fmt::Display for YaraExecutionMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded YARA match metadata returned across the execution boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraMatchMetadata {
    pub rule_name: String,
    pub namespace: String,
    pub tags: Vec<String>,
    pub category: String,
    pub severity: String,
    pub description: String,
}

impl From<YaraMatch> for YaraMatchMetadata {
    fn from(m: YaraMatch) -> Self {
        Self {
            rule_name: m.rule_name,
            namespace: m.namespace,
            tags: m.tags,
            category: m.category,
            severity: m.severity,
            description: m.description,
        }
    }
}

impl From<&YaraMatch> for YaraMatchMetadata {
    fn from(m: &YaraMatch) -> Self {
        Self {
            rule_name: m.rule_name.clone(),
            namespace: m.namespace.clone(),
            tags: m.tags.clone(),
            category: m.category.clone(),
            severity: m.severity.clone(),
            description: m.description.clone(),
        }
    }
}

/// Narrow executor interface: validate/compile, digest-bound load, bounded
/// scan, unload. Implementations must enforce input/match bounds and must not
/// expose filesystem paths or generic execution.
#[async_trait]
pub trait YaraExecutor: Send + Sync {
    /// Syntax-validate rule text without retaining it. Used by distribution
    /// code (mesh approval) that must not compile in the control-plane
    /// process: the production implementation forwards to the execution
    /// boundary (jail/in-process engine owned by composition).
    fn validate(&self, rules: &str) -> Result<(), YaraError>;

    /// Load (or replace) a rule set bound to `digest_sha256_hex`
    /// (hex SHA-256 of `rules_text`) under `version`.
    ///
    /// Synchronous by contract: the jail handle call is synchronous and the
    /// CPU adapter bridges its async IPC at the call site. A failed load must
    /// leave the previous generation active (last-known-good).
    fn load(
        &self,
        rules_id: &str,
        digest_sha256_hex: &str,
        rules_text: &str,
        version: Option<String>,
    ) -> Result<(), YaraError>;

    /// Scan bounded bytes with a loaded rule set.
    async fn scan(
        &self,
        rules_id: &str,
        data: &[u8],
        excluded_categories: &[&str],
    ) -> Result<Vec<YaraMatchMetadata>, YaraError>;

    /// Evict a loaded rule set. Missing IDs are not errors for idempotent
    /// unload, or return `NotFound`-style error per impl contract.
    fn unload(&self, rules_id: &str) -> Result<(), YaraError>;

    /// Currently loaded rule-set version, if any.
    fn version(&self, rules_id: &str) -> Option<String>;

    /// Realized execution mode. Defaults to `InProcess` so pre-existing
    /// implementations stay valid.
    fn mode(&self) -> YaraExecutionMode {
        YaraExecutionMode::InProcess
    }

    /// Maximum bytes this executor accepts in one [`YaraExecutor::scan`] call.
    ///
    /// `usize::MAX` means the backend has no lane-specific bound of its own
    /// (in-process: the engine's memory and scan limits apply). An isolated
    /// lane declares its protocol/payload bound here so upload policy can scan
    /// bounded windows instead of sending an input the lane must reject. The
    /// bound is a property of the backend, never an operator knob.
    fn max_scan_input_bytes(&self) -> usize {
        usize::MAX
    }

    /// Provenance of the active rule generation, when the backend can supply
    /// it. Defaults to `None`: no provenance is reported rather than inventing
    /// one.
    fn provenance(&self) -> Option<YaraRuleProvenance> {
        None
    }
}

/// Effective version tag for a digest-bound load.
///
/// Mirrors the engine's historical behavior: a caller-supplied version wins,
/// otherwise the `init-<hash16>` tag derived from the content digest. Jail and
/// CPU adapters use this so `/health` and mesh version comparison observe the
/// same tag as the in-process lane.
pub fn effective_rules_version(version: Option<String>, digest_sha256_hex: &str) -> String {
    version.unwrap_or_else(|| format!("init-{}", short_digest(digest_sha256_hex)))
}

/// First 16 hex characters of a digest, or the whole string when shorter.
fn short_digest(digest_sha256_hex: &str) -> &str {
    digest_sha256_hex.get(..16).unwrap_or(digest_sha256_hex)
}

/// In-process executor used by tests and by single-process deployments.
///
/// This is the default mode. `load` compiles inline source text once and binds
/// the requested version, matching the historical `YaraScanner` construction
/// (including the `init-<hash16>` tag when no version is supplied).
pub struct InProcessYaraExecutor {
    inner: parking_lot::RwLock<
        std::collections::HashMap<String, std::sync::Arc<crate::engine::YaraScanner>>,
    >,
    /// Rules id whose generation is reported by [`YaraExecutor::provenance`].
    primary: parking_lot::RwLock<Option<String>>,
    limits: YaraScanLimits,
}

impl InProcessYaraExecutor {
    pub fn new() -> Self {
        Self::with_limits(YaraScanLimits::default())
    }

    /// Construct with explicit bounded scan limits (timeout, concurrency,
    /// queue depth). Upload composition forwards the configured bounds here.
    pub fn with_limits(limits: YaraScanLimits) -> Self {
        Self {
            inner: parking_lot::RwLock::new(std::collections::HashMap::new()),
            primary: parking_lot::RwLock::new(None),
            limits,
        }
    }

    /// Scan limits this executor applies to every loaded rule set.
    pub fn limits(&self) -> YaraScanLimits {
        self.limits
    }
}

impl Default for InProcessYaraExecutor {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl YaraExecutor for InProcessYaraExecutor {
    fn validate(&self, rules: &str) -> Result<(), YaraError> {
        crate::engine::validate_rules_syntax(rules)
    }

    fn load(
        &self,
        rules_id: &str,
        digest_sha256_hex: &str,
        rules_text: &str,
        version: Option<String>,
    ) -> Result<(), YaraError> {
        if !crate::engine::verify_content_digest(rules_text.as_bytes(), digest_sha256_hex) {
            return Err(YaraError::CompilationError("digest mismatch".to_string()));
        }
        // Single compile: the version is bound during compilation instead of
        // being applied by a second pass.
        let scanner = crate::engine::YaraScanner::compile_inline(rules_text, version, self.limits)?;
        let mut guard = self.inner.write();
        guard.insert(rules_id.to_string(), std::sync::Arc::new(scanner));
        drop(guard);
        *self.primary.write() = Some(rules_id.to_string());
        Ok(())
    }

    async fn scan(
        &self,
        rules_id: &str,
        data: &[u8],
        excluded_categories: &[&str],
    ) -> Result<Vec<YaraMatchMetadata>, YaraError> {
        let scanner = {
            let guard = self.inner.read();
            guard.get(rules_id).cloned().ok_or(YaraError::NoRules)?
        };
        let matches = scanner.scan_bytes(data, excluded_categories).await?;
        Ok(matches.into_iter().map(YaraMatchMetadata::from).collect())
    }

    fn unload(&self, rules_id: &str) -> Result<(), YaraError> {
        self.inner.write().remove(rules_id);
        let mut primary = self.primary.write();
        if primary.as_deref() == Some(rules_id) {
            *primary = None;
        }
        Ok(())
    }

    fn version(&self, rules_id: &str) -> Option<String> {
        self.inner
            .read()
            .get(rules_id)
            .and_then(|s| s.get_version())
    }

    fn mode(&self) -> YaraExecutionMode {
        YaraExecutionMode::InProcess
    }

    fn max_scan_input_bytes(&self) -> usize {
        // The whole buffer is scanned in this process; `YaraScanLimits` bounds
        // time and concurrency, not bytes, so there is no lane input bound.
        usize::MAX
    }

    fn provenance(&self) -> Option<YaraRuleProvenance> {
        let primary = self.primary.read().clone()?;
        self.inner
            .read()
            .get(&primary)
            .map(|scanner| scanner.get_rule_provenance())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn executor_load_scan_unload_round_trip() {
        let exec = InProcessYaraExecutor::new();
        let rules = "rule detect_aaaa { strings: $s = \"AAAA\" condition: $s }";
        let digest = crate::engine::compute_sha256(rules.as_bytes());
        exec.validate(rules).unwrap();
        exec.load("r1", &digest, rules, Some("v1".into())).unwrap();
        assert_eq!(exec.version("r1").as_deref(), Some("v1"));
        let matches = exec.scan("r1", b"AAAA", &[]).await.unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_name, "detect_aaaa");
        exec.unload("r1").unwrap();
        assert!(exec.scan("r1", b"AAAA", &[]).await.is_err());
    }

    #[test]
    fn executor_rejects_bad_digest_without_compiling() {
        let exec = InProcessYaraExecutor::new();
        let rules = "rule a { condition: false }";
        let err = exec.load("r1", &"0".repeat(64), rules, None).unwrap_err();
        assert!(matches!(err, YaraError::CompilationError(_)));
    }

    #[test]
    fn executor_rejects_invalid_syntax() {
        let exec = InProcessYaraExecutor::new();
        assert!(exec.validate("invalid rule syntax !!!!").is_err());
    }

    #[test]
    fn executor_reports_mode_and_provenance() {
        let exec = InProcessYaraExecutor::new();
        assert_eq!(exec.mode(), YaraExecutionMode::InProcess);
        assert_eq!(exec.mode().as_str(), "in_process");
        assert!(exec.provenance().is_none(), "no rules loaded yet");

        let rules = "rule p { condition: false }";
        let digest = crate::engine::compute_sha256(rules.as_bytes());
        exec.load(DEFAULT_RULES_ID, &digest, rules, Some("v9".into()))
            .unwrap();
        let provenance = exec.provenance().expect("provenance after load");
        assert_eq!(provenance.content_sha256, digest);
        assert_eq!(provenance.version.as_deref(), Some("v9"));
    }

    #[test]
    fn in_process_executor_declares_no_lane_input_bound() {
        // The in-process lane must keep scanning the whole buffer: a declared
        // bound would make upload policy split (and under-report) scans that
        // the engine can fully cover.
        let exec = InProcessYaraExecutor::new();
        assert_eq!(exec.max_scan_input_bytes(), usize::MAX);
    }

    #[test]
    fn executor_load_without_version_matches_historical_init_tag() {
        // Behavioral identity: the in-process executor must keep producing the
        // `init-<hash16>` version tag the scanner used before Phase 03.
        let exec = InProcessYaraExecutor::new();
        let rules = "rule t { condition: false }";
        let digest = crate::engine::compute_sha256(rules.as_bytes());
        exec.load(DEFAULT_RULES_ID, &digest, rules, None).unwrap();
        let version = exec.version(DEFAULT_RULES_ID).expect("init version");
        assert_eq!(version, format!("init-{}", &digest[..16]));
    }

    #[test]
    fn execution_mode_parses_only_known_names() {
        for mode in YaraExecutionMode::ALL {
            assert_eq!(YaraExecutionMode::parse(mode.as_str()), Some(*mode));
        }
        assert_eq!(YaraExecutionMode::parse("jailed"), None);
        assert_eq!(YaraExecutionMode::parse(""), None);
        assert_eq!(YaraExecutionMode::parse("CPU_OFFLOAD"), None);
    }
}
