//! Single production owner of `yara-x` for reusable YARA-domain contracts.
//!
//! The crate provides bounded compilation and scanning, local artifact binding,
//! execution abstractions, and engine-local metrics. Approved source text is
//! compiled locally; compiled wire bytes remain opaque and are never
//! deserialized into executable rules. Consumers include upload policy, mesh
//! distribution, and the jail service. This crate stays independent of those
//! orchestration layers and the root application.

pub mod artifact;
pub mod engine;
pub mod executor;
pub mod metrics;

pub use artifact::{
    rule_digest, version_binding, CompiledArtifact, COMPILED_FORMAT_VERSION, MAX_COMPILED_BYTES,
    YARA_ENGINE_VERSION,
};
pub use engine::{
    compute_sha256, validate_rules_syntax, verify_content_digest, WindowedScanResult,
    YaraDirectoryConfig, YaraError, YaraMatch, YaraRuleManifest, YaraRuleProvenance,
    YaraRuleSourceType, YaraRulesSource, YaraScanLimits, YaraScanner, DEFAULT_MALWARE_RULES,
    NO_EXCLUDED_CATEGORIES,
};
pub use executor::{
    effective_rules_version, InProcessYaraExecutor, YaraExecutionMode, YaraExecutor,
    YaraMatchMetadata, DEFAULT_RULES_ID,
};
