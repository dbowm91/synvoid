//! Root composition adapters from an approved YARA rule authority to the
//! upload consumer's source-only snapshot contract.
//!
//! Two adapters live here:
//!
//! - [`MeshYaraRuleSnapshotAdapter`] exposes a mesh manager's accepted source
//!   and version without giving the upload crate access to mesh transport,
//!   signing, or distribution controls.
//! - [`WorkerYaraRuleSnapshot`] is the worker-local generation delivered over
//!   IPC (`Message::MasterYaraRulesUpdate`). A worker owns no mesh manager; it
//!   verifies the supervisor-provided digest, stores the source text, and the
//!   upload reload path recompiles locally in the selected executor. Compiled
//!   bytes never cross this seam.

use std::sync::Arc;

use parking_lot::RwLock;

use synvoid_upload::YaraRuleSnapshotProvider;

/// Exposes the mesh manager's accepted source and version without giving the
/// upload crate access to mesh transport, signing, or distribution controls.
pub struct MeshYaraRuleSnapshotAdapter {
    manager: Arc<crate::mesh::yara_rules::YaraRulesManager>,
}

impl MeshYaraRuleSnapshotAdapter {
    pub fn new(manager: Arc<crate::mesh::yara_rules::YaraRulesManager>) -> Self {
        Self { manager }
    }
}

impl YaraRuleSnapshotProvider for MeshYaraRuleSnapshotAdapter {
    fn current_version(&self) -> Option<String> {
        self.manager.get_current_version()
    }

    fn current_source(&self) -> Option<String> {
        self.manager.get_current_rules()
    }
}

/// One supervisor-delivered, digest-verified rule generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerYaraRuleGeneration {
    pub version: String,
    /// Canonical executable input. The worker compiles it locally.
    pub source: String,
    /// Lowercase hex SHA-256 of `source`, as verified on receipt.
    pub digest_sha256: String,
}

/// Worker-local view of the last generation the supervisor delivered.
///
/// Stores source text only. `current_version`/`current_source` drive the
/// existing mode-agnostic upload reload, so a missed immediate reload still
/// converges on the next validation. A failed generation is never stored: the
/// previous generation stays active and `last_error` explains why.
#[derive(Debug, Default)]
pub struct WorkerYaraRuleSnapshot {
    generation: RwLock<Option<WorkerYaraRuleGeneration>>,
    last_error: RwLock<Option<String>>,
}

impl WorkerYaraRuleSnapshot {
    /// Shared snapshot handle. Named `shared` rather than `new` because the
    /// value is always handed out behind an `Arc` (the provider contract).
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Replace the active generation after a successful digest check and
    /// apply. Clears the previous error.
    pub fn store(&self, generation: WorkerYaraRuleGeneration) {
        *self.generation.write() = Some(generation);
        *self.last_error.write() = None;
    }

    pub fn generation(&self) -> Option<WorkerYaraRuleGeneration> {
        self.generation.read().clone()
    }

    pub fn version(&self) -> Option<String> {
        self.generation
            .read()
            .as_ref()
            .map(|generation| generation.version.clone())
    }

    /// Record why the last delivery did not become the active generation.
    /// The previous generation is untouched.
    pub fn record_error(&self, message: impl Into<String>) {
        *self.last_error.write() = Some(message.into());
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.read().clone()
    }

    pub fn has_generation(&self) -> bool {
        self.generation.read().is_some()
    }
}

impl YaraRuleSnapshotProvider for WorkerYaraRuleSnapshot {
    fn current_version(&self) -> Option<String> {
        self.version()
    }

    fn current_source(&self) -> Option<String> {
        self.generation
            .read()
            .as_ref()
            .map(|generation| generation.source.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generation(version: &str, source: &str) -> WorkerYaraRuleGeneration {
        WorkerYaraRuleGeneration {
            version: version.to_string(),
            source: source.to_string(),
            digest_sha256: synvoid_upload::compute_sha256(source.as_bytes()),
        }
    }

    #[test]
    fn empty_snapshot_reports_no_generation() {
        let snapshot = WorkerYaraRuleSnapshot::shared();
        assert!(!snapshot.has_generation());
        assert_eq!(snapshot.current_version(), None);
        assert_eq!(snapshot.current_source(), None);
        assert_eq!(snapshot.last_error(), None);
    }

    #[test]
    fn stored_generation_is_visible_through_the_provider_contract() {
        let snapshot = WorkerYaraRuleSnapshot::shared();
        snapshot.store(generation("mesh-v1", "rule a { condition: true }"));

        assert!(snapshot.has_generation());
        assert_eq!(
            YaraRuleSnapshotProvider::current_version(snapshot.as_ref()),
            Some("mesh-v1".to_string())
        );
        assert_eq!(
            YaraRuleSnapshotProvider::current_source(snapshot.as_ref()),
            Some("rule a { condition: true }".to_string())
        );
        assert_eq!(snapshot.last_error(), None);
    }

    #[test]
    fn failed_delivery_retains_the_previous_generation_and_records_the_error() {
        let snapshot = WorkerYaraRuleSnapshot::shared();
        snapshot.store(generation("mesh-v1", "rule a { condition: true }"));

        snapshot.record_error("digest mismatch");

        assert_eq!(
            snapshot.current_version().as_deref(),
            Some("mesh-v1"),
            "a rejected generation must not replace the active one"
        );
        assert_eq!(snapshot.last_error().as_deref(), Some("digest mismatch"));
    }

    #[test]
    fn storing_a_new_generation_clears_the_previous_error() {
        let snapshot = WorkerYaraRuleSnapshot::shared();
        snapshot.record_error("compile failed");
        snapshot.store(generation("mesh-v2", "rule b { condition: true }"));

        assert_eq!(snapshot.current_version().as_deref(), Some("mesh-v2"));
        assert_eq!(snapshot.last_error(), None);
    }
}
