// Submodule: YARA rule-set registry for the static CPU offload worker.
//
// Phase 03: the CPU worker is a real YARA execution lane with a producer. It
// keeps a bounded registry of parent-approved rule sets (the same bounds the
// jail enforces), compiles on `YaraLoad`, swaps atomically, and returns the
// full match metadata the in-process/jail lanes return.
//
// Rules never arrive as filesystem paths: the parent sends source text plus a
// SHA-256 digest, and the worker verifies the digest before compiling. The
// unmounted FileManager backend is the only other consumer of the engine and
// stays on the in-process executor.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use synvoid_ipc::{JAIL_MAX_MATCHES, JAIL_MAX_RULESETS, JAIL_MAX_RULES_BYTES};
use synvoid_yara::{
    compute_sha256, verify_content_digest, YaraError, YaraMatch, YaraRuleProvenance,
    YaraScanLimits, YaraScanner,
};

/// Rule-set id used by the upload lane. Reported loads always use this id, so
/// a legacy `YaraScan` request (which carries no id) resolves to it.
pub const DEFAULT_CPU_YARA_RULES_ID: &str = synvoid_yara::DEFAULT_RULES_ID;

/// Bounded registry limits. Defaults mirror the jail contract.
#[derive(Debug, Clone, Copy)]
pub struct YaraRegistryLimits {
    pub max_rulesets: usize,
    pub max_rules_bytes: usize,
    pub scan: YaraScanLimits,
}

impl Default for YaraRegistryLimits {
    fn default() -> Self {
        Self {
            max_rulesets: JAIL_MAX_RULESETS,
            max_rules_bytes: JAIL_MAX_RULES_BYTES,
            scan: YaraScanLimits::default(),
        }
    }
}

struct RegistryInner {
    rulesets: HashMap<String, Arc<YaraScanner>>,
    /// Load order, used to evict the oldest set when the bound is reached.
    order: VecDeque<String>,
    provenance: HashMap<String, YaraRuleProvenance>,
}

impl RegistryInner {
    fn remove(&mut self, rules_id: &str) -> bool {
        self.provenance.remove(rules_id);
        self.order.retain(|id| id != rules_id);
        self.rulesets.remove(rules_id).is_some()
    }
}

/// Bounded, atomically-swapped rule-set registry.
pub struct YaraRuleRegistry {
    limits: YaraRegistryLimits,
    inner: parking_lot::RwLock<RegistryInner>,
}

impl YaraRuleRegistry {
    pub fn new(limits: YaraRegistryLimits) -> Self {
        Self {
            limits,
            inner: parking_lot::RwLock::new(RegistryInner {
                rulesets: HashMap::new(),
                order: VecDeque::new(),
                provenance: HashMap::new(),
            }),
        }
    }

    pub fn limits(&self) -> YaraRegistryLimits {
        self.limits
    }

    /// Number of loaded rule sets (for limit tests / diagnostics).
    pub fn len(&self) -> usize {
        self.inner.read().rulesets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Compile and swap in a digest-bound rule set.
    ///
    /// A failure (digest mismatch, oversize, too many sets, compile error)
    /// leaves the previous generation active — callers keep the last-known-good
    /// rules, exactly like the in-process and jail lanes.
    pub fn load(
        &self,
        rules_id: &str,
        digest_sha256_hex: &str,
        rules_text: &str,
        version: Option<String>,
    ) -> Result<(), YaraError> {
        if rules_id.is_empty() {
            return Err(YaraError::CompilationError(
                "rules_id must not be empty".to_string(),
            ));
        }
        if rules_text.len() > self.limits.max_rules_bytes {
            return Err(YaraError::CompilationError(format!(
                "rules size {} exceeds limit {}",
                rules_text.len(),
                self.limits.max_rules_bytes
            )));
        }
        {
            let guard = self.inner.read();
            let fresh = !guard.rulesets.contains_key(rules_id);
            if fresh && guard.rulesets.len() >= self.limits.max_rulesets {
                return Err(YaraError::CompilationError(format!(
                    "too many loaded rule sets ({})",
                    self.limits.max_rulesets
                )));
            }
        }
        if !verify_content_digest(rules_text.as_bytes(), digest_sha256_hex) {
            return Err(YaraError::CompilationError("digest mismatch".to_string()));
        }

        // Compile outside the write lock; the previous generation stays active
        // until the new one is ready.
        let scanner = YaraScanner::compile_inline(rules_text, version, self.limits.scan)?;
        let provenance = YaraRuleProvenance {
            source_type: synvoid_yara::YaraRuleSourceType::Inline,
            version: scanner.get_version(),
            content_sha256: compute_sha256(rules_text.as_bytes()),
            manifest_sha256: None,
            signer: None,
            verified: true,
            loaded_at: chrono::Utc::now(),
            source_count: 1,
            source_bytes: rules_text.len() as u64,
        };

        let mut guard = self.inner.write();
        if !guard.rulesets.contains_key(rules_id) {
            guard.order.push_back(rules_id.to_string());
        }
        guard
            .rulesets
            .insert(rules_id.to_string(), Arc::new(scanner));
        guard.provenance.insert(rules_id.to_string(), provenance);
        drop(guard);

        tracing::info!(rules_id, "cpu worker loaded yara rule set");
        Ok(())
    }

    /// Evict a rule set. Returns whether it was loaded.
    pub fn unload(&self, rules_id: &str) -> bool {
        let removed = self.inner.write().remove(rules_id);
        if removed {
            tracing::info!(rules_id, "cpu worker unloaded yara rule set");
        }
        removed
    }

    /// Currently loaded version tag for `rules_id`.
    pub fn version(&self, rules_id: &str) -> Option<String> {
        self.inner
            .read()
            .rulesets
            .get(rules_id)
            .and_then(|scanner| scanner.get_version())
    }

    /// Provenance of a loaded generation.
    pub fn provenance(&self, rules_id: &str) -> Option<YaraRuleProvenance> {
        self.inner.read().provenance.get(rules_id).cloned()
    }

    /// Scan bounded bytes, truncating to the jail match bound.
    pub async fn scan(
        &self,
        rules_id: &str,
        data: &[u8],
        excluded_categories: &[&str],
    ) -> Result<Vec<YaraMatch>, YaraError> {
        let scanner = {
            let guard = self.inner.read();
            guard
                .rulesets
                .get(rules_id)
                .cloned()
                .ok_or(YaraError::NoRules)?
        };
        let mut matches = scanner.scan_bytes(data, excluded_categories).await?;
        if matches.len() > JAIL_MAX_MATCHES {
            matches.truncate(JAIL_MAX_MATCHES);
        }
        Ok(matches)
    }
}

impl Default for YaraRuleRegistry {
    fn default() -> Self {
        Self::new(YaraRegistryLimits::default())
    }
}

/// Build the CPU worker's registry from main config defaults.
///
/// Returns `None` when YARA scanning is disabled. The registry starts empty:
/// composition pushes the configured/bundled source with `YaraLoad` at startup
/// (the same source the in-process lane loads), so the worker never resolves
/// rule paths itself and never relies on the process CWD.
pub fn build_yara_registry_from_main_config(
    main_config: &synvoid_config::MainConfig,
) -> Option<Arc<YaraRuleRegistry>> {
    let defaults = &main_config.defaults.upload;
    if !defaults.scan_with_yara {
        return None;
    }
    Some(Arc::new(YaraRuleRegistry::new(YaraRegistryLimits {
        max_rulesets: JAIL_MAX_RULESETS,
        max_rules_bytes: JAIL_MAX_RULES_BYTES.min(defaults.yara_max_rule_source_bytes as usize),
        scan: YaraScanLimits {
            timeout_ms: defaults.yara_timeout_ms,
            max_concurrent_scans: defaults.yara_max_concurrent_scans,
            max_queued_scans: defaults.yara_max_queued_scans,
            queue_timeout_ms: defaults.yara_queue_timeout_ms,
        },
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = "rule detect_aaaa { strings: $s = \"AAAA\" condition: $s }";

    fn digest(rules: &str) -> String {
        compute_sha256(rules.as_bytes())
    }

    fn registry() -> YaraRuleRegistry {
        YaraRuleRegistry::default()
    }

    const RULES_WITH_META: &str = r#"rule detect_aaaa : probe {
    meta:
        category = "malware"
        severity = "high"
        description = "matches AAAA"
    strings:
        $s = "AAAA"
    condition:
        $s
}"#;

    #[tokio::test]
    async fn load_scan_unload_round_trip() {
        let reg = registry();
        reg.load(
            "upload",
            &digest(RULES_WITH_META),
            RULES_WITH_META,
            Some("v1".into()),
        )
        .unwrap();
        assert_eq!(reg.version("upload").as_deref(), Some("v1"));
        assert_eq!(reg.len(), 1);

        let matches = reg.scan("upload", b"AAAA", &[]).await.unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_name, "detect_aaaa");
        // Metadata equivalence with the in-process/jail lanes: category,
        // severity, and description come from rule metadata.
        assert_eq!(matches[0].category, "malware");
        assert_eq!(matches[0].severity, "high");
        assert_eq!(matches[0].description, "matches AAAA");

        // Category exclusions apply exactly like the engine.
        let excluded = reg.scan("upload", b"AAAA", &["malware"]).await.unwrap();
        assert!(excluded.is_empty());

        assert!(reg.unload("upload"));
        assert!(reg.scan("upload", b"AAAA", &[]).await.is_err());
        assert!(reg.is_empty());
    }

    #[test]
    fn bad_digest_keeps_previous_generation() {
        let reg = registry();
        reg.load("upload", &digest(RULES), RULES, Some("v1".into()))
            .unwrap();
        let err = reg
            .load(
                "upload",
                &"0".repeat(64),
                "rule x { condition: true }",
                Some("v2".into()),
            )
            .unwrap_err();
        assert!(matches!(err, YaraError::CompilationError(_)));
        assert_eq!(reg.version("upload").as_deref(), Some("v1"));
    }

    #[test]
    fn invalid_syntax_keeps_previous_generation() {
        let reg = registry();
        reg.load("upload", &digest(RULES), RULES, Some("v1".into()))
            .unwrap();
        let bad = "invalid rule syntax !!!!";
        let err = reg
            .load("upload", &digest(bad), bad, Some("v2".into()))
            .unwrap_err();
        assert!(matches!(err, YaraError::CompilationError(_)));
        assert_eq!(reg.version("upload").as_deref(), Some("v1"));
    }

    #[test]
    fn rejects_oversized_rules_and_too_many_sets() {
        let reg = YaraRuleRegistry::new(YaraRegistryLimits {
            max_rulesets: 1,
            max_rules_bytes: 32,
            scan: YaraScanLimits::default(),
        });

        let oversized = "rule a { condition: false } // padding padding";
        let err = reg
            .load("a", &digest(oversized), oversized, None)
            .expect_err("oversized rules must be rejected");
        assert!(matches!(err, YaraError::CompilationError(_)));

        let small = "rule a { condition: false }";
        reg.load("a", &digest(small), small, None).unwrap();
        let other = "rule b { condition: false }";
        let err = reg
            .load("b", &digest(other), other, None)
            .expect_err("rule-set bound must be enforced");
        assert!(matches!(err, YaraError::CompilationError(_)));
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn version_defaults_to_init_tag_like_the_engine() {
        let reg = registry();
        reg.load("upload", &digest(RULES), RULES, None).unwrap();
        let expected = format!("init-{}", &digest(RULES)[..16]);
        assert_eq!(reg.version("upload").as_deref(), Some(expected.as_str()));
        let provenance = reg.provenance("upload").expect("provenance");
        assert_eq!(provenance.content_sha256, digest(RULES));
    }

    #[test]
    fn disabled_scan_builds_no_registry() {
        let mut main = synvoid_config::MainConfig::default();
        main.defaults.upload.scan_with_yara = false;
        assert!(build_yara_registry_from_main_config(&main).is_none());

        main.defaults.upload.scan_with_yara = true;
        let registry = build_yara_registry_from_main_config(&main).expect("registry");
        assert!(registry.is_empty());
        assert_eq!(registry.limits().max_rulesets, JAIL_MAX_RULESETS);
    }
}
