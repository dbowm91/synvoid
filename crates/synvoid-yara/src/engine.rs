use arc_swap::ArcSwap;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::Verifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use yara_x::Rules;
use yara_x::Scanner;

/// Empty slice of category names to exclude from YARA scan results.
/// Pass this to scan functions when you want to include all rule matches
/// (i.e., no categories should be filtered out).
pub const NO_EXCLUDED_CATEGORIES: &[&str] = &[];

/// Source type for YARA rule generation.
///
/// Phase 36: source text is the only executable input. There is deliberately
/// no `CompiledBundle` variant: remote/wire compiled bytes are opaque
/// metadata and must never become an executable generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YaraRuleSourceType {
    /// Rules loaded from bundled defaults.
    Bundled,
    /// Rules loaded from a local directory.
    Directory,
    /// Rules loaded from inline source text.
    Inline,
    /// Rules loaded from mesh-distributed source.
    Mesh,
}

impl std::fmt::Display for YaraRuleSourceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bundled => write!(f, "bundled"),
            Self::Directory => write!(f, "directory"),
            Self::Inline => write!(f, "inline"),
            Self::Mesh => write!(f, "mesh"),
        }
    }
}

/// Provenance metadata for an active YARA rule generation.
///
/// Tracks the source, identity, and verification status of compiled rules
/// for auditability and operator observability.
#[derive(Debug, Clone)]
pub struct YaraRuleProvenance {
    /// The source type of the rules.
    pub source_type: YaraRuleSourceType,
    /// Human-readable version tag, if provided.
    pub version: Option<String>,
    /// SHA-256 hex digest of the source text or compiled bytes.
    pub content_sha256: String,
    /// SHA-256 hex digest of the manifest, if available.
    pub manifest_sha256: Option<String>,
    /// Signer identity (e.g., public key fingerprint), if signed.
    pub signer: Option<String>,
    /// Whether the rules passed signature/hash verification.
    pub verified: bool,
    /// Timestamp when the rules were loaded.
    pub loaded_at: DateTime<Utc>,
    /// Number of source files or rule sets included.
    pub source_count: usize,
    /// Total bytes of source text or compiled binary loaded.
    pub source_bytes: u64,
}

/// Configuration for hardened YARA rule directory loading.
#[derive(Debug, Clone)]
pub struct YaraDirectoryConfig {
    /// Maximum number of YARA rule files to load from a directory.
    pub max_rule_files: u32,
    /// Maximum aggregate source bytes for YARA rules loaded from a directory.
    pub max_source_bytes: u64,
    /// Whether to allow symlinks when loading YARA rules from a directory.
    pub allow_symlinks: bool,
}

impl Default for YaraDirectoryConfig {
    fn default() -> Self {
        Self {
            max_rule_files: 256,
            max_source_bytes: 8 * 1024 * 1024,
            allow_symlinks: false,
        }
    }
}

/// A TOML manifest for a signed YARA rule bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraRuleManifest {
    pub version: String,
    pub created_at: String,
    pub source_id: String,
    pub rule_source_sha256: String,
    pub compiled_rules_sha256: String,
    pub min_synvoid_version: String,
    pub format_version: u32,
    pub signature_scheme: Option<String>,
    pub signature: Option<String>,
}

impl YaraRuleManifest {
    /// Verify the manifest signature against the source and compiled rule hashes.
    pub fn verify(&self, public_key: &ed25519_dalek::VerifyingKey) -> Result<(), YaraError> {
        let sig = self
            .signature
            .as_ref()
            .ok_or_else(|| YaraError::CompilationError("Manifest is not signed".into()))?;

        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig)
            .map_err(|e| {
                YaraError::CompilationError(format!("Invalid signature encoding: {}", e))
            })?;

        let signature = ed25519_dalek::Signature::from_slice(&sig_bytes)
            .map_err(|e| YaraError::CompilationError(format!("Invalid signature: {}", e)))?;

        let payload = format!("{}:{}", self.rule_source_sha256, self.compiled_rules_sha256);

        public_key
            .verify(payload.as_bytes(), &signature)
            .map_err(|_| YaraError::CompilationError("Signature verification failed".into()))
    }

    /// Verify that the content hashes match the provided data.
    pub fn verify_content(
        &self,
        source_content: &str,
        compiled_bytes: &[u8],
    ) -> Result<(), YaraError> {
        let source_hash = compute_sha256(source_content.as_bytes());
        let compiled_hash = compute_sha256(compiled_bytes);

        if source_hash != self.rule_source_sha256 {
            return Err(YaraError::CompilationError(format!(
                "Source hash mismatch: expected {}, got {}",
                self.rule_source_sha256, source_hash
            )));
        }

        if compiled_hash != self.compiled_rules_sha256 {
            return Err(YaraError::CompilationError(format!(
                "Compiled hash mismatch: expected {}, got {}",
                self.compiled_rules_sha256, compiled_hash
            )));
        }

        Ok(())
    }
}

/// Compute SHA-256 hex digest of bytes.
pub fn compute_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

pub static DEFAULT_MALWARE_RULES: &str = r#"
rule executable_pe {
    meta:
        description = "PE executable header detected"
        severity = "high"
        category = "executable"
    strings:
        $mz = { 4D 5A }
    condition:
        @mz[1] == 0
}

rule executable_elf {
    meta:
        description = "ELF executable header detected"
        severity = "high"
        category = "executable"
    strings:
        $elf = { 7F 45 4C 46 }
    condition:
        @elf[1] == 0
}

rule executable_macho {
    meta:
        description = "Mach-O executable header detected"
        severity = "high"
        category = "executable"
    strings:
        $macho = { FE ED FA CE }
        $macho64 = { FE ED FA CF }
        $macho_fat = { BE BA FE CA }
    condition:
        any of them
}

rule suspicious_polyglot_pe_zip {
    meta:
        description = "PE/zip polyglot detected"
        severity = "high"
        category = "evasion"
    strings:
        $mz = { 4D 5A }
        $zip = { 50 4B 03 04 }
    condition:
        $mz at 0 and $zip in (0..filesize)
}

rule office_macro_autoopen {
    meta:
        description = "Office document with auto-trigger macro"
        severity = "medium"
        category = "macro"
    strings:
        $autoopen = /autoopen/i
        $autoexec = /autoexec/i
        $autoclose = /autoclose/i
        $shell = /wscript\.shell|shell|wscript|powershell|cmd\.exe/i
    condition:
        any of ($auto*) and $shell
}

rule script_obfuscation {
    meta:
        description = "Obfuscated script detected"
        severity = "medium"
        category = "script"
    strings:
        $eval = /eval\s*\(/i
        $fromcharcode = /fromcharcode/i
        $unescape = /unescape/i
        $atob = /atob/i
        $btoa = /btoa/i
        $exec = /exec\s*\(/i
        $spawn = /spawn/i
    condition:
        3 of them
}

rule php_webshell {
    meta:
        description = "PHP webshell detected"
        severity = "critical"
        category = "webshell"
    strings:
        $exec_func = /base64_decode|eval\s*\(|system\s*\(|passthru|shell_exec|exec\s*\(|popen|proc_open/i
        $input = /\$_GET|\$_POST|\$_REQUEST/i
    condition:
        $exec_func and $input
}

rule jsp_webshell {
    meta:
        description = "JSP webshell detected"
        severity = "critical"
        category = "webshell"
    strings:
        $runtime = /Runtime\.getRuntime\(\)|ProcessBuilder|ScriptEngine/i
        $exec = /\.exec\s*\(/i
        $param = /getParameter/i
    condition:
        ($runtime and $exec) or ($runtime and $param)
}

rule asp_webshell {
    meta:
        description = "ASP webshell detected"
        severity = "critical"
        category = "webshell"
    strings:
        $trigger = /wscript\.shell|shellexecute|execute\s*\(|eval\s*\(/i
        $request = /request\.form|request\.querystring/i
    condition:
        $trigger and $request
}

rule archive_bomb {
    meta:
        description = "Archive bomb detected (many files)"
        severity = "medium"
        category = "archive"
    strings:
        $zip = { 50 4B 03 04 }
        $rar = { 52 61 72 21 }
    condition:
        (#zip > 0 and @zip[1] < 1000) or
        (#rar > 0 and @rar[1] < 1000)
}

rule embedded_exe {
    meta:
        description = "Embedded executable detected"
        severity = "high"
        category = "embedded"
    strings:
        $mz = "MZ"
        $pe = "PE\0\0"
    condition:
        $mz in (0..filesize) and $pe in (0..filesize)
}

rule hta_script {
    meta:
        description = "HTA script detected"
        severity = "high"
        category = "script"
    strings:
        $hta = /<hta:application/i
        $suspicious = /wscript\.shell|powershell|cmd\.exe|shellexecute/i
    condition:
        $hta and $suspicious
}

rule lnk_exploit {
    meta:
        description = "LNK exploit detected"
        severity = "high"
        category = "exploit"
    strings:
        $lnk = { 4C 00 00 00 }
        $powershell = /powershell/i
        $cmd = /cmd\.exe/i
        $wscript = /wscript|cscript|mshta/i
    condition:
        @lnk[1] == 0 and any of ($powershell, $cmd, $wscript)
}

rule double_extension {
    meta:
        description = "Suspicious double extension detected"
        severity = "medium"
        category = "social_engineering"
    strings:
        $double_ext = /\.pdf\.exe|\.doc\.exe|\.docx\.exe|\.xls\.exe|\.xlsx\.exe|\.jpg\.exe|\.png\.exe|\.txt\.exe|\.zip\.exe|\.rar\.exe|\.7z\.exe/i
    condition:
        $double_ext
}
"#;

#[derive(Error, Debug)]
pub enum YaraError {
    #[error("YARA compilation error: {0}")]
    CompilationError(String),
    #[error("YARA scan error: {0}")]
    ScanError(String),
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("YARA scan timeout")]
    Timeout,
    #[error("No rules available")]
    NoRules,
    #[error("Scan queue full: {0} active, {1} queued")]
    QueueFull(u32, u32),
    #[error("Scan queue timeout: waited {0}ms for admission")]
    QueueTimeout(u64),
    #[error("Scan executor closed")]
    ExecutorClosed,
}

/// An immutable generation of compiled YARA rules.
///
/// Scans clone the `Arc` to the current generation and hold it for the duration
/// of the scan. Reloads atomically swap the pointer, leaving in-flight scans
/// on the previous generation until they complete.
pub struct YaraRuleGeneration {
    pub rules: Rules,
    pub version: Option<String>,
    pub hash: String,
    pub loaded_at: DateTime<Utc>,
    pub provenance: YaraRuleProvenance,
}

/// Bounded scan-execution limits shared by every scanner construction path.
///
/// These are YARA-generic bounds (per-scan timeout, concurrency admission,
/// queue depth) — upload archive policy is not part of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YaraScanLimits {
    pub timeout_ms: u64,
    pub max_concurrent_scans: u32,
    pub max_queued_scans: u32,
    pub queue_timeout_ms: u64,
}

impl Default for YaraScanLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 30000,
            max_concurrent_scans: 4,
            max_queued_scans: 64,
            queue_timeout_ms: 1000,
        }
    }
}

/// Compile one rule generation from canonical source text.
///
/// `version = None` derives the stable `init-<hash16>` tag that
/// [`YaraScanner::with_timeout`] has always produced, so digest-bound inline
/// loads keep the historical version semantics.
fn build_generation(
    rules_content: &str,
    version: Option<String>,
    source_type: YaraRuleSourceType,
) -> Result<Arc<YaraRuleGeneration>, YaraError> {
    let rules =
        yara_x::compile(rules_content).map_err(|e| YaraError::CompilationError(e.to_string()))?;

    let hash = compute_sha256(rules_content.as_bytes());
    let version = version.or_else(|| Some(format!("init-{}", &hash[..16])));
    let loaded_at = Utc::now();

    let provenance = YaraRuleProvenance {
        source_type,
        version: version.clone(),
        content_sha256: hash.clone(),
        manifest_sha256: None,
        signer: None,
        verified: false,
        loaded_at,
        source_count: 1,
        source_bytes: rules_content.len() as u64,
    };

    Ok(Arc::new(YaraRuleGeneration {
        rules,
        version,
        hash,
        loaded_at,
        provenance,
    }))
}

pub struct YaraScanner {
    generation: ArcSwap<YaraRuleGeneration>,
    rules_source: YaraRulesSource,
    scan_semaphore: Arc<tokio::sync::Semaphore>,
    pub(crate) queue_semaphore: Arc<tokio::sync::Semaphore>,
    max_concurrent_scans: usize,
    max_queued_scans: usize,
    queue_timeout: Duration,
    timeout_ms: u64,
    directory_config: YaraDirectoryConfig,
    last_reload_error: Arc<parking_lot::RwLock<Option<String>>>,
    /// Test-only seam: a delay applied inside the blocking scan task so the
    /// timeout/permit interaction can be tested deterministically. Always 0 in
    /// production; no production setter exists.
    scan_delay_ms: Arc<AtomicU64>,
}

impl Clone for YaraScanner {
    fn clone(&self) -> Self {
        Self {
            generation: ArcSwap::from(self.generation.load_full()),
            rules_source: self.rules_source.clone(),
            scan_semaphore: Arc::clone(&self.scan_semaphore),
            queue_semaphore: Arc::clone(&self.queue_semaphore),
            max_concurrent_scans: self.max_concurrent_scans,
            max_queued_scans: self.max_queued_scans,
            queue_timeout: self.queue_timeout,
            timeout_ms: self.timeout_ms,
            directory_config: self.directory_config.clone(),
            last_reload_error: Arc::clone(&self.last_reload_error),
            scan_delay_ms: Arc::clone(&self.scan_delay_ms),
        }
    }
}

impl YaraScanner {
    pub fn new(rules_source: YaraRulesSource) -> Result<Self, YaraError> {
        Self::with_timeout(rules_source, 30000, 4, 64, 1000)
    }
    /// Create a new scanner with configurable timeout and executor parameters.
    ///
    /// * `timeout_ms` — per-scan timeout in milliseconds.
    /// * `max_concurrent_scans` — maximum simultaneously executing scans.
    /// * `max_queued_scans` — maximum scan requests allowed to queue while all
    ///   concurrent slots are occupied. Requests beyond this limit fail immediately
    ///   with `QueueFull`.
    /// * `queue_timeout_ms` — how long to wait for a scan slot before rejecting.
    ///
    /// Note: upload archive depth/size policy intentionally lives in
    /// `synvoid-upload`, not here. This engine owns only YARA-generic bounds
    /// (scan concurrency, queue depth, timeouts, rule-source limits).
    pub fn with_timeout(
        rules_source: YaraRulesSource,
        timeout_ms: u64,
        max_concurrent_scans: u32,
        max_queued_scans: u32,
        queue_timeout_ms: u64,
    ) -> Result<Self, YaraError> {
        let dir_config = YaraDirectoryConfig::default();
        let (rules_content, source_type) = Self::load_source_text(&rules_source, &dir_config)?;
        let generation = build_generation(&rules_content, None, source_type)?;

        Ok(Self::from_generation(
            generation,
            rules_source,
            dir_config,
            YaraScanLimits {
                timeout_ms,
                max_concurrent_scans,
                max_queued_scans,
                queue_timeout_ms,
            },
        ))
    }

    /// Compile already-resolved inline source text in a single pass.
    ///
    /// This is the executor seam used by digest-bound loads
    /// (`YaraExecutor::load`): the caller supplies the exact source text and
    /// optional version, so no second compile is needed for version binding.
    /// `version = None` produces the same `init-<hash16>` tag as
    /// [`YaraScanner::with_timeout`], keeping the in-process executor
    /// behaviorally identical to the historical scanner construction.
    pub fn compile_inline(
        rules_content: &str,
        version: Option<String>,
        limits: YaraScanLimits,
    ) -> Result<Self, YaraError> {
        let generation = build_generation(rules_content, version, YaraRuleSourceType::Inline)?;
        Ok(Self::from_generation(
            generation,
            YaraRulesSource::Inline(rules_content.to_string()),
            YaraDirectoryConfig::default(),
            limits,
        ))
    }

    fn from_generation(
        generation: Arc<YaraRuleGeneration>,
        rules_source: YaraRulesSource,
        directory_config: YaraDirectoryConfig,
        limits: YaraScanLimits,
    ) -> Self {
        let scan_semaphore = Arc::new(tokio::sync::Semaphore::new(
            limits.max_concurrent_scans as usize,
        ));
        let queue_semaphore = Arc::new(tokio::sync::Semaphore::new(
            limits.max_queued_scans as usize,
        ));

        Self {
            generation: ArcSwap::from(generation),
            rules_source,
            scan_semaphore,
            queue_semaphore,
            max_concurrent_scans: limits.max_concurrent_scans as usize,
            max_queued_scans: limits.max_queued_scans as usize,
            queue_timeout: Duration::from_millis(limits.queue_timeout_ms),
            timeout_ms: limits.timeout_ms,
            directory_config,
            last_reload_error: Arc::new(parking_lot::RwLock::new(None)),
            scan_delay_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Maximum number of concurrent scans this executor permits.
    pub fn max_concurrent_scans(&self) -> usize {
        self.max_concurrent_scans
    }

    /// Test-only seam: delay the blocking scan so a caller timeout can be
    /// exercised deterministically. Production never calls this.
    #[cfg(test)]
    pub(crate) fn set_test_scan_delay_ms(&self, ms: u64) {
        self.scan_delay_ms.store(ms, Ordering::Relaxed);
    }

    /// Test-only: permits currently available on the scan semaphore.
    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.scan_semaphore.available_permits()
    }

    /// Queue timeout duration.
    pub fn queue_timeout(&self) -> Duration {
        self.queue_timeout
    }

    /// Resolve a rules source to its canonical source text.
    ///
    /// Directory sources are read with the bounded loader; a
    /// [`YaraRulesSource::DirectoryWithFallback`] degrades to the bundled text
    /// exactly like the historical scanner construction did. Composition that
    /// must fail closed should pass [`YaraRulesSource::Directory`] and treat
    /// the error (which names the resolved path) as fatal.
    pub fn load_source_text(
        source: &YaraRulesSource,
        dir_config: &YaraDirectoryConfig,
    ) -> Result<(String, YaraRuleSourceType), YaraError> {
        match source {
            YaraRulesSource::Directory(path) => {
                let (combined, _hashes, _bytes) = Self::load_rules_from_directory_with_limits(
                    path,
                    dir_config.max_rule_files,
                    dir_config.max_source_bytes,
                    dir_config.allow_symlinks,
                )
                .map_err(|e| {
                    // Always name the resolved absolute path so a misconfigured
                    // `yara_rules_dir` is diagnosable from the startup error.
                    YaraError::CompilationError(format!(
                        "failed to load YARA rules from {}: {}",
                        path.display(),
                        e
                    ))
                })?;
                Ok((combined, YaraRuleSourceType::Directory))
            }
            YaraRulesSource::Bundled => Ok((
                DEFAULT_MALWARE_RULES.to_string(),
                YaraRuleSourceType::Bundled,
            )),
            YaraRulesSource::DirectoryWithFallback(path) => {
                match Self::load_rules_from_directory_with_limits(
                    path,
                    dir_config.max_rule_files,
                    dir_config.max_source_bytes,
                    dir_config.allow_symlinks,
                ) {
                    Ok((rules, _hashes, _bytes)) => Ok((rules, YaraRuleSourceType::Directory)),
                    Err(e) => {
                        tracing::warn!(
                            "Failed to load YARA rules from {}: {}, using bundled defaults",
                            path.display(),
                            e
                        );
                        Ok((
                            DEFAULT_MALWARE_RULES.to_string(),
                            YaraRuleSourceType::Bundled,
                        ))
                    }
                }
            }
            YaraRulesSource::Inline(rules) => Ok((rules.clone(), YaraRuleSourceType::Inline)),
        }
    }

    /// Reload rules from the configured source (file/directory/inline).
    ///
    /// Compiles new rules off-path, then atomically swaps the active generation.
    /// On failure, the previous generation is retained (last-known-good).
    pub fn reload(&self) -> Result<(), YaraError> {
        match Self::load_source_text(&self.rules_source, &self.directory_config) {
            Ok((rules_content, _source_type)) => self.reload_from_source(&rules_content, None),
            Err(e) => {
                self.set_last_reload_error(e.to_string());
                Err(e)
            }
        }
    }

    /// Reload with externally-provided source rules.
    ///
    /// Compiles new rules, then atomically swaps the active generation.
    /// On failure, the previous generation is retained.
    pub fn reload_with_rules(
        &self,
        rules_content: &str,
        version: Option<String>,
    ) -> Result<(), YaraError> {
        let result = self.reload_from_source(rules_content, version);
        if let Err(ref e) = result {
            self.set_last_reload_error(e.to_string());
        }
        result
    }

    fn reload_from_source(
        &self,
        rules_content: &str,
        version: Option<String>,
    ) -> Result<(), YaraError> {
        let new_rules = yara_x::compile(rules_content)
            .map_err(|e| YaraError::CompilationError(e.to_string()))?;

        let mut hasher = Sha256::new();
        hasher.update(rules_content.as_bytes());
        let hash = format!("{:x}", hasher.finalize());
        let loaded_at = Utc::now();

        let prev = self.generation.load();
        let source_type = prev.provenance.source_type.clone();

        let provenance = YaraRuleProvenance {
            source_type,
            version: version.clone(),
            content_sha256: hash.clone(),
            manifest_sha256: None,
            signer: None,
            verified: false,
            loaded_at,
            source_count: 1,
            source_bytes: rules_content.len() as u64,
        };

        let generation = Arc::new(YaraRuleGeneration {
            rules: new_rules,
            version,
            hash,
            loaded_at,
            provenance,
        });

        self.generation.store(generation);
        self.clear_last_reload_error();
        crate::metrics::increment_yara_reload_success();
        tracing::info!("YARA-X rules reloaded successfully");
        Ok(())
    }

    pub fn get_version(&self) -> Option<String> {
        self.generation.load().version.clone()
    }

    /// Get the hash of the currently active rule generation.
    pub fn get_generation_hash(&self) -> String {
        self.generation.load().hash.clone()
    }

    /// Get the full provenance metadata for the active rule generation.
    pub fn get_rule_provenance(&self) -> YaraRuleProvenance {
        self.generation.load().provenance.clone()
    }

    /// Get the last reload error message, if any.
    pub fn get_last_reload_error(&self) -> Option<String> {
        self.last_reload_error.read().clone()
    }

    fn set_last_reload_error(&self, msg: String) {
        *self.last_reload_error.write() = Some(msg);
    }

    fn clear_last_reload_error(&self) {
        *self.last_reload_error.write() = None;
    }

    /// (combined_source, file_hashes, total_bytes)
    #[allow(clippy::type_complexity)]
    fn load_rules_from_directory_with_limits(
        dir_path: &Path,
        max_rule_files: u32,
        max_source_bytes: u64,
        allow_symlinks: bool,
    ) -> Result<(String, Vec<(std::path::PathBuf, String)>, u64), YaraError> {
        let canonical_dir = dir_path.canonicalize().map_err(|e| {
            YaraError::CompilationError(format!(
                "Failed to canonicalize directory {}: {}",
                dir_path.display(),
                e
            ))
        })?;

        if !canonical_dir.is_dir() {
            return Err(YaraError::CompilationError(format!(
                "Path is not a directory: {}",
                canonical_dir.display()
            )));
        }

        let mut rule_files: Vec<std::path::PathBuf> = Vec::new();

        for entry in walkdir::WalkDir::new(&canonical_dir)
            .max_depth(1)
            .follow_links(allow_symlinks)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let entry_path = entry.path();
            if entry_path.is_file() {
                if let Some(ext) = entry_path.extension() {
                    if ext == "yar" || ext == "yara" {
                        if !allow_symlinks && entry_path.is_symlink() {
                            continue;
                        }
                        rule_files.push(entry_path.to_path_buf());
                    }
                }
            }
        }

        rule_files.sort();

        if rule_files.len() as u32 > max_rule_files {
            return Err(YaraError::CompilationError(format!(
                "Too many rule files: {} exceeds maximum {}",
                rule_files.len(),
                max_rule_files
            )));
        }

        let mut combined_rules = String::new();
        let mut file_hashes: Vec<(std::path::PathBuf, String)> = Vec::new();
        let mut total_bytes: u64 = 0;

        for file_path in &rule_files {
            let content = std::fs::read_to_string(file_path).map_err(|e| {
                YaraError::CompilationError(format!(
                    "Failed to read {}: {}",
                    file_path.display(),
                    e
                ))
            })?;

            let file_bytes = content.len() as u64;
            total_bytes = total_bytes.saturating_add(file_bytes);

            if total_bytes > max_source_bytes {
                return Err(YaraError::CompilationError(format!(
                    "Aggregate source bytes {} exceeds maximum {}",
                    total_bytes, max_source_bytes
                )));
            }

            let hash = compute_sha256(content.as_bytes());
            file_hashes.push((file_path.clone(), hash));

            combined_rules.push_str(&content);
            combined_rules.push('\n');
        }

        if combined_rules.is_empty() {
            return Err(YaraError::NoRules);
        }

        Ok((combined_rules, file_hashes, total_bytes))
    }

    /// Acquire a scan permit with queue depth enforcement. First attempts to
    /// acquire a queue slot (fails immediately with `QueueFull` if the queue is
    /// at capacity), then waits up to `queue_timeout` for an active scan slot.
    /// The queue slot is released once the scan slot is acquired or on error.
    async fn acquire_scan_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, YaraError> {
        // Gate 1: reject immediately if queue is at capacity.
        let _queue_guard = Arc::clone(&self.queue_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                crate::metrics::increment_scan_queue_full();
                let waiting =
                    self.max_queued_scans as u32 - self.queue_semaphore.available_permits() as u32;
                YaraError::QueueFull(waiting, self.max_queued_scans as u32)
            })?;

        // Gate 2: wait for an active scan slot with timeout.
        let start = std::time::Instant::now();
        match tokio::time::timeout(
            self.queue_timeout,
            Arc::clone(&self.scan_semaphore).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => {
                // Queue slot drops here — we're now in active scan, not queued.
                let wait_ms = start.elapsed().as_millis() as u64;
                if wait_ms > 100 {
                    tracing::debug!(wait_ms, "YARA scan queue wait");
                }
                Ok(permit)
            }
            Ok(Err(_)) => {
                crate::metrics::increment_scan_queue_full();
                let active = self.max_concurrent_scans as u32
                    - self.scan_semaphore.available_permits() as u32;
                Err(YaraError::QueueFull(
                    active,
                    self.max_concurrent_scans as u32,
                ))
            }
            Err(_) => {
                crate::metrics::increment_scan_queue_timeout();
                Err(YaraError::QueueTimeout(
                    self.queue_timeout.as_millis() as u64
                ))
            }
        }
    }

    pub async fn scan_bytes(
        &self,
        data: &[u8],
        excluded_categories: &[&str],
    ) -> Result<Vec<YaraMatch>, YaraError> {
        let permit = self.acquire_scan_permit().await?;

        let timeout_ms = self.timeout_ms;
        let scan_delay_ms = self.scan_delay_ms.load(Ordering::Relaxed);
        let generation = self.generation.load_full();
        let data = data.to_vec();
        let excluded: Vec<String> = excluded_categories
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        let runtime = tokio::runtime::Handle::current();
        let (tx, rx) = tokio::sync::oneshot::channel();

        runtime.spawn_blocking(move || {
            // Hold the permit for the actual scan, not the caller's wait. A
            // timeout returns to the caller while this task keeps its slot, so
            // the semaphore remains a hard bound on running scans.
            let _permit = permit;
            if scan_delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(scan_delay_ms));
            }
            let mut scanner = Scanner::new(&generation.rules);

            let result = match scanner.scan(&data) {
                Ok(results) => {
                    let matches: Vec<YaraMatch> = results
                        .matching_rules()
                        .filter_map(|rule| {
                            let mut category = "unknown".to_string();
                            let mut severity = "medium".to_string();
                            let mut description = String::new();

                            for (key, value) in rule.metadata() {
                                match key {
                                    "category" => {
                                        if let yara_x::MetaValue::String(s) = value {
                                            category = s.to_string();
                                        }
                                    }
                                    "severity" => {
                                        if let yara_x::MetaValue::String(s) = value {
                                            severity = s.to_string();
                                        }
                                    }
                                    "description" => {
                                        if let yara_x::MetaValue::String(s) = value {
                                            description = s.to_string();
                                        }
                                    }
                                    _ => {}
                                }
                            }

                            if excluded.contains(&category) {
                                None
                            } else {
                                Some(YaraMatch {
                                    rule_name: rule.identifier().to_string(),
                                    namespace: rule.namespace().to_string(),
                                    tags: vec![],
                                    category,
                                    severity,
                                    description,
                                })
                            }
                        })
                        .collect();
                    Ok(matches)
                }
                Err(e) => Err(YaraError::ScanError(e.to_string())),
            };

            let _ = tx.send(result);
        });

        match tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(YaraError::ScanError("scan task panicked".into())),
            Err(_) => {
                crate::metrics::increment_scan_timeout();
                tracing::warn!(
                    timeout_ms,
                    "YARA scan timed out; scan task continues in background"
                );
                Err(YaraError::Timeout)
            }
        }
    }

    pub async fn scan_file_with_exclusions(
        &self,
        path: &Path,
        excluded_categories: &[&str],
    ) -> Result<Vec<YaraMatch>, YaraError> {
        let data = std::fs::read(path)?;
        self.scan_bytes(&data, excluded_categories).await
    }

    /// Scan a file in multiple windows (header, footer, middle chunks).
    ///
    /// `windows` is a list of `(offset, length)` byte ranges to scan.
    /// Each window is read and scanned independently. Matches are deduplicated
    /// by rule_name (first match wins).
    pub async fn scan_file_windows(
        &self,
        path: &Path,
        windows: &[(u64, u32)],
        excluded_categories: &[&str],
    ) -> Result<WindowedScanResult, YaraError> {
        use std::io::{Read, Seek, SeekFrom};

        let permit = self.acquire_scan_permit().await?;

        let timeout_ms = self.timeout_ms;
        let scan_delay_ms = self.scan_delay_ms.load(Ordering::Relaxed);
        let generation = self.generation.load_full();
        let excluded: Vec<String> = excluded_categories
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let windows = windows.to_vec();
        let path = path.to_path_buf();

        let runtime = tokio::runtime::Handle::current();
        let (tx, rx) = tokio::sync::oneshot::channel();

        runtime.spawn_blocking(move || {
            let _permit = permit;
            if scan_delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(scan_delay_ms));
            }
            let mut all_matches: Vec<YaraMatch> = Vec::new();
            let mut seen_rules: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut total_scanned: u64 = 0;

            for (offset, length) in &windows {
                let mut file = match std::fs::File::open(&path) {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = tx.send(Err(YaraError::IoError(e)));
                        return;
                    }
                };

                if file.seek(SeekFrom::Start(*offset)).is_err() {
                    continue;
                }

                let mut buf = vec![0u8; *length as usize];
                let bytes_read = match file.read(&mut buf) {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = tx.send(Err(YaraError::IoError(e)));
                        return;
                    }
                };
                buf.truncate(bytes_read);
                total_scanned += bytes_read as u64;

                let mut scanner = Scanner::new(&generation.rules);
                if let Ok(results) = scanner.scan(&buf) {
                    for rule in results.matching_rules() {
                        let mut category = "unknown".to_string();
                        let mut severity = "medium".to_string();
                        let mut description = String::new();

                        for (key, value) in rule.metadata() {
                            match key {
                                "category" => {
                                    if let yara_x::MetaValue::String(s) = value {
                                        category = s.to_string();
                                    }
                                }
                                "severity" => {
                                    if let yara_x::MetaValue::String(s) = value {
                                        severity = s.to_string();
                                    }
                                }
                                "description" => {
                                    if let yara_x::MetaValue::String(s) = value {
                                        description = s.to_string();
                                    }
                                }
                                _ => {}
                            }
                        }

                        if excluded.contains(&category) {
                            continue;
                        }

                        let rule_id = rule.identifier().to_string();
                        if seen_rules.insert(rule_id.clone()) {
                            all_matches.push(YaraMatch {
                                rule_name: rule_id,
                                namespace: rule.namespace().to_string(),
                                tags: vec![],
                                category,
                                severity,
                                description,
                            });
                        }
                    }
                }
            }

            let _ = tx.send(Ok(WindowedScanResult {
                matches: all_matches,
                scanned_bytes: total_scanned,
                window_count: windows.len() as u32,
            }));
        });

        match tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(YaraError::ScanError("scan task panicked".into())),
            Err(_) => {
                crate::metrics::increment_scan_timeout();
                tracing::warn!(
                    timeout_ms,
                    "YARA windowed scan timed out; scan task continues in background"
                );
                Err(YaraError::Timeout)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct YaraMatch {
    pub rule_name: String,
    pub namespace: String,
    pub tags: Vec<String>,
    pub category: String,
    pub severity: String,
    pub description: String,
}

/// Result of a windowed scan across multiple file regions.
#[derive(Debug)]
pub struct WindowedScanResult {
    /// All YARA matches found across all windows.
    pub matches: Vec<YaraMatch>,
    /// Total number of bytes scanned across all windows.
    pub scanned_bytes: u64,
    /// Number of windows scanned.
    pub window_count: u32,
}

pub enum YaraRulesSource {
    Directory(std::path::PathBuf),
    Bundled,
    DirectoryWithFallback(std::path::PathBuf),
    Inline(String),
}

impl Clone for YaraRulesSource {
    fn clone(&self) -> Self {
        match self {
            Self::Directory(path) => Self::Directory(path.clone()),
            Self::Bundled => Self::Bundled,
            Self::DirectoryWithFallback(path) => Self::DirectoryWithFallback(path.clone()),
            Self::Inline(rules) => Self::Inline(rules.clone()),
        }
    }
}

impl YaraRulesSource {
    pub fn from_config(
        yara_rules_dir: Option<std::path::PathBuf>,
        scan_with_yara: bool,
    ) -> Option<Self> {
        if !scan_with_yara {
            return None;
        }

        match yara_rules_dir {
            Some(path) => Some(Self::DirectoryWithFallback(path)),
            None => Some(Self::Bundled),
        }
    }

    pub fn from_inline(rules: String) -> Self {
        Self::Inline(rules)
    }
}

/// Syntax-validate rule text without retaining it.
///
/// This is the narrow validation capability mesh distribution uses via
/// injection: mesh itself never links `yara-x`; composition provides this
/// function (or the [`crate::executor::YaraExecutor`] trait) from the
/// execution boundary.
pub fn validate_rules_syntax(rules: &str) -> Result<(), YaraError> {
    // Structural pre-checks mirror the mesh distribution limits so obviously
    // oversized rule sets fail fast without invoking the compiler.
    const MAX_RULES_BYTES: usize = 2 * 1024 * 1024;
    if rules.len() > MAX_RULES_BYTES {
        return Err(YaraError::CompilationError(format!(
            "rules size {} exceeds limit {}",
            rules.len(),
            MAX_RULES_BYTES
        )));
    }
    if !rules.contains("rule ") {
        return Err(YaraError::CompilationError(
            "rules must contain at least one 'rule' declaration".to_string(),
        ));
    }
    yara_x::compile(rules)
        .map(|_| ())
        .map_err(|e| YaraError::CompilationError(e.to_string()))
}

/// Constant-time digest check for jail/loader paths.
///
/// `expected_hex` must be 64 lowercase hex chars (SHA-256). Malformed input
/// returns `false` without leaking timing about the digest itself.
pub fn verify_content_digest(data: &[u8], expected_hex: &str) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    if expected_hex.len() != 64 {
        return false;
    }
    let mut expected = [0u8; 32];
    let bytes = expected_hex.as_bytes();
    for (i, chunk) in bytes.chunks(2).enumerate() {
        if i >= 32 || chunk.len() != 2 {
            return false;
        }
        let hi = (chunk[0] as char).to_digit(16);
        let lo = (chunk[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => expected[i] = ((h << 4) | l) as u8,
            _ => return false,
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(data);
    let actual: [u8; 32] = hasher.finalize().into();
    actual.ct_eq(&expected).into()
}

impl YaraScanner {
    /// Factory that accepts scan executor parameters.
    pub fn with_scan_executor(
        yara_rules_dir: Option<std::path::PathBuf>,
        scan_with_yara: bool,
        max_concurrent_scans: u32,
        max_queued_scans: u32,
        queue_timeout_ms: u64,
    ) -> Result<Option<YaraScanner>, YaraError> {
        let source = YaraRulesSource::from_config(yara_rules_dir, scan_with_yara);

        match source {
            Some(source) => {
                let scanner = YaraScanner::with_timeout(
                    source,
                    30000,
                    max_concurrent_scans,
                    max_queued_scans,
                    queue_timeout_ms,
                )?;
                tracing::info!(
                    max_concurrent = max_concurrent_scans,
                    max_queued = max_queued_scans,
                    queue_timeout_ms,
                    "YARA-X malware scanner initialized"
                );
                Ok(Some(scanner))
            }
            None => {
                tracing::debug!("YARA-X malware scanning disabled");
                Ok(None)
            }
        }
    }

    /// Backwards-compatible factory preserving the pre-Phase-26 argument shape.
    ///
    /// `archive_max_depth`/`archive_max_size` are upload archive-inspection
    /// policy and are intentionally ignored here; they live in
    /// `synvoid-upload`. Retained so existing call sites keep compiling while
    /// they migrate to [`YaraScanner::with_scan_executor`].
    pub fn with_timeout_compat(
        rules_source: YaraRulesSource,
        timeout_ms: u64,
        _archive_max_depth: u32,
        _archive_max_size: u64,
        max_concurrent_scans: u32,
        max_queued_scans: u32,
        queue_timeout_ms: u64,
    ) -> Result<Self, YaraError> {
        Self::with_timeout(
            rules_source,
            timeout_ms,
            max_concurrent_scans,
            max_queued_scans,
            queue_timeout_ms,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[tokio::test]
    async fn test_scan_file_windows_clean() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule dummy { condition: false }".to_string(),
        ))
        .expect("inline rules should compile");
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"Hello, World! This is a clean file.")
            .unwrap();
        let windows = vec![(0, 35)];
        let result = scanner
            .scan_file_windows(tmp.path(), &windows, &[])
            .await
            .unwrap();
        assert!(result.matches.is_empty());
        assert_eq!(result.window_count, 1);
        assert_eq!(result.scanned_bytes, 35);
    }

    #[tokio::test]
    async fn test_scan_file_windows_empty_file() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule dummy { condition: false }".to_string(),
        ))
        .expect("inline rules should compile");
        let tmp = NamedTempFile::new().unwrap();
        let windows = vec![(0, 0)];
        let result = scanner
            .scan_file_windows(tmp.path(), &windows, &[])
            .await
            .unwrap();
        assert!(result.matches.is_empty());
        assert_eq!(result.window_count, 1);
    }

    #[tokio::test]
    async fn test_scan_file_windows_multiple_windows() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule dummy { condition: false }".to_string(),
        ))
        .expect("inline rules should compile");
        let mut tmp = NamedTempFile::new().unwrap();
        let data = vec![0u8; 4096];
        tmp.write_all(&data).unwrap();
        let windows = vec![(0, 1024), (2048, 1024)];
        let result = scanner
            .scan_file_windows(tmp.path(), &windows, &[])
            .await
            .unwrap();
        assert_eq!(result.window_count, 2);
        assert_eq!(result.scanned_bytes, 2048);
    }

    #[tokio::test]
    async fn test_concurrency_limit() {
        let scanner = YaraScanner::with_timeout(
            YaraRulesSource::Inline("rule dummy { condition: false }".to_string()),
            30000,
            2,  // max 2 concurrent
            64, // default queue limit
            5000,
        )
        .expect("should compile");

        assert_eq!(scanner.max_concurrent_scans(), 2);

        // Fill both slots
        let p1 = scanner.acquire_scan_permit().await.unwrap();
        let p2 = scanner.acquire_scan_permit().await.unwrap();

        // Third acquisition should timeout (queue timeout is 5s, but we use a short timeout)
        let scanner2 = YaraScanner::with_timeout(
            YaraRulesSource::Inline("rule dummy { condition: false }".to_string()),
            30000,
            1,   // max 1 concurrent
            64,  // default queue limit
            100, // 100ms queue timeout
        )
        .expect("should compile");

        let _p = scanner2.acquire_scan_permit().await.unwrap();
        let result =
            tokio::time::timeout(Duration::from_millis(200), scanner2.acquire_scan_permit()).await;

        assert!(result.is_ok());
        match result.unwrap() {
            Err(YaraError::QueueTimeout(_)) => {} // expected
            other => panic!("expected QueueTimeout, got {:?}", other),
        }

        drop(p1);
        drop(p2);
    }

    #[tokio::test]
    async fn test_reload_preserves_generation() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule detect_pe { meta: description = \"test\" severity = \"high\" category = \"test\" strings: $mz = { 4D 5A } condition: $mz at 0 }".to_string(),
        ))
        .expect("should compile");

        let version_before = scanner.get_version();

        // Reload with invalid rules — should fail and preserve old generation
        let result =
            scanner.reload_with_rules("invalid rule syntax !!!!", Some("bad-version".into()));
        assert!(result.is_err());
        assert_eq!(scanner.get_version(), version_before);

        // Reload with valid rules — should succeed
        let result =
            scanner.reload_with_rules("rule clean { condition: false }", Some("v2".into()));
        assert!(result.is_ok());
        assert_eq!(scanner.get_version(), Some("v2".into()));
    }

    #[tokio::test]
    async fn test_invalid_source_reload_preserves_generation() {
        // Phase 36: the only reload path is source recompile. Invalid source
        // must fail and preserve the previous generation (last-known-good).
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule detect_pe { meta: description = \"test\" severity = \"high\" category = \"test\" strings: $mz = { 4D 5A } condition: $mz at 0 }".to_string(),
        ))
        .expect("should compile");

        let version_before = scanner.get_version();
        let hash_before = scanner.get_generation_hash();

        // Invalid source text must be rejected without swapping generations.
        let result = scanner.reload_with_rules("not-valid-source !!!!", Some("bad".into()));
        assert!(result.is_err());
        assert_eq!(scanner.get_version(), version_before);
        assert_eq!(scanner.get_generation_hash(), hash_before);
    }

    #[tokio::test]
    async fn test_scan_uses_generation_after_reload() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule detect_pe { meta: description = \"test\" severity = \"high\" category = \"test\" strings: $mz = { 4D 5A } condition: $mz at 0 }".to_string(),
        ))
        .expect("should compile");

        // Should detect PE header
        let pe_data = b"MZ\x90\x00\x03\x00";
        let matches = scanner.scan_bytes(pe_data, &[]).await.unwrap();
        assert!(!matches.is_empty());

        // Reload with non-matching rules
        scanner
            .reload_with_rules("rule clean { condition: false }", Some("v2".into()))
            .unwrap();

        // Should no longer detect
        let matches = scanner.scan_bytes(pe_data, &[]).await.unwrap();
        assert!(matches.is_empty());
    }

    #[tokio::test]
    async fn test_get_generation_hash() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule dummy { condition: false }".to_string(),
        ))
        .expect("should compile");

        let hash1 = scanner.get_generation_hash();
        assert!(!hash1.is_empty());

        // Reload with different rules — hash should change
        scanner
            .reload_with_rules("rule dummy2 { condition: true }", None)
            .unwrap();
        let hash2 = scanner.get_generation_hash();
        assert!(!hash2.is_empty());
        assert_ne!(hash1, hash2);
    }

    // ── Phase 4 provenance tests ──────────────────────────────────────

    #[test]
    fn test_provenance_on_inline_scanner() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule dummy { condition: false }".to_string(),
        ))
        .expect("should compile");

        let prov = scanner.get_rule_provenance();
        assert_eq!(prov.source_type, YaraRuleSourceType::Inline);
        assert!(!prov.content_sha256.is_empty());
        assert!(prov.loaded_at <= Utc::now());
        assert_eq!(prov.source_count, 1);
        assert!(prov.source_bytes > 0);
        assert!(!prov.verified);
        assert!(prov.signer.is_none());
        assert!(prov.manifest_sha256.is_none());
    }

    #[test]
    fn test_provenance_on_bundled_scanner() {
        let scanner = YaraScanner::new(YaraRulesSource::Bundled).expect("should compile");

        let prov = scanner.get_rule_provenance();
        assert_eq!(prov.source_type, YaraRuleSourceType::Bundled);
        assert!(prov.source_bytes > 100);
    }

    #[test]
    fn test_provenance_updates_on_reload() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule a { condition: false }".to_string(),
        ))
        .expect("should compile");

        let prov1 = scanner.get_rule_provenance();
        let hash1 = prov1.content_sha256.clone();

        scanner
            .reload_with_rules("rule b { condition: true }", Some("v2".into()))
            .unwrap();

        let prov2 = scanner.get_rule_provenance();
        assert_ne!(prov2.content_sha256, hash1);
        assert_eq!(prov2.version, Some("v2".into()));
    }

    #[test]
    fn test_directory_loading_deterministic_order() {
        let dir = tempfile::tempdir().unwrap();
        // Create files in non-sorted names
        for name in &["z_rule.yar", "a_rule.yar", "m_rule.yara"] {
            let path = dir.path().join(name);
            std::fs::write(&path, format!("rule {} {{ condition: false }}", name)).unwrap();
        }

        let config = YaraDirectoryConfig {
            max_rule_files: 256,
            max_source_bytes: 8 * 1024 * 1024,
            allow_symlinks: false,
        };

        let (combined, _, _) = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            config.max_rule_files,
            config.max_source_bytes,
            config.allow_symlinks,
        )
        .unwrap();

        // Should contain all three rules, sorted
        assert!(combined.contains("a_rule"));
        assert!(combined.contains("m_rule"));
        assert!(combined.contains("z_rule"));
        let a_pos = combined.find("a_rule").unwrap();
        let m_pos = combined.find("m_rule").unwrap();
        let z_pos = combined.find("z_rule").unwrap();
        assert!(a_pos < m_pos);
        assert!(m_pos < z_pos);
    }

    #[test]
    fn test_directory_loading_rejects_symlinks_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.yar");
        std::fs::write(&real, "rule real { condition: false }").unwrap();

        let link = dir.path().join("link.yar");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&real, &link).unwrap();

        let config = YaraDirectoryConfig {
            max_rule_files: 256,
            max_source_bytes: 8 * 1024 * 1024,
            allow_symlinks: false,
        };

        let (combined, _, _) = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            config.max_rule_files,
            config.max_source_bytes,
            config.allow_symlinks,
        )
        .unwrap();

        // Only the real file should be loaded
        assert!(combined.contains("real"));
        assert!(!combined.contains("link"));
    }

    #[test]
    fn test_directory_loading_allows_symlinks_when_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.yar");
        std::fs::write(&real, "rule real { condition: false }").unwrap();

        let link = dir.path().join("link.yar");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&real, &link).unwrap();

        let config = YaraDirectoryConfig {
            max_rule_files: 256,
            max_source_bytes: 8 * 1024 * 1024,
            allow_symlinks: true,
        };

        let (combined, hashes, _) = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            config.max_rule_files,
            config.max_source_bytes,
            config.allow_symlinks,
        )
        .unwrap();

        // Both real and symlink should be loaded (2 entries), content is "rule real" for both
        assert!(combined.contains("real"));
        assert_eq!(hashes.len(), 2);
    }

    #[test]
    fn test_directory_loading_max_file_count() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..5 {
            let path = dir.path().join(format!("rule_{}.yar", i));
            std::fs::write(&path, "rule r { condition: false }").unwrap();
        }

        let result = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            3, // max 3 files
            8 * 1024 * 1024,
            false,
        );

        assert!(result.is_err());
        match result.unwrap_err() {
            YaraError::CompilationError(msg) => {
                assert!(msg.contains("Too many rule files"));
            }
            other => panic!("expected CompilationError, got {:?}", other),
        }
    }

    #[test]
    fn test_directory_loading_max_aggregate_bytes() {
        let dir = tempfile::tempdir().unwrap();
        // Create a 1KB rule file
        let content = "rule big { condition: false }\n".repeat(50);
        let path = dir.path().join("big.yar");
        std::fs::write(&path, &content).unwrap();

        let result = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            256,
            100, // 100 bytes max
            false,
        );

        assert!(result.is_err());
        match result.unwrap_err() {
            YaraError::CompilationError(msg) => {
                assert!(msg.contains("Aggregate source bytes"));
            }
            other => panic!("expected CompilationError, got {:?}", other),
        }
    }

    #[test]
    fn test_directory_strict_mode_no_rules_error() {
        let dir = tempfile::tempdir().unwrap();
        // Empty directory, no .yar files

        let result = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            256,
            8 * 1024 * 1024,
            false,
        );

        assert!(result.is_err());
        match result.unwrap_err() {
            YaraError::NoRules => {}
            other => panic!("expected NoRules, got {:?}", other),
        }
    }

    #[test]
    fn test_directory_with_fallback_uses_bundled_on_failure() {
        let nonexistent = std::path::PathBuf::from("/nonexistent/yara/rules/dir");
        let source = YaraRulesSource::DirectoryWithFallback(nonexistent);
        let scanner = YaraScanner::new(source);
        assert!(scanner.is_ok());

        let scanner = scanner.unwrap();
        let prov = scanner.get_rule_provenance();
        // Should fall back to bundled rules
        assert_eq!(prov.source_type, YaraRuleSourceType::Bundled);
    }

    fn make_test_signing_key(seed: u8) -> ed25519_dalek::SigningKey {
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        ed25519_dalek::SigningKey::from_bytes(&bytes)
    }

    #[test]
    fn test_signed_manifest_verify_success() {
        use ed25519_dalek::Signer;

        let signing_key = make_test_signing_key(1);
        let verifying_key = signing_key.verifying_key();

        let source_content = "rule test { condition: false }";
        let compiled_bytes = b"fake-compiled-rules";

        let source_hash = compute_sha256(source_content.as_bytes());
        let compiled_hash = compute_sha256(compiled_bytes);
        let payload = format!("{}:{}", source_hash, compiled_hash);

        let signature = signing_key.sign(payload.as_bytes());
        let sig_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signature.to_bytes(),
        );

        let manifest = YaraRuleManifest {
            version: "test-1".into(),
            created_at: "2026-07-07T00:00:00Z".into(),
            source_id: "test".into(),
            rule_source_sha256: source_hash,
            compiled_rules_sha256: compiled_hash,
            min_synvoid_version: "0.1.0".into(),
            format_version: 1,
            signature_scheme: Some("ed25519".into()),
            signature: Some(sig_b64),
        };

        assert!(manifest.verify(&verifying_key).is_ok());
        assert!(manifest
            .verify_content(source_content, compiled_bytes)
            .is_ok());
    }

    #[test]
    fn test_signed_manifest_verify_tampered_content() {
        use ed25519_dalek::Signer;

        let signing_key = make_test_signing_key(2);

        let source_content = "rule test { condition: false }";
        let compiled_bytes = b"fake-compiled-rules";

        let source_hash = compute_sha256(source_content.as_bytes());
        let compiled_hash = compute_sha256(compiled_bytes);
        let payload = format!("{}:{}", source_hash, compiled_hash);

        let signature = signing_key.sign(payload.as_bytes());
        let sig_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signature.to_bytes(),
        );

        let manifest = YaraRuleManifest {
            version: "test-1".into(),
            created_at: "2026-07-07T00:00:00Z".into(),
            source_id: "test".into(),
            rule_source_sha256: source_hash,
            compiled_rules_sha256: compiled_hash,
            min_synvoid_version: "0.1.0".into(),
            format_version: 1,
            signature_scheme: Some("ed25519".into()),
            signature: Some(sig_b64),
        };

        // Tamper with source content — verify_content should fail
        let tampered = "rule tampered { condition: true }";
        assert!(manifest.verify_content(tampered, compiled_bytes).is_err());
    }

    #[test]
    fn test_signed_manifest_verify_wrong_key() {
        use ed25519_dalek::Signer;

        let signing_key = make_test_signing_key(3);
        let wrong_key = make_test_signing_key(99);

        let source_hash = compute_sha256(b"test");
        let compiled_hash = compute_sha256(b"compiled");
        let payload = format!("{}:{}", source_hash, compiled_hash);

        let signature = signing_key.sign(payload.as_bytes());
        let sig_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signature.to_bytes(),
        );

        let manifest = YaraRuleManifest {
            version: "test-1".into(),
            created_at: "2026-07-07T00:00:00Z".into(),
            source_id: "test".into(),
            rule_source_sha256: source_hash,
            compiled_rules_sha256: compiled_hash,
            min_synvoid_version: "0.1.0".into(),
            format_version: 1,
            signature_scheme: Some("ed25519".into()),
            signature: Some(sig_b64),
        };

        // Verify against wrong key should fail
        assert!(manifest.verify(&wrong_key.verifying_key()).is_err());
    }

    #[test]
    fn test_signed_manifest_missing_signature() {
        let manifest = YaraRuleManifest {
            version: "test-1".into(),
            created_at: "2026-07-07T00:00:00Z".into(),
            source_id: "test".into(),
            rule_source_sha256: "abc".into(),
            compiled_rules_sha256: "def".into(),
            min_synvoid_version: "0.1.0".into(),
            format_version: 1,
            signature_scheme: None,
            signature: None,
        };

        let key = make_test_signing_key(4).verifying_key();
        assert!(manifest.verify(&key).is_err());
    }

    #[tokio::test]
    async fn test_last_reload_error_tracking() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule a { condition: false }".to_string(),
        ))
        .expect("should compile");

        // Initially no error
        assert!(scanner.get_last_reload_error().is_none());

        // Failed reload should set error
        let result = scanner.reload_with_rules("invalid rule syntax !!!!", Some("bad".into()));
        assert!(result.is_err());
        assert!(scanner.get_last_reload_error().is_some());

        // Successful reload should clear error
        scanner
            .reload_with_rules("rule b { condition: true }", Some("v2".into()))
            .unwrap();
        assert!(scanner.get_last_reload_error().is_none());
    }

    #[tokio::test]
    async fn test_source_reload_error_tracking() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule a { condition: false }".to_string(),
        ))
        .expect("should compile");

        // Bad source should set error
        let result = scanner.reload_with_rules("invalid !!!!", Some("bad".into()));
        assert!(result.is_err());
        assert!(scanner.get_last_reload_error().is_some());

        // Good source should clear error
        scanner
            .reload_with_rules("rule c { condition: false }", Some("v2".into()))
            .unwrap();
        assert!(scanner.get_last_reload_error().is_none());
    }

    #[test]
    fn test_compute_sha256_deterministic() {
        let data = b"hello world";
        let h1 = compute_sha256(data);
        let h2 = compute_sha256(data);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // SHA-256 hex is 64 chars
    }

    // ── Regression tests: directory loading edge cases ─────────────────

    #[test]
    fn test_directory_loading_only_non_yara_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("readme.txt"), "not a yara rule").unwrap();
        std::fs::write(dir.path().join("config.json"), r#"{"key": "value"}"#).unwrap();

        let result = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            256,
            8 * 1024 * 1024,
            false,
        );

        assert!(result.is_err());
        match result.unwrap_err() {
            YaraError::NoRules => {}
            other => panic!("expected NoRules, got {:?}", other),
        }
    }

    #[test]
    fn test_directory_loading_nested_files_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("subdir");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("nested.yar"), "rule nested { condition: false }").unwrap();
        std::fs::write(
            dir.path().join("top.yar"),
            "rule top_level { condition: false }",
        )
        .unwrap();

        let result = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            256,
            8 * 1024 * 1024,
            false,
        );

        let (combined, hashes, _) = result.unwrap();
        assert!(combined.contains("top_level"));
        assert!(!combined.contains("nested"));
        assert_eq!(hashes.len(), 1);
    }

    #[test]
    fn test_directory_loading_mixed_valid_invalid_filenames() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rules.yar"), "rule a { condition: false }").unwrap();
        std::fs::write(
            dir.path().join("rules2.yara"),
            "rule b { condition: false }",
        )
        .unwrap();
        std::fs::write(dir.path().join("readme.txt"), "not yara").unwrap();
        std::fs::write(dir.path().join("config.json"), "{}").unwrap();

        let (combined, hashes, _) = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            256,
            8 * 1024 * 1024,
            false,
        )
        .unwrap();

        assert!(combined.contains("rule a"));
        assert!(combined.contains("rule b"));
        assert_eq!(hashes.len(), 2);
    }

    #[test]
    fn test_signed_manifest_toml_roundtrip() {
        let manifest = YaraRuleManifest {
            version: "v1.2.3".into(),
            created_at: "2026-07-07T12:00:00Z".into(),
            source_id: "test-ruleset".into(),
            rule_source_sha256: "aaa111".into(),
            compiled_rules_sha256: "bbb222".into(),
            min_synvoid_version: "0.2.0".into(),
            format_version: 2,
            signature_scheme: Some("ed25519".into()),
            signature: Some("dGVzdA==".into()),
        };

        let toml_str = toml::to_string(&manifest).unwrap();
        let deserialized: YaraRuleManifest = toml::from_str(&toml_str).unwrap();

        assert_eq!(deserialized.version, manifest.version);
        assert_eq!(deserialized.created_at, manifest.created_at);
        assert_eq!(deserialized.source_id, manifest.source_id);
        assert_eq!(deserialized.rule_source_sha256, manifest.rule_source_sha256);
        assert_eq!(
            deserialized.compiled_rules_sha256,
            manifest.compiled_rules_sha256
        );
        assert_eq!(
            deserialized.min_synvoid_version,
            manifest.min_synvoid_version
        );
        assert_eq!(deserialized.format_version, manifest.format_version);
        assert_eq!(deserialized.signature_scheme, manifest.signature_scheme);
        assert_eq!(deserialized.signature, manifest.signature);
    }

    #[test]
    fn test_signed_manifest_verify_tampered_signature() {
        use ed25519_dalek::Signer;

        let signing_key = make_test_signing_key(10);
        let verifying_key = signing_key.verifying_key();

        let source_content = "rule test { condition: false }";
        let compiled_bytes = b"fake-compiled-rules";

        let source_hash = compute_sha256(source_content.as_bytes());
        let compiled_hash = compute_sha256(compiled_bytes);
        let payload = format!("{}:{}", source_hash, compiled_hash);

        let signature = signing_key.sign(payload.as_bytes());
        let sig_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signature.to_bytes(),
        );

        let mut manifest = YaraRuleManifest {
            version: "test-1".into(),
            created_at: "2026-07-07T00:00:00Z".into(),
            source_id: "test".into(),
            rule_source_sha256: source_hash,
            compiled_rules_sha256: compiled_hash,
            min_synvoid_version: "0.1.0".into(),
            format_version: 1,
            signature_scheme: Some("ed25519".into()),
            signature: Some(sig_b64),
        };

        // Tamper with the signature field
        let orig_sig = manifest.signature.as_mut().unwrap();
        orig_sig.push('X');

        assert!(manifest.verify(&verifying_key).is_err());
    }

    #[test]
    fn test_signed_manifest_verify_tampered_version() {
        use ed25519_dalek::Signer;

        let signing_key = make_test_signing_key(11);
        let verifying_key = signing_key.verifying_key();

        let source_content = "rule test { condition: false }";
        let compiled_bytes = b"fake-compiled-rules";

        let source_hash = compute_sha256(source_content.as_bytes());
        let compiled_hash = compute_sha256(compiled_bytes);
        let payload = format!("{}:{}", source_hash, compiled_hash);

        let signature = signing_key.sign(payload.as_bytes());
        let sig_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signature.to_bytes(),
        );

        // Manifest with original version "v1"
        let mut manifest = YaraRuleManifest {
            version: "v1".into(),
            created_at: "2026-07-07T00:00:00Z".into(),
            source_id: "test".into(),
            rule_source_sha256: source_hash.clone(),
            compiled_rules_sha256: compiled_hash.clone(),
            min_synvoid_version: "0.1.0".into(),
            format_version: 1,
            signature_scheme: Some("ed25519".into()),
            signature: Some(sig_b64),
        };

        // Tamper with the version field — signature was for the old version,
        // but signature covers source+compiled hashes (not version), so
        // this actually tests that modifying the manifest breaks verification
        // if the serialized payload changes. The signature covers
        // "{source_hash}:{compiled_hash}" so changing version alone
        // doesn't break verify(). Instead, tamper with the source hash
        // to actually break the signature.
        manifest.rule_source_sha256 = "tampered_hash".into();

        assert!(manifest.verify(&verifying_key).is_err());
    }

    // ── Regression tests: provenance Display ──────────────────────────

    #[test]
    fn test_provenance_source_type_display() {
        let cases = vec![
            (YaraRuleSourceType::Bundled, "bundled"),
            (YaraRuleSourceType::Directory, "directory"),
            (YaraRuleSourceType::Inline, "inline"),
            (YaraRuleSourceType::Mesh, "mesh"),
        ];

        for (variant, expected) in cases {
            assert_eq!(format!("{}", variant), expected);
            // Debug representation should contain the variant name
            let dbg = format!("{:?}", variant);
            assert!(!dbg.is_empty());
        }
    }

    // ── Regression tests: max_source_bytes per-file ───────────────────

    #[test]
    fn test_directory_loading_respects_max_source_bytes() {
        let dir = tempfile::tempdir().unwrap();
        // Create a file larger than the limit
        let content = "rule big { condition: false }\n".repeat(50);
        std::fs::write(dir.path().join("big.yar"), &content).unwrap();

        let result = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            256,
            100, // 100 bytes max — single file exceeds this
            false,
        );

        assert!(result.is_err());
        match result.unwrap_err() {
            YaraError::CompilationError(msg) => {
                assert!(msg.contains("Aggregate source bytes"));
            }
            other => panic!("expected CompilationError, got {:?}", other),
        }
    }

    #[test]
    fn test_directory_loading_under_max_source_bytes_accepted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("small.yar"),
            "rule small { condition: false }",
        )
        .unwrap();

        let result = YaraScanner::load_rules_from_directory_with_limits(
            dir.path(),
            256,
            8 * 1024 * 1024, // generous limit
            false,
        );

        assert!(result.is_ok());
        let (combined, hashes, total_bytes) = result.unwrap();
        assert!(combined.contains("rule small"));
        assert_eq!(hashes.len(), 1);
        assert!(total_bytes > 0);
    }

    #[test]
    fn test_provenance_on_source_reload() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule a { condition: false }".to_string(),
        ))
        .expect("should compile");

        scanner
            .reload_with_rules("rule c { condition: false }", Some("v1".into()))
            .unwrap();

        let prov = scanner.get_rule_provenance();
        assert_eq!(prov.source_type, YaraRuleSourceType::Inline);
        assert_eq!(prov.version, Some("v1".into()));
        assert!(prov.source_bytes > 0);
    }

    // ── Bounded scan executor & reload stress tests ──────────────────

    #[tokio::test]
    async fn test_scan_timeout_holds_permit_until_blocking_task_exits() {
        // A caller timeout must not release the scan slot: the blocking scan
        // keeps running and holds its permit, so `max_concurrent_scans` stays
        // a hard bound on running scans. The delay seam makes this
        // deterministic (no "timeout or clean" ambiguity).
        let scanner = YaraScanner::with_timeout(
            YaraRulesSource::Inline("rule noop { condition: false }".to_string()),
            1, // 1ms caller timeout
            1, // one concurrent scan
            4,
            1000,
        )
        .expect("should compile");

        scanner.set_test_scan_delay_ms(200);
        assert_eq!(scanner.available_permits(), 1);

        let data = vec![0xAA; 1024];
        let result = scanner.scan_bytes(&data, &[]).await;
        assert!(
            matches!(result, Err(YaraError::Timeout)),
            "expected timeout, got {result:?}"
        );

        // The caller returned, but the blocking task still owns the permit.
        assert_eq!(
            scanner.available_permits(),
            0,
            "a timed-out scan must keep its concurrency slot"
        );

        // Once the task exits, the permit returns.
        for _ in 0..100 {
            if scanner.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(scanner.available_permits(), 1);

        // The slot is usable again.
        scanner.set_test_scan_delay_ms(0);
        let matches = scanner.scan_bytes(&data, &[]).await.expect("scan");
        assert!(matches.is_empty());
    }

    #[tokio::test]
    async fn test_reload_clears_last_error() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule a { condition: false }".to_string(),
        ))
        .expect("should compile");

        assert!(scanner.get_last_reload_error().is_none());

        // First failure — sets error
        scanner
            .reload_with_rules("invalid !!!", Some("bad-1".into()))
            .unwrap_err();
        let err1 = scanner.get_last_reload_error().expect("first error");
        assert!(err1.contains("compilation"));

        // Second failure — replaces previous error
        scanner
            .reload_with_rules("also invalid !!!", Some("bad-2".into()))
            .unwrap_err();
        let err2 = scanner.get_last_reload_error().expect("second error");
        // The error message should reflect the latest failure
        assert!(err2.contains("compilation"));

        // Success — clears error
        scanner
            .reload_with_rules("rule b { condition: true }", Some("v2".into()))
            .unwrap();
        assert!(scanner.get_last_reload_error().is_none());
    }

    #[tokio::test]
    async fn test_reload_with_invalid_source_preserves_generation() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule detect_pe { meta: description = \"test\" severity = \"high\" category = \"test\" strings: $mz = { 4D 5A } condition: $mz at 0 }".to_string(),
        ))
        .expect("should compile");

        let hash_before = scanner.get_generation_hash();
        let prov_before = scanner.get_rule_provenance();
        let loaded_before = prov_before.loaded_at;

        // Invalid source must fail compilation and preserve everything.
        let result = scanner.reload_with_rules("definitely-not-valid !!!!", Some("bad".into()));
        assert!(result.is_err());

        assert_eq!(scanner.get_generation_hash(), hash_before);
        let prov_after = scanner.get_rule_provenance();
        assert_eq!(prov_after.loaded_at, loaded_before);
        assert_eq!(prov_after.source_type, prov_before.source_type);
        assert_eq!(prov_after.source_bytes, prov_before.source_bytes);
    }

    #[tokio::test]
    async fn test_concurrent_scans_up_to_limit() {
        let scanner = YaraScanner::with_timeout(
            YaraRulesSource::Inline("rule noop { condition: false }".to_string()),
            30000,
            1,  // max 1 concurrent
            64, // default queue limit
            50, // 50ms queue timeout
        )
        .expect("should compile");

        // Hold the single permit externally so scan_bytes cannot acquire one
        let held = scanner.acquire_scan_permit().await.unwrap();

        // scan_bytes should fail with QueueTimeout (50ms exceeded)
        let result = scanner.scan_bytes(b"hello", &[]).await;
        assert!(
            matches!(result, Err(YaraError::QueueTimeout(_))),
            "expected QueueTimeout, got {:?}",
            result,
        );

        drop(held);

        // After releasing the permit, scan should succeed
        let result = scanner.scan_bytes(b"hello", &[]).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_generation_hash_changes_on_reload() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule a { condition: false }".to_string(),
        ))
        .expect("should compile");

        let mut seen = std::collections::HashSet::new();
        seen.insert(scanner.get_generation_hash());

        for i in 0..5 {
            let rules = format!("rule r{} {{ condition: false }}", i);
            scanner
                .reload_with_rules(&rules, Some(format!("v{}", i)))
                .unwrap();
            let h = scanner.get_generation_hash();
            assert!(
                seen.insert(h.clone()),
                "duplicate hash after reload {}: {}",
                i,
                h,
            );
        }
    }

    #[tokio::test]
    async fn test_generation_hash_stable_without_reload() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule stable { condition: false }".to_string(),
        ))
        .expect("should compile");

        let h1 = scanner.get_generation_hash();
        let h2 = scanner.get_generation_hash();
        let h3 = scanner.get_generation_hash();

        assert_eq!(h1, h2);
        assert_eq!(h2, h3);
    }

    #[tokio::test]
    async fn test_reload_with_valid_rules_updates_provenance() {
        let scanner = YaraScanner::new(YaraRulesSource::Inline(
            "rule short { condition: false }".to_string(),
        ))
        .expect("should compile");

        let prov1 = scanner.get_rule_provenance();
        let hash1 = prov1.content_sha256.clone();
        let loaded1 = prov1.loaded_at;
        let bytes1 = prov1.source_bytes;

        // Reload with longer rules — source_bytes should increase
        let longer_rules = "rule longer_rule_name { condition: true }";
        scanner
            .reload_with_rules(longer_rules, Some("v2".into()))
            .unwrap();

        let prov2 = scanner.get_rule_provenance();
        assert_ne!(prov2.content_sha256, hash1);
        assert_eq!(prov2.version, Some("v2".into()));
        assert!(prov2.loaded_at >= loaded1);
        assert!(prov2.source_bytes >= bytes1);
    }

    #[tokio::test]
    async fn test_scan_after_failed_scan_recovers() {
        let scanner = YaraScanner::with_timeout(
            YaraRulesSource::Inline("rule noop { condition: false }".to_string()),
            30000,
            1,  // max 1 concurrent
            64, // default queue limit
            10, // 10ms queue timeout
        )
        .expect("should compile");

        // Hold the single permit so the next scan_bytes hits QueueTimeout
        let held = scanner.acquire_scan_permit().await.unwrap();

        let result1 = scanner.scan_bytes(b"hello", &[]).await;
        assert!(
            matches!(result1, Err(YaraError::QueueTimeout(_))),
            "expected QueueTimeout, got {:?}",
            result1,
        );

        drop(held);

        // After releasing the permit, scan should succeed — scanner not poisoned
        let result2 = scanner.scan_bytes(b"clean", &[]).await;
        assert!(result2.is_ok(), "scanner should recover: {:?}", result2);
        assert!(result2.unwrap().is_empty()); // rule noop never matches
    }

    #[tokio::test]
    async fn test_queue_full_rejects_immediately() {
        let scanner = YaraScanner::with_timeout(
            YaraRulesSource::Inline("rule noop { condition: false }".to_string()),
            30000,
            1,    // max 1 concurrent
            2,    // max 2 queued
            5000, // high timeout so we don't hit QueueTimeout
        )
        .expect("should compile");

        // Hold the single scan slot
        let _held = scanner.acquire_scan_permit().await.unwrap();

        // Fill the queue (2 slots)
        let _q1 = scanner.queue_semaphore.clone().try_acquire_owned().unwrap();
        let _q2 = scanner.queue_semaphore.clone().try_acquire_owned().unwrap();

        // Third queue attempt should fail with QueueFull immediately
        let result = scanner.acquire_scan_permit().await;
        assert!(
            matches!(result, Err(YaraError::QueueFull(_, _))),
            "expected QueueFull, got {:?}",
            result,
        );
    }

    #[tokio::test]
    async fn test_queue_slot_released_on_timeout() {
        let scanner = YaraScanner::with_timeout(
            YaraRulesSource::Inline("rule noop { condition: false }".to_string()),
            30000,
            1,  // max 1 concurrent
            1,  // max 1 queued
            50, // 50ms queue timeout
        )
        .expect("should compile");

        // Hold the scan slot
        let _held = scanner.acquire_scan_permit().await.unwrap();

        // Fill the single queue slot and wait for timeout
        let result = scanner.acquire_scan_permit().await;
        assert!(
            matches!(result, Err(YaraError::QueueTimeout(_))),
            "expected QueueTimeout, got {:?}",
            result,
        );

        // Queue slot should have been released on timeout — new request can enter queue
        // But will still timeout since scan slot is held
        let result2 = scanner.acquire_scan_permit().await;
        assert!(
            matches!(result2, Err(YaraError::QueueTimeout(_))),
            "expected QueueTimeout after slot release, got {:?}",
            result2,
        );
    }
}
