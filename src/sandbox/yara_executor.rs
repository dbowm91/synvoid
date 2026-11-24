//! Parent-side `YaraExecutor` adapters over the supervised jail and the CPU
//! offload worker (Phase 03).
//!
//! This module is composition-owned: `synvoid-yara` owns the contract,
//! `synvoid-upload` owns upload policy, and the root crate owns process/IPC
//! wiring. Both adapters are local backends (no mesh required) and both fail
//! closed: a missing child/socket, a digest mismatch, or a dead backend is a
//! typed error, never a silent in-process fallback.
//!
//! Bounds:
//!
//! - The jail enforces the SVJL contract (`JAIL_MAX_SCAN_INPUT_BYTES`, rule
//!   sets, matches). A scan larger than the jail input bound is rejected by the
//!   child; the upload policy then applies to the failed scan.
//! - The CPU worker registry enforces the same rule-set/text/match bounds. A
//!   scan is also bounded by the CPU task payload limit (64 MiB by default), so
//!   an upload larger than that cannot be offloaded and fails closed under the
//!   configured upload policy.
//!
//! Sync/async boundary: `YaraExecutor::load`/`unload` are synchronous by
//! contract. The jail call is synchronous; the CPU adapter bridges its async
//! IPC with `block_in_place` on the caller's multi-threaded runtime, so rule
//! lifecycle calls must originate from the unified-worker runtime (startup and
//! reload), never from an async task on a current-thread runtime.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use synvoid_ipc::cpu_task_pool::{
    cpu_yara_payload_size_limit, record_cpu_offload_timeout, CpuTaskConnectionPool,
    CpuTaskDispatchError, CpuTaskPoolLimits, CPU_TASK_FILE_BACKED_PAYLOAD_THRESHOLD_BYTES,
    CPU_YARA_MAX_SCAN_INPUT_BYTES,
};
use synvoid_ipc::{
    CpuTaskErrorCode, CpuTaskKind, CpuTaskPayload, CpuTaskPolicy, CpuTaskPriority, CpuTaskResult,
    JailError, JailHandle, JailHandleConfig, JailKind, JailOperation, JailOutput, Message,
    YaraMatchDto,
};
use synvoid_yara::{
    effective_rules_version, YaraError, YaraExecutionMode, YaraExecutor, YaraMatchMetadata,
    YaraRuleProvenance, YaraRuleSourceType,
};

// ---------------------------------------------------------------------------
// Jail
// ---------------------------------------------------------------------------

/// YARA executor backed by the supervised YARA jail child.
///
/// Only `JailKind::Yara` is spawned (never WASM), with
/// `IsolationPolicy::Required` semantics: a spawn or handshake failure is
/// returned to composition, which fails worker startup.
pub struct JailYaraExecutor {
    handle: JailHandle,
    call_timeout: Duration,
    versions: parking_lot::RwLock<HashMap<String, YaraRuleProvenance>>,
    /// Most recently loaded id, reported by [`YaraExecutor::provenance`].
    primary: parking_lot::RwLock<Option<String>>,
}

impl JailYaraExecutor {
    /// Spawn and handshake the YARA jail via deterministic binary resolution
    /// (`synvoid-yara-jail`, exe-dir only — never CWD/PATH).
    pub fn spawn(call_timeout: Duration) -> Result<Self, JailError> {
        let config = JailHandleConfig {
            call_timeout,
            ..JailHandleConfig::default()
        };
        let handle = JailHandle::spawn(
            synvoid_ipc::resolved_jail_spawn_spec(JailKind::Yara, Vec::new()),
            config,
        )?;
        Ok(Self {
            handle,
            call_timeout,
            versions: parking_lot::RwLock::new(HashMap::new()),
            primary: parking_lot::RwLock::new(None),
        })
    }

    /// Whether the supervised child is currently alive.
    pub fn is_alive(&self) -> bool {
        self.handle.is_alive()
    }

    pub fn restart_count(&self) -> u64 {
        self.handle.restart_count()
    }

    /// Deterministic shutdown (reaps the child).
    pub fn shutdown(&self) {
        self.handle.shutdown();
    }

    fn call(&self, op: &JailOperation) -> Result<JailOutput, YaraError> {
        match self.handle.call_with_timeout(op, self.call_timeout) {
            Ok(output) => Ok(output),
            Err(err) => Err(map_jail_error(err)),
        }
    }
}

fn map_jail_error(err: JailError) -> YaraError {
    match err {
        JailError::Timeout(_) => YaraError::Timeout,
        JailError::NotFound(_) => YaraError::NoRules,
        JailError::DigestMismatch(msg) | JailError::ExecutionFailed(msg) => {
            YaraError::CompilationError(msg)
        }
        other => YaraError::ScanError(format!("yara jail: {other}")),
    }
}

#[async_trait]
impl YaraExecutor for JailYaraExecutor {
    /// Validate by compiling in the child under a scratch id, then evicting.
    ///
    /// There is no dedicated validate operation in SVJL v1 and the parent must
    /// not compile rule text itself (Phase 26: compilation stays at the
    /// execution boundary).
    fn validate(&self, rules: &str) -> Result<(), YaraError> {
        const SCRATCH_ID: &str = "__validate__";
        let digest = synvoid_yara::compute_sha256(rules.as_bytes());
        self.load(SCRATCH_ID, &digest, rules, None)?;
        let _ = self.handle.call(&JailOperation::YaraUnload {
            rules_id: SCRATCH_ID.to_string(),
        });
        Ok(())
    }

    fn load(
        &self,
        rules_id: &str,
        digest_sha256_hex: &str,
        rules_text: &str,
        version: Option<String>,
    ) -> Result<(), YaraError> {
        let output = self.call(&JailOperation::YaraLoadRules {
            rules_id: rules_id.to_string(),
            digest_sha256_hex: digest_sha256_hex.to_string(),
            rules_text: rules_text.to_string(),
        })?;
        if !matches!(output, JailOutput::YaraRulesLoaded) {
            return Err(YaraError::ScanError(format!(
                "jail returned unexpected load output: {output:?}"
            )));
        }
        self.versions.write().insert(
            rules_id.to_string(),
            YaraRuleProvenance {
                source_type: YaraRuleSourceType::Inline,
                version: Some(effective_rules_version(version, digest_sha256_hex)),
                content_sha256: digest_sha256_hex.to_string(),
                manifest_sha256: None,
                signer: None,
                verified: true,
                loaded_at: chrono::Utc::now(),
                source_count: 1,
                source_bytes: rules_text.len() as u64,
            },
        );
        Ok(())
    }

    async fn scan(
        &self,
        rules_id: &str,
        data: &[u8],
        excluded_categories: &[&str],
    ) -> Result<Vec<YaraMatchMetadata>, YaraError> {
        // SVJL v1 scans return every match; the engine applies category
        // exclusions on the parent side, so the adapter applies the same filter
        // here to keep match metadata identical across modes.
        let output = self.call(&JailOperation::YaraScan {
            rules_id: rules_id.to_string(),
            data: data.to_vec(),
        })?;
        match output {
            JailOutput::YaraScanResult { matches } => Ok(matches
                .into_iter()
                .filter(|m| !excluded_categories.contains(&m.category.as_str()))
                .map(|m| YaraMatchMetadata {
                    rule_name: m.rule_name,
                    namespace: m.namespace,
                    tags: m.tags,
                    category: m.category,
                    severity: m.severity,
                    description: m.description,
                })
                .collect()),
            other => Err(YaraError::ScanError(format!(
                "jail returned unexpected scan output: {other:?}"
            ))),
        }
    }

    fn unload(&self, rules_id: &str) -> Result<(), YaraError> {
        // Idempotent unload: evicting an id the parent never loaded is a
        // no-op, matching the in-process executor's contract.
        if self.versions.write().remove(rules_id).is_none() {
            return Ok(());
        }
        {
            let mut primary = self.primary.write();
            if primary.as_deref() == Some(rules_id) {
                *primary = None;
            }
        }
        let output = self.call(&JailOperation::YaraUnload {
            rules_id: rules_id.to_string(),
        })?;
        if !matches!(output, JailOutput::YaraUnloaded) {
            return Err(YaraError::ScanError(format!(
                "jail returned unexpected unload output: {output:?}"
            )));
        }
        Ok(())
    }

    fn version(&self, rules_id: &str) -> Option<String> {
        self.versions
            .read()
            .get(rules_id)
            .and_then(|provenance| provenance.version.clone())
    }

    fn mode(&self) -> YaraExecutionMode {
        YaraExecutionMode::Jail
    }

    fn max_scan_input_bytes(&self) -> usize {
        // SVJL validates the scan buffer in the child; the parent must never
        // send a larger frame that the jail has to reject.
        synvoid_ipc::JAIL_MAX_SCAN_INPUT_BYTES
    }

    fn provenance(&self) -> Option<YaraRuleProvenance> {
        let primary = self.primary.read().clone()?;
        self.versions.read().get(&primary).cloned()
    }
}

// ---------------------------------------------------------------------------
// CPU offload
// ---------------------------------------------------------------------------

/// YARA executor backed by the CPU offload worker.
///
/// Rule lifecycle (`load`/`unload`/`validate`) is synchronous by the executor
/// contract and is bridged onto the caller's multi-threaded runtime; scans use
/// the pooled async path directly, with `CpuTaskKind::YaraScan` single-flight
/// per connection so scans cannot head-of-line block transforms.
pub struct CpuYaraExecutor {
    pool: CpuTaskConnectionPool,
    socket_path: PathBuf,
    timeout_ms: u64,
    next_request_id: AtomicU64,
    versions: parking_lot::RwLock<HashMap<String, YaraRuleProvenance>>,
    /// Most recently loaded id, reported by [`YaraExecutor::provenance`].
    primary: parking_lot::RwLock<Option<String>>,
}

impl CpuYaraExecutor {
    pub fn new(socket_path: PathBuf, timeout_ms: u64, limits: CpuTaskPoolLimits) -> Self {
        Self {
            pool: CpuTaskConnectionPool::new(
                socket_path.clone(),
                limits.max_connections,
                limits.max_in_flight_per_connection,
            ),
            socket_path,
            timeout_ms: timeout_ms.max(1),
            next_request_id: AtomicU64::new(1),
            versions: parking_lot::RwLock::new(HashMap::new()),
            primary: parking_lot::RwLock::new(None),
        }
    }

    /// Build with environment/default pool limits.
    pub fn with_default_limits(socket_path: PathBuf, timeout_ms: u64) -> Self {
        Self::new(
            socket_path,
            timeout_ms,
            CpuTaskPoolLimits::from_env_or_default(),
        )
    }

    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    /// Pool counters (operator diagnostics).
    pub async fn pool_stats(&self) -> synvoid_ipc::CpuTaskPoolStats {
        self.pool.stats().await
    }

    fn deadline_unix_ms(&self) -> u64 {
        synvoid_ipc::current_timestamp()
            .saturating_mul(1000)
            .saturating_add(self.timeout_ms)
    }

    fn next_request_id(&self) -> u64 {
        self.next_request_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Submit one CPU task request and return its result.
    ///
    /// `request_id` must be the id embedded in `request`: responses are matched
    /// on it, and a mismatched frame is never accepted as this task's result.
    async fn submit(
        &self,
        request: Message,
        request_id: u64,
        task_kind: CpuTaskKind,
    ) -> Result<CpuTaskResult, YaraError> {
        let connection = self
            .pool
            .acquire_for_task_kind(task_kind, self.timeout_ms)
            .await
            .map_err(map_cpu_dispatch_error)?;

        let response = match connection
            .submit_with_timeout(request, request_id, task_kind, self.timeout_ms)
            .await
        {
            Ok(message) => message,
            Err(err) => {
                let is_timeout = matches!(err, CpuTaskDispatchError::Timeout);
                if is_timeout {
                    record_cpu_offload_timeout();
                }
                self.pool.release(&connection);
                if !is_timeout || connection.is_closed() {
                    self.pool.evict(&connection).await;
                }
                return Err(map_cpu_dispatch_error(err));
            }
        };
        self.pool.release(&connection);

        match response {
            Message::CpuTaskResponse {
                request_id: resp_id,
                result,
                ..
            } if resp_id == request_id => Ok(result),
            Message::CpuTaskError {
                request_id: resp_id,
                code,
                message,
                ..
            } if resp_id == request_id => Err(map_cpu_task_error(code, message)),
            _ => Err(YaraError::ScanError(
                "CPU worker response channel closed before a matching response".to_string(),
            )),
        }
    }

    /// Build the `YaraScan` request for one bounded scan.
    ///
    /// A body above [`CPU_TASK_FILE_BACKED_PAYLOAD_THRESHOLD_BYTES`] is staged
    /// into a trusted temp file and sent by path, because a single IPC frame is
    /// capped at `MAX_IPC_MESSAGE_SIZE` while the CPU payload cap is far larger.
    /// The caller must keep the staging guard alive until the response arrives.
    fn yara_scan_request(
        &self,
        request_id: u64,
        data: &[u8],
        excluded_categories: &[&str],
        staged: Option<&StagedScanPayload>,
    ) -> Message {
        Message::CpuTaskRequest {
            request_id,
            task_kind: CpuTaskKind::YaraScan,
            priority: CpuTaskPriority::High,
            policy: CpuTaskPolicy::FailClosed,
            deadline_unix_ms: self.deadline_unix_ms(),
            payload_size_limit: cpu_yara_payload_size_limit(data.len()),
            output_size_limit: 16 * 1024 * 1024,
            file_payload_path: staged.map(StagedScanPayload::as_path_string),
            payload: CpuTaskPayload::YaraScan {
                site_id: "upload".to_string(),
                // The worker rejects a payload that carries both an inline body
                // and a file payload.
                body: if staged.is_some() {
                    Vec::new()
                } else {
                    data.to_vec()
                },
                excluded_categories: excluded_categories.iter().map(|s| s.to_string()).collect(),
            },
        }
    }

    /// Bridge a synchronous executor call onto the ambient multi-threaded
    /// runtime. A current-thread runtime (or no runtime) cannot host the
    /// blocking bridge, so it is an explicit typed error, not a fallback.
    fn run_blocking<F, T>(&self, future: F) -> Result<T, YaraError>
    where
        F: std::future::Future<Output = Result<T, YaraError>>,
    {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => match handle.runtime_flavor() {
                tokio::runtime::RuntimeFlavor::MultiThread => {
                    tokio::task::block_in_place(|| handle.block_on(future))
                }
                _ => Err(YaraError::ScanError(
                    "cpu_offload rule lifecycle requires a multi-threaded Tokio runtime"
                        .to_string(),
                )),
            },
            Err(_) => Err(YaraError::ScanError(
                "cpu_offload rule lifecycle requires an active Tokio runtime".to_string(),
            )),
        }
    }
}

/// A CPU scan body staged in a trusted temp file.
///
/// The IPC frame cap (`MAX_IPC_MESSAGE_SIZE`) is far below the CPU payload cap,
/// so a large body cannot ride inline: it is written under `temp_dir()` with
/// the worker-required `synvoid-cpu-task-` prefix and referenced through
/// `file_payload_path`. The worker reads and removes the file; this guard
/// removes it when the request never reached the worker.
struct StagedScanPayload {
    path: PathBuf,
}

impl StagedScanPayload {
    fn create(data: &[u8]) -> Result<Self, YaraError> {
        static NEXT_STAGED: AtomicU64 = AtomicU64::new(1);

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let name = format!(
            "synvoid-cpu-task-yara-{}-{}-{}.bin",
            std::process::id(),
            NEXT_STAGED.fetch_add(1, Ordering::Relaxed),
            stamp
        );
        let path = std::env::temp_dir().join(name);

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|e| {
            YaraError::ScanError(format!("failed to stage the CPU scan payload: {e}"))
        })?;
        if let Err(e) = file.write_all(data).and_then(|()| file.flush()) {
            drop(file);
            let _ = std::fs::remove_file(&path);
            return Err(YaraError::ScanError(format!(
                "failed to stage the CPU scan payload: {e}"
            )));
        }
        drop(file);
        Ok(Self { path })
    }

    fn as_path_string(&self) -> String {
        self.path.to_string_lossy().to_string()
    }
}

impl Drop for StagedScanPayload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn map_cpu_task_error(code: CpuTaskErrorCode, message: String) -> YaraError {
    match code {
        CpuTaskErrorCode::Timeout => {
            record_cpu_offload_timeout();
            YaraError::Timeout
        }
        CpuTaskErrorCode::QueueSaturated => {
            YaraError::ScanError(format!("backpressure: {message}"))
        }
        CpuTaskErrorCode::PayloadTooLarge => {
            YaraError::ScanError(format!("payload too large: {message}"))
        }
        CpuTaskErrorCode::InvalidRequest => YaraError::CompilationError(message),
        CpuTaskErrorCode::InternalError => YaraError::ScanError(message),
    }
}

fn map_cpu_dispatch_error(err: CpuTaskDispatchError) -> YaraError {
    match err {
        CpuTaskDispatchError::Timeout => YaraError::Timeout,
        CpuTaskDispatchError::Backpressure(msg) => {
            YaraError::ScanError(format!("backpressure: {msg}"))
        }
        other => YaraError::ScanError(format!("cpu worker unavailable: {other}")),
    }
}

#[async_trait]
impl YaraExecutor for CpuYaraExecutor {
    fn validate(&self, rules: &str) -> Result<(), YaraError> {
        const SCRATCH_ID: &str = "__validate__";
        let digest = synvoid_yara::compute_sha256(rules.as_bytes());
        self.load(SCRATCH_ID, &digest, rules, None)?;
        self.unload(SCRATCH_ID)
    }

    fn load(
        &self,
        rules_id: &str,
        digest_sha256_hex: &str,
        rules_text: &str,
        version: Option<String>,
    ) -> Result<(), YaraError> {
        let payload = CpuTaskPayload::YaraLoad {
            rules_id: rules_id.to_string(),
            digest_sha256_hex: digest_sha256_hex.to_string(),
            rules_text: rules_text.to_string(),
            version: version.clone(),
        };
        let payload_limit = (rules_text.len() as u64).saturating_add(4096);
        let request_id = self.next_request_id();
        let request = Message::CpuTaskRequest {
            request_id,
            task_kind: CpuTaskKind::YaraScan,
            priority: CpuTaskPriority::High,
            policy: CpuTaskPolicy::FailClosed,
            deadline_unix_ms: self.deadline_unix_ms(),
            payload_size_limit: payload_limit,
            output_size_limit: 64 * 1024,
            file_payload_path: None,
            payload,
        };
        let result = self.run_blocking(self.submit(request, request_id, CpuTaskKind::YaraScan))?;
        match result {
            CpuTaskResult::YaraRulesLoaded { version: ack, .. } => {
                self.versions.write().insert(
                    rules_id.to_string(),
                    YaraRuleProvenance {
                        source_type: YaraRuleSourceType::Inline,
                        version: Some(ack.unwrap_or_else(|| {
                            effective_rules_version(version, digest_sha256_hex)
                        })),
                        content_sha256: digest_sha256_hex.to_string(),
                        manifest_sha256: None,
                        signer: None,
                        verified: true,
                        loaded_at: chrono::Utc::now(),
                        source_count: 1,
                        source_bytes: rules_text.len() as u64,
                    },
                );
                Ok(())
            }
            other => Err(YaraError::ScanError(format!(
                "CPU worker returned unexpected load result: {other:?}"
            ))),
        }
    }

    async fn scan(
        &self,
        rules_id: &str,
        data: &[u8],
        excluded_categories: &[&str],
    ) -> Result<Vec<YaraMatchMetadata>, YaraError> {
        // The legacy `YaraScan` payload carries no rules id: the worker scans
        // its default set. Any other id is an explicit error rather than a
        // silent scan of the wrong rules.
        if rules_id != synvoid_yara::DEFAULT_RULES_ID {
            return Err(YaraError::ScanError(format!(
                "cpu_offload can only scan the '{}' rule set (YaraScan carries no rules_id)",
                synvoid_yara::DEFAULT_RULES_ID
            )));
        }
        // Stage bodies that cannot ride one IPC frame; the worker reads and
        // removes the trusted temp file. The guard stays alive until the
        // response arrives.
        let staged = if data.len() > CPU_TASK_FILE_BACKED_PAYLOAD_THRESHOLD_BYTES {
            Some(StagedScanPayload::create(data)?)
        } else {
            None
        };
        let request_id = self.next_request_id();
        let request =
            self.yara_scan_request(request_id, data, excluded_categories, staged.as_ref());
        let result = self
            .submit(request, request_id, CpuTaskKind::YaraScan)
            .await;
        drop(staged);
        match result? {
            CpuTaskResult::YaraScan { matches } => Ok(matches
                .into_iter()
                .map(yara_match_dto_to_metadata)
                .collect()),
            other => Err(YaraError::ScanError(format!(
                "CPU worker returned unexpected scan result: {other:?}"
            ))),
        }
    }

    fn unload(&self, rules_id: &str) -> Result<(), YaraError> {
        // Idempotent unload, matching the in-process executor's contract.
        if self.versions.write().remove(rules_id).is_none() {
            return Ok(());
        }
        {
            let mut primary = self.primary.write();
            if primary.as_deref() == Some(rules_id) {
                *primary = None;
            }
        }
        let payload = CpuTaskPayload::YaraUnload {
            rules_id: rules_id.to_string(),
        };
        let request_id = self.next_request_id();
        let request = Message::CpuTaskRequest {
            request_id,
            task_kind: CpuTaskKind::YaraScan,
            priority: CpuTaskPriority::High,
            policy: CpuTaskPolicy::FailClosed,
            deadline_unix_ms: self.deadline_unix_ms(),
            payload_size_limit: 4096,
            output_size_limit: 4096,
            file_payload_path: None,
            payload,
        };
        let result = self.run_blocking(self.submit(request, request_id, CpuTaskKind::YaraScan))?;
        match result {
            CpuTaskResult::YaraRulesUnloaded { .. } => Ok(()),
            other => Err(YaraError::ScanError(format!(
                "CPU worker returned unexpected unload result: {other:?}"
            ))),
        }
    }

    fn version(&self, rules_id: &str) -> Option<String> {
        self.versions
            .read()
            .get(rules_id)
            .and_then(|provenance| provenance.version.clone())
    }

    fn mode(&self) -> YaraExecutionMode {
        YaraExecutionMode::CpuOffload
    }

    fn max_scan_input_bytes(&self) -> usize {
        // The worker caps a task payload at 64 MiB; the reserve keeps the
        // request envelope (site id, categories, framing) inside that cap.
        CPU_YARA_MAX_SCAN_INPUT_BYTES
    }

    fn provenance(&self) -> Option<YaraRuleProvenance> {
        let primary = self.primary.read().clone()?;
        self.versions.read().get(&primary).cloned()
    }
}

fn yara_match_dto_to_metadata(m: YaraMatchDto) -> YaraMatchMetadata {
    YaraMatchMetadata {
        rule_name: m.rule_name,
        namespace: m.namespace,
        tags: m.tags,
        category: m.category,
        severity: m.severity,
        description: m.description,
    }
}

/// Convenience alias so composition can hold either backend.
pub type DynYaraExecutor = Arc<dyn YaraExecutor>;

#[cfg(test)]
mod tests {
    use super::*;

    fn cpu_executor() -> CpuYaraExecutor {
        CpuYaraExecutor::with_default_limits(
            PathBuf::from("/tmp/synvoid-test-nonexistent-cpu-worker.sock"),
            1_000,
        )
    }

    #[test]
    fn cpu_lane_declares_the_payload_cap_minus_the_named_reserve() {
        let executor = cpu_executor();
        assert_eq!(executor.mode(), YaraExecutionMode::CpuOffload);
        assert_eq!(
            executor.max_scan_input_bytes(),
            CPU_YARA_MAX_SCAN_INPUT_BYTES
        );
        assert!(
            executor.max_scan_input_bytes()
                < synvoid_ipc::cpu_task_pool::DEFAULT_CPU_TASK_MAX_PAYLOAD_BYTES,
            "the lane bound must leave room for the request envelope"
        );
    }

    #[test]
    fn large_bodies_are_staged_and_removed_after_the_round_trip() {
        let executor = cpu_executor();
        let data = vec![7u8; CPU_TASK_FILE_BACKED_PAYLOAD_THRESHOLD_BYTES + 1];
        let staged = StagedScanPayload::create(&data).expect("stage payload");
        let staged_path = staged.path.clone();

        let file_name = staged_path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("staged file name");
        assert!(
            file_name.starts_with("synvoid-cpu-task-"),
            "the worker only accepts the trusted prefix, got {file_name}"
        );
        assert_eq!(
            std::fs::read(&staged_path)
                .expect("read staged payload")
                .len(),
            data.len()
        );

        let request = executor.yara_scan_request(42, &data, &["executable"], Some(&staged));
        match request {
            Message::CpuTaskRequest {
                request_id,
                payload_size_limit,
                file_payload_path,
                payload,
                ..
            } => {
                assert_eq!(request_id, 42);
                assert_eq!(payload_size_limit, cpu_yara_payload_size_limit(data.len()));
                let path = file_payload_path.expect("staged payload path");
                assert_eq!(path, staged_path.to_string_lossy());
                match payload {
                    CpuTaskPayload::YaraScan { body, .. } => {
                        assert!(body.is_empty(), "a file-backed payload cannot carry a body");
                    }
                    other => panic!("expected a YaraScan payload, got {other:?}"),
                }
            }
            other => panic!("expected a CpuTaskRequest, got {other:?}"),
        }

        drop(staged);
        assert!(
            !staged_path.exists(),
            "the staging guard must remove the file when the worker did not"
        );
    }

    #[test]
    fn small_bodies_stay_inline() {
        let executor = cpu_executor();
        let data = b"inline scan body";
        let request = executor.yara_scan_request(7, data, &[], None);
        match request {
            Message::CpuTaskRequest {
                file_payload_path,
                payload,
                ..
            } => {
                assert!(file_payload_path.is_none());
                match payload {
                    CpuTaskPayload::YaraScan { body, .. } => assert_eq!(body, data),
                    other => panic!("expected a YaraScan payload, got {other:?}"),
                }
            }
            other => panic!("expected a CpuTaskRequest, got {other:?}"),
        }
    }
}
