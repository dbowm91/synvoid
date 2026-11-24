//! Executor parity: lane-bound auto-windowing and metadata equivalence with a
//! fake bounded backend.
//!
//! No child process and no socket are involved. The fake delegates
//! compilation and scanning to the real in-process executor, so the match
//! metadata comes from the real engine; it only adds the two things the
//! isolated lanes add: a declared per-scan input bound and mode reporting.
//!
//! The window planner here mirrors the policy `UploadValidator` applies
//! (`execute_scan_in_bounded_windows` / `plan_scan_windows` in
//! `crates/synvoid-upload/src/lib.rs`): a full scan above the lane's bound is
//! replaced by bounded windows, and a plan that would exceed the window cap
//! fails closed before anything is scanned. `synvoid-yara` cannot call that
//! planner directly (it must not depend on upload), so the contract is pinned
//! against the trait the planner drives.

use std::sync::atomic::{AtomicUsize, Ordering};

use synvoid_yara::{
    compute_sha256, InProcessYaraExecutor, YaraError, YaraExecutionMode, YaraExecutor,
    YaraMatchMetadata, DEFAULT_RULES_ID,
};

/// Marker bytes placed in a known window of the fixture.
const MARKER: &[u8] = b"PARITY-MARKER";

const RULES: &str = "rule parity_marker {\n  meta:\n    description = \"parity marker\"\n    severity = \"high\"\n    category = \"test\"\n  strings:\n    $m = \"PARITY-MARKER\"\n  condition:\n    $m\n}";

const LANE_BOUND: usize = 1024;

/// A bounded backend: the real engine behind an explicit lane input bound.
struct BoundedFakeExecutor {
    inner: InProcessYaraExecutor,
    bound: usize,
    scans: AtomicUsize,
    rejected: AtomicUsize,
    observed_calls: parking_lot::Mutex<Vec<usize>>,
}

impl BoundedFakeExecutor {
    fn new(bound: usize) -> Self {
        Self {
            inner: InProcessYaraExecutor::new(),
            bound,
            scans: AtomicUsize::new(0),
            rejected: AtomicUsize::new(0),
            observed_calls: parking_lot::Mutex::new(Vec::new()),
        }
    }

    fn scan_count(&self) -> usize {
        self.scans.load(Ordering::SeqCst)
    }

    fn rejected_count(&self) -> usize {
        self.rejected.load(Ordering::SeqCst)
    }

    fn observed_lengths(&self) -> Vec<usize> {
        self.observed_calls.lock().clone()
    }
}

#[async_trait::async_trait]
impl YaraExecutor for BoundedFakeExecutor {
    fn validate(&self, rules: &str) -> Result<(), YaraError> {
        self.inner.validate(rules)
    }

    fn load(
        &self,
        rules_id: &str,
        digest_sha256_hex: &str,
        rules_text: &str,
        version: Option<String>,
    ) -> Result<(), YaraError> {
        // A digest mismatch or a compile failure must leave the previous
        // generation active; the inner executor enforces that ordering.
        self.inner
            .load(rules_id, digest_sha256_hex, rules_text, version)
    }

    async fn scan(
        &self,
        rules_id: &str,
        data: &[u8],
        excluded_categories: &[&str],
    ) -> Result<Vec<YaraMatchMetadata>, YaraError> {
        self.scans.fetch_add(1, Ordering::SeqCst);
        self.observed_calls.lock().push(data.len());
        if data.len() > self.bound {
            self.rejected.fetch_add(1, Ordering::SeqCst);
            return Err(YaraError::ScanError(format!(
                "input of {} bytes exceeds the lane bound of {}",
                data.len(),
                self.bound
            )));
        }
        self.inner.scan(rules_id, data, excluded_categories).await
    }

    fn unload(&self, rules_id: &str) -> Result<(), YaraError> {
        self.inner.unload(rules_id)
    }

    fn version(&self, rules_id: &str) -> Option<String> {
        self.inner.version(rules_id)
    }

    fn mode(&self) -> YaraExecutionMode {
        YaraExecutionMode::Jail
    }

    fn max_scan_input_bytes(&self) -> usize {
        self.bound
    }

    fn provenance(&self) -> Option<synvoid_yara::YaraRuleProvenance> {
        self.inner.provenance()
    }
}

/// A window plan in the shape the upload policy builds: fixed-size windows
/// covering the whole input, bounded by a maximum window count.
struct WindowPlan {
    windows: Vec<(usize, usize)>,
    scanned_bytes: usize,
}

fn plan_windows(size: usize, window_size: usize, max_windows: usize) -> Result<WindowPlan, String> {
    if size == 0 {
        return Ok(WindowPlan {
            windows: Vec::new(),
            scanned_bytes: 0,
        });
    }
    if window_size == 0 {
        return Err("window size must be non-zero".to_string());
    }
    let required = size.div_ceil(window_size);
    if required > max_windows {
        return Err(format!(
            "input of {size} bytes requires {required} bounded windows; the maximum is {max_windows}"
        ));
    }
    let mut windows = Vec::with_capacity(required);
    let mut offset = 0;
    while offset < size {
        let length = window_size.min(size - offset);
        windows.push((offset, length));
        offset += length;
    }
    Ok(WindowPlan {
        scanned_bytes: size,
        windows,
    })
}

fn load_rules(executor: &dyn YaraExecutor) {
    let digest = compute_sha256(RULES.as_bytes());
    executor.validate(RULES).expect("rules validate");
    executor
        .load(DEFAULT_RULES_ID, &digest, RULES, Some("parity-v1".into()))
        .expect("rules load");
}

/// A fixture whose only match sits in the last window, so a truncated or
/// skipped window is visible as a missing match.
fn fixture_with_marker_in_last_window() -> Vec<u8> {
    let mut data = vec![b'.'; LANE_BOUND * 3];
    let start = 2 * LANE_BOUND + 32;
    data[start..start + MARKER.len()].copy_from_slice(MARKER);
    data
}

#[tokio::test]
async fn bounded_backend_enforces_its_declared_lane_bound() {
    let executor = BoundedFakeExecutor::new(LANE_BOUND);
    load_rules(&executor);

    assert_eq!(executor.max_scan_input_bytes(), LANE_BOUND);
    assert_eq!(executor.mode(), YaraExecutionMode::Jail);

    let at_bound = vec![b'.'; LANE_BOUND];
    executor
        .scan(DEFAULT_RULES_ID, &at_bound, &[])
        .await
        .expect("a scan at the bound is accepted");

    let over_bound = vec![b'.'; LANE_BOUND + 1];
    let err = executor
        .scan(DEFAULT_RULES_ID, &over_bound, &[])
        .await
        .expect_err("a scan above the bound must be refused by the lane");
    assert!(
        err.to_string().contains("exceeds the lane bound"),
        "the refusal must name the bound: {err}"
    );
    assert_eq!(executor.rejected_count(), 1);
    assert_eq!(
        executor.observed_lengths(),
        vec![LANE_BOUND, LANE_BOUND + 1]
    );
}

#[tokio::test]
async fn auto_windowing_scans_every_byte_within_the_lane_bound() {
    let executor = BoundedFakeExecutor::new(LANE_BOUND);
    load_rules(&executor);
    let data = fixture_with_marker_in_last_window();
    assert!(data.len() > executor.max_scan_input_bytes());

    // Full mode above the bound has to fail closed: the lane never sees an
    // input it must reject as a "clean" or "malicious" answer.
    executor
        .scan(DEFAULT_RULES_ID, &data, &[])
        .await
        .expect_err("a full-buffer scan above the bound must not be attempted as success");
    assert_eq!(executor.rejected_count(), 1);

    // Auto-windowing: the same window plan the upload policy builds.
    let plan = plan_windows(data.len(), executor.max_scan_input_bytes(), 8).expect("plan");
    assert_eq!(plan.windows.len(), 3);
    assert_eq!(plan.scanned_bytes, data.len());

    let mut matches = Vec::new();
    for (offset, length) in &plan.windows {
        let window = &data[*offset..*offset + *length];
        assert!(
            window.len() <= executor.max_scan_input_bytes(),
            "a planned window must fit the lane"
        );
        matches.extend(
            executor
                .scan(DEFAULT_RULES_ID, window, &[])
                .await
                .expect("every planned window is within the bound"),
        );
    }

    assert_eq!(
        matches.len(),
        1,
        "the marker in the last window must be found: {matches:?}"
    );
    assert_eq!(matches[0].rule_name, "parity_marker");
    assert_eq!(matches[0].category, "test");
    assert_eq!(matches[0].severity, "high");
    assert_eq!(matches[0].description, "parity marker");

    assert_eq!(
        executor.rejected_count(),
        1,
        "only the full scan was refused"
    );
    let observed = executor.observed_lengths();
    assert_eq!(
        observed.first(),
        Some(&data.len()),
        "the refused whole-buffer attempt is recorded first"
    );
    assert!(
        observed[1..].iter().all(|length| *length <= LANE_BOUND),
        "every window after the refused full scan must fit the bound: {observed:?}"
    );
}

#[tokio::test]
async fn lane_too_large_plan_fails_closed_without_scanning() {
    let executor = BoundedFakeExecutor::new(LANE_BOUND);
    load_rules(&executor);
    let data = vec![b'.'; LANE_BOUND * 8];

    let error = plan_windows(data.len(), executor.max_scan_input_bytes(), 4)
        .err()
        .expect("a plan above the window cap must be refused");
    assert!(
        error.contains("requires 8 bounded windows") && error.contains("maximum is 4"),
        "the refusal must be actionable: {error}"
    );
    assert_eq!(
        executor.scan_count(),
        0,
        "a refused plan must not scan a subset and report it as complete"
    );
}

#[tokio::test]
async fn in_process_and_bounded_fake_return_identical_metadata() {
    let in_process = InProcessYaraExecutor::new();
    let bounded = BoundedFakeExecutor::new(LANE_BOUND);
    load_rules(&in_process);
    load_rules(&bounded);

    assert_eq!(in_process.mode(), YaraExecutionMode::InProcess);
    assert_eq!(
        in_process.max_scan_input_bytes(),
        usize::MAX,
        "the in-process lane declares no input bound"
    );

    let fixture = b"MZ\x90\x00 PARITY-MARKER in a small buffer";
    let from_in_process = in_process
        .scan(DEFAULT_RULES_ID, fixture, &[])
        .await
        .expect("in-process scan");
    let from_bounded = bounded
        .scan(DEFAULT_RULES_ID, fixture, &[])
        .await
        .expect("bounded scan");

    assert_eq!(from_in_process.len(), 1);
    assert_eq!(
        from_in_process, from_bounded,
        "the executor boundary must be metadata-transparent: the lane may not change the reported match"
    );
    assert_eq!(
        in_process.version(DEFAULT_RULES_ID),
        bounded.version(DEFAULT_RULES_ID),
        "both backends report the same generation tag"
    );
}

#[tokio::test]
async fn failed_reload_retains_the_last_generation() {
    let bounded = BoundedFakeExecutor::new(LANE_BOUND);
    load_rules(&bounded);
    let before = bounded
        .scan(DEFAULT_RULES_ID, MARKER, &[])
        .await
        .expect("initial generation scans");
    assert_eq!(before.len(), 1);
    assert_eq!(
        bounded.version(DEFAULT_RULES_ID).as_deref(),
        Some("parity-v1")
    );

    // Digest mismatch: refused before anything replaces the generation.
    let err = bounded
        .load(DEFAULT_RULES_ID, &"0".repeat(64), RULES, Some("v2".into()))
        .expect_err("a mismatched digest must be refused");
    assert!(matches!(err, YaraError::CompilationError(_)));

    // Syntactically invalid source with a correct digest: also refused.
    let broken = "rule broken { condition: ";
    let broken_digest = compute_sha256(broken.as_bytes());
    assert!(bounded
        .load(DEFAULT_RULES_ID, &broken_digest, broken, Some("v3".into()))
        .is_err());

    assert_eq!(
        bounded.version(DEFAULT_RULES_ID).as_deref(),
        Some("parity-v1"),
        "a refused reload must not advance the reported generation"
    );
    assert_eq!(
        bounded
            .scan(DEFAULT_RULES_ID, MARKER, &[])
            .await
            .expect("the last good generation still scans"),
        before
    );

    // The same ordering in the production default lane.
    let in_process = InProcessYaraExecutor::new();
    load_rules(&in_process);
    assert!(in_process
        .load(DEFAULT_RULES_ID, &"f".repeat(64), RULES, Some("v2".into()))
        .is_err());
    assert_eq!(
        in_process.version(DEFAULT_RULES_ID).as_deref(),
        Some("parity-v1")
    );

    bounded.unload(DEFAULT_RULES_ID).expect("unload");
    assert!(bounded.version(DEFAULT_RULES_ID).is_none());
    assert!(matches!(
        bounded.scan(DEFAULT_RULES_ID, MARKER, &[]).await,
        Err(YaraError::NoRules)
    ));
}
