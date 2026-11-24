//! Engine-local observability counters.
//!
//! These counters live in the canonical YARA crate so the engine does not
//! depend back on upload/mesh metrics. Upload keeps its own upload-level
//! counters and may re-export these getters for dashboard continuity.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::executor::YaraExecutionMode;

static SCAN_QUEUE_TIMEOUT: AtomicU64 = AtomicU64::new(0);
static SCAN_QUEUE_FULL: AtomicU64 = AtomicU64::new(0);
static SCAN_TIMEOUT: AtomicU64 = AtomicU64::new(0);
static RELOAD_SUCCESS: AtomicU64 = AtomicU64::new(0);
static RELOAD_FAILURE: AtomicU64 = AtomicU64::new(0);

/// Lane-keyed counters (Phase 05 residual corrective).
///
/// Operator-facing metric families, indexed by the realized
/// [`YaraExecutionMode`] lane:
///
/// - `yara_full_mode_lane_windowed_total{lane}` — a `full`-mode scan above the
///   lane's input bound was auto-windowed (coverage is partial and reported).
/// - `yara_lane_input_rejected_total{lane}` — the input cannot be scanned even
///   in bounded windows without exceeding `yara_max_window_count`.
///
/// `yara_window_clamped_total` is lane-independent: a configured window had to
/// be split to fit the lane bound.
static FULL_MODE_LANE_WINDOWED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static LANE_INPUT_REJECTED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static WINDOW_CLAMPED: AtomicU64 = AtomicU64::new(0);

fn lane_slot(lane: YaraExecutionMode) -> usize {
    match lane {
        YaraExecutionMode::InProcess => 0,
        YaraExecutionMode::Jail => 1,
        YaraExecutionMode::CpuOffload => 2,
    }
}

pub fn increment_full_mode_lane_windowed(lane: YaraExecutionMode) {
    FULL_MODE_LANE_WINDOWED[lane_slot(lane)].fetch_add(1, Ordering::Relaxed);
}

pub fn increment_lane_input_rejected(lane: YaraExecutionMode) {
    LANE_INPUT_REJECTED[lane_slot(lane)].fetch_add(1, Ordering::Relaxed);
}

pub fn increment_window_clamped() {
    WINDOW_CLAMPED.fetch_add(1, Ordering::Relaxed);
}

pub fn get_full_mode_lane_windowed(lane: YaraExecutionMode) -> u64 {
    FULL_MODE_LANE_WINDOWED[lane_slot(lane)].load(Ordering::Relaxed)
}

pub fn get_lane_input_rejected(lane: YaraExecutionMode) -> u64 {
    LANE_INPUT_REJECTED[lane_slot(lane)].load(Ordering::Relaxed)
}

pub fn get_window_clamped() -> u64 {
    WINDOW_CLAMPED.load(Ordering::Relaxed)
}

pub fn increment_scan_queue_timeout() {
    SCAN_QUEUE_TIMEOUT.fetch_add(1, Ordering::Relaxed);
}

pub fn increment_scan_queue_full() {
    SCAN_QUEUE_FULL.fetch_add(1, Ordering::Relaxed);
}

pub fn increment_scan_timeout() {
    SCAN_TIMEOUT.fetch_add(1, Ordering::Relaxed);
}

pub fn increment_yara_reload_success() {
    RELOAD_SUCCESS.fetch_add(1, Ordering::Relaxed);
}

pub fn increment_yara_reload_failure() {
    RELOAD_FAILURE.fetch_add(1, Ordering::Relaxed);
}

pub fn get_scan_queue_timeout() -> u64 {
    SCAN_QUEUE_TIMEOUT.load(Ordering::Relaxed)
}

pub fn get_scan_queue_full() -> u64 {
    SCAN_QUEUE_FULL.load(Ordering::Relaxed)
}

pub fn get_scan_timeout() -> u64 {
    SCAN_TIMEOUT.load(Ordering::Relaxed)
}

pub fn get_yara_reload_success() -> u64 {
    RELOAD_SUCCESS.load(Ordering::Relaxed)
}

pub fn get_yara_reload_failure() -> u64 {
    RELOAD_FAILURE.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lane_bound_counters_are_keyed_by_lane() {
        let in_process_before = get_full_mode_lane_windowed(YaraExecutionMode::InProcess);
        let jail_before = get_full_mode_lane_windowed(YaraExecutionMode::Jail);
        increment_full_mode_lane_windowed(YaraExecutionMode::InProcess);
        assert_eq!(
            get_full_mode_lane_windowed(YaraExecutionMode::InProcess),
            in_process_before + 1
        );
        assert_eq!(
            get_full_mode_lane_windowed(YaraExecutionMode::Jail),
            jail_before,
            "a lane increment must not leak into another lane"
        );

        let rejected_before = get_lane_input_rejected(YaraExecutionMode::CpuOffload);
        increment_lane_input_rejected(YaraExecutionMode::CpuOffload);
        assert_eq!(
            get_lane_input_rejected(YaraExecutionMode::CpuOffload),
            rejected_before + 1
        );

        let clamped_before = get_window_clamped();
        increment_window_clamped();
        assert_eq!(get_window_clamped(), clamped_before + 1);
    }
}
