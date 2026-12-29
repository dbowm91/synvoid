//! Unified data-plane worker fleet size for this OS process.
//!
//! Set once during unified-server worker startup so WAF composition can fail
//! closed when multi-worker mode requires cross-process shared state.

use std::sync::atomic::{AtomicUsize, Ordering};

static UNIFIED_WORKER_FLEET_SIZE: AtomicUsize = AtomicUsize::new(1);

/// Record how many unified server worker processes share this deployment.
pub fn set_unified_worker_fleet_size(size: usize) {
    UNIFIED_WORKER_FLEET_SIZE.store(size.max(1), Ordering::Relaxed);
}

/// Effective fleet size (never zero).
pub fn unified_worker_fleet_size() -> usize {
    UNIFIED_WORKER_FLEET_SIZE.load(Ordering::Relaxed).max(1)
}

pub fn multi_worker_data_plane() -> bool {
    unified_worker_fleet_size() > 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_size_defaults_to_one() {
        set_unified_worker_fleet_size(1);
        assert!(!multi_worker_data_plane());
    }

    #[test]
    fn fleet_size_tracks_multi_worker() {
        set_unified_worker_fleet_size(3);
        assert!(multi_worker_data_plane());
        assert_eq!(unified_worker_fleet_size(), 3);
        set_unified_worker_fleet_size(1);
    }
}
