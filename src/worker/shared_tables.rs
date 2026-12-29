//! Attach supervisor-owned shared-memory tables in unified server workers.
//!
//! The supervisor creates and truncates the backing files; workers must only
//! call [`crate::upstream::SharedRateLimitTable::open_global`].

use crate::upstream::SharedRateLimitTable;
use synvoid_platform::fs::PlatformPaths;

use crate::waf::ratelimit::core::IP_RATE_LIMIT_SLOTS;

use super::fleet_scale;

/// Typed failure when a multi-worker fleet cannot attach shared rate-limit state.
///
/// `Display`/`Error` are manual: `thiserror` is not entitled under `src/worker` per
/// `architecture/root_dependency_ownership.md`.
#[derive(Debug)]
pub enum WorkerSharedTableError {
    RateLimitOpen(std::io::Error),
    RateLimitSlotMismatch(usize),
}

impl std::fmt::Display for WorkerSharedTableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RateLimitOpen(err) => {
                write!(
                    f,
                    "multi-worker data plane requires a shared IP rate-limit table: {err}"
                )
            }
            Self::RateLimitSlotMismatch(slots) => write!(
                f,
                "shared rate-limit table has {slots} slots; expected {IP_RATE_LIMIT_SLOTS} for multi-worker"
            ),
        }
    }
}

impl std::error::Error for WorkerSharedTableError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RateLimitOpen(err) => Some(err),
            Self::RateLimitSlotMismatch(_) => None,
        }
    }
}

impl From<std::io::Error> for WorkerSharedTableError {
    fn from(err: std::io::Error) -> Self {
        Self::RateLimitOpen(err)
    }
}

/// Open cross-worker tables before building [`crate::server::UnifiedServer`].
pub fn attach_worker_shared_tables() -> Result<(), WorkerSharedTableError> {
    if !fleet_scale::multi_worker_data_plane() {
        return Ok(());
    }

    let paths = PlatformPaths::new();
    SharedRateLimitTable::open_global(&paths.ratelimit_shm_path())?;

    let Some(table) = SharedRateLimitTable::get_global() else {
        return Err(WorkerSharedTableError::RateLimitOpen(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "shared rate-limit table global handle missing after open_global",
        )));
    };
    let slots = table.num_slots();
    if slots != IP_RATE_LIMIT_SLOTS {
        return Err(WorkerSharedTableError::RateLimitSlotMismatch(slots));
    }

    tracing::info!(
        slots,
        "Attached shared IP rate-limit table for multi-worker data plane"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::shared_state::GLOBAL_SHARED_RATELIMIT_TABLE;
    use crate::worker::fleet_scale;
    use std::sync::Mutex;
    use tempfile::TempDir;

    static SHM_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn multi_worker_opens_existing_rate_limit_table() {
        let _guard = SHM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        fleet_scale::set_unified_worker_fleet_size(1);

        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("ratelimit.shm");
        SharedRateLimitTable::init_global(path.clone(), IP_RATE_LIMIT_SLOTS)
            .expect("supervisor init");

        fleet_scale::set_unified_worker_fleet_size(2);
        // Simulate a worker process: clear global then open_existing path.
        *GLOBAL_SHARED_RATELIMIT_TABLE.write() = None;

        SharedRateLimitTable::open_global(&path).expect("worker open_global");
        assert!(SharedRateLimitTable::get_global().is_some());

        fleet_scale::set_unified_worker_fleet_size(1);
        *GLOBAL_SHARED_RATELIMIT_TABLE.write() = None;
    }

    #[test]
    fn single_worker_skips_shared_table_attach() {
        fleet_scale::set_unified_worker_fleet_size(1);
        attach_worker_shared_tables().expect("no-op for single worker");
    }
}
