//! Attach supervisor-owned shared-memory tables in unified server workers.
//!
//! The supervisor creates and truncates the backing files; workers must only
//! call [`synvoid_upstream::SharedRateLimitTable::open_global`].

use synvoid_platform::fs::PlatformPaths;
use synvoid_upstream::SharedRateLimitTable;

use crate::waf::ratelimit::core::IP_RATE_LIMIT_SLOTS;

use super::fleet_scale;

#[derive(Debug, thiserror::Error)]
pub enum WorkerSharedTableError {
    #[error("multi-worker data plane requires a shared IP rate-limit table: {0}")]
    RateLimitOpen(#[from] std::io::Error),
    #[error(
        "shared rate-limit table has {0} slots; expected {IP_RATE_LIMIT_SLOTS} for multi-worker"
    )]
    RateLimitSlotMismatch(usize),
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
        {
            use synvoid_upstream::shared_state::GLOBAL_SHARED_RATELIMIT_TABLE;
            *GLOBAL_SHARED_RATELIMIT_TABLE.write() = None;
        }

        SharedRateLimitTable::open_global(&path).expect("worker open_global");
        assert!(SharedRateLimitTable::get_global().is_some());

        fleet_scale::set_unified_worker_fleet_size(1);
        *synvoid_upstream::shared_state::GLOBAL_SHARED_RATELIMIT_TABLE.write() = None;
    }

    #[test]
    fn single_worker_skips_shared_table_attach() {
        fleet_scale::set_unified_worker_fleet_size(1);
        attach_worker_shared_tables().expect("no-op for single worker");
    }
}
