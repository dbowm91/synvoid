use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::RwLock;
use tokio::sync::{watch, Mutex as TokioMutex};

use crate::{DrainFlag, RunningFlag};
use synvoid_config::ConfigManager;
use synvoid_ipc::ipc_transport::IpcStream as AsyncIpcStream;
use synvoid_ipc::WorkerId;
use synvoid_metrics::WorkerMetrics;

#[derive(Clone)]
// SAFETY_REASON: Debugging - stored for introspection
#[allow(dead_code)]
pub(super) struct WorkerState {
    pub(super) worker_id: WorkerId,
    pub(super) metrics: Arc<WorkerMetrics>,
    pub(super) start_time: Instant,
    pub(super) ipc: Arc<TokioMutex<AsyncIpcStream>>,
    pub(super) running: RunningFlag,
    pub(super) draining: DrainFlag,
    pub(super) config_manager: Arc<RwLock<ConfigManager>>,
    // SAFETY_REASON: Debugging - stored for introspection
    #[allow(dead_code)]
    pub(super) config_path: PathBuf,
    pub(super) shutdown_rx: watch::Receiver<bool>,
}

// SAFETY_REASON: Debugging - stored for introspection
#[allow(dead_code)]
pub(super) fn create_waf(main_config: &crate::config::MainConfig) -> Arc<crate::waf::WafCore> {
    let waf = crate::waf::WafCore::new(
        crate::waf::waf_policy_parts_from(main_config, None, None).into_core_config(),
    );

    Arc::new(waf)
}
