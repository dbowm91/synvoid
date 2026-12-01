// Submodule: CpuWorkerState, CpuTaskLimiter, CompressionTask, CpuTaskPermit.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::Mutex as TokioMutex;

use crate::{DrainFlag, RunningFlag};
use synvoid_config::ConfigManager;
use synvoid_ipc::ipc_transport::IpcStream as AsyncIpcStream;
use synvoid_static_files::minifier;

use super::yara::YaraRuleRegistry;

#[derive(Clone)]
pub struct CpuWorkerArgs {
    pub worker_id: usize,
    pub config_path: std::path::PathBuf,
    pub supervisor_socket: std::path::PathBuf,
    pub cpu_worker_socket: std::path::PathBuf,
    pub log_level: Option<String>,
    pub ipc_key: Option<String>,
}

#[derive(Clone)]
pub struct CpuWorkerState {
    pub worker_id: usize,
    pub running: RunningFlag,
    pub stop_background_tasks: DrainFlag,
    pub ipc: Arc<TokioMutex<AsyncIpcStream>>,
    pub config_manager: Arc<std::sync::RwLock<ConfigManager>>,
    pub minifier_caches: Arc<std::sync::RwLock<HashMap<String, Arc<minifier::MinifierCache>>>>,
    pub compression_queue: Arc<std::sync::RwLock<CompressionQueue>>,
    pub compression_degraded: Arc<AtomicBool>,
    pub cpu_task_limiter: Arc<CpuTaskLimiter>,
    /// Bounded YARA rule-set registry (Phase 03). `None` when scanning is
    /// disabled; rules are pushed by the composition root via `YaraLoad`.
    pub yara_registry: Option<Arc<YaraRuleRegistry>>,
}

impl CpuWorkerState {
    pub fn get_cache_stats(&self) -> (u64, u64) {
        let mut total_hits = 0u64;
        let mut total_misses = 0u64;

        if let Ok(caches) = self.minifier_caches.read() {
            for cache in caches.values() {
                total_hits += cache.cache_hits();
                total_misses += cache.cache_misses();
            }
        }

        (total_hits, total_misses)
    }
}

#[derive(Clone, Debug)]
pub struct CompressionTask {
    pub site_id: String,
    pub location_identity: usize,
    pub path: String,
    pub encoding: String,
    pub source_version: u64,
    // SAFETY_REASON: Debugging - stored for introspection
    #[allow(dead_code)]
    pub queued_at: Instant,
}

pub const DEFAULT_MAX_COMPRESSION_QUEUE: usize = 1024;

type CompressionTaskKey = (String, usize, String, String);

pub struct CompressionQueue {
    pub tasks: VecDeque<CompressionTask>,
    queued_keys: HashSet<CompressionTaskKey>,
    pub max_compression_queue: usize,
}

impl Default for CompressionQueue {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_COMPRESSION_QUEUE)
    }
}

impl CompressionQueue {
    pub fn with_capacity(max_compression_queue: usize) -> Self {
        Self {
            tasks: VecDeque::new(),
            queued_keys: HashSet::new(),
            max_compression_queue,
        }
    }

    pub fn enqueue(&mut self, task: CompressionTask) -> Result<bool, CompressionTask> {
        let key = (
            task.site_id.clone(),
            task.location_identity,
            task.path.clone(),
            task.encoding.clone(),
        );
        if self.queued_keys.contains(&key) {
            return Ok(false);
        }
        if self.tasks.len() >= self.max_compression_queue {
            return Err(task);
        }
        self.queued_keys.insert(key);
        self.tasks.push_back(task);
        Ok(true)
    }

    pub fn drain(&mut self) -> Vec<CompressionTask> {
        self.queued_keys.clear();
        self.tasks.drain(..).collect()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CpuTaskLimits {
    pub max_active_global: usize,
    pub max_queue_global: usize,
    pub max_active_per_site: usize,
    pub max_queue_per_site: usize,
    pub max_payload_bytes: usize,
    pub max_output_bytes: usize,
}

#[derive(Default)]
pub struct CpuTaskBackpressureState {
    pub active_global: usize,
    pub queued_global: usize,
    pub active_by_site: HashMap<String, usize>,
    pub queued_by_site: HashMap<String, usize>,
}

pub struct CpuTaskLimiter {
    pub limits: CpuTaskLimits,
    pub state: Mutex<CpuTaskBackpressureState>,
}

pub struct CpuTaskPermit {
    pub limiter: Arc<CpuTaskLimiter>,
    pub site_id: Option<String>,
}

impl Drop for CpuTaskPermit {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.limiter.state.lock() {
            guard.active_global = guard.active_global.saturating_sub(1);
            if let Some(site_id) = self.site_id.as_ref() {
                if let Some(site_active) = guard.active_by_site.get_mut(site_id) {
                    *site_active = site_active.saturating_sub(1);
                    if *site_active == 0 {
                        guard.active_by_site.remove(site_id);
                    }
                }
            }
        }
    }
}

impl CpuTaskLimiter {
    pub fn new(limits: CpuTaskLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(CpuTaskBackpressureState::default()),
        }
    }

    pub fn try_acquire(&self, site_id: Option<&str>) -> Result<(), &'static str> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "CPU task limiter lock poisoned")?;

        guard.queued_global = guard.queued_global.saturating_add(1);
        if guard.queued_global > self.limits.max_queue_global {
            guard.queued_global = guard.queued_global.saturating_sub(1);
            return Err("Global CPU task queue limit exceeded");
        }

        if let Some(site) = site_id {
            let site_queued = guard.queued_by_site.entry(site.to_string()).or_default();
            *site_queued = site_queued.saturating_add(1);
            if *site_queued > self.limits.max_queue_per_site {
                *site_queued = site_queued.saturating_sub(1);
                if *site_queued == 0 {
                    guard.queued_by_site.remove(site);
                }
                guard.queued_global = guard.queued_global.saturating_sub(1);
                return Err("Per-site CPU task queue limit exceeded");
            }
        }

        if guard.active_global >= self.limits.max_active_global {
            if let Some(site) = site_id {
                if let Some(site_queued) = guard.queued_by_site.get_mut(site) {
                    *site_queued = site_queued.saturating_sub(1);
                    if *site_queued == 0 {
                        guard.queued_by_site.remove(site);
                    }
                }
            }
            guard.queued_global = guard.queued_global.saturating_sub(1);
            return Err("Global CPU task active limit exceeded");
        }

        if let Some(site) = site_id {
            if guard.active_by_site.get(site).copied().unwrap_or(0)
                >= self.limits.max_active_per_site
            {
                if let Some(site_queued) = guard.queued_by_site.get_mut(site) {
                    *site_queued = site_queued.saturating_sub(1);
                    if *site_queued == 0 {
                        guard.queued_by_site.remove(site);
                    }
                }
                guard.queued_global = guard.queued_global.saturating_sub(1);
                return Err("Per-site CPU task active limit exceeded");
            }
        }

        guard.active_global = guard.active_global.saturating_add(1);
        if let Some(site) = site_id {
            let site_active = guard.active_by_site.entry(site.to_string()).or_default();
            *site_active = site_active.saturating_add(1);
            if let Some(site_queued) = guard.queued_by_site.get_mut(site) {
                *site_queued = site_queued.saturating_sub(1);
                if *site_queued == 0 {
                    guard.queued_by_site.remove(site);
                }
            }
        }
        guard.queued_global = guard.queued_global.saturating_sub(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_cpu_worker_args_creation() {
        let args = CpuWorkerArgs {
            worker_id: 1,
            config_path: PathBuf::from("/etc/synvoid"),
            supervisor_socket: PathBuf::from("/tmp/supervisor.sock"),
            cpu_worker_socket: PathBuf::from("/tmp/static.sock"),
            log_level: Some("debug".to_string()),
            ipc_key: Some("test-key".to_string()),
        };

        assert_eq!(args.worker_id, 1);
        assert_eq!(args.config_path, PathBuf::from("/etc/synvoid"));
        assert_eq!(
            args.supervisor_socket,
            PathBuf::from("/tmp/supervisor.sock")
        );
        assert_eq!(args.cpu_worker_socket, PathBuf::from("/tmp/static.sock"));
        assert_eq!(args.log_level, Some("debug".to_string()));
        assert_eq!(args.ipc_key, Some("test-key".to_string()));
    }

    #[test]
    fn test_cpu_worker_args_default_log_level() {
        let args = CpuWorkerArgs {
            worker_id: 0,
            config_path: PathBuf::from("/etc/synvoid"),
            supervisor_socket: PathBuf::from("/tmp/supervisor.sock"),
            cpu_worker_socket: PathBuf::from("/tmp/static.sock"),
            log_level: None,
            ipc_key: None,
        };

        assert!(args.log_level.is_none());
        assert!(args.ipc_key.is_none());
    }

    #[test]
    fn compression_queue_deduplicates_and_drops_newest_at_bound() {
        let task = |path: &str| CompressionTask {
            site_id: "site".to_string(),
            location_identity: 0,
            path: path.to_string(),
            encoding: "gzip".to_string(),
            source_version: 1,
            queued_at: Instant::now(),
        };
        let mut queue = CompressionQueue::with_capacity(1);

        assert!(queue.enqueue(task("/first")).unwrap());
        assert!(!queue.enqueue(task("/first")).unwrap());
        assert_eq!(queue.tasks.len(), 1, "duplicates collapse while queued");
        let dropped = queue.enqueue(task("/newest")).unwrap_err();
        assert_eq!(dropped.path, "/newest", "overflow drops the newest task");
        assert_eq!(queue.drain().len(), 1);
        assert!(queue.enqueue(task("/first")).unwrap());
    }

    #[test]
    fn compression_queue_deduplication_includes_location_identity() {
        let task = |location_identity| CompressionTask {
            site_id: "site".to_string(),
            location_identity,
            path: "assets/app.js".to_string(),
            encoding: "gzip".to_string(),
            source_version: 1,
            queued_at: Instant::now(),
        };
        let mut queue = CompressionQueue::with_capacity(2);

        assert!(queue.enqueue(task(0)).unwrap());
        assert!(!queue.enqueue(task(0)).unwrap());
        assert!(queue.enqueue(task(1)).unwrap());
        assert_eq!(queue.tasks.len(), 2);
        assert_eq!(queue.tasks[0].location_identity, 0);
        assert_eq!(queue.tasks[1].location_identity, 1);
    }

    #[test]
    fn default_compression_queue_bound_is_1024() {
        assert_eq!(CompressionQueue::default().max_compression_queue, 1024);
    }
}
