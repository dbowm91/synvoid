//! Worker process types for process management.
//!
//! Contains the worker process structs used by ProcessManager.

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Child;
use std::sync::Arc;
use std::time::Instant;

use super::ipc::{WorkerId, WorkerMetricsPayload, WorkerStatus};

pub trait WorkerProcessBase {
    fn base(&self) -> &BaseWorkerProcess;
    fn base_mut(&mut self) -> &mut BaseWorkerProcess;
}

macro_rules! delegate_to_base {
    ($ty:ty) => {
        impl $ty {
            pub fn pid(&self) -> Option<u32> {
                self.base.pid()
            }
            pub fn status(&self) -> &WorkerStatus {
                self.base.status()
            }
            pub fn status_mut(&mut self) -> &mut WorkerStatus {
                self.base.status_mut()
            }
            pub fn child_ref(&self) -> &Option<Child> {
                self.base.child_ref()
            }
            pub fn child_mut(&mut self) -> &mut Option<Child> {
                self.base.child_mut()
            }
            pub fn started_at(&self) -> Instant {
                self.base.started_at()
            }
            pub fn last_heartbeat(&self) -> Instant {
                self.base.last_heartbeat()
            }
            pub fn last_heartbeat_mut(&mut self) -> &mut Instant {
                self.base.last_heartbeat_mut()
            }
        }
    };
}

/// An exclusive one-time key file for one spawn attempt. The directory is
/// owned by the worker record until its process exits (or the spawn fails).
#[derive(Debug)]
pub(crate) struct WorkerIpcKeyHandoff {
    directory: tempfile::TempDir,
}

impl WorkerIpcKeyHandoff {
    pub(crate) fn create(key_hex: &str) -> io::Result<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("synvoid-ipc-key-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let handoff = Self {
            directory: builder.tempdir()?,
        };
        let path = handoff.path();
        if path.to_str().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPC key path is not UTF-8",
            ));
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&path)?;
        file.write_all(key_hex.as_bytes())?;
        file.flush()?;
        #[cfg(not(unix))]
        {
            let mut permissions = file.metadata()?.permissions();
            permissions.set_readonly(true);
            file.set_permissions(permissions)?;
        }
        Ok(handoff)
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.directory.path().join("key")
    }
}

impl Drop for WorkerIpcKeyHandoff {
    fn drop(&mut self) {
        // The non-Unix reader requires a read-only key and may be unable to
        // unlink it. This is our private per-spawn directory, never a reused path.
        #[cfg(not(unix))]
        if let Ok(metadata) = std::fs::symlink_metadata(self.path()) {
            if metadata.is_file() && !metadata.file_type().is_symlink() {
                let mut permissions = metadata.permissions();
                permissions.set_readonly(false);
                let _ = std::fs::set_permissions(self.path(), permissions);
            }
        }
    }
}

#[derive(Debug)]
pub struct BaseWorkerProcess {
    pub pid: Option<u32>,
    pub status: WorkerStatus,
    pub child: Option<Child>,
    pub(crate) ipc_key_handoff: Option<WorkerIpcKeyHandoff>,
    pub started_at: Instant,
    pub last_heartbeat: Instant,
}

impl BaseWorkerProcess {
    pub fn new(pid: u32, child: Child) -> Self {
        Self {
            pid: Some(pid),
            status: WorkerStatus::Starting,
            child: Some(child),
            ipc_key_handoff: None,
            started_at: Instant::now(),
            last_heartbeat: Instant::now(),
        }
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }
    pub fn status(&self) -> &WorkerStatus {
        &self.status
    }
    pub fn status_mut(&mut self) -> &mut WorkerStatus {
        &mut self.status
    }
    pub fn child_ref(&self) -> &Option<Child> {
        &self.child
    }
    pub fn child_mut(&mut self) -> &mut Option<Child> {
        &mut self.child
    }
    pub fn started_at(&self) -> Instant {
        self.started_at
    }
    pub fn last_heartbeat(&self) -> Instant {
        self.last_heartbeat
    }
    pub fn last_heartbeat_mut(&mut self) -> &mut Instant {
        &mut self.last_heartbeat
    }
}

#[derive(Debug)]
pub struct WorkerProcess {
    pub id: WorkerId,
    pub base: BaseWorkerProcess,
    pub port: u16,
    pub metrics: WorkerMetricsPayload,
    pub restart_count: u32,
    pub last_restart_at: Option<Instant>,
}

impl WorkerProcess {
    pub fn new(id: WorkerId, pid: u32, port: u16, child: Child, restart_count: u32) -> Self {
        Self {
            id,
            base: BaseWorkerProcess::new(pid, child),
            port,
            metrics: WorkerMetricsPayload::default(),
            restart_count,
            last_restart_at: if restart_count > 0 {
                Some(Instant::now())
            } else {
                None
            },
        }
    }

    pub fn new_placeholder(id: WorkerId, port: u16, restart_count: u32) -> Self {
        Self {
            id,
            base: BaseWorkerProcess {
                pid: None,
                status: WorkerStatus::Starting,
                child: None,
                ipc_key_handoff: None,
                started_at: Instant::now(),
                last_heartbeat: Instant::now(),
            },
            port,
            metrics: WorkerMetricsPayload::default(),
            restart_count,
            last_restart_at: if restart_count > 0 {
                Some(Instant::now())
            } else {
                None
            },
        }
    }

    pub fn set_child(&mut self, child: Child) {
        let pid = child.id();
        self.base.pid = Some(pid);
        self.base.child = Some(child);
    }
}

impl WorkerProcessBase for WorkerProcess {
    fn base(&self) -> &BaseWorkerProcess {
        &self.base
    }
    fn base_mut(&mut self) -> &mut BaseWorkerProcess {
        &mut self.base
    }
}

delegate_to_base!(WorkerProcess);

pub struct CpuWorkerProcess {
    pub worker_id: usize,
    pub base: BaseWorkerProcess,
    pub ipc: Option<Arc<tokio::sync::Mutex<super::ipc::IpcStream>>>,
}

impl CpuWorkerProcess {
    pub fn new(worker_id: usize, pid: u32, child: Child) -> Self {
        Self {
            worker_id,
            base: BaseWorkerProcess::new(pid, child),
            ipc: None,
        }
    }
}

impl WorkerProcessBase for CpuWorkerProcess {
    fn base(&self) -> &BaseWorkerProcess {
        &self.base
    }
    fn base_mut(&mut self) -> &mut BaseWorkerProcess {
        &mut self.base
    }
}

delegate_to_base!(CpuWorkerProcess);

pub struct UnifiedServerWorkerProcess {
    pub id: WorkerId,
    pub base: BaseWorkerProcess,
    pub metrics: WorkerMetricsPayload,
    pub restart_count: u32,
    pub last_restart_at: Option<Instant>,
    pub ipc: Option<Arc<tokio::sync::Mutex<super::ipc::IpcStream>>>,
    /// Supervisor-local process-generation identity for the M003 telemetry
    /// bridge (corrective v2). Same-`WorkerId` respawns share the ID but
    /// must not share a generation: first spawn observes generation 1 and
    /// every same-ID replacement advances monotonically. Never PID-derived,
    /// never zero, never reset by respawn replacement.
    pub generation: u64,
}

impl UnifiedServerWorkerProcess {
    pub fn new(id: WorkerId, pid: u32, child: Child) -> Self {
        Self::new_with_generation(id, pid, child, 1)
    }

    pub fn new_with_generation(id: WorkerId, pid: u32, child: Child, generation: u64) -> Self {
        Self {
            id,
            base: BaseWorkerProcess::new(pid, child),
            metrics: WorkerMetricsPayload::default(),
            restart_count: 0,
            last_restart_at: None,
            ipc: None,
            generation: generation.max(1),
        }
    }

    /// Childless record, mirroring `WorkerProcess::new_placeholder`.
    ///
    /// A Unified Server worker is normally created by
    /// `ProcessManager::spawn_unified_server_workers`, which owns the child
    /// handle. Supervisor-side composition proofs that must observe real
    /// `Message::UnifiedServerWorkerHeartbeat` routing end to end without
    /// launching a data plane register a record through
    /// `ProcessManager::register_unified_server_worker_record` instead.
    /// Everything a heartbeat actually mutates — `metrics`, `last_heartbeat`,
    /// `status`, `generation` — lives on the record itself, so no telemetry
    /// behavior differs between a spawned worker and a registered record.
    pub fn new_record(id: WorkerId, pid: Option<u32>, generation: u64) -> Self {
        Self {
            id,
            base: BaseWorkerProcess {
                pid,
                status: WorkerStatus::Starting,
                child: None,
                ipc_key_handoff: None,
                started_at: Instant::now(),
                last_heartbeat: Instant::now(),
            },
            metrics: WorkerMetricsPayload::default(),
            restart_count: 0,
            last_restart_at: None,
            ipc: None,
            generation: generation.max(1),
        }
    }
}

impl WorkerProcessBase for UnifiedServerWorkerProcess {
    fn base(&self) -> &BaseWorkerProcess {
        &self.base
    }
    fn base_mut(&mut self) -> &mut BaseWorkerProcess {
        &mut self.base
    }
}

delegate_to_base!(UnifiedServerWorkerProcess);
