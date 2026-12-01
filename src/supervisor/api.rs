use std::sync::Arc;
use tonic::{Request, Response, Status};

use crate::supervisor::state::SupervisorState;
use synvoid_block_store::{BlockProvenance, BlockProvenanceKind};
use synvoid_core::admin_mutation::{
    AdminMutationResult, AdminMutationStatus, BlockMutationTarget, PropagationStatus,
};
use synvoid_ipc::ProcessManager;
use synvoid_tls::config::InternalTlsConfig;
use tonic::transport::{Identity, ServerTlsConfig};

// Import generated types
pub mod proto {
    tonic::include_proto!("synvoid.control");
}

use proto::control_plane_server::{ControlPlane, ControlPlaneServer};
use proto::{
    BlockRequest, BlockResponse, ReloadRequest, ReloadResponse, Stats, StatusRequest,
    StatusResponse, StopRequest, StopResponse, UnblockRequest, UnblockResponse, WorkerInfo,
};

pub struct ControlPlaneService {
    process_manager: Arc<ProcessManager>,
    state: SupervisorState,
}

impl ControlPlaneService {
    pub fn new(process_manager: Arc<ProcessManager>, state: SupervisorState) -> Self {
        Self {
            process_manager,
            state,
        }
    }
}

#[tonic::async_trait]
impl ControlPlane for ControlPlaneService {
    async fn get_status(
        &self,
        _request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let pm_status = self.process_manager.get_status();

        let workers = pm_status
            .workers
            .into_iter()
            .map(|w| WorkerInfo {
                id: w.id as u32,
                pid: w.pid,
                port: w.port as u32,
                status: w.status,
                requests: w.requests,
                blocked: w.blocked,
            })
            .collect();

        Ok(Response::new(StatusResponse {
            pid: std::process::id(),
            uptime_secs: self.state.start_time.elapsed().as_secs(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            workers,
            stats: Some(Stats {
                total_requests: pm_status.stats.total_requests,
                blocked_last_hour: pm_status.stats.blocked_last_hour,
                challenged_last_hour: pm_status.stats.challenged_last_hour,
                active_blocks: pm_status.stats.active_blocks as u64,
            }),
        }))
    }

    async fn reload_config(
        &self,
        _request: Request<ReloadRequest>,
    ) -> Result<Response<ReloadResponse>, Status> {
        tracing::info!("gRPC: Reloading configuration");
        // Same implementation as `synvoid --rehash`: re-read the supervisor's
        // configuration from disk and broadcast to every registered worker.
        // The previous body re-read site files only and returned a hardcoded
        // success, ignoring main.toml and the workers.
        let report = crate::supervisor::reload::reload_supervisor_and_broadcast(
            &self.process_manager,
            &self.state,
        )
        .await;
        let message = report.delivery_message();
        let result = AdminMutationResult::<String> {
            status: if report.success() {
                AdminMutationStatus::Applied
            } else {
                AdminMutationStatus::Failed
            },
            target: "config".to_string(),
            local_store_mutated: report.main_reloaded,
            propagation: PropagationStatus::NotApplicable,
            event_id: None,
            audit_id: None,
            message: message.clone(),
        };
        tracing::info!(?result, "Config reload mutation result");

        Ok(Response::new(ReloadResponse {
            success: report.success(),
            message,
        }))
    }

    async fn stop(&self, request: Request<StopRequest>) -> Result<Response<StopResponse>, Status> {
        let graceful = request.into_inner().graceful;
        tracing::info!("gRPC: Stop request received (graceful: {})", graceful);

        let state_clone = self.state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            state_clone.shutdown().await;
        });

        let result = AdminMutationResult::<String> {
            status: AdminMutationStatus::Applied,
            target: "supervisor".to_string(),
            local_store_mutated: false,
            propagation: PropagationStatus::NotApplicable,
            event_id: None,
            audit_id: None,
            message: "Shutdown initiated".to_string(),
        };
        tracing::info!(?result, "Supervisor stop mutation result");

        Ok(Response::new(StopResponse { success: true }))
    }

    async fn block_ip(
        &self,
        request: Request<BlockRequest>,
    ) -> Result<Response<BlockResponse>, Status> {
        let req = request.into_inner();
        let ip = req
            .ip
            .parse()
            .map_err(|_| Status::invalid_argument("Invalid IP address"))?;

        tracing::info!("gRPC: Manually blocking IP {} (reason: {})", ip, req.reason);
        self.state.block_store.block_ip_with_provenance(
            ip,
            &req.reason,
            req.duration_secs,
            &req.scope,
            BlockProvenance {
                kind: BlockProvenanceKind::SupervisorManual,
                source: Some("grpc_block_ip".to_string()),
            },
        );

        let ip_str = req.ip.clone();
        let site_scope = Some(req.scope.clone());
        let result = AdminMutationResult {
            status: AdminMutationStatus::Applied,
            target: BlockMutationTarget {
                kind: "ip".to_string(),
                value: ip_str,
                site_scope,
            },
            local_store_mutated: true,
            propagation: PropagationStatus::QueuedBestEffort,
            event_id: None,
            audit_id: None,
            message: "IP blocked successfully".to_string(),
        };
        tracing::info!(?result, "Block IP mutation result");

        Ok(Response::new(BlockResponse { success: true }))
    }

    async fn unblock_ip(
        &self,
        request: Request<UnblockRequest>,
    ) -> Result<Response<UnblockResponse>, Status> {
        let req = request.into_inner();
        let ip = req
            .ip
            .parse()
            .map_err(|_| Status::invalid_argument("Invalid IP address"))?;

        tracing::info!("gRPC: Manually unblocking IP {}", ip);
        self.state.block_store.unblock_ip(&ip, &req.scope);

        let removed = self.state.block_store.is_blocked(&ip, &req.scope).is_none();
        let ip_str = req.ip.clone();
        let site_scope = Some(req.scope.clone());
        let result = AdminMutationResult {
            status: if removed {
                AdminMutationStatus::Applied
            } else {
                AdminMutationStatus::NoOpAlreadyAbsent
            },
            target: BlockMutationTarget {
                kind: "ip".to_string(),
                value: ip_str,
                site_scope,
            },
            local_store_mutated: removed,
            propagation: PropagationStatus::QueuedBestEffort,
            event_id: None,
            audit_id: None,
            message: if removed {
                "IP unblocked successfully".to_string()
            } else {
                "IP was not blocked".to_string()
            },
        };
        tracing::info!(?result, "Unblock IP mutation result");

        Ok(Response::new(UnblockResponse { success: true }))
    }
}

pub async fn start_grpc_server(
    addr: std::net::SocketAddr,
    process_manager: Arc<ProcessManager>,
    state: SupervisorState,
    tls_config: Option<InternalTlsConfig>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let service = ControlPlaneService::new(process_manager, state);

    let protocol_str = if tls_config.as_ref().map_or(false, |c| c.enabled) {
        "TLS"
    } else {
        "plain"
    };
    tracing::info!(
        "Starting Control Plane gRPC server on {} ({})",
        addr,
        protocol_str
    );

    let mut server_builder = tonic::transport::Server::builder();

    if let Some(ref tls) = tls_config {
        if tls.enabled {
            let cert_path = tls
                .cert_path
                .as_ref()
                .ok_or("TLS enabled but no cert_path")?;
            let key_path = tls.key_path.as_ref().ok_or("TLS enabled but no key_path")?;

            let cert_pem = tokio::fs::read(cert_path).await?;
            let key_pem = tokio::fs::read(key_path).await?;

            let identity = Identity::from_pem(&cert_pem, &key_pem);
            let tls_config = ServerTlsConfig::new().identity(identity);

            server_builder = server_builder.tls_config(tls_config)?;
        }
    }

    server_builder
        .add_service(ControlPlaneServer::new(service))
        .serve(addr)
        .await?;

    Ok(())
}
