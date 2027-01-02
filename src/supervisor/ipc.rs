use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use synvoid_ipc::ipc_transport::IpcStream as AsyncIpcStream;
use synvoid_ipc::{ErrorCode, ErrorSeverity, Message, ProcessManager, WorkerId};

use crate::supervisor::state::SupervisorState;

/// Origin identity of a single worker -> supervisor IPC message.
///
/// The supervisor applies two security/control decisions on this
/// classification before it ever routes the message:
///
/// 1. per-worker IPC rate limiting (`IpcRateLimiter::check_worker`) instead
///    of the shared global bucket;
/// 2. peer-PID binding verification on an established worker connection —
///    a startup message binds `worker_id -> socket peer PID`, and every
///    later message from that worker must come from the same PID.
///
/// A worker -> supervisor message that is absent from this table falls back
/// to `worker_id = None`, which silently degrades both decisions to the
/// global/unverified path. `UnifiedServerWorkerHeartbeat` used to be absent
/// for exactly that reason, so worker-backed telemetry never reached the
/// v2 bridge. This type is the single production classifier; tests call it
/// instead of re-implementing a parallel match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct WorkerMessageIdentity {
    /// Worker ID this message claims, when the variant carries one.
    worker_id: Option<u64>,
    /// PID the worker claims in its startup message, if any.
    startup_pid: Option<u32>,
    /// True for the worker startup message that establishes the peer-PID
    /// binding for an established worker connection.
    is_startup: bool,
}

impl WorkerMessageIdentity {
    /// Classify a worker -> supervisor message.
    ///
    /// Only worker-originated variants belong here. Supervisor -> worker
    /// commands (`UnifiedServerWorkerDrain`, `UnifiedServerWorkerResize`,
    /// `WorkerDrain`, upgrade/drain control traffic, ...) are never received
    /// on a worker connection and must stay unclassified.
    fn classify(message: &Message) -> Self {
        match message {
            Message::WorkerStarted { id, pid, .. } => Self {
                worker_id: Some(id.as_usize() as u64),
                startup_pid: Some(*pid as u32),
                is_startup: true,
            },
            Message::CpuWorkerStarted { worker_id, pid } => Self {
                worker_id: Some(*worker_id as u64),
                startup_pid: Some(*pid),
                is_startup: true,
            },
            Message::UnifiedServerWorkerStarted { id, pid, .. } => Self {
                worker_id: Some(id.as_usize() as u64),
                startup_pid: Some(*pid),
                is_startup: true,
            },
            Message::WorkerReady { id } => Self::for_worker(*id),
            Message::WorkerHeartbeat { id, .. } => Self::for_worker(*id),
            Message::WorkerError { id, .. } => Self::for_worker(*id),
            Message::CpuWorkerReady { worker_id } => Self::for_cpu_worker(*worker_id),
            Message::CpuWorkerHeartbeat { worker_id, .. } => Self::for_cpu_worker(*worker_id),
            Message::UnifiedServerWorkerReady { id } => Self::for_worker(*id),
            Message::UnifiedServerWorkerHeartbeat { id, .. } => Self::for_worker(*id),
            Message::UnifiedServerWorkerShutdownComplete { id } => Self::for_worker(*id),
            Message::UnifiedServerWorkerError { id, .. } => Self::for_worker(*id),
            Message::UnifiedServerWorkerDrained { id, .. } => Self::for_worker(*id),
            Message::UnifiedServerWorkerResizeAck { id, .. } => Self::for_worker(*id),
            _ => Self::default(),
        }
    }

    fn for_worker(id: WorkerId) -> Self {
        Self {
            worker_id: Some(id.as_usize() as u64),
            startup_pid: None,
            is_startup: false,
        }
    }

    fn for_cpu_worker(worker_id: usize) -> Self {
        Self {
            worker_id: Some(worker_id as u64),
            startup_pid: None,
            is_startup: false,
        }
    }
}

/// Version label of a YARA generation message, for logs only.
fn yara_update_version(message: &Message) -> &str {
    match message {
        Message::MasterYaraRulesUpdate { version, .. } => version.as_str(),
        _ => "not-a-yara-update",
    }
}

/// Write every pending mesh YARA generation to a live worker connection.
///
/// Non-blocking dequeue (`try_recv`) keeps this safe next to the connection's
/// own receive: no partially read frame is ever abandoned. On lag the newest
/// generation is preferred, so an apply storm can never queue a backlog of
/// full rule texts on a connection.
pub(super) async fn flush_pending_yara_updates(
    ipc: &mut AsyncIpcStream,
    rx: &mut tokio::sync::broadcast::Receiver<Message>,
) -> usize {
    use tokio::sync::broadcast::error::TryRecvError;

    let mut written = 0usize;
    loop {
        match rx.try_recv() {
            Ok(update) => {
                if let Err(error) = ipc.send(&update).await {
                    tracing::warn!(
                        %error,
                        version = yara_update_version(&update),
                        "failed to push a mesh YARA generation to a worker connection"
                    );
                    return written;
                }
                written += 1;
            }
            Err(TryRecvError::Lagged(skipped)) => {
                tracing::warn!(
                    skipped,
                    "worker connection lagged behind mesh YARA generations; sending the newest"
                );
            }
            Err(TryRecvError::Empty | TryRecvError::Closed) => return written,
        }
    }
}

pub async fn handle_worker_connection(
    ipc: AsyncIpcStream,
    process_manager: Arc<ProcessManager>,
    state: SupervisorState,
) {
    handle_worker_connection_internal(ipc, process_manager, state, None).await;
}

pub async fn handle_worker_connection_single(
    ipc: AsyncIpcStream,
    process_manager: Arc<ProcessManager>,
    state: SupervisorState,
    initial_message: Message,
) {
    handle_worker_connection_internal(ipc, process_manager, state, Some(initial_message)).await;
}

async fn handle_worker_connection_internal(
    mut ipc: AsyncIpcStream,
    process_manager: Arc<ProcessManager>,
    state: SupervisorState,
    initial_message: Option<Message>,
) {
    #[cfg(not(feature = "mesh"))]
    let _ = &state;

    let enforce_signing = process_manager.get_ipc_enforce_signing();
    let session_key = process_manager.get_ipc_session_key();

    if enforce_signing {
        if session_key.is_none() {
            tracing::error!("IPC signing is enforced but no session key configured - rejecting worker connection");
            let _ = ipc
                .send(&Message::WorkerError {
                    id: WorkerId(0),
                    error: "IPC signing enforced but supervisor has no session key".to_string(),
                    severity: ErrorSeverity::Critical,
                    error_code: ErrorCode::AuthenticationFailed,
                })
                .await;
            return;
        }

        static VERIFIED_WITH_ASYNC: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        VERIFIED_WITH_ASYNC.get_or_init(|| {
            tracing::debug!("IPC signing verified with async transport");
        });
    }

    // Validate peer credentials if available (Unix only)
    let peer_pid = ipc.peer_pid();
    if let Some(actual_pid) = peer_pid {
        tracing::debug!("Worker IPC connection from peer PID: {}", actual_pid);
    }

    let rate_limiter = process_manager.get_ipc_rate_limiter();
    let worker_pid_bindings: RwLock<HashMap<u64, u32>> = RwLock::new(HashMap::new());

    let mut first_message = initial_message;
    let mut yara_updates = state.yara_rule_updates.subscribe();

    loop {
        // Live supervisor -> worker delivery. The ProcessManager's sync IPC
        // registry is not populated by this async connection, so mesh-approved
        // YARA generations are written here, on the connection the worker is
        // actually reading. Bounded by one frame; newest generation wins.
        flush_pending_yara_updates(&mut ipc, &mut yara_updates).await;

        let message_result = if let Some(msg) = first_message.take() {
            Ok(Some(msg))
        } else {
            ipc.recv_with_timeout::<Message>(5000).await
        };

        match message_result {
            Ok(Some(message)) => {
                if let Err(e) = message.validate() {
                    tracing::warn!("Invalid IPC message received: {}", e);
                    continue;
                }

                let identity = WorkerMessageIdentity::classify(&message);
                let worker_id = identity.worker_id;

                if identity.is_startup {
                    if let Some(actual_pid) = peer_pid {
                        if let Some(claimed_pid) = identity.startup_pid {
                            if claimed_pid != actual_pid {
                                tracing::error!(
                                    "IPC security: FATAL - worker {} claims PID {} but socket peer PID is {}",
                                    worker_id.unwrap_or(0),
                                    claimed_pid,
                                    actual_pid
                                );
                                let _ = ipc
                                    .send(&Message::WorkerError {
                                        id: WorkerId(0),
                                        error: "PID mismatch - possible spoofing attack"
                                            .to_string(),
                                        severity: ErrorSeverity::Critical,
                                        error_code: ErrorCode::AuthenticationFailed,
                                    })
                                    .await;
                                return;
                            }
                        }
                        if ipc.uses_signed_framing() {
                            process_manager.retire_worker_ipc_handoff(&message, actual_pid);
                        }
                        if let Some(wid) = worker_id {
                            let mut bindings = worker_pid_bindings
                                .write()
                                .unwrap_or_else(|e| e.into_inner());
                            bindings.insert(wid, actual_pid);
                            tracing::debug!(
                                "Worker {} identity bound to socket with peer PID {}",
                                wid,
                                actual_pid
                            );
                        }
                    }

                    // Late join: the worker was not connected when the last
                    // generation was applied. Hand it the retained generation
                    // after identity/PID verification; the worker applies it
                    // during its startup sync.
                    if let Some(update) = process_manager.latest_yara_rules() {
                        match ipc.send(&update).await {
                            Ok(()) => tracing::info!(
                                version = yara_update_version(&update),
                                "sent the retained mesh YARA generation to a newly connected worker"
                            ),
                            Err(error) => tracing::warn!(
                                %error,
                                "failed to send the retained mesh YARA generation to a newly connected worker"
                            ),
                        }
                    }
                } else if let Some(wid) = worker_id {
                    if let Some(actual_pid) = peer_pid {
                        let bindings = worker_pid_bindings
                            .read()
                            .unwrap_or_else(|e| e.into_inner());
                        if let Some(&bound_pid) = bindings.get(&wid) {
                            if bound_pid != actual_pid {
                                tracing::error!(
                                    "IPC security: FATAL - worker {} message from socket with peer PID {} but expected PID {}",
                                    wid,
                                    actual_pid,
                                    bound_pid
                                );
                                return;
                            }
                        }
                    }
                }

                if let Some(wid) = worker_id {
                    if let Err(e) = rate_limiter.check_worker(wid) {
                        tracing::warn!("IPC rate limit exceeded for worker {}: {}", wid, e);
                        continue;
                    }
                } else if rate_limiter.check().is_err() {
                    tracing::warn!("IPC rate limit exceeded (global)");
                    continue;
                }

                let _needs_response = matches!(message, Message::BlocklistRequest { .. });
                #[cfg(feature = "mesh")]
                let original_message = message.clone();
                let blocklist_response = if let Message::BlocklistRequest {
                    worker_id,
                    from_version: _,
                } = &message
                {
                    tracing::debug!("Blocklist request from worker {}", worker_id);
                    process_manager.handle_blocklist_request(*worker_id).map(
                        |(blocks, mesh_blocks)| Message::BlocklistResponse {
                            worker_id: *worker_id,
                            blocks,
                            mesh_blocks,
                            version: 0,
                        },
                    )
                } else {
                    None
                };

                let is_worker_ready = matches!(message, Message::UnifiedServerWorkerReady { .. });
                let mut unsupported_response = None;

                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    match message {
                        Message::WorkerStarted {
                            id,
                            pid,
                            port,
                            timestamp: _,
                        } => {
                            tracing::debug!(
                                "Worker {} connected (PID: {}, port: {})",
                                id,
                                pid,
                                port
                            );
                        }
                        Message::WorkerReady { id } => {
                            process_manager.handle_worker_ready(id);
                        }
                        Message::WorkerHeartbeat {
                            id,
                            timestamp: _,
                            metrics,
                        } => {
                            process_manager.handle_heartbeat(id, metrics);
                        }
                        Message::WorkerRequestLog { id, log } => {
                            process_manager.handle_request_log(id, log);
                        }
                        Message::WorkerError {
                            id,
                            error,
                            severity,
                            error_code,
                        } => {
                            process_manager.handle_worker_error(id, error, severity, error_code);
                        }
                        Message::WorkerShutdownComplete { id } => {
                            process_manager.mark_worker_stopped(id);
                            return Err(());
                        }
                        Message::WorkerCertReload { id, domains } => {
                            tracing::info!(
                                "Worker {} triggered cert reload for domains: {:?}",
                                id,
                                domains
                            );
                            let pm = process_manager.clone();
                            tokio::spawn(async move {
                                pm.broadcast_cert_reload().await;
                            });
                        }
                        Message::CpuWorkerStarted { worker_id, pid } => {
                            tracing::debug!("CPU worker {} connected (PID: {})", worker_id, pid);
                        }
                        Message::CpuWorkerReady { worker_id } => {
                            process_manager.handle_cpu_worker_ready(worker_id);
                        }
                        Message::CpuWorkerHeartbeat {
                            worker_id,
                            timestamp: _,
                            static_cache_hits,
                            static_cache_misses,
                            cpu_offload_stats,
                        } => {
                            process_manager.handle_cpu_worker_heartbeat(
                                worker_id,
                                static_cache_hits,
                                static_cache_misses,
                                cpu_offload_stats,
                            );
                        }
                        Message::CpuWorkerRequestLog { worker_id: _, log } => {
                            process_manager.handle_request_log(WorkerId(0), log);
                        }
                        Message::CpuWorkerShutdownComplete { worker_id } => {
                            tracing::info!("CPU worker {} shutdown complete", worker_id);
                            return Err(());
                        }
                        Message::MinifyResponse {
                            request_id,
                            site_id,
                            path,
                            content,
                            content_type: _,
                            encoding: _,
                            queued_encodings,
                        } => {
                            tracing::debug!(
                                "Minify response for request {}: site={}, path={}, size={}, queued={:?}",
                                request_id, site_id, path, content.len(), queued_encodings
                            );
                        }
                        Message::MinifyError { request_id, error } => {
                            tracing::warn!("Minify error for request {}: {}", request_id, error);
                        }
                        Message::GetCompressedResponse {
                            request_id,
                            content,
                        } => {
                            tracing::debug!(
                                "Compressed response for request {}: size={}",
                                request_id,
                                content.len()
                            );
                        }
                        Message::BlocklistUpdate {
                            blocks,
                            mesh_blocks,
                            version: _,
                        } => {
                            tracing::debug!(
                                "Blocklist update with {} IP entries and {} mesh entries",
                                blocks.len(),
                                mesh_blocks.len()
                            );
                            process_manager.handle_blocklist_update(blocks, mesh_blocks);
                            process_manager.trigger_blocklist_persist();
                        }
                        Message::MeshControlRequest { worker_id, request } => {
                            tracing::debug!(
                                "Mesh control request from worker {}: {:?}",
                                worker_id,
                                request
                            );
                            unsupported_response = Some(Message::MeshControlResponse {
                                worker_id,
                                response: synvoid_ipc::ipc::MeshControlResponse::Error {
                                    message:
                                        "mesh control request is not supported by the supervisor"
                                            .to_string(),
                                },
                            });
                        }
                        Message::MeshUpdateNotification {
                            worker_id,
                            notification,
                        } => {
                            tracing::debug!(
                                "Mesh update notification from worker {}: {:?}",
                                worker_id,
                                notification
                            );
                            tracing::warn!(
                                "Mesh update notification from worker {} is not routed by the supervisor",
                                worker_id
                            );
                        }
                        Message::PluginExecuteRequest(req) => {
                            tracing::debug!(
                                "Plugin execute request: request_id={}, plugin={}, function={}",
                                req.request_id,
                                req.plugin_name,
                                req.function_name
                            );
                            unsupported_response = Some(Message::PluginExecuteResponse(
                                synvoid_ipc::ipc::PluginExecuteResponse {
                                    request_id: req.request_id,
                                    status: 501,
                                    headers: HashMap::new(),
                                    body: Vec::new(),
                                    error: Some(
                                        "plugin isolation runner is not available".to_string(),
                                    ),
                                },
                            ));
                        }
                        Message::PluginExecuteResponse(res) => {
                            tracing::debug!(
                                "Plugin execute response: request_id={}, status={}",
                                res.request_id,
                                res.status
                            );
                            tracing::warn!(
                                "Plugin execute response {} has no requesting worker route",
                                res.request_id
                            );
                        }
                        Message::ServerlessHandleRequest(req) => {
                            tracing::debug!(
                                "Serverless handle request: request_id={}, function={}",
                                req.request_id,
                                req.function_name
                            );
                            unsupported_response = Some(Message::ServerlessHandleResponse(
                                synvoid_ipc::ipc::ServerlessHandleResponse {
                                    request_id: req.request_id,
                                    status: 501,
                                    headers: HashMap::new(),
                                    body: Vec::new(),
                                    execution_time_ms: 0,
                                    error: Some("serverless sandbox is not available".to_string()),
                                },
                            ));
                        }
                        Message::ServerlessHandleResponse(res) => {
                            tracing::debug!(
                                "Serverless handle response: request_id={}, status={}",
                                res.request_id,
                                res.status
                            );
                            tracing::warn!(
                                "Serverless response {} has no requesting worker route",
                                res.request_id
                            );
                        }
                        Message::UnifiedServerWorkerReady { id } => {
                            process_manager.handle_unified_server_worker_ready(id);
                        }
                        // Unified Server workers are the sole owner of
                        // `synvoid.eggbench-telemetry.v2` worker-backed values.
                        // Without this arm the heartbeat falls through to the
                        // catch-all, ProcessManager keeps its default/stale
                        // `WorkerMetricsPayload`, and the v2 bridge publishes
                        // a correct inventory with zero live values.
                        Message::UnifiedServerWorkerHeartbeat {
                            id,
                            timestamp: _,
                            metrics,
                        } => {
                            process_manager.handle_unified_server_worker_heartbeat(id, metrics);
                        }
                        _ => {}
                    }
                    Ok(())
                }));

                if let Some(response) = blocklist_response {
                    if ipc.send(&response).await.is_err() {
                        tracing::warn!("Failed to send blocklist response to worker");
                    }
                }
                if let Some(response) = unsupported_response {
                    if ipc.send(&response).await.is_err() {
                        tracing::warn!("Failed to send unsupported IPC response to worker");
                    }
                }

                // Send canonical trust snapshot when a unified server worker becomes ready.
                #[cfg(feature = "mesh")]
                {
                    if let Message::UnifiedServerWorkerReady { id } = original_message {
                        if let Some(ref transport_manager) = state.mesh_transport_manager {
                            if let Some(quic) = transport_manager.get_quic_transport() {
                                let transport = quic.get_inner();
                                if let Some(edge_replica) = transport.get_edge_replica_manager() {
                                    let snapshot = edge_replica.canonical_trust_snapshot();
                                    match postcard::to_stdvec(&snapshot) {
                                        Ok(snapshot_bytes) => {
                                            let generated_at = snapshot.generated_at_unix;
                                            tracing::info!(
                                                "Sending canonical trust snapshot to worker {} (generated_at={}, {} bytes, {} global nodes, {} org keys, {} revoked, {} intel)",
                                                id.as_usize(),
                                                generated_at,
                                                snapshot_bytes.len(),
                                                snapshot.authorized_global_nodes.len(),
                                                snapshot.org_key_entries.len(),
                                                snapshot.revoked_node_ids.len(),
                                                snapshot.threat_intel_ids.len(),
                                            );
                                            let msg = Message::CanonicalTrustSnapshotUpdate {
                                                snapshot: snapshot_bytes,
                                                generated_at_unix: generated_at,
                                            };
                                            if let Err(e) = ipc.send(&msg).await {
                                                tracing::warn!(
                                                    "Failed to send canonical trust snapshot to worker {}: {}",
                                                    id.as_usize(),
                                                    e
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            tracing::error!(
                                                "Failed to serialize canonical trust snapshot: {}",
                                                e
                                            );
                                        }
                                    }
                                } else {
                                    tracing::debug!(
                                        "No edge replica manager available for canonical trust snapshot (worker {})",
                                        id.as_usize()
                                    );
                                }
                            }
                        }
                    }
                }

                // Replay recent blocklist events to the newly connected worker.
                if is_worker_ready {
                    process_manager
                        .replay_blocklist_events_to_worker(&mut ipc, None)
                        .await;
                }

                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(())) => break,
                    Err(panic_info) => {
                        tracing::error!("IPC message handler panicked: {:?}", panic_info);
                        break;
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::debug!("Worker connection error: {}", e);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_metrics::WorkerMetricsPayload;

    /// `Message` has no `Debug`-free discriminant helper, and its derived
    /// `Debug` prints every payload field. Variant names are what an
    /// assertion failure needs to be actionable about.
    fn msg_variant_name(message: &Message) -> &'static str {
        match message {
            Message::WorkerStarted { .. } => "WorkerStarted",
            Message::WorkerReady { .. } => "WorkerReady",
            Message::WorkerHeartbeat { .. } => "WorkerHeartbeat",
            Message::WorkerError { .. } => "WorkerError",
            Message::WorkerShutdownComplete { .. } => "WorkerShutdownComplete",
            Message::WorkerDrain { .. } => "WorkerDrain",
            Message::BlocklistUpdate { .. } => "BlocklistUpdate",
            Message::MinifyError { .. } => "MinifyError",
            Message::CpuWorkerStarted { .. } => "CpuWorkerStarted",
            Message::CpuWorkerReady { .. } => "CpuWorkerReady",
            Message::CpuWorkerHeartbeat { .. } => "CpuWorkerHeartbeat",
            Message::UnifiedServerWorkerStarted { .. } => "UnifiedServerWorkerStarted",
            Message::UnifiedServerWorkerReady { .. } => "UnifiedServerWorkerReady",
            Message::UnifiedServerWorkerHeartbeat { .. } => "UnifiedServerWorkerHeartbeat",
            Message::UnifiedServerWorkerShutdownComplete { .. } => {
                "UnifiedServerWorkerShutdownComplete"
            }
            Message::UnifiedServerWorkerError { .. } => "UnifiedServerWorkerError",
            Message::UnifiedServerWorkerDrain { .. } => "UnifiedServerWorkerDrain",
            Message::UnifiedServerWorkerDrained { .. } => "UnifiedServerWorkerDrained",
            Message::UnifiedServerWorkerResize { .. } => "UnifiedServerWorkerResize",
            Message::UnifiedServerWorkerResizeAck { .. } => "UnifiedServerWorkerResizeAck",
            _ => "other",
        }
    }

    #[tokio::test]
    async fn test_worker_started_message_parsing() {
        let message = Message::WorkerStarted {
            id: WorkerId(1),
            pid: 1234,
            port: 8080,
            timestamp: 1234567890,
        };

        match message {
            Message::WorkerStarted { id, pid, port, .. } => {
                assert_eq!(id.as_usize(), 1);
                assert_eq!(pid, 1234);
                assert_eq!(port, 8080);
            }
            _ => panic!("Expected WorkerStarted message"),
        }
    }

    #[tokio::test]
    async fn test_worker_ready_message() {
        let message = Message::WorkerReady { id: WorkerId(2) };

        match message {
            Message::WorkerReady { id } => {
                assert_eq!(id.as_usize(), 2);
            }
            _ => panic!("Expected WorkerReady message"),
        }
    }

    #[tokio::test]
    async fn test_worker_heartbeat_message() {
        use std::collections::HashMap;
        let metrics = WorkerMetricsPayload {
            total_requests: 100,
            blocked: 10,
            challenged: 5,
            proxied: 80,
            errors: 2,
            current_concurrent: 5,
            peak_concurrent: 10,
            avg_latency_ms: 15.5,
            p50_latency_ms: 10.0,
            p95_latency_ms: 25.0,
            p99_latency_ms: 50.0,
            uptime_secs: 3600,
            memory_bytes: 100_000_000,
            cpu_percent: 25.5,
            event_loop_lag_ms: 0,
            request_queue_time_ms: Default::default(),
            inline_cpu_phase_times_ms: HashMap::new(),
            body_buffering_bytes_total: 0,
            offload_submissions_total: 0,
            offload_timeouts_total: 0,
            offload_rejections_total: 0,
            offload_fallbacks_total: 0,
            blocked_by_type: HashMap::new(),
            per_site: HashMap::new(),
            static_cache_hits: 0,
            static_cache_misses: 0,
            proxy_cache_hits: 0,
            proxy_cache_misses: 0,
            bandwidth: crate::metrics::bandwidth::BandwidthPayload::default(),
            serverless_metrics: Vec::new(),
            health_score: 100.0,
            last_request_at: None,
            active_connections: 5,
            restart_count: 0,
            mesh_phase: String::new(),
            mesh_restart_attempts: 0,
            mesh_healthy: false,
            mesh_degraded: false,
            admin_rate_limited_minute_total: 0,
            admin_rate_limited_second_total: 0,
        };
        let message = Message::WorkerHeartbeat {
            id: WorkerId(3),
            timestamp: 1234567890,
            metrics,
        };

        match message {
            Message::WorkerHeartbeat {
                id,
                timestamp,
                metrics,
            } => {
                assert_eq!(id.as_usize(), 3);
                assert_eq!(timestamp, 1234567890);
                assert_eq!(metrics.total_requests, 100);
                assert_eq!(metrics.blocked, 10);
            }
            _ => panic!("Expected WorkerHeartbeat message"),
        }
    }

    #[tokio::test]
    async fn test_worker_error_message() {
        let message = Message::WorkerError {
            id: WorkerId(4),
            error: "Test error".to_string(),
            severity: ErrorSeverity::Warning,
            error_code: ErrorCode::Unknown,
        };

        match message {
            Message::WorkerError {
                id,
                error,
                severity,
                error_code,
            } => {
                assert_eq!(id.as_usize(), 4);
                assert_eq!(error, "Test error");
                assert_eq!(severity, ErrorSeverity::Warning);
                assert_eq!(error_code, ErrorCode::Unknown);
            }
            _ => panic!("Expected WorkerError message"),
        }
    }

    #[tokio::test]
    async fn test_worker_shutdown_complete_message() {
        let message = Message::WorkerShutdownComplete { id: WorkerId(5) };

        match message {
            Message::WorkerShutdownComplete { id } => {
                assert_eq!(id.as_usize(), 5);
            }
            _ => panic!("Expected WorkerShutdownComplete message"),
        }
    }

    #[tokio::test]
    async fn test_cpu_worker_messages() {
        let started = Message::CpuWorkerStarted {
            worker_id: 10,
            pid: 5678,
        };

        match started {
            Message::CpuWorkerStarted { worker_id, pid } => {
                assert_eq!(worker_id, 10);
                assert_eq!(pid, 5678);
            }
            _ => panic!("Expected CpuWorkerStarted message"),
        }

        let ready = Message::CpuWorkerReady { worker_id: 10 };

        match ready {
            Message::CpuWorkerReady { worker_id } => {
                assert_eq!(worker_id, 10);
            }
            _ => panic!("Expected CpuWorkerReady message"),
        }
    }

    #[tokio::test]
    async fn test_blocklist_request_response() {
        let request = Message::BlocklistRequest {
            worker_id: 1,
            from_version: 0,
        };

        match &request {
            Message::BlocklistRequest {
                worker_id,
                from_version,
            } => {
                assert_eq!(*worker_id, 1);
                assert_eq!(*from_version, 0);
            }
            _ => panic!("Expected BlocklistRequest message"),
        }

        let response = Message::BlocklistResponse {
            worker_id: 1,
            blocks: vec![],
            mesh_blocks: vec![],
            version: 1,
        };

        match response {
            Message::BlocklistResponse {
                worker_id,
                blocks,
                mesh_blocks,
                version,
            } => {
                assert_eq!(worker_id, 1);
                assert!(blocks.is_empty());
                assert!(mesh_blocks.is_empty());
                assert_eq!(version, 1);
            }
            _ => panic!("Expected BlocklistResponse message"),
        }
    }

    #[tokio::test]
    async fn test_error_code_variants() {
        assert_eq!(ErrorCode::Unknown.to_string(), "unknown");
        assert_eq!(
            ErrorCode::AuthenticationFailed.to_string(),
            "authentication_failed"
        );
        assert_eq!(
            ErrorCode::ConfigLoadFailed.to_string(),
            "config_load_failed"
        );
        assert_eq!(
            ErrorCode::SocketBindFailed.to_string(),
            "socket_bind_failed"
        );
    }

    #[tokio::test]
    async fn test_error_severity_variants() {
        assert_eq!(ErrorSeverity::Warning.to_string(), "warning");
        assert_eq!(ErrorSeverity::Error.to_string(), "error");
        assert_eq!(ErrorSeverity::Critical.to_string(), "critical");
    }

    #[tokio::test]
    async fn test_worker_id_as_usize() {
        let id1 = WorkerId(1);
        let id2 = WorkerId(2);

        assert_eq!(id1.as_usize(), 1);
        assert_eq!(id2.as_usize(), 2);
        assert_ne!(id1.as_usize(), id2.as_usize());
    }

    #[tokio::test]
    async fn test_message_dispatch_identifies_worker_id() {
        // Exercises the production classifier rather than a test-only copy of
        // its match: a duplicated match is exactly how
        // `UnifiedServerWorkerHeartbeat` escaped classification.
        let messages = vec![
            (
                Message::WorkerStarted {
                    id: WorkerId(1),
                    pid: 100,
                    port: 8080,
                    timestamp: 0,
                },
                Some(1u64),
            ),
            (Message::WorkerReady { id: WorkerId(2) }, Some(2)),
            (
                Message::WorkerHeartbeat {
                    id: WorkerId(3),
                    timestamp: 0,
                    metrics: crate::metrics::WorkerMetricsPayload::default(),
                },
                Some(3),
            ),
            (
                Message::WorkerError {
                    id: WorkerId(4),
                    error: "test".into(),
                    severity: ErrorSeverity::Warning,
                    error_code: ErrorCode::Unknown,
                },
                Some(4),
            ),
            (Message::WorkerShutdownComplete { id: WorkerId(5) }, None),
        ];

        for (msg, expected_id) in messages {
            let identity = WorkerMessageIdentity::classify(&msg);
            assert_eq!(identity.worker_id, expected_id, "Mismatch for {:?}", msg);
        }
    }

    #[tokio::test]
    async fn unified_server_worker_messages_are_classified_with_their_worker_id() {
        // C1: every worker -> supervisor Unified Server lifecycle message
        // carries its real worker ID, so none of them silently degrades to
        // the global IPC rate-limit bucket / unverified peer-PID path.
        let classified: Vec<(Message, u64)> = vec![
            (Message::UnifiedServerWorkerReady { id: WorkerId(11) }, 11),
            (
                Message::UnifiedServerWorkerHeartbeat {
                    id: WorkerId(12),
                    timestamp: 0,
                    metrics: crate::metrics::WorkerMetricsPayload::default(),
                },
                12,
            ),
            (
                Message::UnifiedServerWorkerShutdownComplete { id: WorkerId(13) },
                13,
            ),
            (
                Message::UnifiedServerWorkerError {
                    id: WorkerId(14),
                    error: "test".into(),
                    severity: ErrorSeverity::Error,
                    error_code: ErrorCode::Unknown,
                },
                14,
            ),
            (
                Message::UnifiedServerWorkerDrained {
                    id: WorkerId(15),
                    remaining_connections: 0,
                    drain_id: 1,
                },
                15,
            ),
            (
                Message::UnifiedServerWorkerResizeAck {
                    id: WorkerId(16),
                    worker_threads: 4,
                },
                16,
            ),
        ];

        for (msg, expected) in classified {
            let identity = WorkerMessageIdentity::classify(&msg);
            assert_eq!(
                identity.worker_id,
                Some(expected),
                "{} must classify as worker {}",
                msg_variant_name(&msg),
                expected
            );
            assert!(
                !identity.is_startup,
                "{} is not a startup message",
                msg_variant_name(&msg)
            );
            assert_eq!(
                identity.startup_pid,
                None,
                "{} carries no startup PID",
                msg_variant_name(&msg)
            );
        }
    }

    #[tokio::test]
    async fn unified_server_worker_startup_binds_pid_and_heartbeat_keeps_identity() {
        let started = Message::UnifiedServerWorkerStarted {
            id: WorkerId(21),
            pid: 4242,
            timestamp: 0,
        };
        let startup = WorkerMessageIdentity::classify(&started);
        assert!(startup.is_startup);
        assert_eq!(startup.worker_id, Some(21));
        assert_eq!(startup.startup_pid, Some(4242));

        // The heartbeat that follows on the same connection is not a startup
        // message but must resolve to the same worker so the established
        // peer-PID binding is checked against it.
        let heartbeat = Message::UnifiedServerWorkerHeartbeat {
            id: WorkerId(21),
            timestamp: 0,
            metrics: crate::metrics::WorkerMetricsPayload::default(),
        };
        let identity = WorkerMessageIdentity::classify(&heartbeat);
        assert!(!identity.is_startup);
        assert_eq!(identity.worker_id, startup.worker_id);
    }

    #[tokio::test]
    async fn supervisor_to_worker_commands_are_never_classified_as_worker_origin() {
        // The Unified Server drain/resize commands travel supervisor -> worker.
        // Classifying them would attribute a worker ID (and therefore a
        // per-worker rate-limit bucket and peer-PID binding) to a message the
        // supervisor itself originates.
        let commands = vec![
            Message::UnifiedServerWorkerDrain {
                timeout_secs: 30,
                drain_id: 7,
            },
            Message::UnifiedServerWorkerResize { worker_threads: 8 },
            Message::WorkerDrain {
                id: WorkerId(3),
                timeout_secs: 30,
            },
        ];

        for msg in commands {
            let identity = WorkerMessageIdentity::classify(&msg);
            assert_eq!(
                identity.worker_id,
                None,
                "{} must not be worker-classified",
                msg_variant_name(&msg)
            );
            assert!(!identity.is_startup);
            assert_eq!(identity.startup_pid, None);
        }
    }

    #[tokio::test]
    async fn cpu_worker_classification_is_unchanged() {
        let started = Message::CpuWorkerStarted {
            worker_id: 7,
            pid: 99,
        };
        let startup = WorkerMessageIdentity::classify(&started);
        assert_eq!(
            startup,
            WorkerMessageIdentity {
                worker_id: Some(7),
                startup_pid: Some(99),
                is_startup: true,
            }
        );

        let heartbeat = Message::CpuWorkerHeartbeat {
            worker_id: 7,
            timestamp: 0,
            static_cache_hits: 0,
            static_cache_misses: 0,
            cpu_offload_stats: Default::default(),
        };
        assert_eq!(
            WorkerMessageIdentity::classify(&heartbeat),
            WorkerMessageIdentity {
                worker_id: Some(7),
                startup_pid: None,
                is_startup: false,
            }
        );
    }

    #[tokio::test]
    async fn non_worker_messages_stay_unclassified() {
        for msg in [
            Message::BlocklistUpdate {
                blocks: vec![],
                mesh_blocks: vec![],
                version: 1,
            },
            Message::MinifyError {
                request_id: 7,
                error: "boom".into(),
            },
        ] {
            assert_eq!(
                WorkerMessageIdentity::classify(&msg),
                WorkerMessageIdentity::default(),
                "{} must not be worker-classified",
                msg_variant_name(&msg)
            );
        }
    }

    #[tokio::test]
    async fn test_blocklist_response_structure() {
        let blocks = vec![crate::process::ipc::BlockEntryData {
            ip: "1.2.3.4".to_string(),
            reason: "test".to_string(),
            blocked_at: 0,
            ban_expire_seconds: 3600,
            site_scope: "*".to_string(),
            provenance_kind: Some("AdminManual".to_string()),
            provenance_source: Some("test".to_string()),
        }];
        let response = Message::BlocklistResponse {
            worker_id: 1,
            blocks: blocks.clone(),
            mesh_blocks: vec![],
            version: 5,
        };

        match response {
            Message::BlocklistResponse {
                worker_id,
                blocks: b,
                mesh_blocks: m,
                version,
            } => {
                assert_eq!(worker_id, 1);
                assert_eq!(b.len(), 1);
                assert_eq!(b[0].ip, "1.2.3.4");
                assert_eq!(b[0].ban_expire_seconds, 3600);
                assert!(m.is_empty());
                assert_eq!(version, 5);
            }
            _ => panic!("Expected BlocklistResponse"),
        }
    }

    #[tokio::test]
    async fn test_error_severity_ordering() {
        // Verify severity levels can be compared
        assert_ne!(ErrorSeverity::Warning, ErrorSeverity::Error);
        assert_ne!(ErrorSeverity::Error, ErrorSeverity::Critical);
        assert_ne!(ErrorSeverity::Warning, ErrorSeverity::Critical);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_yara_generations_are_written_to_the_worker_connection() {
        let (supervisor_side, worker_side) = tokio::net::UnixStream::pair().expect("socket pair");
        let mut supervisor_ipc = AsyncIpcStream::from_unix_stream(supervisor_side);
        let mut worker_ipc = AsyncIpcStream::from_unix_stream(worker_side);

        let (tx, mut rx) = tokio::sync::broadcast::channel(4);
        let rules = "rule live_connection_probe { condition: true }";
        let digest = synvoid_ipc::sha256_hex(rules.as_bytes());
        tx.send(Message::MasterYaraRulesUpdate {
            version: "mesh-live-v1".to_string(),
            rules_text: rules.to_string(),
            digest_sha256: digest.clone(),
        })
        .expect("a subscriber exists");

        let written = flush_pending_yara_updates(&mut supervisor_ipc, &mut rx).await;
        assert_eq!(written, 1, "one pending generation is written once");

        match worker_ipc
            .recv_with_timeout::<Message>(1_000)
            .await
            .expect("recv")
            .expect("one message")
        {
            Message::MasterYaraRulesUpdate {
                version,
                rules_text,
                digest_sha256,
            } => {
                assert_eq!(version, "mesh-live-v1");
                assert_eq!(rules_text, rules);
                assert_eq!(digest_sha256, digest);
            }
            other => panic!("unexpected message variant: {}", msg_variant_name(&other)),
        }

        // Nothing pending: no extra frame is written.
        assert_eq!(
            flush_pending_yara_updates(&mut supervisor_ipc, &mut rx).await,
            0
        );
    }
}
