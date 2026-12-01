use crate::supervisor::state::SupervisorState;
use std::sync::Arc;
use synvoid_ipc::ipc_transport::IpcStream as AsyncIpcStream;
use synvoid_ipc::{
    CommandResponse, ProcessManager, StatusStats, SupervisorCommand, SupervisorStatus,
    ThreatSummary,
};

pub async fn handle_supervisor_command(
    ipc: &mut AsyncIpcStream,
    pm: Arc<ProcessManager>,
    state: SupervisorState,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Attempt to receive a supervisor command.
    // Since AsyncIpcStream::recv_with_timeout is generic, we can use it here.
    match ipc.recv_with_timeout::<SupervisorCommand>(5000).await {
        Ok(Some(command)) => match command {
            SupervisorCommand::Status => {
                let pm_stats = pm.get_status();
                let uptime_secs = state.start_time.elapsed().as_secs();
                let status = SupervisorStatus {
                    supervisor_pid: std::process::id(),
                    started_at: crate::utils::safe_unix_timestamp().saturating_sub(uptime_secs),
                    uptime_secs,
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    workers: pm_stats.workers,
                    stats: StatusStats {
                        total_requests: pm_stats.stats.total_requests,
                        blocked_last_hour: pm_stats.stats.blocked_last_hour,
                        challenged_last_hour: pm_stats.stats.challenged_last_hour,
                        proxied_last_hour: pm_stats.stats.proxied_last_hour,
                        active_blocks: pm_stats.stats.active_blocks,
                        active_violations: 0,
                    },
                    threat_summary: ThreatSummary {
                        critical_ips: 0,
                        elevated_ips: 0,
                        total_blocked_ips: 0,
                    },
                };
                ipc.send(&CommandResponse::Status(status)).await?;
            }
            SupervisorCommand::Stop { graceful } => {
                tracing::info!("Supervisor: Stop command received (graceful: {})", graceful);
                ipc.send(&CommandResponse::Ok("Shutdown initiated".to_string()))
                    .await?;
                state.shutdown().await;
            }
            SupervisorCommand::ReloadConfig => {
                tracing::info!("Supervisor: ReloadConfig command received");
                let report =
                    crate::supervisor::reload::reload_supervisor_and_broadcast(&pm, &state).await;
                ipc.send(&CommandResponse::Ok(report.delivery_message()))
                    .await?;
            }
            SupervisorCommand::HealthCheck => {
                ipc.send(&CommandResponse::Ok("true".to_string())).await?;
            }
        },
        _ => {
            return Err("Failed to receive or parse supervisor command".into());
        }
    }

    Ok(())
}

pub use crate::supervisor::cli_commands::{
    handle_configtest, handle_generatenewtoken, handle_generatetoken, handle_rehash,
    handle_rehash_data, handle_status, handle_status_data, handle_stop, handle_stop_data,
};
pub use crate::supervisor::ipc::handle_worker_connection_single;

#[cfg(feature = "mesh")]
pub use crate::supervisor::cli_commands::{
    handle_export_threat_feed, handle_export_threat_feed_data,
};

#[cfg(test)]
mod reload_tests {
    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    use crate::supervisor::state::{SupervisorState, SupervisorStateTrackers};
    #[cfg(unix)]
    use std::sync::Arc;
    #[cfg(unix)]
    use synvoid_config::ConfigManager;
    #[cfg(unix)]
    use synvoid_ipc::ipc::Message;
    #[cfg(unix)]
    use synvoid_ipc::ipc_transport::IpcStream;
    #[cfg(unix)]
    use synvoid_ipc::{ProcessManagerConfig, WorkerId};
    #[cfg(unix)]
    use tokio::net::UnixStream;

    #[cfg(unix)]
    fn process_manager() -> Arc<ProcessManager> {
        let (manager, _events) = ProcessManager::new(ProcessManagerConfig::default(), None);
        Arc::new(manager)
    }

    #[cfg(unix)]
    async fn config_at(directory: &std::path::Path) -> Arc<tokio::sync::RwLock<ConfigManager>> {
        let mut config = ConfigManager::new(directory.to_path_buf());
        let mut main = crate::config::MainConfig::default_config();
        main.admin.token = "fixture-only-low-entropy-value-0000000000".to_string();
        main.admin.token_env_var = None;
        tokio::fs::write(directory.join("main.toml"), toml::to_string(&main).unwrap())
            .await
            .unwrap();
        config.main = main;
        Arc::new(tokio::sync::RwLock::new(config))
    }

    #[cfg(unix)]
    fn async_socket_pair() -> (IpcStream, IpcStream) {
        let (supervisor, worker) = UnixStream::pair().expect("socket pair");
        (
            IpcStream::from_unix_stream(supervisor),
            IpcStream::from_unix_stream(worker),
        )
    }

    #[cfg(unix)]
    fn sync_socket_pair() -> (synvoid_ipc::IpcStream, synvoid_ipc::IpcStream) {
        let (manager, worker) = std::os::unix::net::UnixStream::pair().expect("socket pair");
        (
            synvoid_ipc::IpcStream::new(manager),
            synvoid_ipc::IpcStream::new(worker),
        )
    }

    #[cfg(unix)]
    fn state_for(config: Arc<tokio::sync::RwLock<ConfigManager>>) -> SupervisorState {
        let block_store = Arc::new(crate::block_store::BlockStore::new(
            false,
            None,
            Default::default(),
        ));
        SupervisorState::new(config, SupervisorStateTrackers::default(), block_store)
    }

    #[cfg(unix)]
    #[tokio::test]
    #[cfg(unix)]
    async fn rehash_broadcasts_to_every_registered_worker() {
        let directory = tempfile::tempdir().unwrap();
        let config = config_at(directory.path()).await;
        let manager = process_manager();
        manager.register_cpu_worker_record(0);
        let (cpu_ipc, mut cpu_reader) = sync_socket_pair();
        manager.set_cpu_worker_ipc(cpu_ipc);

        let ids = [WorkerId(0), WorkerId(1)];
        let mut readers = Vec::new();
        for id in ids {
            manager.register_unified_server_worker_record(id, None);
            let (worker_ipc, reader) = sync_socket_pair();
            manager.set_unified_server_worker_ipc(id, worker_ipc);
            readers.push(reader);
        }
        let config_path = directory.path().to_string_lossy().to_string();
        // Use the actual handler with a separate command socket for its reply.
        let (mut supervisor_end, mut command_end) = async_socket_pair();
        command_end
            .send(&SupervisorCommand::ReloadConfig)
            .await
            .unwrap();
        handle_supervisor_command(&mut supervisor_end, manager, state_for(config))
            .await
            .unwrap();
        let response: CommandResponse = command_end.recv().await.unwrap().unwrap();
        let message = match response {
            CommandResponse::Ok(message) => message,
            other => panic!("unexpected response: {other:?}"),
        };
        assert_eq!(
            message,
            "Config reload delivery: 3 sent, 0 failed, 0 unconnected (3 registered worker(s))."
        );

        let cpu_message = cpu_reader.recv(1_000).unwrap().unwrap();
        assert!(
            matches!(cpu_message, Message::MasterConfigReload { config_path: ref path } if path == &config_path)
        );
        for reader in &mut readers {
            let message = reader.recv(1_000).unwrap().unwrap();
            assert!(
                matches!(message, Message::MasterConfigReload { config_path: ref path } if path == &config_path)
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    #[cfg(unix)]
    async fn rehash_counts_unconnected_workers() {
        let directory = tempfile::tempdir().unwrap();
        let config = config_at(directory.path()).await;
        let manager = process_manager();
        manager.register_unified_server_worker_record(WorkerId(8), None);
        let (mut supervisor_end, mut command_end) = async_socket_pair();
        command_end
            .send(&SupervisorCommand::ReloadConfig)
            .await
            .unwrap();
        handle_supervisor_command(&mut supervisor_end, manager, state_for(config))
            .await
            .unwrap();
        let response: CommandResponse = command_end.recv().await.unwrap().unwrap();
        let message = match response {
            CommandResponse::Ok(message) => message,
            other => panic!("unexpected response: {other:?}"),
        };
        assert_eq!(
            message,
            "Config reload delivery: 0 sent, 0 failed, 1 unconnected (1 registered worker(s))."
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    #[cfg(unix)]
    async fn rehash_with_the_default_one_worker_delivers() {
        let directory = tempfile::tempdir().unwrap();
        let config = config_at(directory.path()).await;
        let manager = process_manager();
        manager.register_unified_server_worker_record(WorkerId(0), None);
        let (worker_ipc, mut reader) = sync_socket_pair();
        manager.set_unified_server_worker_ipc(WorkerId(0), worker_ipc);
        let config_path = directory.path().to_string_lossy().to_string();

        let (mut supervisor_end, mut command_end) = async_socket_pair();
        command_end
            .send(&SupervisorCommand::ReloadConfig)
            .await
            .unwrap();
        handle_supervisor_command(&mut supervisor_end, manager, state_for(config))
            .await
            .unwrap();
        let response: CommandResponse = command_end.recv().await.unwrap().unwrap();
        let message = match response {
            CommandResponse::Ok(message) => message,
            other => panic!("unexpected response: {other:?}"),
        };
        assert_eq!(
            message,
            "Config reload delivery: 1 sent, 0 failed, 0 unconnected (1 registered worker(s))."
        );
        assert!(
            matches!(reader.recv(1_000).unwrap().unwrap(), Message::MasterConfigReload { config_path: ref path } if path == &config_path)
        );
    }
}
