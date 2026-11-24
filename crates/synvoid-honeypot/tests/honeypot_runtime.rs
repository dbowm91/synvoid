//! Runtime integration tests: exact ports, shared admission, and the
//! controller lifecycle over real loopback sockets and a temp database.

use std::sync::Arc;
use std::time::Duration;

use synvoid_honeypot::config::{
    PortHoneypotConfig, StablePortConfig, StorageConfig, StorageWriterConfig,
};
use synvoid_honeypot::runner::{HoneypotRateLimiter, RateLimitResult};
use synvoid_honeypot::{
    HoneypotControlCommand, HoneypotMeshController, PortHoneypotController, PortHoneypotRunner,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

fn test_config(ports: &[u16], dir: &tempfile::TempDir) -> PortHoneypotConfig {
    PortHoneypotConfig {
        enabled: true,
        bind_address: "127.0.0.1".parse().unwrap(),
        storage: StorageConfig {
            database_path: dir
                .path()
                .join("honeypot.db")
                .to_string_lossy()
                .into_owned(),
            writer: StorageWriterConfig {
                flush_interval_ms: 20,
                ..Default::default()
            },
            ..Default::default()
        },
        stable_ports: ports
            .iter()
            .map(|port| StablePortConfig {
                port: *port,
                service: "auto".to_string(),
                responder: "default".to_string(),
            })
            .collect(),
        num_honeypot_ports: ports.len(),
        rotation_interval_secs: 3600,
        ..Default::default()
    }
}

async fn wait_for_ports(
    controller: &PortHoneypotController,
    expected: usize,
    attempts: usize,
) -> Vec<u16> {
    for _ in 0..attempts {
        let active = controller.active_ports();
        if active.len() == expected {
            return active;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    controller.active_ports()
}

#[tokio::test]
async fn exact_ports_listen_simultaneously_and_persist() {
    let dir = tempfile::tempdir().unwrap();
    let ports = [free_port(), free_port(), free_port()];
    let runner = PortHoneypotRunner::new(test_config(&ports, &dir)).expect("runner");
    let running = runner.clone();
    let task = tokio::spawn(async move {
        running.run().await;
    });

    let mut active = Vec::new();
    for _ in 0..200 {
        active = runner.active_ports();
        if active.len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        active.len(),
        3,
        "expected three simultaneous ports: {active:?}"
    );

    for port in ports {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("connect to {port}: {e}"));
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: honeypot\r\n\r\n")
            .await
            .expect("write");
        let mut buf = [0u8; 128];
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
        drop(stream);
    }

    tokio::time::sleep(Duration::from_millis(300)).await;
    runner.stop();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("runner stops")
        .unwrap();

    let count = runner.storage().get_connection_count().unwrap();
    assert!(
        count >= 3,
        "expected three persisted connections, got {count}"
    );
}

#[tokio::test]
async fn controller_start_pause_resume_stop() {
    let dir = tempfile::tempdir().unwrap();
    let ports = [free_port(), free_port()];
    let controller = PortHoneypotController::new(test_config(&ports, &dir));

    controller.start().await.expect("start");
    assert_eq!(wait_for_ports(&controller, 2, 80).await.len(), 2);
    assert!(controller.is_running());

    controller.pause("maintenance", None).expect("pause");
    let paused = wait_for_ports(&controller, 0, 100).await;
    assert!(paused.is_empty(), "pause must close listeners: {paused:?}");
    assert!(controller.is_paused());
    assert_eq!(controller.pause_reason().as_deref(), Some("maintenance"));

    controller.resume().expect("resume");
    assert_eq!(wait_for_ports(&controller, 2, 160).await.len(), 2);
    assert!(!controller.is_paused());

    controller.stop().await.expect("stop");
    assert!(controller.active_ports().is_empty());
    assert!(!controller.is_running());
}

#[tokio::test]
async fn controller_rejects_a_second_start_and_can_restart_after_stop() {
    let dir = tempfile::tempdir().unwrap();
    let ports = [free_port()];
    let controller = PortHoneypotController::new(test_config(&ports, &dir));

    controller.start().await.expect("first start");
    assert!(
        controller.start().await.is_err(),
        "a second start must be rejected while running"
    );

    controller.stop().await.expect("stop");
    controller.start().await.expect("restart after stop");
    assert_eq!(wait_for_ports(&controller, 1, 80).await.len(), 1);
    controller.stop().await.expect("stop again");
}

struct DenyAll;

#[async_trait::async_trait]
impl HoneypotRateLimiter for DenyAll {
    async fn check_rate_limit(&self, _ip: &str) -> RateLimitResult {
        RateLimitResult {
            allowed: false,
            remaining: 0,
            reset_secs: 60,
        }
    }
}

#[tokio::test]
async fn rate_limiter_rejects_before_a_handler_is_spawned() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let runner = PortHoneypotRunner::new(test_config(&[port], &dir)).expect("runner");
    runner.set_rate_limiter(Arc::new(DenyAll));
    let running = runner.clone();
    let task = tokio::spawn(async move {
        running.run().await;
    });

    for _ in 0..200 {
        if !runner.active_ports().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!runner.active_ports().is_empty(), "port did not bind");

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: honeypot\r\n\r\n")
        .await
        .expect("write");
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
        .await
        .unwrap_or(Ok(0))
        .unwrap_or(0);
    assert_eq!(
        read, 0,
        "a denied connection must be closed without a banner"
    );
    drop(stream);

    tokio::time::sleep(Duration::from_millis(200)).await;
    runner.stop();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("runner stops")
        .unwrap();
    assert_eq!(runner.storage().get_connection_count().unwrap(), 0);
}

#[tokio::test]
async fn mesh_facade_shares_pause_state_with_the_admin_controller() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let controller = PortHoneypotController::new(test_config(&[port], &dir));
    controller.start().await.expect("start");

    let runner = controller.get_runner().expect("runner");
    let mesh = HoneypotMeshController::new(runner.port_manager().clone());

    mesh.handle_control_command(HoneypotControlCommand::Pause {
        reason: "mesh-maintenance".to_string(),
        duration_secs: None,
    })
    .expect("mesh pause");

    let paused = wait_for_ports(&controller, 0, 120).await;
    assert!(
        paused.is_empty(),
        "mesh pause must close listeners: {paused:?}"
    );
    assert!(controller.is_paused());
    assert!(
        mesh.get_status().paused,
        "the mesh status must observe the shared pause"
    );

    mesh.handle_control_command(HoneypotControlCommand::Resume)
        .expect("mesh resume");
    assert_eq!(wait_for_ports(&controller, 1, 160).await.len(), 1);
    assert!(!controller.is_paused());

    // The controller reuses one PortManager across runners, so the mesh
    // facade must still control the instance created after a restart.
    controller.stop().await.expect("stop");
    controller.start().await.expect("restart");
    assert_eq!(wait_for_ports(&controller, 1, 160).await.len(), 1);

    mesh.handle_control_command(HoneypotControlCommand::Pause {
        reason: "mesh-after-restart".to_string(),
        duration_secs: None,
    })
    .expect("mesh pause after restart");
    assert!(
        wait_for_ports(&controller, 0, 120).await.is_empty(),
        "mesh pause must close the restarted runner's listeners"
    );
    mesh.handle_control_command(HoneypotControlCommand::Resume)
        .expect("mesh resume after restart");
    assert_eq!(wait_for_ports(&controller, 1, 160).await.len(), 1);

    controller.stop().await.expect("stop");
}
