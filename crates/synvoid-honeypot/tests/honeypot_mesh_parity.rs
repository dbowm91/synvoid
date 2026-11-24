//! Standalone/mesh parity for the port honeypot.
//!
//! The same exact-port, pause/resume, and rate-limit assertions run in both
//! feature profiles. The `mesh` profile adds a facade test over the
//! controller's shared `PortManager`; the standalone profile proves the admin
//! controller lifecycle needs no mesh facade at all.
//!
//! Everything here uses loopback sockets and a temp SQLite database. No
//! network interface other than `127.0.0.1` is bound.

use std::sync::Arc;
use std::time::Duration;

use synvoid_honeypot::config::{
    PortHoneypotConfig, StablePortConfig, StorageConfig, StorageWriterConfig,
};
use synvoid_honeypot::runner::{HoneypotRateLimiter, RateLimitResult};
#[cfg(feature = "mesh")]
use synvoid_honeypot::{HoneypotControlCommand, HoneypotMeshController};
use synvoid_honeypot::{PortHoneypotController, PortHoneypotRunner};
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
        bind_address: "127.0.0.1".parse().expect("loopback address"),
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
        // Exact ports do not rotate; a long interval keeps the parity run
        // deterministic for the life of the test.
        rotation_interval_secs: 3600,
        min_rotation_interval_secs: 3600,
        max_rotation_interval_secs: 3600,
        ..Default::default()
    }
}

/// Wait (bounded) for the controller's listener set to reach `expected`.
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

async fn wait_for_runner_ports(
    runner: &Arc<PortHoneypotRunner>,
    expected: usize,
    attempts: usize,
) -> Vec<u16> {
    for _ in 0..attempts {
        let active = runner.active_ports();
        if active.len() == expected {
            return active;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    runner.active_ports()
}

/// Probe one port with an HTTP request and return the bytes the honeypot sent.
async fn probe(port: u16) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap_or_else(|error| panic!("connect to {port}: {error}"));
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: honeypot\r\n\r\n")
        .await
        .expect("write probe");
    let mut buf = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap_or(Ok(0))
        .unwrap_or(0);
    buf[..read].to_vec()
}

/// The same assertions run with and without the `mesh` feature. A profile
/// that silently changed exact-port selection, pause semantics, or admission
/// would fail here in that profile only.
#[tokio::test]
async fn exact_ports_pause_resume_and_rate_limit_are_profile_independent() {
    let dir = tempfile::tempdir().expect("temp dir");
    let ports = [free_port(), free_port()];
    let runner = PortHoneypotRunner::new(test_config(&ports, &dir)).expect("runner");
    let running = runner.clone();
    let task = tokio::spawn(async move {
        running.run().await;
    });

    let mut active = wait_for_runner_ports(&runner, ports.len(), 200).await;
    active.sort_unstable();
    let mut expected = ports.to_vec();
    expected.sort_unstable();
    assert_eq!(
        active, expected,
        "exact ports must bind simultaneously in every feature profile"
    );

    for port in ports {
        let banner = probe(port).await;
        assert!(!banner.is_empty(), "port {port} must answer with a banner");
    }

    // Pause closes every socket; resume re-binds the same exact ports.
    runner.pause("parity");
    assert!(
        wait_for_runner_ports(&runner, 0, 200).await.is_empty(),
        "pause must close listeners in every feature profile"
    );
    assert!(runner.port_manager().is_paused());
    let mut refused = 0;
    for port in ports {
        if TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            refused += 1;
        }
    }
    assert_eq!(
        refused,
        ports.len(),
        "a paused honeypot must not accept connections"
    );

    runner.resume();
    let mut resumed = wait_for_runner_ports(&runner, ports.len(), 240).await;
    resumed.sort_unstable();
    assert_eq!(
        resumed, expected,
        "resume must restore the same exact ports, not a random selection"
    );
    assert!(!runner.port_manager().is_paused());

    tokio::time::sleep(Duration::from_millis(300)).await;
    let persisted = runner.storage().get_connection_count().expect("count");
    assert!(
        persisted >= ports.len() as i64,
        "probes must persist across the pause/resume cycle: {persisted}"
    );

    runner.stop();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("runner stops")
        .expect("runner task joins");

    // Admission is decided before a handler is spawned: a denied connection
    // is closed with no banner and writes no row.
    let deny_dir = tempfile::tempdir().expect("temp dir");
    let deny_port = free_port();
    let deny_runner =
        PortHoneypotRunner::new(test_config(&[deny_port], &deny_dir)).expect("deny runner");
    deny_runner.set_rate_limiter(Arc::new(DenyAll));
    let deny_running = deny_runner.clone();
    let deny_task = tokio::spawn(async move {
        deny_running.run().await;
    });
    let bound = wait_for_runner_ports(&deny_runner, 1, 200).await;
    assert_eq!(
        bound,
        vec![deny_port],
        "the denying runner must bind its port"
    );

    let mut stream = TcpStream::connect(("127.0.0.1", deny_port))
        .await
        .expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: honeypot\r\n\r\n")
        .await
        .expect("write probe");
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
        .await
        .unwrap_or(Ok(0))
        .unwrap_or(0);
    assert_eq!(
        read, 0,
        "a rate-limited connection must be closed before a banner"
    );
    drop(stream);

    tokio::time::sleep(Duration::from_millis(200)).await;
    deny_runner.stop();
    tokio::time::timeout(Duration::from_secs(10), deny_task)
        .await
        .expect("deny runner stops")
        .expect("deny runner task joins");
    assert_eq!(
        deny_runner.storage().get_connection_count().expect("count"),
        0,
        "a denied connection must not be persisted"
    );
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

/// Mesh-only: the facade drives the controller's shared `PortManager`, so the
/// admin status and the mesh status must never diverge.
#[cfg(feature = "mesh")]
#[tokio::test]
async fn mesh_facade_controls_the_shared_port_manager() {
    let dir = tempfile::tempdir().expect("temp dir");
    let port = free_port();
    let controller = PortHoneypotController::new(test_config(&[port], &dir));
    controller.start().await.expect("start");
    assert_eq!(wait_for_ports(&controller, 1, 160).await, vec![port]);

    let runner = controller
        .get_runner()
        .expect("a started controller has a runner");
    let mesh = HoneypotMeshController::new(runner.port_manager().clone());
    assert!(mesh.can_accept_connection());

    mesh.handle_control_command(HoneypotControlCommand::Pause {
        reason: "parity-mesh".to_string(),
        duration_secs: None,
    })
    .expect("mesh pause");

    assert!(
        wait_for_ports(&controller, 0, 160).await.is_empty(),
        "a mesh pause must close the admin-visible listeners"
    );
    let admin_status = controller.status();
    assert!(
        admin_status.paused,
        "the admin status must observe the pause"
    );
    assert!(admin_status.active_ports.is_empty());
    // Agreement is on the realized state. The admin status's `pause_reason`
    // is the controller's own command record (admin-originated pauses only),
    // so a mesh pause is not attributed to the admin surface; the mesh status
    // carries the peer's reason.
    let mesh_status = mesh.get_status();
    assert!(mesh_status.paused);
    assert_eq!(mesh_status.pause_reason.as_deref(), Some("parity-mesh"));
    assert!(!mesh.can_accept_connection());

    mesh.handle_control_command(HoneypotControlCommand::Resume)
        .expect("mesh resume");
    assert_eq!(
        wait_for_ports(&controller, 1, 200).await,
        vec![port],
        "a mesh resume must restore the same exact port"
    );
    assert!(!controller.is_paused());
    assert!(mesh.can_accept_connection());

    // `Disable` means "stop serving", not "tear down the runner": the runner
    // stays alive so a later `Enable` can resume without a new controller.
    mesh.handle_control_command(HoneypotControlCommand::Disable)
        .expect("mesh disable");
    assert!(
        wait_for_ports(&controller, 0, 160).await.is_empty(),
        "a mesh disable must close listeners"
    );
    assert!(
        controller.is_running(),
        "the runner stays owned by the controller while disabled"
    );
    assert!(!mesh.is_enabled());
    assert!(!mesh.can_accept_connection());

    mesh.handle_control_command(HoneypotControlCommand::Enable)
        .expect("mesh enable");
    assert_eq!(
        wait_for_ports(&controller, 1, 200).await,
        vec![port],
        "a mesh enable must re-bind the same exact port"
    );
    assert!(mesh.is_enabled());
    assert!(mesh.can_accept_connection());

    controller.stop().await.expect("stop");
}

/// Standalone-only: this test is compiled only when the `mesh` feature is
/// off, so the fact that it runs at all proves the admin lifecycle needs no
/// mesh symbol. It then pins the control source: admin actions report
/// `admin`, never a `mesh:<node>` label.
#[cfg(not(feature = "mesh"))]
#[tokio::test]
async fn admin_controller_lifecycle_needs_no_mesh_facade() {
    let dir = tempfile::tempdir().expect("temp dir");
    let port = free_port();
    let controller = PortHoneypotController::new(test_config(&[port], &dir));

    controller
        .start()
        .await
        .expect("start without any mesh facade");
    assert_eq!(wait_for_ports(&controller, 1, 160).await, vec![port]);
    let started = controller.status();
    assert!(started.enabled);
    assert_eq!(started.last_control_source.as_deref(), Some("admin"));

    controller.pause("operator", Some(60)).expect("pause");
    let paused = controller.status();
    assert!(paused.paused);
    assert_eq!(paused.pause_reason.as_deref(), Some("operator"));
    assert_eq!(paused.last_control_source.as_deref(), Some("admin"));
    assert_eq!(
        paused
            .last_control_source
            .map(|source| source.starts_with("mesh:")),
        Some(false),
        "a standalone admin pause must not be attributed to a mesh peer"
    );

    controller.resume().expect("resume");
    assert_eq!(wait_for_ports(&controller, 1, 200).await, vec![port]);
    assert!(!controller.is_paused());

    controller.stop().await.expect("stop");
    assert!(!controller.is_running());
    assert!(controller.active_ports().is_empty());
}
