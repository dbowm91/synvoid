//! Mesh edge failover startup policy and local upstream failover contract.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use support::fixture::two_node_pair;
use synvoid_mesh::backend::{initialize_mesh_transports, MeshBackendPool};
use synvoid_mesh::config::{MeshConfig, MeshNodeRole, MeshUpstreamConfig};
use synvoid_mesh::lifecycle::MeshStartupPolicy;
use synvoid_mesh::proxy::MeshProxy;
use synvoid_mesh::service_target::{ClientMetadata, ClientProtocol};
use synvoid_mesh::topology::MeshTopology;
use synvoid_mesh::transports::manager::MeshTransportManager;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

#[test]
fn startup_policy_lenient_without_outbound_peers() {
    let mut cfg = MeshConfig::default();
    cfg.enabled = true;
    assert_eq!(
        MeshStartupPolicy::for_mesh_config(&cfg).require_peer_within_secs,
        0,
        "origins without seeds/peers must not block startup on peer count"
    );
    cfg.seeds
        .push(synvoid_mesh::config::MeshSeedNode::default());
    cfg.role = MeshNodeRole::ORIGIN;
    assert_eq!(
        MeshStartupPolicy::for_mesh_config(&cfg).require_peer_within_secs,
        0,
        "pure origins keep lenient startup even when they list outbound seeds"
    );
    cfg.role = MeshNodeRole::EDGE;
    assert_eq!(
        MeshStartupPolicy::for_mesh_config(&cfg).require_peer_within_secs,
        60,
        "edges with seeds must wait for a peer"
    );
}

async fn spawn_recording_backend(
    body: &'static str,
) -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local backend");
    let port = listener.local_addr().expect("local addr").port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_task = captured.clone();

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let captured_conn = captured_task.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut raw = Vec::new();
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&buf[..n]);
                            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&raw).to_string();
                captured_conn.lock().unwrap().push(head);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    (port, captured, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_request_falls_back_to_local_upstream_without_self_in_peer_table() {
    ensure_crypto_provider();
    let (backend_port, captured, backend_task) = spawn_recording_backend("local-failover-ok").await;

    let mut origin = two_node_pair().origin;
    origin.config.seeds.clear();
    origin.config.peers.clear();
    let local_upstream: MeshUpstreamConfig = serde_json::from_value(serde_json::json!({
        "upstream_url": format!("http://127.0.0.1:{backend_port}"),
    }))
    .expect("valid local upstream config");
    origin
        .config
        .local_upstreams
        .insert("trial-static".to_string(), local_upstream);

    let cfg = Arc::new(origin.config);
    let topology = Arc::new(MeshTopology::new(cfg.clone()));
    // Sanity check: the node itself is never registered as a remote peer.
    assert!(topology.get_peer(&cfg.node_id()).await.is_none());

    let manager = Arc::new(MeshTransportManager::new(
        cfg.clone(),
        topology.clone(),
        None,
    ));
    let proxy = Arc::new(MeshProxy::new(cfg.clone(), topology.clone(), None));
    let pool = Arc::new(MeshBackendPool::new(proxy.clone(), topology.clone()));

    initialize_mesh_transports(&cfg, manager.clone(), pool, None, None, true)
        .await
        .expect("mesh transports initialize");

    let quic = manager
        .get_quic_transport()
        .expect("QUIC transport registered");
    proxy.set_transport(quic.get_inner());
    quic.get_inner()
        .start_with_policy(MeshStartupPolicy::for_mesh_config(&cfg))
        .await
        .expect("origin starts alone");

    let req = http::Request::builder()
        .method("GET")
        .uri("/hello?failover=1")
        .header("host", "trial.two-node.invalid:18443")
        .header("x-forwarded-for", "203.0.113.9")
        .body(Full::new(Bytes::new()))
        .expect("valid request");
    let meta = ClientMetadata {
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        proto: ClientProtocol::Https,
    };

    let resp = proxy
        .route_request_with_meta("trial-static", req, Some(&meta))
        .await
        .expect("local upstream failover must succeed even when self is not in topology.peers");

    assert_eq!(resp.status(), http::StatusCode::OK);
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    assert_eq!(body.as_ref(), b"local-failover-ok");

    {
        let recorded = captured.lock().unwrap();
        assert_eq!(recorded.len(), 1, "local backend must receive one request");
        let head_lower = recorded[0].to_ascii_lowercase();
        assert!(
            head_lower.contains("host: trial.two-node.invalid:18443"),
            "client Host must be preserved on local failover; got:\n{}",
            recorded[0]
        );
        assert!(
            head_lower.contains("x-forwarded-for: 127.0.0.1")
                && !head_lower.contains("203.0.113.9"),
            "spoofed X-Forwarded-For must be replaced with socket metadata; got:\n{}",
            recorded[0]
        );
    }

    quic.get_inner().stop().await;
    backend_task.abort();
}
