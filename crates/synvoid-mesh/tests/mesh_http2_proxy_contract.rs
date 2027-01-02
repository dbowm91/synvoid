//! HTTP/2-style mesh proxy contract: real two-node QUIC mesh (EDGE → ORIGIN)
//! verifying origin-form + Host forwarding on the mesh HTTP/1.1 stream and
//! gateway-error handling on empty EOF responses.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use support::fixture::two_node_pair;
use synvoid_mesh::backend::{initialize_mesh_transports, MeshBackendPool};
use synvoid_mesh::config::{MeshConfig, MeshUpstreamConfig};
use synvoid_mesh::lifecycle::MeshStartupPolicy;
use synvoid_mesh::proxy::MeshProxy;
use synvoid_mesh::service_target::{ClientMetadata, ClientProtocol};
use synvoid_mesh::topology::MeshTopology;
use synvoid_mesh::transports::manager::MeshTransportManager;
use synvoid_mesh::transports::quic::QuicMeshTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

struct StartedNode {
    port: u16,
    proxy: Arc<MeshProxy>,
    quic: Arc<QuicMeshTransport>,
}

async fn start_node(config: MeshConfig) -> StartedNode {
    ensure_crypto_provider();
    let cfg = Arc::new(config);
    let topology = Arc::new(MeshTopology::new(cfg.clone()));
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
    proxy.set_transport_manager(manager.clone());

    quic.get_inner()
        .start_with_policy(MeshStartupPolicy::default())
        .await
        .expect("mesh transport starts");

    let port = quic
        .get_inner()
        .get_actual_quic_port()
        .await
        .expect("bound QUIC port");

    StartedNode { port, proxy, quic }
}

async fn wait_for_peer(node: &StartedNode, peer_id: &str) {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    loop {
        if node
            .quic
            .get_inner()
            .connected_peer_ids()
            .iter()
            .any(|id| id == peer_id)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "peer {peer_id} did not connect within {HANDSHAKE_TIMEOUT:?}"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn spawn_recording_backend(
    body: &'static str,
) -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind origin backend");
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

async fn start_paired_edge_and_origin(
    backend_port: u16,
) -> (StartedNode, StartedNode, String, String) {
    let mut pair = two_node_pair();
    let origin_id = pair.origin.node_id.clone();
    let edge_id = pair.edge.node_id.clone();

    let upstream: MeshUpstreamConfig = serde_json::from_value(serde_json::json!({
        "upstream_url": format!("http://127.0.0.1:{backend_port}"),
        "peered_wafs": [{"node_id": edge_id, "allowed": true, "role": "edge"}],
    }))
    .expect("origin upstream config");
    pair.origin
        .config
        .local_upstreams
        .insert("trial-static".to_string(), upstream);

    let origin = start_node(pair.origin.config).await;

    pair.edge.config.seeds[0].address = format!("127.0.0.1:{}", origin.port);
    pair.edge.config.seeds[0].public_key = None;
    pair.edge.config.seeds[0].node_id = Some(origin_id.clone());
    let edge = start_node(pair.edge.config).await;

    wait_for_peer(&origin, &edge_id).await;
    wait_for_peer(&edge, &origin_id).await;

    (origin, edge, origin_id, edge_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_style_request_forwards_origin_form_and_host_over_mesh() {
    let (backend_port, captured, backend_task) = spawn_recording_backend("http2-mesh-ok").await;
    let (origin, edge, _origin_id, _edge_id) = start_paired_edge_and_origin(backend_port).await;

    // Hyper delivers HTTP/2 requests with an absolute URI carrying `:authority`
    // and no `Host` header.
    let req = http::Request::builder()
        .method("GET")
        .version(http::Version::HTTP_2)
        .uri("https://trial.two-node.invalid:18443/api/items?page=2")
        .body(Full::new(Bytes::new()))
        .expect("valid http2-style request");
    let meta = ClientMetadata {
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        proto: ClientProtocol::Https,
    };

    let resp = edge
        .proxy
        .route_request_with_meta("trial-static", req, Some(&meta))
        .await
        .expect("HTTP/2-style request must proxy cleanly over mesh");

    assert_eq!(
        resp.status(),
        http::StatusCode::OK,
        "expected 200 OK from origin over mesh"
    );
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body")
        .to_bytes();
    assert_eq!(body.as_ref(), b"http2-mesh-ok");

    {
        let recorded = captured.lock().unwrap();
        assert_eq!(recorded.len(), 1, "origin backend must receive the request");
        let first_line = recorded[0].lines().next().unwrap_or("");
        assert_eq!(
            first_line, "GET /api/items?page=2 HTTP/1.1",
            "mesh hop must send origin-form request-target, got: {first_line:?}"
        );
        assert!(
            recorded[0]
                .to_ascii_lowercase()
                .contains("host: trial.two-node.invalid:18443"),
            "mesh hop must synthesize Host from HTTP/2 :authority; got:\n{}",
            recorded[0]
        );
    }

    edge.quic.get_inner().stop().await;
    origin.quic.get_inner().stop().await;
    backend_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_eof_on_mesh_http_stream_returns_gateway_error_not_500() {
    let (backend_port, _captured, backend_task) = spawn_recording_backend("unused").await;
    let (origin, edge, _origin_id, _edge_id) = start_paired_edge_and_origin(backend_port).await;

    // Origin-form request with neither a `Host` header nor a URI authority:
    // the origin's HTTP/1.1 parser rejects it and closes the response stream
    // with an empty EOF. The edge transport must treat empty EOF as an error
    // (gateway failure), never as a successful HTTP 500 response.
    let req = http::Request::builder()
        .method("GET")
        .uri("/missing-host")
        .body(Full::new(Bytes::new()))
        .expect("valid request without Host");
    let meta = ClientMetadata {
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        proto: ClientProtocol::Https,
    };

    let result = edge
        .proxy
        .route_request_with_meta("trial-static", req, Some(&meta))
        .await;

    assert!(
        result.is_err(),
        "empty EOF from peer must return a gateway/transport error, not Ok(Response(500)); got status {:?}",
        result.map(|r| r.status())
    );

    edge.quic.get_inner().stop().await;
    origin.quic.get_inner().stop().await;
    backend_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mesh_cancel_closes_stalled_origin_and_truncated_close_delimited_is_error() {
    use tokio::sync::oneshot;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = listener.local_addr().unwrap().port();
    let (ready_tx, ready_rx) = oneshot::channel();
    let (close_tx, close_rx) = oneshot::channel();
    let backend_task = tokio::spawn(async move {
        let mut ready_tx = Some(ready_tx);
        let mut close_tx = Some(close_tx);
        for attempt in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 16384);
                stream.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\npartial").await.unwrap();
            if attempt == 0 {
                ready_tx.take().unwrap().send(()).unwrap();
                let n = stream.read(&mut byte).await.unwrap();
                assert_eq!(n, 0, "cancellation must close backend socket");
                close_tx.take().unwrap().send(()).unwrap();
            } else {
                // Default service cap is 64 KiB. A close-delimited body that
                // crosses it must be reset, never delivered as truncated 200.
                let _ = stream.write_all(&vec![b'x'; 65536]).await;
            }
        }
    });
    let (origin, edge, origin_id, _) = start_paired_edge_and_origin(backend_port).await;
    let transport = edge.quic.get_inner();
    let req = || {
        http::Request::builder()
            .method("GET")
            .uri("/fixture")
            .header("Host", "trial.two-node.invalid")
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    let cancelled = tokio::spawn({
        let proxy = edge.proxy.clone();
        async move { proxy.route_request("trial-static", req()).await }
    });
    tokio::time::timeout(HANDSHAKE_TIMEOUT, ready_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(edge.proxy.get_connection_stats().active_connections, 1);
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    assert_eq!(edge.proxy.get_connection_stats().active_connections, 0);
    tokio::time::timeout(Duration::from_secs(5), close_rx)
        .await
        .expect("origin must stop before its default idle deadline")
        .unwrap();
    let result = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        transport.proxy_http_request(&origin_id, "trial-static", None, req()),
    )
    .await
    .unwrap();
    assert!(
        result.is_err(),
        "truncated close-delimited reply must not be successful"
    );
    edge.quic.get_inner().stop().await;
    origin.quic.get_inner().stop().await;
    backend_task.await.unwrap();
}
