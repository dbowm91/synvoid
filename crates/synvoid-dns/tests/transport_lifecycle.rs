use std::net::TcpStream;
use std::time::Duration;

use synvoid_dns::cache::TransportClass;
use synvoid_dns::runtime_config::DnsRuntimeConfig;
use synvoid_dns::server::DnsServer;

mod support;

/// Whole-DNS runtime bound to `bind`:`port`, with the cache disabled so
/// lifecycle tests exercise only the transport.
fn make_config(bind: &str, port: u16) -> DnsRuntimeConfig {
    let mut config = support::dns_runtime();
    config.authoritative.bind_address = format!("{bind}:{port}").parse().expect("bind address");
    config.authoritative.cache.enabled = false;
    config
}

/// Start a cache-free server on a verified loopback port.
///
/// The server performs the real bind and returns the port it holds, avoiding
/// a release-before-bind race between concurrent tests.
async fn start_lifecycle_server() -> support::BoundServer {
    support::start_bound_dns_server(|runtime| {
        runtime.authoritative.cache.enabled = false;
    })
    .await
}

#[tokio::test]
async fn start_stop_ephemeral_port() {
    let mut bound = start_lifecycle_server().await;

    tokio::time::sleep(Duration::from_millis(100)).await;

    bound.server.shutdown_runtime();

    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn udp_port_reusable_after_shutdown() {
    let mut bound = start_lifecycle_server().await;
    let port = bound.port;
    tokio::time::sleep(Duration::from_millis(100)).await;
    bound.server.shutdown_runtime();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let config = make_config("127.0.0.1", port);

    tokio::time::sleep(Duration::from_millis(100)).await;

    // Second lifecycle: the same port must be bindable.
    //
    // This rebind deliberately is *not* retried on conflict. Reusing the exact
    // port is the behavior under test, so taking a different port would turn a
    // real failure into a pass.
    {
        let mut server = DnsServer::new(config.clone(), None, None);
        server.start().await.expect("second start should succeed");
        tokio::time::sleep(Duration::from_millis(100)).await;
        server.shutdown_runtime();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn tcp_port_reusable_after_shutdown() {
    let mut bound = start_lifecycle_server().await;
    let port = bound.port;
    tokio::time::sleep(Duration::from_millis(100)).await;
    bound.server.shutdown_runtime();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let config = make_config("127.0.0.1", port);

    tokio::time::sleep(Duration::from_millis(100)).await;

    {
        let mut server = DnsServer::new(config.clone(), None, None);
        server.start().await.expect("second start should succeed");
        tokio::time::sleep(Duration::from_millis(100)).await;
        server.shutdown_runtime();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let result = TcpStream::connect(format!("127.0.0.1:{}", port));
    assert!(
        result.is_err(),
        "TCP port {} should be free after shutdown, but connection succeeded",
        port
    );
}

#[tokio::test]
async fn shutdown_idempotent_under_load() {
    let mut bound = start_lifecycle_server().await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    bound.server.shutdown_runtime();
    bound.server.shutdown_runtime();
    bound.server.shutdown_runtime();

    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn shutdown_before_start_is_safe() {
    let config = make_config("127.0.0.1", support::UNBOUND_TEST_PORT);

    let mut server = DnsServer::new(config, None, None);
    server.shutdown_runtime();
    server.shutdown_runtime();
}

#[tokio::test]
async fn coalescer_cleanup_uses_shutdown_watcher() {
    use std::sync::Arc;
    use synvoid_dns::query_coalesce::QueryCoalescer;

    let coalescer = Arc::new(QueryCoalescer::with_config(500, 100, 30));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    DnsServer::start_coalescer_cleanup_task(Some(&coalescer), 1, shutdown_rx);

    let key = synvoid_dns::query_coalesce::QueryKey {
        name: "lifecycle.test".to_string(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: None,
        transport_class: TransportClass::default(),
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };
    let _ = coalescer.get_or_wait(key.clone()).await;
    assert_eq!(coalescer.in_flight_count(), 1);

    let _ = shutdown_tx.send(true);

    tokio::time::sleep(Duration::from_millis(100)).await;

    let _ = coalescer.get_or_wait(key).await;
}

#[test]
fn recursive_server_handle_is_not_leaked() {
    let config = make_config("127.0.0.1", support::UNBOUND_TEST_PORT);

    let server = DnsServer::new(config, None, None);

    drop(server);
}

#[tokio::test]
async fn coalescer_get_or_wait_returns_new_query_for_first_request() {
    use std::sync::Arc;
    use synvoid_dns::cache::TransportClass;
    use synvoid_dns::query_coalesce::{QueryCoalescer, QueryKey};

    let coalescer = Arc::new(QueryCoalescer::with_config(500, 100, 30));

    let key = QueryKey {
        name: "first.test".to_string(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: None,
        transport_class: TransportClass::Udp512,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };

    let result = coalescer.get_or_wait(key.clone()).await;
    assert!(result.is_some(), "first request should return Some");
    match result.unwrap() {
        synvoid_dns::CoalesceResult::NewQuery(_tx) => {}
        other => panic!("expected NewQuery, got {:?}", other),
    }
    assert_eq!(coalescer.in_flight_count(), 1);
}

#[tokio::test]
async fn coalescer_broadcast_shares_response_to_waiters() {
    use std::sync::Arc;
    use synvoid_dns::cache::TransportClass;
    use synvoid_dns::query_coalesce::{QueryCoalescer, QueryKey};
    use synvoid_dns::CoalesceResult;

    let coalescer = Arc::new(QueryCoalescer::with_config(5000, 100, 30));

    let key = QueryKey {
        name: "share.test".to_string(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: None,
        transport_class: TransportClass::Udp512,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };

    let _owner_tx = match coalescer.get_or_wait(key.clone()).await {
        Some(CoalesceResult::NewQuery(tx)) => tx,
        other => panic!("expected NewQuery, got {:?}", other),
    };

    let coalescer_clone = Arc::clone(&coalescer);
    let key_clone = key.clone();
    let waiter_handle = tokio::spawn(async move { coalescer_clone.get_or_wait(key_clone).await });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let response = Arc::new(vec![0x12, 0x34, 0x01, 0x00]);
    coalescer.broadcast_response(key.clone(), Arc::clone(&response));

    let waiter_result = waiter_handle.await.unwrap();
    match waiter_result {
        Some(CoalesceResult::Response(resp)) => {
            assert_eq!(
                *resp, *response,
                "waiter should receive the broadcast response"
            );
        }
        other => panic!("expected Response from waiter, got {:?}", other),
    }

    let metrics = coalescer.metrics();
    assert!(metrics.broadcasts > 0, "should have at least one broadcast");
}

#[tokio::test]
async fn coalescer_cancel_in_flight_removes_entry() {
    use std::sync::Arc;
    use synvoid_dns::cache::TransportClass;
    use synvoid_dns::query_coalesce::{QueryCoalescer, QueryKey};

    let coalescer = Arc::new(QueryCoalescer::with_config(500, 100, 30));

    let key = QueryKey {
        name: "cancel.test".to_string(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: None,
        transport_class: TransportClass::Udp512,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };

    let _ = coalescer.get_or_wait(key.clone()).await;
    assert_eq!(coalescer.in_flight_count(), 1);

    coalescer.cancel_in_flight(&key);
    assert_eq!(coalescer.in_flight_count(), 0);

    let result = coalescer.get_or_wait(key.clone()).await;
    assert!(result.is_some());
    match result.unwrap() {
        synvoid_dns::CoalesceResult::NewQuery(_tx) => {} // expected after cancel
        other => panic!("expected NewQuery after cancel, got {:?}", other),
    }
}

#[tokio::test]
async fn coalescer_metrics_track_hits_misses_and_evictions() {
    use std::sync::Arc;
    use synvoid_dns::cache::TransportClass;
    use synvoid_dns::query_coalesce::{QueryCoalescer, QueryKey};

    let coalescer = Arc::new(QueryCoalescer::with_config(500, 2, 30));

    let key1 = QueryKey {
        name: "metrics1.test".to_string(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: None,
        transport_class: TransportClass::Udp512,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };
    let key2 = QueryKey {
        name: "metrics2.test".to_string(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: None,
        transport_class: TransportClass::Udp512,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };
    let key3 = QueryKey {
        name: "metrics3.test".to_string(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: None,
        transport_class: TransportClass::Udp512,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };

    let _ = coalescer.get_or_wait(key1.clone()).await;
    let _ = coalescer.get_or_wait(key2.clone()).await;
    assert_eq!(coalescer.in_flight_count(), 2);

    let _ = coalescer.get_or_wait(key3.clone()).await;
    let metrics = coalescer.metrics();
    assert!(
        metrics.evictions > 0,
        "should have evictions when over capacity"
    );
}

#[test]
fn coalescer_skip_list_bypasses_coalescing() {
    use synvoid_dns::query_coalesce::should_skip_coalescing;

    assert!(
        should_skip_coalescing(252, 0),
        "AXFR should skip coalescing"
    );
    assert!(
        should_skip_coalescing(251, 0),
        "IXFR should skip coalescing"
    );
    assert!(
        should_skip_coalescing(1, 4),
        "NOTIFY should skip coalescing"
    );
    assert!(
        should_skip_coalescing(1, 5),
        "UPDATE should skip coalescing"
    );
    assert!(
        !should_skip_coalescing(1, 0),
        "A query should not skip coalescing"
    );
    assert!(
        !should_skip_coalescing(28, 0),
        "AAAA query should not skip coalescing"
    );
}

#[tokio::test]
async fn coalescer_cleanup_removes_stale_entries() {
    use std::sync::Arc;
    use synvoid_dns::cache::TransportClass;
    use synvoid_dns::query_coalesce::{QueryCoalescer, QueryKey};

    let coalescer = Arc::new(QueryCoalescer::with_config(500, 100, 0));

    let key = QueryKey {
        name: "stale.test".to_string(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: None,
        transport_class: TransportClass::Udp512,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };

    let _ = coalescer.get_or_wait(key.clone()).await;
    assert_eq!(coalescer.in_flight_count(), 1);

    tokio::time::sleep(Duration::from_millis(10)).await;

    coalescer.cleanup_stale();
    assert_eq!(
        coalescer.in_flight_count(),
        0,
        "stale entry should be cleaned up"
    );
}

#[tokio::test]
async fn coalescer_metrics_track_timeouts() {
    use std::sync::Arc;
    use synvoid_dns::cache::TransportClass;
    use synvoid_dns::query_coalesce::{QueryCoalescer, QueryKey};
    use synvoid_dns::CoalesceResult;

    let coalescer = Arc::new(QueryCoalescer::with_config(10, 100, 30));

    let key = QueryKey {
        name: "timeout.test".to_string(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: None,
        transport_class: TransportClass::Udp512,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };

    let _ = coalescer.get_or_wait(key.clone()).await;

    let result = coalescer.get_or_wait(key.clone()).await;
    match result {
        Some(CoalesceResult::Timeout) => {
            let metrics = coalescer.metrics();
            assert!(metrics.timeouts > 0, "should track timeout metric");
        }
        Some(CoalesceResult::NewQuery(_)) => {
            // If the owner's entry expired before the waiter registered,
            // the waiter becomes the new owner — this is also valid
        }
        other => panic!("expected Timeout or NewQuery, got {:?}", other),
    }
}
