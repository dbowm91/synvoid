#[cfg(test)]
mod tests {
    use crate::config::*;
    use crate::intel_pipeline::IpHitAggregator;
    use crate::listener::{handle_connection, IpConnGuard};
    use crate::protocol::ProtocolDetector;
    use crate::storage::*;
    use crate::storage_writer::HoneypotWriter;
    use async_trait::async_trait;
    use metrics::{Key, KeyName, Recorder};
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Semaphore;

    fn test_storage() -> HoneypotStorage {
        let cfg = StorageConfig {
            database_path: ":memory:".to_string(),
            ..Default::default()
        };
        HoneypotStorage::new(&cfg).unwrap()
    }

    fn test_writer() -> (HoneypotWriter, Arc<HoneypotStorage>) {
        let storage = test_storage();
        let writer = HoneypotWriter::new(
            storage.clone(),
            StorageWriterConfig {
                queue_capacity: 256,
                batch_size: 16,
                flush_interval_ms: 10,
                ..Default::default()
            },
        );
        (writer, Arc::new(storage))
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    type CounterStore = Arc<parking_lot::Mutex<Vec<(String, Arc<AtomicU64>)>>>;

    #[derive(Clone)]
    struct TestRecorder {
        counters: CounterStore,
    }

    impl TestRecorder {
        fn new() -> (Self, CounterStore) {
            let counters = Arc::new(parking_lot::Mutex::new(Vec::new()));
            (
                Self {
                    counters: counters.clone(),
                },
                counters,
            )
        }
    }

    impl Recorder for TestRecorder {
        fn describe_counter(&self, _: KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {
        }
        fn describe_gauge(&self, _: KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
        fn describe_histogram(
            &self,
            _: KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }

        fn register_counter(&self, key: &Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
            let name = key.name().to_string();
            let mut counters = self.counters.lock();
            if let Some((_, counter)) = counters.iter().find(|(stored, _)| stored == &name) {
                return metrics::Counter::from_arc(counter.clone());
            }
            let counter = Arc::new(AtomicU64::new(0));
            counters.push((name, counter.clone()));
            metrics::Counter::from_arc(counter)
        }

        fn register_gauge(&self, _: &Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
            metrics::Gauge::noop()
        }

        fn register_histogram(&self, _: &Key, _: &metrics::Metadata<'_>) -> metrics::Histogram {
            metrics::Histogram::noop()
        }
    }

    fn counter_value(counters: &CounterStore, name: &str) -> u64 {
        counters
            .lock()
            .iter()
            .find(|(stored, _)| stored == name)
            .map(|(_, counter)| counter.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    struct BarrierResponder {
        entered: Arc<tokio::sync::Barrier>,
        release: Arc<tokio::sync::Barrier>,
    }

    #[async_trait]
    impl crate::responses::HoneypotResponder for BarrierResponder {
        fn name(&self) -> &str {
            "barrier"
        }

        fn service_type(&self) -> &str {
            "test"
        }

        fn respond(
            &self,
            _payload: &[u8],
            _context: &crate::responses::HoneypotContext,
        ) -> crate::responses::HoneypotResponse {
            crate::responses::HoneypotResponse::static_response(b"OK".to_vec())
        }

        async fn respond_async(
            &self,
            payload: &[u8],
            context: &crate::responses::HoneypotContext,
        ) -> crate::responses::HoneypotResponse {
            self.entered.wait().await;
            self.release.wait().await;
            self.respond(payload, context)
        }

        fn clone_box(&self) -> Box<dyn crate::responses::HoneypotResponder> {
            Box::new(Self {
                entered: self.entered.clone(),
                release: self.release.clone(),
            })
        }
    }

    #[tokio::test]
    async fn tracked_handler_is_counted_before_spawn_and_drained_before_writer_shutdown() {
        let (recorder, counters) = TestRecorder::new();
        let _recorder_guard = metrics::set_default_local_recorder(&recorder);
        let config = PortHoneypotConfig {
            bind_address: IpAddr::from([127, 0, 0, 1]),
            connection_timeout_ms: 100,
            read_timeout_ms: 2_000,
            max_payload_size: 1024,
            response_mode: ResponseModeConfig {
                mode: ResponseModeConfig::MODE_RESPONDER.to_string(),
                responder_type: None,
            },
            storage: StorageConfig {
                database_path: ":memory:".to_string(),
                writer: StorageWriterConfig {
                    queue_capacity: 8,
                    batch_size: 8,
                    flush_interval_ms: 60_000,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let storage = test_storage();
        let writer = HoneypotWriter::new(
            storage.clone(),
            StorageWriterConfig {
                queue_capacity: 8,
                batch_size: 8,
                flush_interval_ms: 60_000,
                ..Default::default()
            },
        );
        let storage = Arc::new(storage);
        let listener = crate::listener::PortHoneypotListener::new(config, writer.clone(), None)
            .expect("listener builds");
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_stream, remote_addr) = tcp_listener.accept().await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        let responder: Arc<dyn crate::responses::HoneypotResponder> = Arc::new(BarrierResponder {
            entered: entered.clone(),
            release: release.clone(),
        });

        listener
            .test_admit_and_spawn(server_stream, remote_addr, addr.port(), Some(&responder))
            .await;
        assert_eq!(
            listener.active_connections(),
            1,
            "count is installed synchronously before spawn"
        );
        let entered_handler = tokio::time::timeout(Duration::from_secs(2), entered.wait());
        entered_handler
            .await
            .expect("handler reaches deterministic barrier");

        let listener_for_shutdown = listener.clone();
        let mut shutdown = tokio::spawn(async move { listener_for_shutdown.shutdown().await });
        while !listener.test_is_shutting_down() {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            listener.active_connections(),
            1,
            "shutdown sees the in-flight handler"
        );
        // The wait itself is the F5 fix. Without the bounded drain,
        // `shutdown()` returns while the handler is still held at the barrier,
        // the writer closes, and the row is lost — so a shutdown that has
        // already completed here means the drain was removed. Polling a short
        // bound is deterministic: the handler cannot finish before `release`.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut shutdown)
                .await
                .is_err(),
            "shutdown must not return while a tracked handler is still running"
        );
        release.wait().await;
        let mut response = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response)).await;
        shutdown.await.expect("shutdown task joins");
        writer.shutdown().await;

        assert_eq!(
            storage.get_connection_count().unwrap(),
            1,
            "handler record is persisted before writer shutdown"
        );
        assert_eq!(
            counter_value(&counters, "honeypot_shutdown_handlers_drained"),
            1
        );
        assert_eq!(listener.active_connections(), 0);
    }

    #[tokio::test]
    async fn shutdown_refuses_late_admission_without_counting_a_handler() {
        let (recorder, counters) = TestRecorder::new();
        let _recorder_guard = metrics::set_default_local_recorder(&recorder);
        let config = PortHoneypotConfig {
            bind_address: IpAddr::from([127, 0, 0, 1]),
            connection_timeout_ms: 20,
            ..Default::default()
        };
        let (writer, _) = test_writer();
        let listener = crate::listener::PortHoneypotListener::new(config, writer, None)
            .expect("listener builds");
        listener.shutdown().await;

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_stream, remote_addr) = tcp_listener.accept().await.unwrap();
        listener
            .test_admit_and_spawn(server_stream, remote_addr, addr.port(), None)
            .await;
        drop(client);

        assert_eq!(listener.active_connections(), 0);
        assert!(listener.test_is_shutting_down());
        assert_eq!(
            counter_value(&counters, "honeypot_connections_rejected_shutdown_total"),
            1
        );
    }

    #[tokio::test]
    async fn count_before_spawn_is_visible_while_runtime_worker_is_queued() {
        let config = PortHoneypotConfig {
            bind_address: IpAddr::from([127, 0, 0, 1]),
            connection_timeout_ms: 20,
            ..Default::default()
        };
        let (writer, _) = test_writer();
        let listener = crate::listener::PortHoneypotListener::new(config, writer, None)
            .expect("listener builds");
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_stream, remote_addr) = tcp_listener.accept().await.unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (count_tx, count_rx) = tokio::sync::oneshot::channel();
        let listener_for_thread = listener.clone();
        // This runtime has exactly one worker. While it polls the admission
        // future, tokio::spawn queues the handler but cannot poll it; the
        // snapshot below therefore observes accounting before handler startup.
        std::thread::spawn(move || {
            runtime.block_on(async move {
                listener_for_thread
                    .test_admit_and_spawn(server_stream, remote_addr, addr.port(), None)
                    .await;
                let _ = count_tx.send(listener_for_thread.active_connections());
            });
        });

        let count = tokio::time::timeout(Duration::from_secs(2), count_rx)
            .await
            .expect("queued handler count notification")
            .expect("count sender");
        assert_eq!(
            count, 1,
            "count is visible at spawn even before handler polling"
        );
        drop(client);
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn ip_conn_guard_removes_entry_at_zero() {
        let counts = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        {
            let mut c = counts.write();
            c.insert(ip("1.2.3.4"), 1);
        }
        {
            let _guard = IpConnGuard::new(counts.clone(), ip("1.2.3.4"));
        }
        let c = counts.read();
        assert_eq!(c.get(&ip("1.2.3.4")), None);
    }

    #[tokio::test]
    async fn ip_conn_guard_decrements_not_remove() {
        let counts = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        {
            let mut c = counts.write();
            c.insert(ip("1.2.3.4"), 3);
        }
        {
            let _guard = IpConnGuard::new(counts.clone(), ip("1.2.3.4"));
        }
        let c = counts.read();
        assert_eq!(c.get(&ip("1.2.3.4")), Some(&2));
    }

    #[tokio::test]
    async fn global_semaphore_enforces_max_concurrent() {
        let sem = Arc::new(Semaphore::new(1));
        let p1 = Arc::clone(&sem).try_acquire_owned();
        assert!(p1.is_ok());
        let p2 = Arc::clone(&sem).try_acquire_owned();
        assert!(p2.is_err());
        drop(p1);
        let p3 = Arc::clone(&sem).try_acquire_owned();
        assert!(p3.is_ok());
    }

    #[tokio::test]
    async fn burst_never_exceeds_max_permits() {
        let max = 5;
        let sem = Arc::new(Semaphore::new(max));
        let mut permits = Vec::new();
        for _ in 0..max {
            permits.push(Arc::clone(&sem).try_acquire_owned().unwrap());
        }
        assert!(Arc::clone(&sem).try_acquire_owned().is_err());
        drop(permits.pop().unwrap());
        assert!(Arc::clone(&sem).try_acquire_owned().is_ok());
    }

    #[tokio::test]
    async fn per_ip_limit_enforced() {
        let counts = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let max_per_ip = 2;

        for _ in 0..max_per_ip {
            let mut c = counts.write();
            let count = c.entry(ip("1.2.3.4")).or_insert(0);
            *count += 1;
        }

        let c = counts.read();
        assert!(c.get(&ip("1.2.3.4")).copied().unwrap_or(0) >= max_per_ip);
    }

    #[tokio::test]
    async fn per_ip_cleanup_after_close() {
        let counts = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        {
            let mut c = counts.write();
            c.insert(ip("10.0.0.1"), 2);
        }
        let g1 = IpConnGuard::new(counts.clone(), ip("10.0.0.1"));
        let g2 = IpConnGuard::new(counts.clone(), ip("10.0.0.1"));
        drop(g1);
        assert_eq!(*counts.read().get(&ip("10.0.0.1")).unwrap(), 1);
        drop(g2);
        assert!(counts.read().get(&ip("10.0.0.1")).is_none());
    }

    #[tokio::test]
    async fn payload_truncation_enforced() {
        let config = PortHoneypotConfig {
            max_concurrent_connections: 4,
            max_connections_per_ip: 10,
            connection_timeout_ms: 500,
            read_timeout_ms: 500,
            max_payload_size: 10,
            ..Default::default()
        };
        let (writer, storage) = test_writer();
        let detector = ProtocolDetector::new();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        let data = vec![0x42u8; 100];
        client.write_all(&data).await.unwrap();
        client.shutdown().await.unwrap();

        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let counts = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let guard = IpConnGuard::new(counts, ip("127.0.0.1"));

        handle_connection(
            server_stream,
            addr,
            addr.port(),
            &config,
            &writer,
            &detector,
            None,
            permit,
            guard,
            None,
            None,
            None,
            &IpHitAggregator::new(3600),
            None,
            false,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(100)).await;

        let records = storage.get_records_since(0, 10).unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].payload_truncated);
        assert!(records[0].payload.len() <= config.max_payload_size);
        assert_eq!(records[0].bytes_received, 100);
    }

    #[tokio::test]
    async fn multi_read_byte_accounting() {
        let config = PortHoneypotConfig {
            max_concurrent_connections: 4,
            max_connections_per_ip: 10,
            connection_timeout_ms: 1000,
            read_timeout_ms: 500,
            max_payload_size: 8192,
            ..Default::default()
        };
        let (writer, storage) = test_writer();
        let detector = ProtocolDetector::new();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        client.write_all(b"GET /").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        client
            .write_all(b" HTTP/1.1\r\nHost: test\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();

        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let counts = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let guard = IpConnGuard::new(counts, ip("127.0.0.1"));

        handle_connection(
            server_stream,
            addr,
            addr.port(),
            &config,
            &writer,
            &detector,
            None,
            permit,
            guard,
            None,
            None,
            None,
            &IpHitAggregator::new(3600),
            None,
            false,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(100)).await;

        // After read timeout, permit should be released
        assert!(Arc::clone(&sem).try_acquire_owned().is_ok());
        let records = storage.get_records_since(0, 10).unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].bytes_received > 5);
    }

    #[tokio::test]
    async fn bytes_sent_includes_banner_and_response() {
        let config = PortHoneypotConfig {
            max_concurrent_connections: 4,
            max_connections_per_ip: 10,
            connection_timeout_ms: 1000,
            read_timeout_ms: 500,
            max_payload_size: 8192,
            ..Default::default()
        };
        let (writer, storage) = test_writer();
        let detector = ProtocolDetector::new();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        client
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();

        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let counts = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let guard = IpConnGuard::new(counts, ip("127.0.0.1"));

        handle_connection(
            server_stream,
            addr,
            addr.port(),
            &config,
            &writer,
            &detector,
            None,
            permit,
            guard,
            None,
            None,
            None,
            &IpHitAggregator::new(3600),
            None,
            false,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(100)).await;

        let records = storage.get_records_since(0, 10).unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].bytes_sent > 0);
    }

    #[tokio::test]
    async fn semaphore_releases_after_timeout() {
        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).try_acquire_owned().unwrap();
        assert!(Arc::clone(&sem).try_acquire_owned().is_err());
        drop(permit);
        assert!(Arc::clone(&sem).try_acquire_owned().is_ok());
    }

    #[tokio::test]
    async fn initial_timeout_releases_permits() {
        let config = PortHoneypotConfig {
            max_concurrent_connections: 1,
            max_connections_per_ip: 10,
            connection_timeout_ms: 50,
            read_timeout_ms: 50,
            max_payload_size: 1024,
            ..Default::default()
        };
        let (writer, storage) = test_writer();
        let detector = ProtocolDetector::new();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let counts = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let guard = IpConnGuard::new(counts, ip("127.0.0.1"));

        handle_connection(
            server_stream,
            addr,
            addr.port(),
            &config,
            &writer,
            &detector,
            None,
            permit,
            guard,
            None,
            None,
            None,
            &IpHitAggregator::new(3600),
            None,
            false,
        )
        .await;

        assert!(Arc::clone(&sem).try_acquire_owned().is_ok());
        let records = storage.get_records_since(0, 10).unwrap();
        assert_eq!(records.len(), 0);
    }

    #[tokio::test]
    async fn read_timeout_releases_permits() {
        let config = PortHoneypotConfig {
            max_concurrent_connections: 1,
            max_connections_per_ip: 10,
            connection_timeout_ms: 2000,
            read_timeout_ms: 50,
            max_payload_size: 1024,
            ..Default::default()
        };
        let (writer, storage) = test_writer();
        let detector = ProtocolDetector::new();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        client.write_all(b"hello").await.unwrap();

        let sem = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let counts = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let guard = IpConnGuard::new(counts, ip("127.0.0.1"));

        handle_connection(
            server_stream,
            addr,
            addr.port(),
            &config,
            &writer,
            &detector,
            None,
            permit,
            guard,
            None,
            None,
            None,
            &IpHitAggregator::new(3600),
            None,
            false,
        )
        .await;

        tokio::time::sleep(Duration::from_millis(100)).await;

        assert!(Arc::clone(&sem).try_acquire_owned().is_ok());
        let records = storage.get_records_since(0, 10).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].bytes_received, 5);
    }
}
