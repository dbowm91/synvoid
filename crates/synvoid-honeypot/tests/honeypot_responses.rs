//! Responder selection tests for the port honeypot.
//!
//! These use ephemeral loopback ports and an in-memory database only. The
//! binding decision under test: responder bytes are opt-in (`mode =
//! "responder"`); `banner` and the default `cycling` mode stay byte-identical
//! to the detector banner.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use metrics::{Key, KeyName, Recorder};
use synvoid_honeypot::config::{
    AiBudgetConfig, AiConfig, AiResponderMode, PortHoneypotConfig, ResponseModeConfig,
    StablePortConfig, StorageConfig, StorageWriterConfig,
};
use synvoid_honeypot::listener::{PortHoneypotListener, PortResponderBinding};
use synvoid_honeypot::responses::{
    HoneypotContext, HoneypotResponder, HoneypotResponse, ResponseType,
};
use synvoid_honeypot::{AiResponder, AiResponderBudget, PortHoneypotRunner};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The detector banner for an HTTP probe on a non-443 port. This is the
/// pre-responder behavior every fallback must preserve byte-for-byte.
const HTTP_BANNER: &[u8] = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Type: text/html\r\nContent-Length: 426\r\nConnection: close\r\n\r\n";

const HTTP_PROBE: &[u8] = b"GET / HTTP/1.1\r\nHost: honeypot\r\n\r\n";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

fn test_config(mode: &str) -> PortHoneypotConfig {
    PortHoneypotConfig {
        enabled: true,
        bind_address: IpAddr::from([127, 0, 0, 1]),
        min_port: 0,
        max_port: 0,
        connection_timeout_ms: 2_000,
        read_timeout_ms: 2_000,
        max_payload_size: 8_192,
        response_mode: ResponseModeConfig {
            mode: mode.to_string(),
            responder_type: None,
        },
        storage: StorageConfig {
            database_path: ":memory:".to_string(),
            writer: StorageWriterConfig {
                flush_interval_ms: 10,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Deterministic stand-in for a configured responder.
struct FakeResponder {
    name: String,
    data: Vec<u8>,
    close_connection: bool,
    follow_up_expected: bool,
    delay: Option<Duration>,
}

impl FakeResponder {
    fn new(name: &str, data: &[u8]) -> Self {
        Self {
            name: name.to_string(),
            data: data.to_vec(),
            close_connection: false,
            follow_up_expected: false,
            delay: None,
        }
    }

    fn close(mut self) -> Self {
        self.close_connection = true;
        self
    }

    fn follow_up(mut self) -> Self {
        self.follow_up_expected = true;
        self
    }

    fn slow(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }
}

#[async_trait]
impl HoneypotResponder for FakeResponder {
    fn name(&self) -> &str {
        &self.name
    }

    fn service_type(&self) -> &str {
        "fake"
    }

    fn respond(&self, _payload: &[u8], _context: &HoneypotContext) -> HoneypotResponse {
        HoneypotResponse::with_options(
            self.data.clone(),
            ResponseType::Static,
            self.close_connection,
            self.follow_up_expected,
        )
    }

    async fn respond_async(&self, payload: &[u8], context: &HoneypotContext) -> HoneypotResponse {
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        self.respond(payload, context)
    }

    fn clone_box(&self) -> Box<dyn HoneypotResponder> {
        Box::new(Self {
            name: self.name.clone(),
            data: self.data.clone(),
            close_connection: self.close_connection,
            follow_up_expected: self.follow_up_expected,
            delay: self.delay,
        })
    }
}

struct RunningListener {
    listener: Arc<PortHoneypotListener>,
    task: tokio::task::JoinHandle<()>,
}

impl RunningListener {
    async fn stop(self) {
        self.listener.shutdown().await;
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("listener must stop within 5s")
            .expect("listener task must not panic");
    }
}

async fn start_listener(
    config: PortHoneypotConfig,
    bindings: Vec<PortResponderBinding>,
    ai_budget: Option<Arc<AiResponderBudget>>,
) -> RunningListener {
    let listener = PortHoneypotListener::from_config(config, ai_budget).expect("listener builds");

    let listener_for_task = listener.clone();
    let task = tokio::spawn(async move {
        let _ = listener_for_task.start_on_ports(&bindings).await;
    });

    for _ in 0..200 {
        if !listener.active_ports().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !listener.active_ports().is_empty(),
        "listener must bind its ephemeral port"
    );

    RunningListener { listener, task }
}

async fn read_at_least(stream: &mut TcpStream, wanted: usize, budget: Duration) -> Vec<u8> {
    let mut out = Vec::with_capacity(wanted);
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + budget;

    while out.len() < wanted {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&chunk[..n]),
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Metric recorder (per test, thread-local)
// ---------------------------------------------------------------------------

type CounterStore = Arc<parking_lot::Mutex<Vec<(String, Arc<AtomicU64>)>>>;

#[derive(Clone)]
struct TestRecorder {
    store: CounterStore,
}

impl TestRecorder {
    fn new() -> (Self, CounterStore) {
        let store: CounterStore = Arc::new(parking_lot::Mutex::new(Vec::new()));
        (
            TestRecorder {
                store: Arc::clone(&store),
            },
            store,
        )
    }
}

impl Recorder for TestRecorder {
    fn describe_counter(&self, _: KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn register_counter(&self, key: &Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let name = key.name().to_string();
        let mut store = self.store.lock();
        if let Some((_, handle)) = store.iter().find(|(stored, _)| stored == &name) {
            return metrics::Counter::from_arc(handle.clone());
        }
        let handle = Arc::new(AtomicU64::new(0));
        store.push((name, handle.clone()));
        metrics::Counter::from_arc(handle)
    }
    fn register_gauge(&self, _: &Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(&self, _: &Key, _: &metrics::Metadata<'_>) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

fn read_counter(store: &CounterStore, name: &str) -> u64 {
    store
        .lock()
        .iter()
        .find(|(stored, _)| stored == name)
        .map(|(_, handle)| handle.load(Ordering::Relaxed))
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// 1. A configured responder's bytes are what a matching connection receives.
#[tokio::test]
async fn responder_bytes_are_written_for_a_matching_connection() {
    let port = free_port();
    let expected = b"HTTP/1.1 200 OK\r\nServer: fake-exact\r\nContent-Length: 0\r\n\r\n";
    let binding = (
        port,
        Some(Arc::new(FakeResponder::new("exact", expected)) as Arc<dyn HoneypotResponder>),
    );

    let running = start_listener(test_config("responder"), vec![binding], None).await;

    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client.write_all(HTTP_PROBE).await.expect("write probe");
    let received = read_at_least(&mut client, expected.len(), Duration::from_secs(2)).await;
    drop(client);

    assert_eq!(
        received, expected,
        "the configured responder's bytes must be what the client receives"
    );

    running.stop().await;
}

/// 2. Two exact ports keep their own responder.
#[tokio::test]
async fn each_port_receives_its_own_responders_bytes() {
    let port_a = free_port();
    let port_b = free_port();
    let bytes_a = b"SSH-2.0-FAKE-A\r\n";
    let bytes_b = b"HTTP/1.1 200 OK\r\nServer: fake-b\r\nContent-Length: 0\r\n\r\n";

    let bindings: Vec<PortResponderBinding> = vec![
        (
            port_a,
            Some(Arc::new(FakeResponder::new("fake-a", bytes_a)) as Arc<dyn HoneypotResponder>),
        ),
        (
            port_b,
            Some(Arc::new(FakeResponder::new("fake-b", bytes_b)) as Arc<dyn HoneypotResponder>),
        ),
    ];

    let running = start_listener(test_config("responder"), bindings, None).await;

    let mut client_a = TcpStream::connect(("127.0.0.1", port_a))
        .await
        .expect("connect a");
    client_a
        .write_all(b"SSH-2.0-OpenSSH_8.9\r\n")
        .await
        .unwrap();
    let received_a = read_at_least(&mut client_a, bytes_a.len(), Duration::from_secs(2)).await;

    let mut client_b = TcpStream::connect(("127.0.0.1", port_b))
        .await
        .expect("connect b");
    client_b.write_all(HTTP_PROBE).await.unwrap();
    let received_b = read_at_least(&mut client_b, bytes_b.len(), Duration::from_secs(2)).await;

    assert_eq!(received_a, bytes_a, "port A must use responder A");
    assert_eq!(received_b, bytes_b, "port B must use responder B");

    drop(client_a);
    drop(client_b);
    running.stop().await;
}

/// 3. `banner` and `cycling` ignore the responder and stay byte-identical to
///    the detector banner; `responder` mode without a responder does too.
#[tokio::test]
async fn banner_and_cycling_modes_keep_the_detector_banner() {
    let non_banner_bytes = b"HTTP/1.1 200 OK\r\nServer: must-not-appear\r\n\r\n";

    for mode in ["banner", "cycling"] {
        let port = free_port();
        let binding = (
            port,
            Some(Arc::new(FakeResponder::new("ignored", non_banner_bytes))
                as Arc<dyn HoneypotResponder>),
        );
        let running = start_listener(test_config(mode), vec![binding], None).await;

        let mut client = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        client.write_all(HTTP_PROBE).await.unwrap();
        let received = read_at_least(&mut client, HTTP_BANNER.len(), Duration::from_secs(2)).await;
        drop(client);

        assert_eq!(
            received, HTTP_BANNER,
            "mode {mode:?} must keep the detector banner byte-for-byte"
        );
        running.stop().await;
    }

    // No responder installed at all: responder mode must also use the banner.
    let port = free_port();
    let running = start_listener(test_config("responder"), vec![(port, None)], None).await;
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client.write_all(HTTP_PROBE).await.unwrap();
    let received = read_at_least(&mut client, HTTP_BANNER.len(), Duration::from_secs(2)).await;
    drop(client);

    assert_eq!(
        received, HTTP_BANNER,
        "responder mode with no responder must fall back to the banner"
    );
    running.stop().await;
}

/// 4. Empty responder data falls back to the banner and is metric-visible.
#[tokio::test]
async fn empty_responder_falls_back_to_the_banner_with_a_metric() {
    let (recorder, store) = TestRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);

    let port = free_port();
    let binding = (
        port,
        Some(Arc::new(FakeResponder::new("empty", b"")) as Arc<dyn HoneypotResponder>),
    );
    let running = start_listener(test_config("responder"), vec![binding], None).await;

    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client.write_all(HTTP_PROBE).await.unwrap();
    let received = read_at_least(&mut client, HTTP_BANNER.len(), Duration::from_secs(2)).await;
    drop(client);
    running.stop().await;

    assert_eq!(
        received, HTTP_BANNER,
        "an empty responder response must fall back to the detector banner"
    );
    assert!(
        read_counter(&store, "honeypot_responder_empty_fallback_total") >= 1,
        "the empty fallback must be counted"
    );
    assert_eq!(
        read_counter(&store, "honeypot_responder_selected_total"),
        0,
        "an empty response must not count as a responder selection"
    );
}

/// 5. `close_connection` closes after the response; `follow_up_expected`
///    keeps reading.
#[tokio::test]
async fn close_and_follow_up_flags_change_connection_semantics() {
    let close_port = free_port();
    let follow_port = free_port();
    let close_bytes = b"HTTP/1.1 200 OK\r\nServer: close\r\nContent-Length: 0\r\n\r\n";
    let follow_bytes = b"HTTP/1.1 200 OK\r\nServer: follow\r\nContent-Length: 0\r\n\r\n";

    let bindings: Vec<PortResponderBinding> = vec![
        (
            close_port,
            Some(Arc::new(FakeResponder::new("close", close_bytes).close())
                as Arc<dyn HoneypotResponder>),
        ),
        (
            follow_port,
            Some(
                Arc::new(FakeResponder::new("follow", follow_bytes).follow_up())
                    as Arc<dyn HoneypotResponder>,
            ),
        ),
    ];

    let running = start_listener(test_config("responder"), bindings, None).await;

    // `close_connection = true`: the server sends the response, then FIN.
    let mut closing = TcpStream::connect(("127.0.0.1", close_port))
        .await
        .expect("connect close port");
    closing.write_all(HTTP_PROBE).await.unwrap();
    let received = read_at_least(&mut closing, close_bytes.len(), Duration::from_secs(2)).await;
    assert_eq!(received, close_bytes);
    let mut tail = [0u8; 1];
    let after = tokio::time::timeout(Duration::from_secs(2), closing.read(&mut tail)).await;
    assert!(
        matches!(after, Ok(Ok(0))),
        "close_connection must close the socket after the response: {after:?}"
    );
    drop(closing);

    // `follow_up_expected = true`: the server keeps reading after the write.
    let mut following = TcpStream::connect(("127.0.0.1", follow_port))
        .await
        .expect("connect follow port");
    following.write_all(HTTP_PROBE).await.unwrap();
    let received = read_at_least(&mut following, follow_bytes.len(), Duration::from_secs(2)).await;
    assert_eq!(received, follow_bytes);

    following
        .write_all(b"GET /second HTTP/1.1\r\nHost: honeypot\r\n\r\n")
        .await
        .expect("write follow-up");
    let mut tail = [0u8; 1];
    let after = tokio::time::timeout(Duration::from_millis(300), following.read(&mut tail)).await;
    assert!(
        after.is_err(),
        "a follow-up responder must keep the connection open and reading: {after:?}"
    );
    drop(following);

    running.stop().await;
}

/// 6. An open AI circuit returns the configured fallback, not a hang or an
///    error and not the responder's bytes.
#[tokio::test]
async fn open_ai_circuit_uses_the_configured_fallback() {
    let budget = AiResponderBudget::new(AiBudgetConfig {
        max_provider_failures: 1,
        ..Default::default()
    })
    .expect("budget");
    budget.circuit_breaker.record_failure();
    assert!(budget.circuit_breaker.is_open());

    let port = free_port();
    let binding = (
        port,
        Some(Arc::new(FakeResponder::new(
            "ai_fake",
            b"must-not-be-sent-by-an-open-circuit",
        )) as Arc<dyn HoneypotResponder>),
    );
    let running = start_listener(
        test_config("responder"),
        vec![binding],
        Some(Arc::new(budget)),
    )
    .await;

    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client.write_all(HTTP_PROBE).await.unwrap();
    let expected = synvoid_honeypot::ai_budget::fallback_response("http");
    let received = read_at_least(&mut client, expected.len(), Duration::from_secs(2)).await;
    drop(client);
    running.stop().await;

    assert_eq!(
        received, expected,
        "an open AI circuit must send the configured fallback response"
    );
}

/// A responder slower than the connection's read budget must not delay the
/// banner fallback; the timeout is metric-visible.
#[tokio::test]
async fn slow_responder_times_out_to_the_banner_with_an_error_metric() {
    let (recorder, store) = TestRecorder::new();
    let _guard = metrics::set_default_local_recorder(&recorder);

    let port = free_port();
    let binding = (
        port,
        Some(
            Arc::new(FakeResponder::new("slow", b"too-late").slow(Duration::from_secs(5)))
                as Arc<dyn HoneypotResponder>,
        ),
    );
    let mut config = test_config("responder");
    config.read_timeout_ms = 100;

    let running = start_listener(config, vec![binding], None).await;

    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client.write_all(HTTP_PROBE).await.unwrap();
    let received = read_at_least(&mut client, HTTP_BANNER.len(), Duration::from_secs(2)).await;
    drop(client);
    running.stop().await;

    assert_eq!(
        received, HTTP_BANNER,
        "a timed-out responder must fall back to the detector banner"
    );
    assert!(
        read_counter(&store, "honeypot_responder_error_total") >= 1,
        "the responder timeout must be counted as an error"
    );
    assert!(
        read_counter(&store, "honeypot_responder_empty_fallback_total") >= 1,
        "the timeout fallback must be counted"
    );
}

// ---------------------------------------------------------------------------
// Registry wiring
// ---------------------------------------------------------------------------

/// The runner builds a real registry: exact `auto` ports resolve to the
/// protocol-aware `default` responder, and service keys resolve to the
/// built-in vulnerable-app responders.
#[tokio::test]
async fn runner_builds_the_builtin_responder_registry() {
    let auto_port = free_port();
    let ssh_port = free_port();
    let config = PortHoneypotConfig {
        stable_ports: vec![
            StablePortConfig {
                port: auto_port,
                service: "auto".to_string(),
                responder: "default".to_string(),
            },
            StablePortConfig {
                port: ssh_port,
                service: "ssh".to_string(),
                responder: "default".to_string(),
            },
        ],
        ..test_config("banner")
    };

    let runner = PortHoneypotRunner::new(config).expect("runner");
    let selections = runner.port_manager().select_ports();
    assert_eq!(selections.len(), 2);

    let auto = selections
        .iter()
        .find(|(port, _)| *port == auto_port)
        .expect("auto port selected");
    assert_eq!(auto.1.name(), "default");

    let ssh = selections
        .iter()
        .find(|(port, _)| *port == ssh_port)
        .expect("ssh port selected");
    assert_eq!(ssh.1.name(), "vulnerable_ubuntu");
}

struct DummyAiResponder;

#[async_trait]
impl AiResponder for DummyAiResponder {
    async fn generate_response(
        &self,
        _prompt: &str,
        _context: &HoneypotContext,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        Ok("dummy".to_string())
    }

    fn clone_box(&self) -> Box<dyn AiResponder> {
        Box::new(Self)
    }
}

fn config_with_ai(port: u16, mode: AiResponderMode) -> PortHoneypotConfig {
    PortHoneypotConfig {
        stable_ports: vec![StablePortConfig {
            port,
            service: "ai_http".to_string(),
            responder: "default".to_string(),
        }],
        ai_config: Some(AiConfig {
            mode,
            provider: "dummy".to_string(),
            endpoint: None,
            api_key: None,
            model: "dummy".to_string(),
            timeout_secs: 1,
            system_prompt: None,
            budget: AiBudgetConfig::default(),
        }),
        ..test_config("responder")
    }
}

/// AI responders are registered only when the mode is enabled *and* the
/// embedding application supplies one.
#[tokio::test]
async fn ai_responders_are_gated_by_mode_and_supplied_provider() {
    let port = free_port();

    let enabled = PortHoneypotRunner::new_with_ai_responder(
        config_with_ai(port, AiResponderMode::LocalModelOnly),
        Arc::new(DummyAiResponder),
    )
    .expect("runner with AI");
    let selections = enabled.port_manager().select_ports();
    assert_eq!(selections[0].1.name(), "ai_http");

    // Enabled mode but no supplied responder: fall back to `default`.
    let unsupplied = PortHoneypotRunner::new(config_with_ai(port, AiResponderMode::LocalModelOnly))
        .expect("runner without AI");
    let selections = unsupplied.port_manager().select_ports();
    assert_eq!(selections[0].1.name(), "default");

    // Supplied, but AI is disabled by configuration: never registered.
    let disabled = PortHoneypotRunner::new_with_ai_responder(
        config_with_ai(port, AiResponderMode::Disabled),
        Arc::new(DummyAiResponder),
    )
    .expect("runner with disabled AI");
    let selections = disabled.port_manager().select_ports();
    assert_eq!(selections[0].1.name(), "default");
}
