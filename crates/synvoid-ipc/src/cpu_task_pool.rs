//! Async CPU task connection pool (shared by every consumer of the CPU worker).
//!
//! Extracted verbatim from `synvoid-static-files::client` in Phase 03 so the
//! upload YARA lane and the static/transform lane share one accounting path
//! instead of duplicating it. `synvoid-static-files` is now a thin wrapper over
//! this module.
//!
//! Semantics retained from the original implementation:
//!
//! - at most one in-flight request per connection for `CpuTaskKind::YaraScan`
//!   (expensive scans must not head-of-line block other task kinds);
//! - a connection is a spawned driver task multiplexing a single framed IPC
//!   stream with a per-request `oneshot`;
//! - timeouts cancel the remote task when the connection is still healthy and
//!   quarantine the connection otherwise;
//! - pool limits come from `SYNVOID_CPU_TASK_POOL_MAX_CONNECTIONS` /
//!   `SYNVOID_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION`.
//!
//! Metric names keep the historical `synvoid.static.cpu_offload.*` prefix:
//! renaming them is an operator-visible change outside this phase, and the
//! counters describe the same worker pool regardless of consumer.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use metrics::{counter, gauge};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::ipc_transport::IpcEndpoint;
use crate::Message;

pub const DEFAULT_CPU_TASK_POOL_MAX_CONNECTIONS: usize = 4;
pub const DEFAULT_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION: usize = 1;
pub const CPU_TASK_POOL_MAX_CONNECTIONS_ENV: &str = "SYNVOID_CPU_TASK_POOL_MAX_CONNECTIONS";
pub const CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION_ENV: &str =
    "SYNVOID_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION";

/// Default CPU task payload cap. Mirrors the worker's
/// `CpuTaskLimits::max_payload_bytes` default so a client can bound a request
/// before sending it instead of learning the limit from a rejection.
pub const DEFAULT_CPU_TASK_MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Envelope reserve for a YARA scan request: framing, request/response ids,
/// site id, category labels, timestamp, nonce, and HMAC.
///
/// The worker's payload estimate for `YaraScan` counts
/// `site_id + body + excluded_categories`; this reserve keeps a body at the
/// lane bound inside [`DEFAULT_CPU_TASK_MAX_PAYLOAD_BYTES`].
pub const CPU_YARA_REQUEST_HEADER_RESERVE_BYTES: usize = 64 * 1024;

/// Largest upload body the CPU YARA lane accepts in one scan call: the CPU
/// task payload cap minus the named request-header reserve.
pub const CPU_YARA_MAX_SCAN_INPUT_BYTES: usize =
    DEFAULT_CPU_TASK_MAX_PAYLOAD_BYTES - CPU_YARA_REQUEST_HEADER_RESERVE_BYTES;

/// Bodies larger than this are staged in a trusted temp file
/// (`file_payload_path`) so the request frame stays below
/// [`crate::ipc_signed::MAX_IPC_MESSAGE_SIZE`]. The worker reads and removes
/// the file; the file-backed path is supported for `YaraScan` payloads.
pub const CPU_TASK_FILE_BACKED_PAYLOAD_THRESHOLD_BYTES: usize = 256 * 1024;

/// Declared `payload_size_limit` for a YARA scan body of `body_len` bytes.
///
/// Unlike the request frame, the CPU worker's payload accounting is not capped
/// by [`crate::ipc_signed::MAX_IPC_MESSAGE_SIZE`]; it is capped by the worker's
/// `max_payload_bytes`. The declared limit therefore carries the body plus the
/// envelope reserve, clamped to the payload cap.
pub fn cpu_yara_payload_size_limit(body_len: usize) -> u64 {
    (body_len as u64)
        .saturating_add(CPU_YARA_REQUEST_HEADER_RESERVE_BYTES as u64)
        .min(DEFAULT_CPU_TASK_MAX_PAYLOAD_BYTES as u64)
}

static GLOBAL_ASYNC_CPU_OFFLOAD_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_ASYNC_CPU_OFFLOAD_EVICTIONS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_ASYNC_CPU_OFFLOAD_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_ASYNC_CPU_OFFLOAD_SUBMISSIONS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_ASYNC_CPU_OFFLOAD_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_ASYNC_CPU_OFFLOAD_REJECTIONS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_ASYNC_CPU_OFFLOAD_FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// Pool sizing. Defaults are the historical values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTaskPoolLimits {
    pub max_connections: usize,
    pub max_in_flight_per_connection: usize,
}

impl Default for CpuTaskPoolLimits {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_CPU_TASK_POOL_MAX_CONNECTIONS,
            max_in_flight_per_connection: DEFAULT_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION,
        }
    }
}

impl CpuTaskPoolLimits {
    pub fn from_env_or_default() -> Self {
        Self::from_values(
            std::env::var(CPU_TASK_POOL_MAX_CONNECTIONS_ENV)
                .ok()
                .as_deref(),
            std::env::var(CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION_ENV)
                .ok()
                .as_deref(),
        )
    }

    pub fn from_values(max_connections: Option<&str>, max_in_flight: Option<&str>) -> Self {
        let max_connections = max_connections
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_CPU_TASK_POOL_MAX_CONNECTIONS)
            .max(1);
        let max_in_flight_per_connection = max_in_flight
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION)
            .max(1);

        Self {
            max_connections,
            max_in_flight_per_connection,
        }
    }
}

/// Failure modes of a pooled CPU task submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpuTaskDispatchError {
    ConnectionFailed(String),
    SendFailed(String),
    ReceiveFailed(String),
    Timeout,
    /// All connections are busy and the acquire deadline elapsed.
    Backpressure(String),
}

impl std::fmt::Display for CpuTaskDispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectionFailed(e) => write!(f, "connection failed: {e}"),
            Self::SendFailed(e) => write!(f, "send failed: {e}"),
            Self::ReceiveFailed(e) => write!(f, "receive failed: {e}"),
            Self::Timeout => write!(f, "CPU task timed out"),
            Self::Backpressure(e) => write!(f, "CPU task pool saturated: {e}"),
        }
    }
}

impl std::error::Error for CpuTaskDispatchError {}

/// Pool counters for one client instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTaskPoolStats {
    pub active_in_flight: usize,
    pub pooled_connections: usize,
    pub evictions: u64,
}

/// Process-wide CPU offload counters (surfaced by worker telemetry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalCpuOffloadStats {
    pub active_in_flight: usize,
    pub pooled_connections: usize,
    pub evictions: u64,
    pub submissions: u64,
    pub timeouts: u64,
    pub rejections: u64,
    pub fallbacks: u64,
}

pub fn get_global_cpu_offload_stats() -> GlobalCpuOffloadStats {
    GlobalCpuOffloadStats {
        active_in_flight: GLOBAL_ASYNC_CPU_OFFLOAD_IN_FLIGHT.load(Ordering::Acquire),
        pooled_connections: GLOBAL_ASYNC_CPU_OFFLOAD_CONNECTIONS.load(Ordering::Acquire),
        evictions: GLOBAL_ASYNC_CPU_OFFLOAD_EVICTIONS.load(Ordering::Acquire),
        submissions: GLOBAL_ASYNC_CPU_OFFLOAD_SUBMISSIONS.load(Ordering::Acquire),
        timeouts: GLOBAL_ASYNC_CPU_OFFLOAD_TIMEOUTS.load(Ordering::Acquire),
        rejections: GLOBAL_ASYNC_CPU_OFFLOAD_REJECTIONS.load(Ordering::Acquire),
        fallbacks: GLOBAL_ASYNC_CPU_OFFLOAD_FALLBACKS.load(Ordering::Acquire),
    }
}

pub fn record_cpu_offload_submission() {
    GLOBAL_ASYNC_CPU_OFFLOAD_SUBMISSIONS.fetch_add(1, Ordering::AcqRel);
    counter!("synvoid.static.cpu_offload.submissions").increment(1);
}

pub fn record_cpu_offload_timeout() {
    GLOBAL_ASYNC_CPU_OFFLOAD_TIMEOUTS.fetch_add(1, Ordering::AcqRel);
    counter!("synvoid.static.cpu_offload.task_timeouts").increment(1);
}

pub fn record_cpu_offload_rejection() {
    GLOBAL_ASYNC_CPU_OFFLOAD_REJECTIONS.fetch_add(1, Ordering::AcqRel);
    counter!("synvoid.static.cpu_offload.task_rejections").increment(1);
}

pub fn record_cpu_offload_fallback() {
    GLOBAL_ASYNC_CPU_OFFLOAD_FALLBACKS.fetch_add(1, Ordering::AcqRel);
    counter!("synvoid.static.cpu_offload.fallbacks").increment(1);
}

enum CpuTaskCommand {
    Submit {
        request: Box<Message>,
        response_tx: oneshot::Sender<Result<Message, CpuTaskDispatchError>>,
    },
    Cancel {
        request_id: u64,
        task_kind: crate::CpuTaskKind,
    },
}

/// One multiplexed connection to the CPU worker.
pub struct CpuTaskConnection {
    command_tx: mpsc::UnboundedSender<CpuTaskCommand>,
    closed: Arc<AtomicBool>,
    in_flight: AtomicUsize,
}

impl CpuTaskConnection {
    pub async fn connect(socket_path: &std::path::Path) -> Result<Arc<Self>, CpuTaskDispatchError> {
        let socket_name = socket_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("static-worker");
        let endpoint = IpcEndpoint::new(socket_name);
        let stream = endpoint
            .connect()
            .await
            .map_err(|e| CpuTaskDispatchError::ConnectionFailed(e.to_string()))?;
        let signer = stream.signer();
        let transport = stream.into_inner();
        let (read_half, write_half) = tokio::io::split(transport);
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let connection = Arc::new(Self {
            command_tx,
            closed: closed.clone(),
            in_flight: AtomicUsize::new(0),
        });

        tokio::spawn(run_cpu_task_connection_driver(
            read_half, write_half, signer, command_rx, closed,
        ));

        Ok(connection)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn submit(
        &self,
        request: Message,
    ) -> Result<oneshot::Receiver<Result<Message, CpuTaskDispatchError>>, CpuTaskDispatchError>
    {
        if self.is_closed() {
            return Err(CpuTaskDispatchError::ConnectionFailed(
                "CPU task connection is closed".to_string(),
            ));
        }

        let (response_tx, response_rx) = oneshot::channel();
        self.command_tx
            .send(CpuTaskCommand::Submit {
                request: Box::new(request),
                response_tx,
            })
            .map_err(|_| {
                self.closed.store(true, Ordering::Release);
                CpuTaskDispatchError::ConnectionFailed(
                    "CPU task connection driver is no longer available".to_string(),
                )
            })?;
        Ok(response_rx)
    }

    /// Submit one request and wait for its response within `timeout_ms`.
    /// A timeout cancels the remote task; an unhealthy connection is closed.
    pub async fn submit_with_timeout(
        &self,
        request: Message,
        request_id: u64,
        task_kind: crate::CpuTaskKind,
        timeout_ms: u64,
    ) -> Result<Message, CpuTaskDispatchError> {
        let response_rx = self.submit(request)?;

        match tokio::time::timeout(Duration::from_millis(timeout_ms), response_rx).await {
            Ok(Ok(Ok(message))) => Ok(message),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err(CpuTaskDispatchError::ReceiveFailed(
                "CPU task response channel closed".to_string(),
            )),
            Err(_) => {
                if !self.cancel(request_id, task_kind) {
                    self.closed.store(true, Ordering::Release);
                }
                Err(CpuTaskDispatchError::Timeout)
            }
        }
    }

    fn cancel(&self, request_id: u64, task_kind: crate::CpuTaskKind) -> bool {
        if self.is_closed() {
            return false;
        }

        match self.command_tx.send(CpuTaskCommand::Cancel {
            request_id,
            task_kind,
        }) {
            Ok(()) => true,
            Err(_) => {
                self.closed.store(true, Ordering::Release);
                false
            }
        }
    }
}

/// Write one signed or plain IPC frame. Public so connection-level test
/// harnesses can drive the same framing the driver uses.
pub async fn send_framed_cpu_task_message<W>(
    writer: &mut W,
    signer: Option<&Arc<crate::IpcSigner>>,
    message: &Message,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if let Some(signer) = signer {
        let data = crate::SignedIpcMessage::serialize_signed(message, signer)?;
        writer.write_all(&data).await?;
        writer.flush().await?;
        Ok(())
    } else {
        crate::ipc_framing::write_message(writer, message).await
    }
}

/// Read one signed or plain IPC frame. Public for the same reason as
/// [`send_framed_cpu_task_message`].
pub async fn recv_framed_cpu_task_message<R>(
    reader: &mut R,
    signer: Option<&Arc<crate::IpcSigner>>,
    buffer: &mut Vec<u8>,
) -> io::Result<Option<Message>>
where
    R: AsyncRead + Unpin,
{
    if let Some(signer) = signer {
        let mut len_buf = [0u8; 4];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }

        let total_len = u32::from_be_bytes(len_buf) as usize;
        if total_len > crate::ipc_signed::MAX_IPC_MESSAGE_SIZE {
            crate::ipc_signed::increment_oversized_rejected();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "signed message too large",
            ));
        }

        let mut raw = vec![0u8; total_len];
        reader
            .read_exact(&mut raw)
            .await
            .map_err(io::Error::other)?;
        let mut framed = Vec::with_capacity(4 + raw.len());
        framed.extend_from_slice(&len_buf);
        framed.extend_from_slice(&raw);
        crate::SignedIpcMessage::deserialize_signed(&framed, signer).map(Some)
    } else {
        crate::ipc_framing::read_message(reader, buffer).await
    }
}

fn cpu_task_message_request_id(message: &Message) -> Option<u64> {
    match message {
        Message::MinifyRequest { request_id, .. }
        | Message::PoisonImageRequest { request_id, .. }
        | Message::GetCompressedRequest { request_id, .. }
        | Message::CpuTaskRequest { request_id, .. }
        | Message::MinifyResponse { request_id, .. }
        | Message::MinifyError { request_id, .. }
        | Message::PoisonImageResponse { request_id, .. }
        | Message::PoisonImageError { request_id, .. }
        | Message::GetCompressedResponse { request_id, .. }
        | Message::CpuTaskResponse { request_id, .. }
        | Message::CpuTaskError { request_id, .. } => Some(*request_id),
        _ => None,
    }
}

async fn close_and_drain_cpu_task_connection(
    closed: &Arc<AtomicBool>,
    pending: &std::sync::Mutex<
        std::collections::HashMap<u64, oneshot::Sender<Result<Message, CpuTaskDispatchError>>>,
    >,
    error: CpuTaskDispatchError,
) {
    closed.store(true, Ordering::Release);
    let drained = {
        let mut guard = pending.lock().unwrap_or_else(|e| e.into_inner());
        guard.drain().collect::<Vec<_>>()
    };

    for (_, sender) in drained {
        let _ = sender.send(Err(error.clone()));
    }
}

async fn handle_cpu_task_command<W>(
    command: CpuTaskCommand,
    writer: &mut W,
    signer: Option<&Arc<crate::IpcSigner>>,
    pending: &std::sync::Mutex<
        std::collections::HashMap<u64, oneshot::Sender<Result<Message, CpuTaskDispatchError>>>,
    >,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    match command {
        CpuTaskCommand::Submit {
            request,
            response_tx,
        } => {
            let Some(request_id) = cpu_task_message_request_id(&request) else {
                let _ = response_tx.send(Err(CpuTaskDispatchError::SendFailed(
                    "CPU task request missing request_id".to_string(),
                )));
                return Ok(());
            };

            {
                let mut guard = pending.lock().unwrap_or_else(|e| e.into_inner());
                guard.insert(request_id, response_tx);
            }

            if let Err(e) = send_framed_cpu_task_message(writer, signer, &request).await {
                if let Some(sender) = pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&request_id)
                {
                    let _ = sender.send(Err(CpuTaskDispatchError::SendFailed(e.to_string())));
                }
                return Err(e);
            }
            Ok(())
        }
        CpuTaskCommand::Cancel {
            request_id,
            task_kind,
        } => {
            let _ = pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&request_id);

            let cancel = Message::CpuTaskCancel {
                request_id,
                task_kind,
            };
            send_framed_cpu_task_message(writer, signer, &cancel).await
        }
    }
}

async fn run_cpu_task_connection_driver<R, W>(
    mut read_half: R,
    mut write_half: W,
    signer: Option<Arc<crate::IpcSigner>>,
    mut command_rx: mpsc::UnboundedReceiver<CpuTaskCommand>,
    closed: Arc<AtomicBool>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let pending: std::sync::Mutex<
        std::collections::HashMap<u64, oneshot::Sender<Result<Message, CpuTaskDispatchError>>>,
    > = std::sync::Mutex::new(std::collections::HashMap::new());
    let mut read_buffer = Vec::with_capacity(64 * 1024);
    let mut commands_closed = false;

    loop {
        if closed.load(Ordering::Acquire) {
            break;
        }

        let pending_empty = pending.lock().unwrap_or_else(|e| e.into_inner()).is_empty();

        if pending_empty {
            if commands_closed {
                break;
            }

            match command_rx.recv().await {
                Some(command) => {
                    if let Err(e) =
                        handle_cpu_task_command(command, &mut write_half, signer.as_ref(), &pending)
                            .await
                    {
                        close_and_drain_cpu_task_connection(
                            &closed,
                            &pending,
                            CpuTaskDispatchError::ReceiveFailed(e.to_string()),
                        )
                        .await;
                        break;
                    }
                }
                None => {
                    commands_closed = true;
                }
            }
            continue;
        }

        if commands_closed {
            match recv_framed_cpu_task_message(&mut read_half, signer.as_ref(), &mut read_buffer)
                .await
            {
                Ok(Some(message)) => {
                    if let Some(request_id) = cpu_task_message_request_id(&message) {
                        if let Some(sender) = pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&request_id)
                        {
                            let _ = sender.send(Ok(message));
                        }
                    }
                }
                Ok(None) => {
                    close_and_drain_cpu_task_connection(
                        &closed,
                        &pending,
                        CpuTaskDispatchError::ReceiveFailed(
                            "CPU task connection closed".to_string(),
                        ),
                    )
                    .await;
                    break;
                }
                Err(e) => {
                    close_and_drain_cpu_task_connection(
                        &closed,
                        &pending,
                        CpuTaskDispatchError::ReceiveFailed(e.to_string()),
                    )
                    .await;
                    break;
                }
            }
            continue;
        }

        tokio::select! {
            maybe_command = command_rx.recv() => {
                match maybe_command {
                    Some(command) => {
                        if let Err(e) = handle_cpu_task_command(
                            command,
                            &mut write_half,
                            signer.as_ref(),
                            &pending,
                        ).await {
                            close_and_drain_cpu_task_connection(
                                &closed,
                                &pending,
                                CpuTaskDispatchError::ReceiveFailed(e.to_string()),
                            ).await;
                            break;
                        }
                    }
                    None => {
                        commands_closed = true;
                    }
                }
            }
            message = recv_framed_cpu_task_message(
                &mut read_half,
                signer.as_ref(),
                &mut read_buffer,
            ) => {
                match message {
                    Ok(Some(message)) => {
                        if let Some(request_id) = cpu_task_message_request_id(&message) {
                            if let Some(sender) = pending
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&request_id)
                            {
                                let _ = sender.send(Ok(message));
                            }
                        }
                    }
                    Ok(None) => {
                        close_and_drain_cpu_task_connection(
                            &closed,
                            &pending,
                            CpuTaskDispatchError::ReceiveFailed(
                                "CPU task connection closed".to_string(),
                            ),
                        ).await;
                        break;
                    }
                    Err(e) => {
                        close_and_drain_cpu_task_connection(
                            &closed,
                            &pending,
                            CpuTaskDispatchError::ReceiveFailed(e.to_string()),
                        ).await;
                        break;
                    }
                }
            }
        }
    }

    closed.store(true, Ordering::Release);
    let drained = {
        let mut guard = pending.lock().unwrap_or_else(|e| e.into_inner());
        guard.drain().collect::<Vec<_>>()
    };
    for (_, sender) in drained {
        let _ = sender.send(Err(CpuTaskDispatchError::ReceiveFailed(
            "CPU task connection closed".to_string(),
        )));
    }
}

/// Bounded pool of [`CpuTaskConnection`]s to one CPU worker socket.
///
/// `Clone` shares the same connection set and accounting (the pool state is
/// behind `Arc`), so cloned clients do not double-count.
#[derive(Clone)]
pub struct CpuTaskConnectionPool {
    socket_path: PathBuf,
    max_connections: usize,
    max_in_flight_per_connection: usize,
    connections: Arc<tokio::sync::Mutex<Vec<Arc<CpuTaskConnection>>>>,
    total_in_flight: Arc<AtomicUsize>,
    evictions: Arc<AtomicU64>,
}

impl CpuTaskConnectionPool {
    pub fn new(
        socket_path: PathBuf,
        max_connections: usize,
        max_in_flight_per_connection: usize,
    ) -> Self {
        Self {
            socket_path,
            max_connections: max_connections.max(1),
            max_in_flight_per_connection: max_in_flight_per_connection.max(1),
            connections: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            total_in_flight: Arc::new(AtomicUsize::new(0)),
            evictions: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    /// Acquire a connection slot for `task_kind`, waiting up to
    /// `acquire_timeout_ms` for capacity.
    pub async fn acquire_for_task_kind(
        &self,
        task_kind: crate::CpuTaskKind,
        acquire_timeout_ms: u64,
    ) -> Result<Arc<CpuTaskConnection>, CpuTaskDispatchError> {
        let max_in_flight_for_task = match task_kind {
            // Keep expensive scans single-flight per connection to avoid
            // head-of-line blocking for other task types.
            crate::CpuTaskKind::YaraScan => 1,
            _ => self.max_in_flight_per_connection,
        };
        let start = std::time::Instant::now();

        loop {
            if start.elapsed().as_millis() as u64 > acquire_timeout_ms {
                record_cpu_offload_rejection();
                return Err(CpuTaskDispatchError::Backpressure(
                    "CPU task pool saturated while waiting for an available connection".to_string(),
                ));
            }

            if let Some(conn) = self.try_acquire_existing(max_in_flight_for_task).await {
                record_cpu_offload_submission();
                return Ok(conn);
            }

            if let Some(conn) = self.try_connect_new(max_in_flight_for_task).await? {
                record_cpu_offload_submission();
                return Ok(conn);
            }

            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    async fn try_acquire_existing(
        &self,
        max_in_flight_for_task: usize,
    ) -> Option<Arc<CpuTaskConnection>> {
        let guard = self.connections.lock().await;
        let mut best_conn: Option<&Arc<CpuTaskConnection>> = None;
        let mut best_depth = usize::MAX;

        for conn in guard.iter() {
            if conn.is_closed() {
                continue;
            }
            let depth = conn.in_flight.load(Ordering::Acquire);
            if depth < max_in_flight_for_task && depth < best_depth {
                best_depth = depth;
                best_conn = Some(conn);
            }
        }

        if let Some(conn) = best_conn {
            conn.in_flight.fetch_add(1, Ordering::AcqRel);
            let total = self.total_in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            GLOBAL_ASYNC_CPU_OFFLOAD_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
            gauge!("synvoid.static.cpu_offload.pool_in_flight").set(total as f64);
            return Some(conn.clone());
        }
        None
    }

    async fn try_connect_new(
        &self,
        max_in_flight_for_task: usize,
    ) -> Result<Option<Arc<CpuTaskConnection>>, CpuTaskDispatchError> {
        let can_create = {
            let guard = self.connections.lock().await;
            guard.len() < self.max_connections
        };
        if !can_create {
            return Ok(None);
        }
        let conn = CpuTaskConnection::connect(&self.socket_path).await?;

        let mut guard = self.connections.lock().await;
        if guard.len() < self.max_connections {
            conn.in_flight.store(1, Ordering::Release);
            guard.push(conn.clone());
            GLOBAL_ASYNC_CPU_OFFLOAD_CONNECTIONS.fetch_add(1, Ordering::AcqRel);
            gauge!("synvoid.static.cpu_offload.pool_connections").set(guard.len() as f64);
            let total = self.total_in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            GLOBAL_ASYNC_CPU_OFFLOAD_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
            gauge!("synvoid.static.cpu_offload.pool_in_flight").set(total as f64);
            Ok(Some(conn))
        } else if let Some(existing) = guard.iter().find(|c| {
            !c.is_closed() && c.in_flight.load(Ordering::Acquire) < max_in_flight_for_task
        }) {
            existing.in_flight.fetch_add(1, Ordering::AcqRel);
            let total = self.total_in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            GLOBAL_ASYNC_CPU_OFFLOAD_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
            gauge!("synvoid.static.cpu_offload.pool_in_flight").set(total as f64);
            Ok(Some(existing.clone()))
        } else {
            Ok(None)
        }
    }

    pub fn release(&self, conn: &CpuTaskConnection) {
        if conn
            .in_flight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1))
            .is_ok()
        {
            let _ = self
                .total_in_flight
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1));
            let _ = GLOBAL_ASYNC_CPU_OFFLOAD_IN_FLIGHT.fetch_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |v| v.checked_sub(1),
            );
            gauge!("synvoid.static.cpu_offload.pool_in_flight")
                .set(self.total_in_flight.load(Ordering::Acquire) as f64);
        }
    }

    pub async fn evict(&self, conn: &Arc<CpuTaskConnection>) {
        let mut guard = self.connections.lock().await;
        let before = guard.len();
        guard.retain(|candidate| !Arc::ptr_eq(candidate, conn));
        if guard.len() < before {
            self.evictions.fetch_add(1, Ordering::AcqRel);
            GLOBAL_ASYNC_CPU_OFFLOAD_EVICTIONS.fetch_add(1, Ordering::AcqRel);
            let _ = GLOBAL_ASYNC_CPU_OFFLOAD_CONNECTIONS.fetch_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |v| v.checked_sub(1),
            );
            counter!("synvoid.static.cpu_offload.pool_evictions").increment(1);
        }
        gauge!("synvoid.static.cpu_offload.pool_connections").set(guard.len() as f64);
    }

    pub async fn stats(&self) -> CpuTaskPoolStats {
        let guard = self.connections.lock().await;
        CpuTaskPoolStats {
            active_in_flight: self.total_in_flight.load(Ordering::Acquire),
            pooled_connections: guard.len(),
            evictions: self.evictions.load(Ordering::Acquire),
        }
    }
}

/// Probe whether a CPU worker is reachable.
///
/// Connects once and waits briefly for any frame; a live worker answers the
/// handshake or closes promptly. Used by startup to decide whether
/// `cpu_offload` can be realized.
pub async fn cpu_worker_reachable(socket_path: &std::path::Path) -> bool {
    let socket_name = socket_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("static-worker");

    let endpoint = IpcEndpoint::new(socket_name);
    if let Ok(mut ipc) = endpoint.connect().await {
        return ipc.recv_with_timeout::<Message>(100).await.is_ok();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_limits_use_defaults_when_env_missing() {
        let limits = CpuTaskPoolLimits::from_values(None, None);
        assert_eq!(
            limits.max_connections,
            DEFAULT_CPU_TASK_POOL_MAX_CONNECTIONS
        );
        assert_eq!(
            limits.max_in_flight_per_connection,
            DEFAULT_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION
        );
    }

    #[test]
    fn pool_limits_allow_multiple_in_flight_requests() {
        let limits = CpuTaskPoolLimits::from_values(Some("7"), Some("3"));
        assert_eq!(limits.max_connections, 7);
        assert_eq!(limits.max_in_flight_per_connection, 3);
    }

    #[test]
    fn pool_limits_clamp_invalid_or_zero_values() {
        let limits = CpuTaskPoolLimits::from_values(Some("0"), Some("not-a-number"));
        assert_eq!(limits.max_connections, 1);
        assert_eq!(
            limits.max_in_flight_per_connection,
            DEFAULT_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION
        );
    }

    #[tokio::test]
    async fn pool_stats_are_zero_for_a_fresh_pool() {
        let pool = CpuTaskConnectionPool::new(
            PathBuf::from("/tmp/nonexistent-cpu-worker.sock"),
            DEFAULT_CPU_TASK_POOL_MAX_CONNECTIONS,
            DEFAULT_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION,
        );
        let stats = pool.stats().await;
        assert_eq!(stats.active_in_flight, 0);
        assert_eq!(stats.pooled_connections, 0);
        assert_eq!(stats.evictions, 0);
    }

    #[test]
    fn yara_lane_bound_is_the_payload_cap_minus_the_named_reserve() {
        assert_eq!(
            CPU_YARA_MAX_SCAN_INPUT_BYTES + CPU_YARA_REQUEST_HEADER_RESERVE_BYTES,
            DEFAULT_CPU_TASK_MAX_PAYLOAD_BYTES
        );
        assert_eq!(CPU_YARA_MAX_SCAN_INPUT_BYTES, 64 * 1024 * 1024 - 64 * 1024);
    }

    #[test]
    fn exact_cap_scan_stays_within_the_cpu_payload_estimate() {
        // Mirrors the worker's YaraScan estimate: site_id + body + categories.
        // At the exact lane bound the declared limit is the payload cap, and
        // the envelope fields still fit inside the reserve.
        assert_eq!(
            cpu_yara_payload_size_limit(CPU_YARA_MAX_SCAN_INPUT_BYTES),
            DEFAULT_CPU_TASK_MAX_PAYLOAD_BYTES as u64
        );

        let site_id_len = "upload".len();
        let excluded_category_len = 0usize;
        assert!(
            CPU_YARA_MAX_SCAN_INPUT_BYTES + site_id_len + excluded_category_len
                <= DEFAULT_CPU_TASK_MAX_PAYLOAD_BYTES,
            "a scan at the lane bound must not exceed the worker payload cap"
        );
        assert!(
            CPU_YARA_MAX_SCAN_INPUT_BYTES + site_id_len
                <= cpu_yara_payload_size_limit(CPU_YARA_MAX_SCAN_INPUT_BYTES) as usize,
            "the reserve must cover the request envelope"
        );
    }

    #[test]
    fn inline_bodies_stay_below_the_ipc_frame_cap() {
        // Above the threshold the adapter stages the body in a trusted temp
        // file, so only inline requests must fit a single IPC frame. These are
        // constant invariants: assert them at compile time so they hold for
        // every build, not only when this test happens to run.
        const _: () = assert!(
            CPU_TASK_FILE_BACKED_PAYLOAD_THRESHOLD_BYTES < crate::ipc_signed::MAX_IPC_MESSAGE_SIZE
        );
        const _: () =
            assert!(CPU_TASK_FILE_BACKED_PAYLOAD_THRESHOLD_BYTES < CPU_YARA_MAX_SCAN_INPUT_BYTES);
    }
}
