use std::io;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tempfile::{Builder, NamedTempFile};

use synvoid_ipc::cpu_task_pool::{
    record_cpu_offload_rejection, record_cpu_offload_timeout,
    CpuTaskConnectionPool as AsyncCpuTaskConnectionPool,
    CpuTaskDispatchError as AsyncCpuTaskDispatchError, CpuTaskPoolLimits as AsyncCpuPoolLimits,
    CpuTaskPoolStats as AsyncCpuTaskPoolStats,
};
#[cfg(test)]
use synvoid_ipc::cpu_task_pool::{
    DEFAULT_CPU_TASK_MAX_IN_FLIGHT_PER_CONNECTION as DEFAULT_ASYNC_CPU_MAX_IN_FLIGHT_PER_CONNECTION,
    DEFAULT_CPU_TASK_POOL_MAX_CONNECTIONS as DEFAULT_ASYNC_CPU_POOL_MAX_CONNECTIONS,
};
use synvoid_ipc::ipc_transport::IpcEndpoint;
use synvoid_ipc::{IpcStream, Message};

// Phase 03: the async CPU task pool moved to `synvoid-ipc` so the upload YARA
// lane and this crate share one implementation. These re-exports keep the
// historical public names stable for existing callers.
pub use synvoid_ipc::cpu_task_pool::record_cpu_offload_fallback;
pub use synvoid_ipc::cpu_task_pool::{
    get_global_cpu_offload_stats as get_global_async_cpu_offload_stats,
    GlobalCpuOffloadStats as GlobalAsyncCpuOffloadStats,
};

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

fn connect_to_cpu_worker(socket_path: &PathBuf) -> io::Result<IpcStream> {
    use std::os::unix::net::UnixStream;
    let stream = UnixStream::connect(socket_path)?;
    stream.set_nonblocking(false).ok();
    Ok(IpcStream::new(stream))
}

#[cfg(windows)]
fn connect_to_cpu_worker(_socket_path: &PathBuf) -> io::Result<IpcStream> {
    let pipe_name = "\\\\.\\pipe\\synvoid-static-worker";

    let mut attempts = 0;
    let max_attempts = 10;

    loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(pipe_name)
        {
            Ok(handle) => {
                return Ok(IpcStream::new(handle));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && attempts < max_attempts => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
}

#[derive(Clone)]
pub struct MinifierClient {
    socket_path: PathBuf,
    timeout_ms: u64,
}

impl MinifierClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            timeout_ms: 5000,
        }
    }

    pub fn with_timeout(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn request_minify(
        &self,
        site_id: &str,
        location_identity: usize,
        path: &str,
        encoding: Option<&str>,
    ) -> Result<MinifyResult, MinifierClientError> {
        let mut ipc = connect_to_cpu_worker(&self.socket_path)
            .map_err(|e| MinifierClientError::ConnectionFailed(e.to_string()))?;

        let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let deadline_unix_ms = synvoid_utils::current_timestamp()
            .saturating_mul(1000)
            .saturating_add(self.timeout_ms);

        let request = Message::CpuTaskRequest {
            request_id,
            task_kind: synvoid_ipc::CpuTaskKind::Minify,
            priority: synvoid_ipc::CpuTaskPriority::Normal,
            policy: synvoid_ipc::CpuTaskPolicy::SkipTransform,
            deadline_unix_ms,
            payload_size_limit: 1024 * 1024,
            output_size_limit: 16 * 1024 * 1024,
            file_payload_path: None,
            payload: synvoid_ipc::CpuTaskPayload::Minify {
                site_id: site_id.to_string(),
                location_identity,
                path: path.to_string(),
                encoding: encoding.map(|s| s.to_string()),
            },
        };

        ipc.send(&request)
            .map_err(|e| MinifierClientError::SendFailed(e.to_string()))?;

        let start = std::time::Instant::now();
        loop {
            if start.elapsed().as_millis() as u64 > self.timeout_ms {
                send_cpu_task_cancel_sync(&mut ipc, request_id, synvoid_ipc::CpuTaskKind::Minify);
                record_cpu_offload_timeout();
                return Err(MinifierClientError::Timeout);
            }

            match ipc.recv(100) {
                Ok(Some(Message::MinifyResponse {
                    request_id: resp_id,
                    site_id: _,
                    path: _,
                    content,
                    content_type,
                    encoding: resp_encoding,
                    queued_encodings,
                })) => {
                    if resp_id == request_id {
                        return Ok(MinifyResult {
                            content: Bytes::from(content),
                            content_type,
                            encoding: resp_encoding,
                            queued_encodings,
                        });
                    }
                }
                Ok(Some(Message::CpuTaskResponse {
                    request_id: resp_id,
                    task_kind: synvoid_ipc::CpuTaskKind::Minify,
                    result:
                        synvoid_ipc::CpuTaskResult::Minify {
                            content,
                            content_type,
                            encoding: resp_encoding,
                            queued_encodings,
                            ..
                        },
                })) => {
                    if resp_id == request_id {
                        return Ok(MinifyResult {
                            content: Bytes::from(content),
                            content_type,
                            encoding: resp_encoding,
                            queued_encodings,
                        });
                    }
                }
                Ok(Some(Message::MinifyError {
                    request_id: resp_id,
                    error,
                })) => {
                    if resp_id == request_id {
                        return Err(MinifierClientError::MinificationFailed(error));
                    }
                }
                Ok(Some(Message::CpuTaskError {
                    request_id: resp_id,
                    code,
                    message,
                    ..
                })) => {
                    if resp_id == request_id {
                        return Err(map_cpu_task_error_for_minifier(code, message));
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(MinifierClientError::ReceiveFailed(e.to_string()));
                }
            }
        }
    }

    pub fn get_compressed(
        &self,
        site_id: &str,
        location_identity: usize,
        path: &str,
        encoding: &str,
    ) -> Result<Bytes, MinifierClientError> {
        let mut ipc = connect_to_cpu_worker(&self.socket_path)
            .map_err(|e| MinifierClientError::ConnectionFailed(e.to_string()))?;

        let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let deadline_unix_ms = synvoid_utils::current_timestamp()
            .saturating_mul(1000)
            .saturating_add(self.timeout_ms);

        let request = Message::CpuTaskRequest {
            request_id,
            task_kind: synvoid_ipc::CpuTaskKind::GetCompressed,
            priority: synvoid_ipc::CpuTaskPriority::Normal,
            policy: synvoid_ipc::CpuTaskPolicy::SkipTransform,
            deadline_unix_ms,
            payload_size_limit: 1024 * 1024,
            output_size_limit: 16 * 1024 * 1024,
            file_payload_path: None,
            payload: synvoid_ipc::CpuTaskPayload::GetCompressed {
                site_id: site_id.to_string(),
                location_identity,
                path: path.to_string(),
                encoding: encoding.to_string(),
            },
        };

        ipc.send(&request)
            .map_err(|e| MinifierClientError::SendFailed(e.to_string()))?;

        let start = std::time::Instant::now();
        loop {
            if start.elapsed().as_millis() as u64 > self.timeout_ms {
                send_cpu_task_cancel_sync(
                    &mut ipc,
                    request_id,
                    synvoid_ipc::CpuTaskKind::GetCompressed,
                );
                record_cpu_offload_timeout();
                return Err(MinifierClientError::Timeout);
            }

            match ipc.recv(100) {
                Ok(Some(Message::GetCompressedResponse {
                    request_id: resp_id,
                    content,
                })) => {
                    if resp_id == request_id {
                        return Ok(Bytes::from(content));
                    }
                }
                Ok(Some(Message::CpuTaskResponse {
                    request_id: resp_id,
                    task_kind: synvoid_ipc::CpuTaskKind::GetCompressed,
                    result: synvoid_ipc::CpuTaskResult::GetCompressed { content },
                })) => {
                    if resp_id == request_id {
                        return Ok(Bytes::from(content));
                    }
                }
                Ok(Some(Message::MinifyError {
                    request_id: resp_id,
                    error,
                })) => {
                    if resp_id == request_id {
                        return Err(MinifierClientError::MinificationFailed(error));
                    }
                }
                Ok(Some(Message::CpuTaskError {
                    request_id: resp_id,
                    code,
                    message,
                    ..
                })) => {
                    if resp_id == request_id {
                        return Err(map_cpu_task_error_for_minifier(code, message));
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(MinifierClientError::ReceiveFailed(e.to_string()));
                }
            }
        }
    }

    pub fn is_available(&self) -> bool {
        connect_to_cpu_worker(&self.socket_path).is_ok()
    }
}

#[derive(Debug)]
pub struct MinifyResult {
    pub content: Bytes,
    pub content_type: String,
    pub encoding: Option<String>,
    pub queued_encodings: Vec<String>,
}

#[derive(Debug)]
pub enum MinifierClientError {
    ConnectionFailed(String),
    SendFailed(String),
    ReceiveFailed(String),
    Timeout,
    Backpressure(String),
    PayloadTooLarge(String),
    InvalidRequest(String),
    MinificationFailed(String),
}

impl std::fmt::Display for MinifierClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MinifierClientError::ConnectionFailed(e) => write!(f, "Connection failed: {}", e),
            MinifierClientError::SendFailed(e) => write!(f, "Send failed: {}", e),
            MinifierClientError::ReceiveFailed(e) => write!(f, "Receive failed: {}", e),
            MinifierClientError::Timeout => write!(f, "Request timed out"),
            MinifierClientError::Backpressure(e) => write!(f, "CPU task backpressure: {}", e),
            MinifierClientError::PayloadTooLarge(e) => {
                write!(f, "CPU task payload/output too large: {}", e)
            }
            MinifierClientError::InvalidRequest(e) => write!(f, "Invalid CPU task request: {}", e),
            MinifierClientError::MinificationFailed(e) => write!(f, "Minification failed: {}", e),
        }
    }
}

impl std::error::Error for MinifierClientError {}

fn map_async_cpu_task_dispatch_error_for_minifier(
    err: AsyncCpuTaskDispatchError,
) -> MinifierClientError {
    match err {
        AsyncCpuTaskDispatchError::ConnectionFailed(e) => MinifierClientError::ConnectionFailed(e),
        AsyncCpuTaskDispatchError::SendFailed(e) => MinifierClientError::SendFailed(e),
        AsyncCpuTaskDispatchError::ReceiveFailed(e) => MinifierClientError::ReceiveFailed(e),
        AsyncCpuTaskDispatchError::Timeout => MinifierClientError::Timeout,
        AsyncCpuTaskDispatchError::Backpressure(e) => MinifierClientError::Backpressure(e),
    }
}

/// Bridge a pool-acquire failure into the minifier error surface, then into
/// each client's own surface (existing helpers below are unchanged).
fn map_pool_acquire_error(err: AsyncCpuTaskDispatchError) -> MinifierClientError {
    map_async_cpu_task_dispatch_error_for_minifier(err)
}

#[derive(Clone)]
pub struct AsyncMinifierClient {
    socket_path: PathBuf,
    timeout_ms: u64,
    pool: AsyncCpuTaskConnectionPool,
}

fn send_cpu_task_cancel_sync(
    ipc: &mut IpcStream,
    request_id: u64,
    task_kind: synvoid_ipc::CpuTaskKind,
) {
    if let Err(e) = ipc.send(&Message::CpuTaskCancel {
        request_id,
        task_kind,
    }) {
        tracing::warn!("CPU task cancel IPC send failed: {}", e);
    }
}

impl AsyncMinifierClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self::new_with_limits(socket_path, AsyncCpuPoolLimits::from_env_or_default())
    }

    fn new_with_limits(socket_path: PathBuf, limits: AsyncCpuPoolLimits) -> Self {
        Self {
            pool: AsyncCpuTaskConnectionPool::new(
                socket_path.clone(),
                limits.max_connections,
                limits.max_in_flight_per_connection,
            ),
            socket_path,
            timeout_ms: 5000,
        }
    }

    pub fn with_timeout(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request_wasm_transform(
        &self,
        site_id: &str,
        plugin_names: &[String],
        status_code: u16,
        body: Vec<u8>,
        env: std::collections::HashMap<String, String>,
        policy: synvoid_ipc::CpuTaskPolicy,
        timeout_ms: u64,
    ) -> Result<(u16, Vec<u8>), MinifierClientError> {
        let connection = self
            .pool
            .acquire_for_task_kind(synvoid_ipc::CpuTaskKind::WasmExecute, self.timeout_ms)
            .await
            .map_err(map_pool_acquire_error)?;

        let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let deadline_unix_ms = synvoid_utils::current_timestamp()
            .saturating_mul(1000)
            .saturating_add(timeout_ms);

        let payload_size = body.len();
        let request = Message::CpuTaskRequest {
            request_id,
            task_kind: synvoid_ipc::CpuTaskKind::WasmExecute,
            priority: synvoid_ipc::CpuTaskPriority::Normal,
            policy,
            deadline_unix_ms,
            payload_size_limit: (payload_size as u64).max(1024 * 1024),
            output_size_limit: (payload_size as u64 + 65536).max(2 * 1024 * 1024),
            file_payload_path: None,
            payload: synvoid_ipc::CpuTaskPayload::WasmTransformResponse {
                site_id: site_id.to_string(),
                plugin_names: plugin_names.to_vec(),
                status_code,
                body,
                env,
                timeout_ms,
            },
        };

        let response = match connection
            .submit_with_timeout(
                request,
                request_id,
                synvoid_ipc::CpuTaskKind::WasmExecute,
                timeout_ms,
            )
            .await
        {
            Ok(message) => message,
            Err(err) => {
                let is_timeout = matches!(err, AsyncCpuTaskDispatchError::Timeout);
                if is_timeout {
                    record_cpu_offload_timeout();
                }
                self.pool.release(&connection);
                self.pool.evict(&connection).await;
                return Err(map_async_cpu_task_dispatch_error_for_minifier(err));
            }
        };

        self.pool.release(&connection);

        match response {
            Message::CpuTaskResponse {
                result: synvoid_ipc::CpuTaskResult::WasmTransformResponse { status_code, body },
                ..
            } => Ok((status_code, body)),
            Message::CpuTaskError { message, .. } => {
                Err(MinifierClientError::MinificationFailed(message))
            }
            _ => Err(MinifierClientError::ReceiveFailed(
                "Unexpected response type".to_string(),
            )),
        }
    }

    pub async fn request_minify(
        &self,
        site_id: &str,
        location_identity: usize,
        path: &str,
        encoding: Option<&str>,
    ) -> Result<MinifyResult, MinifierClientError> {
        let connection = self
            .pool
            .acquire_for_task_kind(synvoid_ipc::CpuTaskKind::Minify, self.timeout_ms)
            .await
            .map_err(map_pool_acquire_error)?;

        let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let deadline_unix_ms = synvoid_utils::current_timestamp()
            .saturating_mul(1000)
            .saturating_add(self.timeout_ms);

        let request = Message::CpuTaskRequest {
            request_id,
            task_kind: synvoid_ipc::CpuTaskKind::Minify,
            priority: synvoid_ipc::CpuTaskPriority::Normal,
            policy: synvoid_ipc::CpuTaskPolicy::SkipTransform,
            deadline_unix_ms,
            payload_size_limit: 1024 * 1024,
            output_size_limit: 16 * 1024 * 1024,
            file_payload_path: None,
            payload: synvoid_ipc::CpuTaskPayload::Minify {
                site_id: site_id.to_string(),
                location_identity,
                path: path.to_string(),
                encoding: encoding.map(|s| s.to_string()),
            },
        };

        let response = match connection
            .submit_with_timeout(
                request,
                request_id,
                synvoid_ipc::CpuTaskKind::Minify,
                self.timeout_ms,
            )
            .await
        {
            Ok(message) => message,
            Err(err) => {
                let is_timeout = matches!(err, AsyncCpuTaskDispatchError::Timeout);
                if is_timeout {
                    record_cpu_offload_timeout();
                }
                self.pool.release(&connection);
                if is_timeout {
                    if connection.is_closed() {
                        self.pool.evict(&connection).await;
                    }
                } else {
                    self.pool.evict(&connection).await;
                }
                return Err(map_async_cpu_task_dispatch_error_for_minifier(err));
            }
        };

        self.pool.release(&connection);

        match response {
            Message::MinifyResponse {
                request_id: resp_id,
                site_id: _,
                path: _,
                content,
                content_type,
                encoding: resp_encoding,
                queued_encodings,
            } if resp_id == request_id => {
                return Ok(MinifyResult {
                    content: Bytes::from(content),
                    content_type,
                    encoding: resp_encoding,
                    queued_encodings,
                });
            }
            Message::CpuTaskResponse {
                request_id: resp_id,
                task_kind: synvoid_ipc::CpuTaskKind::Minify,
                result:
                    synvoid_ipc::CpuTaskResult::Minify {
                        content,
                        content_type,
                        encoding: resp_encoding,
                        queued_encodings,
                        ..
                    },
            } if resp_id == request_id => {
                return Ok(MinifyResult {
                    content: Bytes::from(content),
                    content_type,
                    encoding: resp_encoding,
                    queued_encodings,
                });
            }
            Message::MinifyError {
                request_id: resp_id,
                error,
            } if resp_id == request_id => {
                return Err(MinifierClientError::MinificationFailed(error));
            }
            Message::CpuTaskError {
                request_id: resp_id,
                code,
                message,
                ..
            } if resp_id == request_id => {
                return Err(map_cpu_task_error_for_minifier(code, message));
            }
            _ => {}
        }

        Err(MinifierClientError::ReceiveFailed(
            "CPU task response channel closed before matching response".to_string(),
        ))
    }

    pub async fn get_compressed(
        &self,
        site_id: &str,
        location_identity: usize,
        path: &str,
        encoding: &str,
    ) -> Result<Bytes, MinifierClientError> {
        let connection = self
            .pool
            .acquire_for_task_kind(synvoid_ipc::CpuTaskKind::GetCompressed, self.timeout_ms)
            .await
            .map_err(map_pool_acquire_error)?;

        let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let deadline_unix_ms = synvoid_utils::current_timestamp()
            .saturating_mul(1000)
            .saturating_add(self.timeout_ms);

        let request = Message::CpuTaskRequest {
            request_id,
            task_kind: synvoid_ipc::CpuTaskKind::GetCompressed,
            priority: synvoid_ipc::CpuTaskPriority::Normal,
            policy: synvoid_ipc::CpuTaskPolicy::SkipTransform,
            deadline_unix_ms,
            payload_size_limit: 1024 * 1024,
            output_size_limit: 16 * 1024 * 1024,
            file_payload_path: None,
            payload: synvoid_ipc::CpuTaskPayload::GetCompressed {
                site_id: site_id.to_string(),
                location_identity,
                path: path.to_string(),
                encoding: encoding.to_string(),
            },
        };

        let response = match connection
            .submit_with_timeout(
                request,
                request_id,
                synvoid_ipc::CpuTaskKind::GetCompressed,
                self.timeout_ms,
            )
            .await
        {
            Ok(message) => message,
            Err(err) => {
                let is_timeout = matches!(err, AsyncCpuTaskDispatchError::Timeout);
                if is_timeout {
                    record_cpu_offload_timeout();
                }
                self.pool.release(&connection);
                if is_timeout {
                    if connection.is_closed() {
                        self.pool.evict(&connection).await;
                    }
                } else {
                    self.pool.evict(&connection).await;
                }
                return Err(map_async_cpu_task_dispatch_error_for_minifier(err));
            }
        };

        self.pool.release(&connection);

        match response {
            Message::GetCompressedResponse {
                request_id: resp_id,
                content,
            } if resp_id == request_id => {
                return Ok(Bytes::from(content));
            }
            Message::CpuTaskResponse {
                request_id: resp_id,
                task_kind: synvoid_ipc::CpuTaskKind::GetCompressed,
                result: synvoid_ipc::CpuTaskResult::GetCompressed { content },
            } if resp_id == request_id => {
                return Ok(Bytes::from(content));
            }
            Message::MinifyError {
                request_id: resp_id,
                error,
            } if resp_id == request_id => {
                return Err(MinifierClientError::MinificationFailed(error));
            }
            Message::CpuTaskError {
                request_id: resp_id,
                code,
                message,
                ..
            } if resp_id == request_id => {
                return Err(map_cpu_task_error_for_minifier(code, message));
            }
            _ => {}
        }

        Err(MinifierClientError::ReceiveFailed(
            "CPU task response channel closed before matching response".to_string(),
        ))
    }

    pub async fn is_available(&self) -> bool {
        let socket_name = self
            .socket_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("static-worker");

        let endpoint = IpcEndpoint::new(socket_name);
        if let Ok(mut ipc) = endpoint.connect().await {
            return ipc.recv_with_timeout::<Message>(100).await.is_ok();
        }
        false
    }

    pub async fn pool_stats(&self) -> AsyncCpuTaskPoolStats {
        self.pool.stats().await
    }
}

static IMAGE_RIGHTS_REQUEST_ID: AtomicU64 = AtomicU64::new(1);
const FILE_BACKED_PAYLOAD_THRESHOLD_BYTES: usize = 256 * 1024;

#[derive(Debug)]
pub enum ImageRightsClientError {
    ConnectionFailed(String),
    SendFailed(String),
    ReceiveFailed(String),
    Timeout,
    Backpressure(String),
    PayloadTooLarge(String),
    InvalidRequest(String),
    MarkingFailed(String),
}

impl std::fmt::Display for ImageRightsClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImageRightsClientError::ConnectionFailed(e) => write!(f, "Connection failed: {}", e),
            ImageRightsClientError::SendFailed(e) => write!(f, "Send failed: {}", e),
            ImageRightsClientError::ReceiveFailed(e) => write!(f, "Receive failed: {}", e),
            ImageRightsClientError::Timeout => write!(f, "Request timed out"),
            ImageRightsClientError::Backpressure(e) => write!(f, "CPU task backpressure: {}", e),
            ImageRightsClientError::PayloadTooLarge(e) => {
                write!(f, "CPU task payload/output too large: {}", e)
            }
            ImageRightsClientError::InvalidRequest(e) => {
                write!(f, "Invalid CPU task request: {}", e)
            }
            ImageRightsClientError::MarkingFailed(e) => {
                write!(f, "Image rights marking failed: {}", e)
            }
        }
    }
}

fn map_cpu_task_error_for_minifier(
    code: synvoid_ipc::CpuTaskErrorCode,
    message: String,
) -> MinifierClientError {
    match code {
        synvoid_ipc::CpuTaskErrorCode::Timeout => {
            record_cpu_offload_timeout();
            MinifierClientError::Timeout
        }
        synvoid_ipc::CpuTaskErrorCode::QueueSaturated => {
            record_cpu_offload_rejection();
            MinifierClientError::Backpressure(message)
        }
        synvoid_ipc::CpuTaskErrorCode::PayloadTooLarge => {
            record_cpu_offload_rejection();
            MinifierClientError::PayloadTooLarge(message)
        }
        synvoid_ipc::CpuTaskErrorCode::InvalidRequest => {
            record_cpu_offload_rejection();
            MinifierClientError::InvalidRequest(message)
        }
        synvoid_ipc::CpuTaskErrorCode::InternalError => {
            MinifierClientError::MinificationFailed(message)
        }
    }
}

fn map_cpu_task_error_for_image_rights(
    code: synvoid_ipc::CpuTaskErrorCode,
    message: String,
) -> ImageRightsClientError {
    match code {
        synvoid_ipc::CpuTaskErrorCode::Timeout => {
            record_cpu_offload_timeout();
            ImageRightsClientError::Timeout
        }
        synvoid_ipc::CpuTaskErrorCode::QueueSaturated => {
            record_cpu_offload_rejection();
            ImageRightsClientError::Backpressure(message)
        }
        synvoid_ipc::CpuTaskErrorCode::PayloadTooLarge => {
            record_cpu_offload_rejection();
            ImageRightsClientError::PayloadTooLarge(message)
        }
        synvoid_ipc::CpuTaskErrorCode::InvalidRequest => {
            record_cpu_offload_rejection();
            ImageRightsClientError::InvalidRequest(message)
        }
        synvoid_ipc::CpuTaskErrorCode::InternalError => {
            ImageRightsClientError::MarkingFailed(message)
        }
    }
}

fn map_pool_acquire_error_for_image_rights(err: MinifierClientError) -> ImageRightsClientError {
    match err {
        MinifierClientError::ConnectionFailed(e) => ImageRightsClientError::ConnectionFailed(e),
        MinifierClientError::SendFailed(e) => ImageRightsClientError::SendFailed(e),
        MinifierClientError::ReceiveFailed(e) => ImageRightsClientError::ReceiveFailed(e),
        MinifierClientError::Timeout => ImageRightsClientError::Timeout,
        MinifierClientError::Backpressure(e) => ImageRightsClientError::Backpressure(e),
        MinifierClientError::PayloadTooLarge(e) => ImageRightsClientError::PayloadTooLarge(e),
        MinifierClientError::InvalidRequest(e) => ImageRightsClientError::InvalidRequest(e),
        MinifierClientError::MinificationFailed(e) => ImageRightsClientError::MarkingFailed(e),
    }
}

fn map_pool_acquire_error_for_yara(err: MinifierClientError) -> YaraScanClientError {
    match err {
        MinifierClientError::ConnectionFailed(e) => YaraScanClientError::ConnectionFailed(e),
        MinifierClientError::SendFailed(e) => YaraScanClientError::SendFailed(e),
        MinifierClientError::ReceiveFailed(e) => YaraScanClientError::ReceiveFailed(e),
        MinifierClientError::Timeout => YaraScanClientError::Timeout,
        MinifierClientError::Backpressure(e) => YaraScanClientError::Backpressure(e),
        MinifierClientError::PayloadTooLarge(e) => YaraScanClientError::PayloadTooLarge(e),
        MinifierClientError::InvalidRequest(e) => YaraScanClientError::InvalidRequest(e),
        MinifierClientError::MinificationFailed(e) => YaraScanClientError::ScanFailed(e),
    }
}

impl std::error::Error for ImageRightsClientError {}

#[derive(Clone)]
pub struct ImageRightsClient {
    socket_path: PathBuf,
    timeout_ms: u64,
    pool: AsyncCpuTaskConnectionPool,
}

impl ImageRightsClient {
    pub fn new(socket_path: PathBuf) -> Self {
        let limits = AsyncCpuPoolLimits::from_env_or_default();
        Self {
            pool: AsyncCpuTaskConnectionPool::new(
                socket_path.clone(),
                limits.max_connections,
                limits.max_in_flight_per_connection,
            ),
            socket_path,
            timeout_ms: 5000,
        }
    }

    pub fn with_timeout(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn mark_image_rights(
        &self,
        site_id: &str,
        body: Vec<u8>,
        last_modified: Option<String>,
        level: Option<String>,
        intensity: Option<f32>,
        seed: Option<u64>,
        max_dimension: Option<u32>,
        jpeg_quality: Option<u8>,
    ) -> Result<Vec<u8>, ImageRightsClientError> {
        let connection = self
            .pool
            .acquire_for_task_kind(synvoid_ipc::CpuTaskKind::PoisonImage, self.timeout_ms)
            .await
            .map_err(|err| map_pool_acquire_error_for_image_rights(map_pool_acquire_error(err)))?;

        let request_id = IMAGE_RIGHTS_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let deadline_unix_ms = synvoid_utils::current_timestamp()
            .saturating_mul(1000)
            .saturating_add(self.timeout_ms);
        let mut temp_payload_file: Option<NamedTempFile> = None;
        let (payload_body, file_payload_path) = if body.len() > FILE_BACKED_PAYLOAD_THRESHOLD_BYTES
        {
            let mut temp_file = match Builder::new()
                .prefix("synvoid-cpu-task-")
                .tempfile_in(std::env::temp_dir())
            {
                Ok(file) => file,
                Err(e) => {
                    self.pool.release(&connection);
                    return Err(ImageRightsClientError::SendFailed(e.to_string()));
                }
            };
            if let Err(e) = temp_file.write_all(&body) {
                self.pool.release(&connection);
                return Err(ImageRightsClientError::SendFailed(e.to_string()));
            }
            let payload_path = temp_file.path().to_string_lossy().to_string();
            temp_payload_file = Some(temp_file);
            (Vec::new(), Some(payload_path))
        } else {
            (body, None)
        };

        let request = synvoid_ipc::Message::CpuTaskRequest {
            request_id,
            task_kind: synvoid_ipc::CpuTaskKind::PoisonImage,
            priority: synvoid_ipc::CpuTaskPriority::Normal,
            policy: synvoid_ipc::CpuTaskPolicy::DegradeToInlineSmallOnly,
            deadline_unix_ms,
            payload_size_limit: 64 * 1024 * 1024,
            output_size_limit: 64 * 1024 * 1024,
            file_payload_path,
            payload: synvoid_ipc::CpuTaskPayload::PoisonImage {
                site_id: site_id.to_string(),
                body: payload_body,
                last_modified,
                level,
                intensity,
                seed,
                max_dimension,
                jpeg_quality,
            },
        };

        let _keep_file_until_response = temp_payload_file;

        let response = match connection
            .submit_with_timeout(
                request,
                request_id,
                synvoid_ipc::CpuTaskKind::PoisonImage,
                self.timeout_ms,
            )
            .await
        {
            Ok(message) => message,
            Err(err) => {
                let is_timeout = matches!(err, AsyncCpuTaskDispatchError::Timeout);
                if is_timeout {
                    record_cpu_offload_timeout();
                }
                self.pool.release(&connection);
                if is_timeout {
                    if connection.is_closed() {
                        self.pool.evict(&connection).await;
                    }
                } else {
                    self.pool.evict(&connection).await;
                }
                return Err(map_pool_acquire_error_for_image_rights(
                    map_async_cpu_task_dispatch_error_for_minifier(err),
                ));
            }
        };

        self.pool.release(&connection);

        match response {
            synvoid_ipc::Message::PoisonImageResponse {
                request_id: resp_id,
                poisoned_body,
            } if resp_id == request_id => {
                return Ok(poisoned_body);
            }
            synvoid_ipc::Message::CpuTaskResponse {
                request_id: resp_id,
                task_kind: synvoid_ipc::CpuTaskKind::PoisonImage,
                result: synvoid_ipc::CpuTaskResult::PoisonImage { poisoned_body },
            } if resp_id == request_id => {
                return Ok(poisoned_body);
            }
            synvoid_ipc::Message::PoisonImageError {
                request_id: resp_id,
                error,
            } if resp_id == request_id => {
                return Err(ImageRightsClientError::MarkingFailed(error));
            }
            synvoid_ipc::Message::CpuTaskError {
                request_id: resp_id,
                code,
                message,
                ..
            } if resp_id == request_id => {
                return Err(map_cpu_task_error_for_image_rights(code, message));
            }
            _ => {}
        }

        Err(ImageRightsClientError::ReceiveFailed(
            "CPU task response channel closed before matching response".to_string(),
        ))
    }

    pub async fn is_available(&self) -> bool {
        let socket_name = self
            .socket_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("static-worker");

        let endpoint = IpcEndpoint::new(socket_name);
        if let Ok(mut ipc) = endpoint.connect().await {
            return ipc
                .recv_with_timeout::<synvoid_ipc::Message>(100)
                .await
                .is_ok();
        }
        false
    }

    pub async fn pool_stats(&self) -> AsyncCpuTaskPoolStats {
        self.pool.stats().await
    }
}

static YARA_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub enum YaraScanClientError {
    ConnectionFailed(String),
    SendFailed(String),
    ReceiveFailed(String),
    Timeout,
    Backpressure(String),
    PayloadTooLarge(String),
    InvalidRequest(String),
    ScanFailed(String),
}

impl std::fmt::Display for YaraScanClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            YaraScanClientError::ConnectionFailed(e) => write!(f, "Connection failed: {}", e),
            YaraScanClientError::SendFailed(e) => write!(f, "Send failed: {}", e),
            YaraScanClientError::ReceiveFailed(e) => write!(f, "Receive failed: {}", e),
            YaraScanClientError::Timeout => write!(f, "Request timed out"),
            YaraScanClientError::Backpressure(e) => write!(f, "CPU task backpressure: {}", e),
            YaraScanClientError::PayloadTooLarge(e) => {
                write!(f, "CPU task payload/output too large: {}", e)
            }
            YaraScanClientError::InvalidRequest(e) => {
                write!(f, "Invalid CPU task request: {}", e)
            }
            YaraScanClientError::ScanFailed(e) => write!(f, "YARA scan failed: {}", e),
        }
    }
}

impl std::error::Error for YaraScanClientError {}

fn map_cpu_task_error_for_yara(
    code: synvoid_ipc::CpuTaskErrorCode,
    message: String,
) -> YaraScanClientError {
    match code {
        synvoid_ipc::CpuTaskErrorCode::Timeout => {
            record_cpu_offload_timeout();
            YaraScanClientError::Timeout
        }
        synvoid_ipc::CpuTaskErrorCode::QueueSaturated => {
            record_cpu_offload_rejection();
            YaraScanClientError::Backpressure(message)
        }
        synvoid_ipc::CpuTaskErrorCode::PayloadTooLarge => {
            record_cpu_offload_rejection();
            YaraScanClientError::PayloadTooLarge(message)
        }
        synvoid_ipc::CpuTaskErrorCode::InvalidRequest => {
            record_cpu_offload_rejection();
            YaraScanClientError::InvalidRequest(message)
        }
        synvoid_ipc::CpuTaskErrorCode::InternalError => YaraScanClientError::ScanFailed(message),
    }
}

#[derive(Clone)]
pub struct YaraScanClient {
    socket_path: PathBuf,
    timeout_ms: u64,
    pool: AsyncCpuTaskConnectionPool,
}

impl YaraScanClient {
    pub fn new(socket_path: PathBuf) -> Self {
        let limits = AsyncCpuPoolLimits::from_env_or_default();
        Self {
            pool: AsyncCpuTaskConnectionPool::new(
                socket_path.clone(),
                limits.max_connections,
                limits.max_in_flight_per_connection,
            ),
            socket_path,
            timeout_ms: 5000,
        }
    }

    pub fn with_timeout(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Scan bounded bytes with the CPU worker's loaded rule set.
    ///
    /// Phase 03: returns full match metadata (the jail `YaraMatchDto` shape),
    /// not rule names, so callers cannot observe which lane ran the scan.
    pub async fn scan_bytes(
        &self,
        site_id: &str,
        body: Vec<u8>,
        excluded_categories: Vec<String>,
    ) -> Result<Vec<synvoid_ipc::jail_protocol::YaraMatchDto>, YaraScanClientError> {
        let connection = self
            .pool
            .acquire_for_task_kind(synvoid_ipc::CpuTaskKind::YaraScan, self.timeout_ms)
            .await
            .map_err(|err| map_pool_acquire_error_for_yara(map_pool_acquire_error(err)))?;

        let request_id = YARA_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let deadline_unix_ms = synvoid_utils::current_timestamp()
            .saturating_mul(1000)
            .saturating_add(self.timeout_ms);
        let mut temp_payload_file: Option<NamedTempFile> = None;
        let (payload_body, file_payload_path) = if body.len() > FILE_BACKED_PAYLOAD_THRESHOLD_BYTES
        {
            let mut temp_file = match Builder::new()
                .prefix("synvoid-cpu-task-")
                .tempfile_in(std::env::temp_dir())
            {
                Ok(file) => file,
                Err(e) => {
                    self.pool.release(&connection);
                    return Err(YaraScanClientError::SendFailed(e.to_string()));
                }
            };
            if let Err(e) = temp_file.write_all(&body) {
                self.pool.release(&connection);
                return Err(YaraScanClientError::SendFailed(e.to_string()));
            }
            let payload_path = temp_file.path().to_string_lossy().to_string();
            temp_payload_file = Some(temp_file);
            (Vec::new(), Some(payload_path))
        } else {
            (body, None)
        };

        let request = synvoid_ipc::Message::CpuTaskRequest {
            request_id,
            task_kind: synvoid_ipc::CpuTaskKind::YaraScan,
            priority: synvoid_ipc::CpuTaskPriority::High,
            policy: synvoid_ipc::CpuTaskPolicy::FailClosed,
            deadline_unix_ms,
            payload_size_limit: 64 * 1024 * 1024,
            output_size_limit: 4 * 1024 * 1024,
            file_payload_path,
            payload: synvoid_ipc::CpuTaskPayload::YaraScan {
                site_id: site_id.to_string(),
                body: payload_body,
                excluded_categories,
            },
        };

        let _keep_file_until_response = temp_payload_file;

        let response = match connection
            .submit_with_timeout(
                request,
                request_id,
                synvoid_ipc::CpuTaskKind::YaraScan,
                self.timeout_ms,
            )
            .await
        {
            Ok(message) => message,
            Err(err) => {
                let is_timeout = matches!(err, AsyncCpuTaskDispatchError::Timeout);
                if is_timeout {
                    record_cpu_offload_timeout();
                }
                self.pool.release(&connection);
                if is_timeout {
                    if connection.is_closed() {
                        self.pool.evict(&connection).await;
                    }
                } else {
                    self.pool.evict(&connection).await;
                }
                return Err(map_pool_acquire_error_for_yara(
                    map_async_cpu_task_dispatch_error_for_minifier(err),
                ));
            }
        };

        self.pool.release(&connection);

        match response {
            synvoid_ipc::Message::CpuTaskResponse {
                request_id: resp_id,
                task_kind: synvoid_ipc::CpuTaskKind::YaraScan,
                result: synvoid_ipc::CpuTaskResult::YaraScan { matches },
            } if resp_id == request_id => {
                return Ok(matches);
            }
            synvoid_ipc::Message::CpuTaskError {
                request_id: resp_id,
                code,
                message,
                ..
            } if resp_id == request_id => {
                return Err(map_cpu_task_error_for_yara(code, message));
            }
            _ => {}
        }

        Err(YaraScanClientError::ReceiveFailed(
            "CPU task response channel closed before matching response".to_string(),
        ))
    }

    pub async fn is_available(&self) -> bool {
        let socket_name = self
            .socket_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("static-worker");

        let endpoint = IpcEndpoint::new(socket_name);
        if let Ok(mut ipc) = endpoint.connect().await {
            return ipc
                .recv_with_timeout::<synvoid_ipc::Message>(100)
                .await
                .is_ok();
        }
        false
    }

    pub async fn pool_stats(&self) -> AsyncCpuTaskPoolStats {
        self.pool.stats().await
    }
}

/// Deprecated compatibility alias. Use `ImageRightsClient`.
pub type PoisonImageClient = ImageRightsClient;

/// Deprecated compatibility alias. Use `ImageRightsClientError`.
pub type PoisonImageClientError = ImageRightsClientError;

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_ipc::cpu_task_pool::{
        recv_framed_cpu_task_message as recv_framed_async_cpu_task_message,
        send_framed_cpu_task_message as send_framed_async_cpu_task_message,
    };

    #[test]
    fn async_cpu_pool_limits_use_defaults_when_env_missing() {
        let limits = AsyncCpuPoolLimits::from_values(None, None);
        assert_eq!(
            limits.max_connections,
            DEFAULT_ASYNC_CPU_POOL_MAX_CONNECTIONS
        );
        assert_eq!(
            limits.max_in_flight_per_connection,
            DEFAULT_ASYNC_CPU_MAX_IN_FLIGHT_PER_CONNECTION
        );
    }

    #[test]
    fn async_cpu_pool_limits_allow_multiple_in_flight_requests() {
        let limits = AsyncCpuPoolLimits::from_values(Some("7"), Some("3"));
        assert_eq!(limits.max_connections, 7);
        assert_eq!(limits.max_in_flight_per_connection, 3);
    }

    #[test]
    fn async_cpu_pool_limits_clamp_invalid_or_zero_values() {
        let limits = AsyncCpuPoolLimits::from_values(Some("0"), Some("not-a-number"));
        assert_eq!(limits.max_connections, 1);
        assert_eq!(
            limits.max_in_flight_per_connection,
            DEFAULT_ASYNC_CPU_MAX_IN_FLIGHT_PER_CONNECTION
        );
    }

    #[tokio::test]
    async fn async_cpu_pool_stats_are_zero_for_fresh_clients() {
        let socket_path = PathBuf::from("/tmp/nonexistent-static-worker.sock");
        let minifier = AsyncMinifierClient::new(socket_path.clone());
        let image_rights = ImageRightsClient::new(socket_path.clone());
        let yara = YaraScanClient::new(socket_path);

        let minifier_stats = minifier.pool_stats().await;
        assert_eq!(minifier_stats.active_in_flight, 0);
        assert_eq!(minifier_stats.pooled_connections, 0);
        assert_eq!(minifier_stats.evictions, 0);

        let image_rights_stats = image_rights.pool_stats().await;
        assert_eq!(image_rights_stats.active_in_flight, 0);
        assert_eq!(image_rights_stats.pooled_connections, 0);
        assert_eq!(image_rights_stats.evictions, 0);

        let yara_stats = yara.pool_stats().await;
        assert_eq!(yara_stats.active_in_flight, 0);
        assert_eq!(yara_stats.pooled_connections, 0);
        assert_eq!(yara_stats.evictions, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn async_minifier_client_demuxes_out_of_order_responses() {
        let socket_name = format!(
            "async-cpu-demux-{}-{}",
            std::process::id(),
            NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed)
        );
        let client_socket_path = PathBuf::from(format!("/tmp/{}.sock", socket_name));
        let endpoint_name = client_socket_path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("socket path should have a file name");
        let server_socket_path = synvoid_ipc::ipc_transport::IpcEndpoint::new(endpoint_name)
            .socket_path()
            .to_path_buf();

        let _ = std::fs::remove_file(&server_socket_path);
        let listener = tokio::net::UnixListener::bind(&server_socket_path)
            .expect("failed to bind mock CPU task socket");
        let (first_request_seen_tx, first_request_seen_rx) = tokio::sync::oneshot::channel();
        // Proves the client forwards the caller's location index rather than
        // defaulting it: identity 0 on the wire would satisfy every other
        // assertion in this test.
        let (identities_tx, identities_rx) = tokio::sync::oneshot::channel();

        let client = AsyncMinifierClient::new_with_limits(
            client_socket_path.clone(),
            AsyncCpuPoolLimits {
                max_connections: 1,
                max_in_flight_per_connection: 2,
            },
        )
        .with_timeout(2000);

        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("failed to accept mock client");
            let (mut read_half, mut write_half) = tokio::io::split(stream);
            let mut read_buffer = Vec::with_capacity(64 * 1024);

            let first = recv_framed_async_cpu_task_message(&mut read_half, None, &mut read_buffer)
                .await
                .expect("failed to read first request")
                .expect("first request missing");
            let _ = first_request_seen_tx.send(());
            let second = recv_framed_async_cpu_task_message(&mut read_half, None, &mut read_buffer)
                .await
                .expect("failed to read second request")
                .expect("second request missing");

            let (first_id, first_path, first_identity) = match first {
                Message::CpuTaskRequest {
                    request_id,
                    task_kind: synvoid_ipc::CpuTaskKind::Minify,
                    payload:
                        synvoid_ipc::CpuTaskPayload::Minify {
                            path,
                            location_identity,
                            ..
                        },
                    ..
                } => (request_id, path, location_identity),
                other => panic!("unexpected first request: {:?}", other),
            };
            let (second_id, second_path, second_identity) = match second {
                Message::CpuTaskRequest {
                    request_id,
                    task_kind: synvoid_ipc::CpuTaskKind::Minify,
                    payload:
                        synvoid_ipc::CpuTaskPayload::Minify {
                            path,
                            location_identity,
                            ..
                        },
                    ..
                } => (request_id, path, location_identity),
                other => panic!("unexpected second request: {:?}", other),
            };

            let response_for_second = Message::CpuTaskResponse {
                request_id: second_id,
                task_kind: synvoid_ipc::CpuTaskKind::Minify,
                result: synvoid_ipc::CpuTaskResult::Minify {
                    site_id: "site-a".to_string(),
                    path: second_path,
                    content: b"second".to_vec(),
                    content_type: "text/plain".to_string(),
                    encoding: None,
                    queued_encodings: vec![],
                },
            };
            let response_for_first = Message::CpuTaskResponse {
                request_id: first_id,
                task_kind: synvoid_ipc::CpuTaskKind::Minify,
                result: synvoid_ipc::CpuTaskResult::Minify {
                    site_id: "site-a".to_string(),
                    path: first_path,
                    content: b"first".to_vec(),
                    content_type: "text/plain".to_string(),
                    encoding: None,
                    queued_encodings: vec![],
                },
            };

            send_framed_async_cpu_task_message(&mut write_half, None, &response_for_second)
                .await
                .expect("failed to send second response");
            send_framed_async_cpu_task_message(&mut write_half, None, &response_for_first)
                .await
                .expect("failed to send first response");
            let _ = identities_tx.send((first_identity, second_identity));
        });

        let (first_result, second_result) = tokio::time::timeout(Duration::from_secs(5), async {
            let first_handle = {
                let client = client.clone();
                tokio::spawn(
                    async move { client.request_minify("site-a", 0, "/first.css", None).await },
                )
            };

            first_request_seen_rx
                .await
                .expect("server dropped first-request signal");

            let second_handle = {
                let client = client.clone();
                tokio::spawn(async move {
                    client
                        .request_minify("site-a", 1, "/second.css", None)
                        .await
                })
            };

            let first_result = first_handle.await.expect("first request task panicked");
            let second_result = second_handle.await.expect("second request task panicked");
            (first_result, second_result)
        })
        .await
        .expect("demux test timed out");

        let identities = identities_rx.await.expect("server captured payloads");
        assert_eq!(
            identities,
            (0, 1),
            "the client must forward each caller's location index onto the wire"
        );

        let first_result = first_result.expect("first request failed");
        let second_result = second_result.expect("second request failed");
        assert_eq!(first_result.content, Bytes::from_static(b"first"));
        assert_eq!(second_result.content, Bytes::from_static(b"second"));

        server.await.expect("mock server task panicked");
        let _ = std::fs::remove_file(&server_socket_path);
    }

    #[test]
    fn global_async_cpu_offload_evictions_counter_is_monotonic() {
        let before = get_global_async_cpu_offload_stats();
        let after = get_global_async_cpu_offload_stats();
        assert!(after.submissions >= before.submissions);
        assert!(after.evictions >= before.evictions);
        assert!(after.fallbacks >= before.fallbacks);
    }
}
