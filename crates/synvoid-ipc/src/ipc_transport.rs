use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{de::DeserializeOwned, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};

#[allow(unused_imports)]
use super::ipc_framing::{
    endpoint_to_pipe_name, endpoint_to_socket_path, read_message, read_message_with_timeout,
    write_message, DEFAULT_BUFFER_SIZE,
};
use super::ipc_signed::IpcSigner;

pub trait AsyncIpcTransport: AsyncRead + AsyncWrite + Unpin + Send + Sync + std::any::Any {
    fn peer_pid(&self) -> Option<u32>;
    #[cfg(unix)]
    fn as_raw_fd(&self) -> io::Result<std::os::unix::io::RawFd>;
}

#[cfg(unix)]
impl AsyncIpcTransport for UnixStream {
    fn peer_pid(&self) -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            use socket2::SockRef;
            use std::mem::size_of;
            use std::os::unix::io::AsRawFd;

            let sock_ref = SockRef::from(self);
            let raw_fd = sock_ref.as_raw_fd();

            #[repr(C)]
            struct UCred {
                pid: libc::pid_t,
                uid: libc::uid_t,
                gid: libc::gid_t,
            }

            let mut cred: UCred = unsafe { std::mem::zeroed() };
            let mut cred_len = size_of::<UCred>() as libc::socklen_t;

            let result = unsafe {
                libc::getsockopt(
                    raw_fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    &mut cred as *mut _ as *mut libc::c_void,
                    &mut cred_len,
                )
            };

            if result == 0 && cred.pid > 0 {
                return Some(cred.pid as u32);
            }
        }

        None
    }

    fn as_raw_fd(&self) -> io::Result<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        Ok(AsRawFd::as_raw_fd(self))
    }
}

#[cfg(windows)]
impl AsyncIpcTransport for NamedPipeClient {
    fn peer_pid(&self) -> Option<u32> {
        None
    }
}

#[cfg(windows)]
impl AsyncIpcTransport for NamedPipeServer {
    fn peer_pid(&self) -> Option<u32> {
        None
    }
}

pub struct IpcStream {
    inner: Box<dyn AsyncIpcTransport>,
    read_buffer: Vec<u8>,
    signer: Option<Arc<IpcSigner>>,
    _enforce_signing: bool,
    negotiated_signed: bool,
}

pub struct IpcListener {
    #[cfg(unix)]
    inner: UnixListener,
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    server: Option<NamedPipeServer>,
}

pub struct IpcEndpoint {
    name: String,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(windows)]
    pipe_name: String,
}

impl IpcEndpoint {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            #[cfg(unix)]
            socket_path: endpoint_to_socket_path(name),
            #[cfg(windows)]
            pipe_name: endpoint_to_pipe_name(name),
        }
    }

    pub fn supervisor() -> Self {
        Self::new("supervisor")
    }

    pub fn cpu_worker() -> Self {
        Self::new("static-worker")
    }

    pub fn commands() -> Self {
        Self::new("commands")
    }

    pub async fn bind(&self) -> io::Result<IpcListener> {
        IpcListener::bind(self).await
    }

    pub async fn connect(&self) -> io::Result<IpcStream> {
        IpcStream::connect(self).await
    }

    pub async fn connect_with_signer(&self, signer: Arc<IpcSigner>) -> io::Result<IpcStream> {
        IpcStream::connect_with_signer(self, signer).await
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    #[cfg(unix)]
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    #[cfg(windows)]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }
}

impl IpcListener {
    #[cfg(unix)]
    pub async fn bind(endpoint: &IpcEndpoint) -> io::Result<Self> {
        let socket_path = endpoint.socket_path();

        if let Some(parent) = socket_path.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("failed to create IPC socket dir {}: {e}", parent.display()),
                )
            })?;
        }

        match tokio::fs::remove_file(socket_path).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let listener = UnixListener::bind(socket_path)?;

        super::socket_path::set_socket_permissions(socket_path)?;

        Ok(Self { inner: listener })
    }

    #[cfg(windows)]
    pub async fn bind(endpoint: &IpcEndpoint) -> io::Result<Self> {
        let pipe_name = endpoint.pipe_name();

        let server = create_named_pipe_server(pipe_name)?;

        Ok(Self {
            pipe_name: pipe_name.to_string(),
            server: Some(server),
        })
    }

    #[cfg(unix)]
    pub async fn accept(&self) -> io::Result<IpcStream> {
        let (stream, _) = self.inner.accept().await?;
        Ok(IpcStream::from_unix_stream(stream))
    }

    #[cfg(windows)]
    pub async fn accept(&mut self) -> io::Result<IpcStream> {
        let server = self
            .server
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "server not initialized"))?;

        server.connect().await?;

        let connected_server = self
            .server
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "failed to take server"))?;

        let new_server = create_named_pipe_server(&self.pipe_name)?;
        self.server.replace(new_server);

        Ok(IpcStream::from_named_pipe(connected_server))
    }

    #[cfg(unix)]
    pub fn local_addr(&self) -> io::Result<tokio::net::unix::SocketAddr> {
        self.inner.local_addr()
    }

    #[cfg(windows)]
    pub fn local_addr(&self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "local_addr not supported for named pipes",
        ))
    }
}

impl IpcStream {
    #[cfg(unix)]
    pub fn from_unix_stream(stream: UnixStream) -> Self {
        Self {
            inner: Box::new(stream),
            read_buffer: Vec::with_capacity(DEFAULT_BUFFER_SIZE),
            signer: None,
            _enforce_signing: false,
            negotiated_signed: false,
        }
    }

    #[cfg(unix)]
    pub fn from_unix_stream_with_signer(stream: UnixStream, signer: Arc<IpcSigner>) -> Self {
        Self {
            inner: Box::new(stream),
            read_buffer: Vec::with_capacity(DEFAULT_BUFFER_SIZE),
            signer: Some(signer),
            _enforce_signing: true,
            negotiated_signed: true,
        }
    }

    #[cfg(unix)]
    pub fn from_unix_stream_with_signer_optional(
        stream: UnixStream,
        signer: Option<Arc<IpcSigner>>,
        enforce_signing: bool,
    ) -> Self {
        if enforce_signing && signer.is_none() {
            tracing::warn!("IPC signing enforced but no signer provided - connection may fail");
        }
        Self {
            inner: Box::new(stream),
            read_buffer: Vec::with_capacity(DEFAULT_BUFFER_SIZE),
            negotiated_signed: enforce_signing && signer.is_some(),
            signer,
            _enforce_signing: enforce_signing,
        }
    }

    #[cfg(windows)]
    pub fn from_named_pipe(pipe: NamedPipeServer) -> Self {
        Self {
            inner: Box::new(pipe),
            read_buffer: Vec::with_capacity(DEFAULT_BUFFER_SIZE),
            signer: None,
            _enforce_signing: false,
            negotiated_signed: false,
        }
    }

    #[cfg(windows)]
    pub fn from_named_pipe_with_signer(pipe: NamedPipeServer, signer: Arc<IpcSigner>) -> Self {
        Self {
            inner: Box::new(pipe),
            read_buffer: Vec::with_capacity(DEFAULT_BUFFER_SIZE),
            signer: Some(signer),
            _enforce_signing: true,
            negotiated_signed: true,
        }
    }

    #[cfg(windows)]
    pub fn from_named_pipe_with_signer_optional(
        pipe: NamedPipeServer,
        signer: Option<Arc<IpcSigner>>,
        enforce_signing: bool,
    ) -> Self {
        if enforce_signing && signer.is_none() {
            tracing::warn!("IPC signing enforced but no signer provided - connection may fail");
        }
        Self {
            inner: Box::new(pipe),
            read_buffer: Vec::with_capacity(DEFAULT_BUFFER_SIZE),
            negotiated_signed: enforce_signing && signer.is_some(),
            signer,
            _enforce_signing: enforce_signing,
        }
    }

    #[cfg(unix)]
    pub async fn connect(endpoint: &IpcEndpoint) -> io::Result<Self> {
        let stream = UnixStream::connect(endpoint.socket_path()).await?;
        Ok(Self::from_unix_stream(stream))
    }

    #[cfg(unix)]
    pub async fn connect_with_signer(
        endpoint: &IpcEndpoint,
        signer: Arc<IpcSigner>,
    ) -> io::Result<Self> {
        let stream = UnixStream::connect(endpoint.socket_path()).await?;
        Ok(Self::from_unix_stream_with_signer(stream, signer))
    }

    #[cfg(windows)]
    pub async fn connect(endpoint: &IpcEndpoint) -> io::Result<Self> {
        use std::time::Duration;
        use tokio::net::windows::named_pipe::ClientOptions;

        let pipe_name = endpoint.pipe_name();
        let mut attempts = 0;
        let max_attempts = 10;

        loop {
            match ClientOptions::new().open(pipe_name) {
                Ok(client) => {
                    return Ok(Self {
                        inner: Box::new(client),
                        read_buffer: Vec::with_capacity(DEFAULT_BUFFER_SIZE),
                        signer: None,
                        _enforce_signing: false,
                        negotiated_signed: false,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound && attempts < max_attempts => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(windows)]
    pub async fn connect_with_signer(
        endpoint: &IpcEndpoint,
        signer: Arc<IpcSigner>,
    ) -> io::Result<Self> {
        use std::time::Duration;
        use tokio::net::windows::named_pipe::ClientOptions;

        let pipe_name = endpoint.pipe_name();
        let mut attempts = 0;
        let max_attempts = 10;

        loop {
            match ClientOptions::new().open(pipe_name) {
                Ok(client) => {
                    return Ok(Self {
                        inner: Box::new(client),
                        read_buffer: Vec::with_capacity(DEFAULT_BUFFER_SIZE),
                        signer: Some(signer),
                        _enforce_signing: true,
                        negotiated_signed: true,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound && attempts < max_attempts => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub async fn send<T: Serialize>(&mut self, msg: &T) -> io::Result<()> {
        if self._enforce_signing || (self.negotiated_signed && self.signer.is_some()) {
            if let Some(ref signer) = self.signer {
                use super::ipc_signed::SignedIpcMessage;
                let data = SignedIpcMessage::serialize_signed(msg, signer)?;
                self.inner.write_all(&data).await?;
                self.inner.flush().await?;
                Ok(())
            } else {
                tracing::error!(
                    "IPC signing is enforced but no signer configured - rejecting unsigned message"
                );
                Err(io::Error::other(
                    "IPC signing enforced but no signer configured",
                ))
            }
        } else {
            super::ipc_framing::write_message(&mut self.inner, msg).await
        }
    }

    pub async fn recv<T: DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        if self._enforce_signing || (self.negotiated_signed && self.signer.is_some()) {
            if let Some(ref signer) = self.signer {
                use super::ipc_signed::SignedIpcMessage;

                let mut len_buf = [0u8; 4];
                match self.inner.read_exact(&mut len_buf).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                    Err(e) => return Err(e),
                }

                let len = u32::from_be_bytes(len_buf) as usize;
                if len > super::ipc_framing::MAX_MESSAGE_SIZE {
                    super::ipc_signed::increment_oversized_rejected();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "message too large",
                    ));
                }

                let mut data = vec![0u8; len];
                self.inner
                    .read_exact(&mut data)
                    .await
                    .map_err(io::Error::other)?;

                let mut framed = Vec::with_capacity(4 + data.len());
                framed.extend_from_slice(&len_buf);
                framed.extend_from_slice(&data);
                match SignedIpcMessage::deserialize_signed(&framed, signer) {
                    Ok(msg) => Ok(Some(msg)),
                    Err(e) => Err(e),
                }
            } else {
                tracing::error!(
                    "IPC signing is enforced but no signer configured - rejecting unsigned connection"
                );
                Err(io::Error::other(
                    "IPC signing enforced but no signer configured",
                ))
            }
        } else if let Some(signer) = self.signer.clone() {
            // Negotiation mode: a signer is attached but the peer has not yet
            // demonstrated signed framing (e.g. a listener serving both
            // provisioned workers and unsigned CLI clients). Read one frame
            // and prefer the signed envelope; fall back to plain framing so
            // legacy peers keep working. Once a validly signed envelope
            // arrives, both directions switch to signed mode permanently.
            use super::ipc_signed::SignedIpcMessage;

            let mut len_buf = [0u8; 4];
            match self.inner.read_exact(&mut len_buf).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            }

            let len = u32::from_be_bytes(len_buf) as usize;
            if len > super::ipc_framing::MAX_MESSAGE_SIZE {
                super::ipc_signed::increment_oversized_rejected();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "message too large",
                ));
            }

            let mut data = vec![0u8; len];
            self.inner
                .read_exact(&mut data)
                .await
                .map_err(io::Error::other)?;

            let mut framed = Vec::with_capacity(4 + data.len());
            framed.extend_from_slice(&len_buf);
            framed.extend_from_slice(&data);

            match SignedIpcMessage::deserialize_signed::<T>(&framed, &signer) {
                Ok(msg) => {
                    self.negotiated_signed = true;
                    Ok(Some(msg))
                }
                Err(signed_err) => match synvoid_utils::serialization::deserialize(&data) {
                    Ok(msg) => Ok(Some(msg)),
                    Err(_) => Err(signed_err),
                },
            }
        } else {
            super::ipc_framing::read_message(&mut self.inner, &mut self.read_buffer).await
        }
    }

    pub async fn recv_with_timeout<T: DeserializeOwned>(
        &mut self,
        timeout_ms: u64,
    ) -> io::Result<Option<T>> {
        use tokio::time::{timeout, Duration};

        let result = timeout(Duration::from_millis(timeout_ms), self.recv::<T>()).await;

        match result {
            Ok(r) => r,
            Err(_) => Ok(None),
        }
    }

    pub fn into_inner(self) -> Box<dyn AsyncIpcTransport> {
        self.inner
    }

    #[cfg(unix)]
    pub fn with_signer(self, signer: Arc<IpcSigner>) -> Self {
        Self {
            inner: self.inner,
            read_buffer: self.read_buffer,
            signer: Some(signer),
            _enforce_signing: true,
            negotiated_signed: true,
        }
    }

    /// Attaches a signer without forcing signed-only framing.
    ///
    /// The first received frame selects the mode: a validly signed envelope
    /// switches both directions to signed framing; unsigned peers keep using
    /// plain framing. Intended for listeners whose peer population mixes
    /// provisioned (signing) workers with ad-hoc clients.
    pub fn with_signer_negotiated(mut self, signer: Arc<IpcSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Whether this stream currently uses signed framing. On a negotiated
    /// stream this becomes true only after a valid signed envelope is read.
    pub fn uses_signed_framing(&self) -> bool {
        self.signer.is_some() && (self._enforce_signing || self.negotiated_signed)
    }

    pub fn is_signed(&self) -> bool {
        self.signer.is_some()
    }

    pub fn signer(&self) -> Option<Arc<IpcSigner>> {
        self.signer.as_ref().cloned()
    }

    pub fn peer_pid(&self) -> Option<u32> {
        self.inner.peer_pid()
    }
}

impl AsyncRead for IpcStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for IpcStream {
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }

    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf)
    }
}

#[cfg(windows)]
fn create_named_pipe_server(pipe_name: &str) -> io::Result<NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;

    ServerOptions::new()
        .first_pipe_instance(true)
        .max_instances(1)
        .out_buffer_size(65536)
        .in_buffer_size(65536)
        .create(pipe_name)
}

pub async fn connect_to_endpoint(name: &str) -> io::Result<IpcStream> {
    let endpoint = IpcEndpoint::new(name);
    endpoint.connect().await
}

pub async fn connect_to_endpoint_signed(
    name: &str,
    signer: Arc<IpcSigner>,
) -> io::Result<IpcStream> {
    let endpoint = IpcEndpoint::new(name);
    endpoint.connect_with_signer(signer).await
}

pub async fn connect_to_supervisor_async() -> io::Result<IpcStream> {
    IpcEndpoint::supervisor().connect().await
}

pub async fn connect_to_supervisor_signed(signer: Arc<IpcSigner>) -> io::Result<IpcStream> {
    IpcEndpoint::supervisor().connect_with_signer(signer).await
}

pub async fn connect_to_cpu_worker_async() -> io::Result<IpcStream> {
    IpcEndpoint::cpu_worker().connect().await
}

pub async fn connect_to_cpu_worker_signed(signer: Arc<IpcSigner>) -> io::Result<IpcStream> {
    IpcEndpoint::cpu_worker().connect_with_signer(signer).await
}

pub async fn connect_to_commands_async() -> io::Result<IpcStream> {
    IpcEndpoint::commands().connect().await
}

pub async fn connect_to_commands_signed(signer: Arc<IpcSigner>) -> io::Result<IpcStream> {
    IpcEndpoint::commands().connect_with_signer(signer).await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::ipc_signed::generate_session_key;

    async fn test_endpoint_listener(label: &str) -> (IpcEndpoint, IpcListener) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let endpoint = IpcEndpoint::new(&format!("{}-{}-{}", label, std::process::id(), nanos));
        let listener = endpoint.bind().await.unwrap();
        (endpoint, listener)
    }

    #[tokio::test]
    async fn test_negotiated_stream_accepts_unsigned_peer() {
        let (endpoint, listener) = test_endpoint_listener("negotiated-unsigned").await;
        let signer = Arc::new(IpcSigner::new(&generate_session_key()));

        let server = tokio::spawn(async move {
            let mut stream = listener
                .accept()
                .await
                .unwrap()
                .with_signer_negotiated(signer);
            assert!(!stream.uses_signed_framing());
            let first: Option<String> = stream.recv().await.unwrap();
            assert_eq!(first, Some("hello".to_string()));
            assert!(!stream.uses_signed_framing());
            stream.send(&"welcome".to_string()).await.unwrap();
            let eof: Option<String> = stream.recv().await.unwrap();
            assert!(eof.is_none());
        });

        let mut client = endpoint.connect().await.unwrap();
        client.send(&"hello".to_string()).await.unwrap();
        let reply: Option<String> = client.recv().await.unwrap();
        assert_eq!(reply, Some("welcome".to_string()));
        drop(client);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_negotiated_stream_flips_to_signed_for_provisioned_worker() {
        let (endpoint, listener) = test_endpoint_listener("negotiated-signed").await;
        let signer = Arc::new(IpcSigner::new(&generate_session_key()));

        let server_signer = signer.clone();
        let server = tokio::spawn(async move {
            let mut stream = listener
                .accept()
                .await
                .unwrap()
                .with_signer_negotiated(server_signer);
            assert!(!stream.uses_signed_framing());
            let first: Option<String> = stream.recv().await.unwrap();
            assert_eq!(first, Some("signed-hello".to_string()));
            assert!(stream.uses_signed_framing());
            stream.send(&"signed-welcome".to_string()).await.unwrap();
        });

        let mut client = endpoint.connect_with_signer(signer).await.unwrap();
        client.send(&"signed-hello".to_string()).await.unwrap();

        // The enforce-side decode proves the negotiated peer replied signed.
        let reply: Option<String> = client.recv_with_timeout(5000).await.unwrap();
        assert_eq!(reply, Some("signed-welcome".to_string()));

        server.await.unwrap();
    }
}
