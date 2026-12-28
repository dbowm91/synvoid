use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::RwLock;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::secure_transport::SecureTransportConfig;
use crate::server::DnsServer;

pub const TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
pub const MAX_QUERY_SIZE: usize = 65535;

/// Connection cap used before a `DnsServer` is attached to the listener.
///
/// Production attaches the server before `start_server`, and the real cap is
/// `dns.limits.max_encrypted_connections` (default 500). This value matches
/// `ConnectionLimits::default().max_tcp_connections()` so a transport started
/// without a server (tests, embedded use) is still bounded.
pub const DEFAULT_MAX_ENCRYPTED_CONNECTIONS: usize = 1000;

/// ALPN protocol identifiers a stream transport advertises, in preference order.
///
/// Each transport supplies its protocol constant: DoT advertises none (RFC 7858),
/// while DoH advertises `h2` because its handler is HTTP/2-only.
pub type AlpnProtocols = &'static [&'static [u8]];

/// Transport configuration consumed by the encrypted-DNS listeners.
///
/// Implementations use DNS-owned runtime types with parsed bind sockets.
pub trait DnsServerConfig: Send + Sync + Clone + 'static {
    /// Parsed listener socket, or `None` when the transport is disabled.
    fn bind_address(&self) -> Option<SocketAddr>;
    fn server_name(&self) -> &'static str;
}

/// Attach ALPN to a provider-supplied server configuration.
///
/// The shallow clone retains the shared certificate resolver, so reloads remain visible.
/// Configurations without ALPN changes are returned untouched; DoQ configures its
/// `QuicServerConfig` separately.
fn with_alpn(
    shared: Arc<rustls::ServerConfig>,
    alpn_protocols: &[&[u8]],
) -> Arc<rustls::ServerConfig> {
    if alpn_protocols.is_empty() {
        return shared;
    }
    let mut config = (*shared).clone();
    config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

pub struct SecureDnsServerBase<C: DnsServerConfig> {
    pub config: Arc<C>,
    pub cert_resolver: Option<Arc<dyn SecureTransportConfig>>,
    pub dns_server: Arc<RwLock<Option<DnsServer>>>,
    pub shutdown_tx: Option<oneshot::Sender<()>>,
}

impl<C: DnsServerConfig> SecureDnsServerBase<C> {
    pub fn new(config: C, cert_resolver: Option<Arc<dyn SecureTransportConfig>>) -> Self {
        Self {
            config: Arc::new(config),
            cert_resolver,
            dns_server: Arc::new(RwLock::new(None)),
            shutdown_tx: None,
        }
    }

    pub fn set_dns_server(&self, server: DnsServer) {
        *self.dns_server.write() = Some(server);
    }

    /// Build the stream-transport acceptor (DoT, DoH).
    ///
    /// The TLS error contract is mirrored in DoQ because QUIC uses a different config type.
    /// The caller supplies ALPN so the provider does not choose the DNS protocol.
    pub fn create_tls_acceptor(&self, alpn_protocols: &[&[u8]]) -> Result<TlsAcceptor, String> {
        self.cert_resolver
            .as_ref()
            .ok_or_else(|| "No TLS certificate resolver available".to_string())
            .and_then(|provider| {
                provider
                    .server_config()
                    .map(|shared| TlsAcceptor::from(with_alpn(shared, alpn_protocols)))
                    .map_err(|e| format!("Failed to build TLS config: {}", e))
            })
    }

    pub async fn start_server<F, Fut>(
        &mut self,
        bind_address: SocketAddr,
        server_name: &'static str,
        alpn_protocols: &[&[u8]],
        handle_connection: F,
    ) -> Result<(), String>
    where
        F: Fn(
                tokio::net::TcpStream,
                SocketAddr,
                Arc<RwLock<Option<DnsServer>>>,
                Arc<TlsAcceptor>,
            ) -> Fut
            + Send
            + Sync
            + Clone
            + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send,
    {
        if bind_address.port() == 0 {
            return Err(format!(
                "Invalid {} bind address: port cannot be zero",
                server_name
            ));
        }

        let bind_addr = bind_address;

        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("Failed to bind {} socket: {}", server_name, e))?;

        tracing::info!("{} server listening on {}", server_name, bind_addr);

        let acceptor = Arc::new(self.create_tls_acceptor(alpn_protocols)?);

        let dns_server = self.dns_server.clone();
        let config = self.config.clone();

        let (tx, rx) = oneshot::channel::<()>();
        self.shutdown_tx = Some(tx);

        tokio::spawn(async move {
            Self::accept_loop(
                listener,
                dns_server,
                config,
                acceptor,
                rx,
                handle_connection,
            )
            .await;
        });

        Ok(())
    }

    async fn accept_loop<F, Fut>(
        listener: TcpListener,
        dns_server: Arc<RwLock<Option<DnsServer>>>,
        config: Arc<C>,
        acceptor: Arc<TlsAcceptor>,
        shutdown_rx: oneshot::Receiver<()>,
        handle_connection: F,
    ) where
        F: Fn(
                tokio::net::TcpStream,
                SocketAddr,
                Arc<RwLock<Option<DnsServer>>>,
                Arc<TlsAcceptor>,
            ) -> Fut
            + Send
            + Sync
            + Clone
            + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send,
    {
        // Acquire before TLS so incomplete handshakes count against the connection cap.
        let max_connections = dns_server
            .read()
            .as_ref()
            .map(|server| server.max_encrypted_connections())
            .unwrap_or(DEFAULT_MAX_ENCRYPTED_CONNECTIONS);
        let permits = Arc::new(Semaphore::new(max_connections));
        let server_name = config.server_name();

        tokio::select! {
            _ = shutdown_rx => {
                tracing::info!("DNS server shutting down");
            }
            _ = async {
                loop {
                    match listener.accept().await {
                        Ok((stream, client_addr)) => {
                            // Drop-with-log rather than queue: a saturated
                            // listener must not let the kernel backlog hold
                            // handshake state indefinitely. Releasing the
                            // stream resets the client immediately.
                            let permit = match Arc::clone(&permits).try_acquire_owned() {
                                Ok(permit) => permit,
                                Err(_) => {
                                    metrics::counter!(
                                        "synvoid.dns.encrypted_connections.saturated",
                                        "transport" => server_name
                                    )
                                    .increment(1);
                                    tracing::warn!(
                                        transport = server_name,
                                        client = %client_addr,
                                        max_connections,
                                        "Encrypted DNS connection rejected: connection cap reached"
                                    );
                                    drop(stream);
                                    continue;
                                }
                            };

                            let dns_server = dns_server.clone();
                            let acceptor = acceptor.clone();
                            let handler = handle_connection.clone();

                            tokio::spawn(async move {
                                // Held for the whole connection lifetime.
                                let _permit = permit;
                                if let Err(e) = handler(stream, client_addr, dns_server, acceptor).await {
                                    tracing::debug!("Connection error from {}: {}", client_addr, e);
                                }
                            });
                        }
                        Err(e) => {
                            tracing::error!("Accept error: {}", e);
                        }
                    }
                }
            } => {}
        }
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl<C: DnsServerConfig> Clone for SecureDnsServerBase<C> {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            cert_resolver: self.cert_resolver.clone(),
            dns_server: self.dns_server.clone(),
            shutdown_tx: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct TestConfig;

    impl DnsServerConfig for TestConfig {
        fn bind_address(&self) -> Option<SocketAddr> {
            Some(SocketAddr::from(([127, 0, 0, 1], 0)))
        }

        fn server_name(&self) -> &'static str {
            "Test"
        }
    }

    async fn dummy_handler(
        _stream: tokio::net::TcpStream,
        _addr: SocketAddr,
        _dns: Arc<RwLock<Option<DnsServer>>>,
        _acceptor: Arc<TlsAcceptor>,
    ) -> Result<(), String> {
        Ok(())
    }

    /// An occupied port surfaces as a bind error before TLS acceptor creation.
    #[tokio::test]
    async fn bind_collision_is_surfaced() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy port");
        let port = occupied.local_addr().expect("local addr").port();

        let mut base = SecureDnsServerBase::new(TestConfig, None);
        let err = base
            .start_server(
                SocketAddr::from(([127, 0, 0, 1], port)),
                "Test server",
                &[],
                dummy_handler,
            )
            .await
            .expect_err("bind collision must fail");
        assert!(
            err.contains("Failed to bind"),
            "error must mention bind failure, got: {}",
            err
        );
    }

    /// A zero port fails before any socket is created. An unparseable address
    /// no longer reaches this layer — the application adapter rejects it with
    /// a typed conversion error before any server is constructed.
    #[tokio::test]
    async fn zero_port_bind_fails_fast() {
        let mut base = SecureDnsServerBase::new(TestConfig, None);
        let err = base
            .start_server(
                SocketAddr::from(([127, 0, 0, 1], 0)),
                "Test server",
                &[],
                dummy_handler,
            )
            .await
            .expect_err("zero port must fail");
        assert!(
            err.contains("Invalid Test server bind address"),
            "got: {}",
            err
        );
    }
}
