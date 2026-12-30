//! Admin control-plane HTTPS accept loop (shares the site `[tls]` resolver).
//!
//! Lives under `tls/` so `hyper-util`, `tokio-rustls`, and `tower` references
//! satisfy `root_dependency_entitlement_guard`.

use std::net::SocketAddr;

use axum::Router;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::sync::broadcast;
use tower::Service;

/// Serve the admin router over TLS with per-connection `ConnectInfo`.
pub async fn serve_admin_tls(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    router: Router,
    mut shutdown_rx: broadcast::Receiver<()>,
) -> Result<(), String> {
    let make_service = router.into_make_service_with_connect_info::<SocketAddr>();
    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => break,
            accepted = listener.accept() => {
                let Ok((tcp, remote)) = accepted else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let mut make_service = make_service.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = make_service
                        .call(remote)
                        .await
                        .expect("make_service is infallible");
                    let io = TokioIo::new(tls);
                    let mut hyper_service = TowerToHyperService::new(service);
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, &mut hyper_service)
                    .await;
                });
            }
        }
    }
    Ok(())
}
