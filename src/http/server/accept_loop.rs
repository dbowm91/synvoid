use super::*;

/// Upper bound for the protocol-sniff peek.
const PEEK_MAX_BYTES: usize = 16;
/// Total budget for the peek, so a client that connects and sends nothing
/// cannot pin an accept-loop task.
const PEEK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// Peek enough of the connection prefix for protocol sniffing.
///
/// A single short read is not a decision: TCP routinely fragments a request
/// line, so a prefix of `"GE"` or `"GET"` fails
/// [`is_valid_http_request_start`] purely because of segmentation and the
/// connection was dropped with no response. Accumulate until the prefix is
/// decidable — a delimiter byte is seen, the buffer fills, EOF, or the
/// deadline expires — and hand back everything read so it can be replayed.
///
/// Returns `Ok(vec![])` on EOF (caller drops) and propagates read errors.
async fn peek_decidable_prefix(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::with_capacity(PEEK_MAX_BYTES);

    let collect = async {
        let mut chunk = [0u8; PEEK_MAX_BYTES];
        loop {
            // Decidable: the request line has been delimited, or we cannot
            // learn anything more within the peek window.
            if buf.contains(&b' ') || buf.len() >= PEEK_MAX_BYTES {
                break;
            }
            let n = {
                let dst = &mut chunk[..PEEK_MAX_BYTES - buf.len()];
                match tokio::io::AsyncReadExt::read(stream, dst).await {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) => return Err(e),
                }
            };
            buf.extend_from_slice(&chunk[..n]);
        }
        std::result::Result::<(), std::io::Error>::Ok(())
    };

    match tokio::time::timeout(PEEK_DEADLINE, collect).await {
        Ok(result) => result.map(|()| buf),
        // Deadline: keep whatever arrived so the bytes are still replayed to
        // the connection; the caller decides on the partial prefix.
        Err(_elapsed) => Ok(buf),
    }
}

#[allow(dead_code)]
pub(super) async fn run_accept_loop(
    addr: SocketAddr,
    mut shutdown_rx: broadcast::Receiver<()>,
    runtime: HttpServerRuntime,
    prebound_listener: Option<std::net::TcpListener>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let std_listener = match prebound_listener {
        Some(listener) => listener,
        None => synvoid_platform::socket_bind::bind_tcp_reuse(addr)?,
    };
    let listener = TcpListener::from_std(std_listener)?;
    // Phase 76: plaintext H1 is driven by the qualified direct runtime
    // (no cleartext HTTP/2). The TLS listener keeps its own H1+H2 claim
    // because ALPN routing actually serves both.
    tracing::info!(
        "{}",
        crate::http::h1_policy::plaintext_startup_message(&addr)
    );

    // Phase 76: one shared EggServe policy/state for all plaintext H1
    // connections on this listener. Projection failure fails the listener
    // fast instead of failing per connection.
    let eggserve =
        crate::http::eggserve_h1::project_eggserve_h1(&runtime.http_config).map_err(|e| {
            Box::new(std::io::Error::other(format!(
                "eggserve H1 projection failed: {e}"
            ))) as Box<dyn std::error::Error + Send + Sync>
        })?;
    let eggserve_policy = eggserve.policy;
    let eggserve_state = eggserve.state;

    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                tracing::info!("HTTP server received shutdown signal");
                break;
            }
            result = listener.accept() => {
                match result {
                    Ok((stream, client_addr)) => {
                        if let Some(listener_id) = runtime.listener_id.as_ref() {
                            counter!(
                                "synvoid.http.listener_accepted_total",
                                "listener" => listener_id.to_string()
                            )
                            .increment(1);
                        }
                        let client_ip = client_addr.ip();

                        let local_addr = stream.local_addr().ok();

                        if let Some(ref fp) = runtime.flood_protector {
                            match fp.check_tcp_connection(client_ip) {
                                FloodDecision::Blackholed => {
                                    counter!("synvoid.http.flood_blackhole").increment(1);
                                    continue;
                                }
                                FloodDecision::RateLimited => {
                                    counter!("synvoid.http.flood_limited").increment(1);
                                    continue;
                                }
                                FloodDecision::Allowed => {}
                            }
                        }

                        match runtime.waf.load().rate_limiter.accept_global_rate_action() {
                            crate::waf::AcceptGlobalRateAction::Allow => {}
                            crate::waf::AcceptGlobalRateAction::DropBlackhole => {
                                counter!("synvoid.http.global_blackhole_drop").increment(1);
                                continue;
                            }
                            crate::waf::AcceptGlobalRateAction::DropLimited => {
                                counter!("synvoid.http.global_rate_limited").increment(1);
                                continue;
                            }
                        }

                        let router_handle = runtime.router.clone();
                        let router = router_handle.load();
                        // Seed the connection context; production H1 refreshes
                        // the WAF and router snapshots for each request.
                        let alt_svc = runtime.alt_svc.clone();
                        let main_config = runtime.main_config.clone();
                        let drain_state = runtime.drain_state.clone();
                        let http_config = runtime.http_config.clone();
                        #[cfg(feature = "mesh")]
                        let mesh_config = runtime.mesh_config.clone();
                        #[cfg(feature = "mesh")]
                        let mesh_transport = runtime.mesh_transport.clone();
                        let metrics = runtime.metrics.clone();
                        let ipc = runtime.ipc.clone();
                        let worker_id = runtime.worker_id;
                        let request_log_sink = runtime.request_log_sink.clone();
                        let serverless_manager = runtime.backends.serverless_manager.clone();
                        let connection_limit = runtime.connection_limit.clone();
                        let app_servers = runtime.backends.app_servers.clone();
                        #[cfg(feature = "mesh")]
                        let mesh_proxy = runtime.mesh_proxy.clone();
                        let upstream_client_registry = runtime.upstream_client_registry.clone();

                        let (initial_bytes, stream_for_conn) = if http_config.strict_protocol_validation {
                            let mut stream_clone = stream;
                            match peek_decidable_prefix(&mut stream_clone).await {
                                Ok(prefix) => {
                                    if prefix.is_empty() {
                                        continue;
                                    }
                                    if is_tls_client_hello(&prefix) {
                                        counter!("synvoid.http.tls_on_http_port").increment(1);
                                        tracing::debug!(
                                            "Rejected TLS connection on HTTP port from {}",
                                            client_ip
                                        );
                                        continue;
                                    }
                                    if !is_valid_http_request_start(&prefix) {
                                        counter!("synvoid.http.invalid_protocol").increment(1);
                                        tracing::debug!(
                                            "Rejected non-HTTP connection on HTTP port from {}",
                                            client_ip
                                        );
                                        continue;
                                    }
                                    (prefix, stream_clone)
                                }
                                Err(_) => {
                                    continue;
                                }
                            }
                        } else {
                            (vec![], stream)
                        };

                        let http_conn = Arc::new(HttpConnection::new(stream_for_conn, initial_bytes));

                        // Phase 76: hand the caller-owned stream (with
                        // replayed peek bytes) to the EggServe direct H1
                        // driver. EggServe owns its Hyper adapter
                        // internally; SynVoid keeps socket/flood/sniff/
                        // admission/policy ownership around it.
                        let io = match http_conn.take_inner_stream() {
                            Some(io) => io,
                            None => {
                                tracing::error!("Failed to take IO from HTTP connection");
                                continue;
                            }
                        };

                        let conn_shutdown =
                            eggserve_server::ConnectionShutdown::new();

                        let service_ctx = crate::http::service_core::NeutralServiceContext {
                            router,
                            waf: runtime.waf.load(),
                            alt_svc,
                            main_config,
                            http_config,
                            metrics,
                            ipc,
                            worker_id,
                            drain_state: drain_state.clone(),
                            listener_id: runtime.listener_id.clone(),
                            upstream_client_registry,
                            connection_limit,
                            app_servers,
                            request_log_sink,
                            #[cfg(feature = "mesh")]
                            mesh_config,
                            #[cfg(feature = "mesh")]
                            mesh_transport,
                            #[cfg(feature = "mesh")]
                            mesh_proxy,
                            serverless_manager,
                            #[cfg(feature = "dns")]
                            acme_http01: runtime.acme_http01.clone(),
                        };
                        let waf = runtime.waf.clone();
                        let service = crate::http::eggserve_h1::EggserveH1Service::new(
                            service_ctx,
                            conn_shutdown.clone(),
                            None,
                            synvoid_proxy::ForwardedProtocol::Http,
                            local_addr,
                            drain_state.clone(),
                        )
                        .with_waf_refresh(Arc::new(move || waf.load()))
                        .with_router_refresh(Arc::new(move || router_handle.load()));
                        let policy = eggserve_policy.clone();
                        let state = eggserve_state.clone();
                        let context =
                            crate::http::eggserve_h1::h1_connection_context(
                                local_addr,
                                client_addr,
                                None,
                            );
                        let worker_shutdown = shutdown_rx.resubscribe();
                        let http_conn_for_task = http_conn.clone();
                        tokio::spawn(async move {
                            // Phase 79: signal-then-drain. Worker shutdown
                            // signals `conn_shutdown` and the SAME EggServe
                            // driver future is polled to its normal bounded
                            // completion; exiting early would drop the
                            // driver and truncate an active response/tunnel.
                            let conn_future =
                                eggserve_server::serve_http1_connection_with_policy(
                                    io,
                                    service,
                                    policy,
                                    context,
                                    state,
                                    &conn_shutdown,
                                );
                            let outcome =
                                crate::http::eggserve_h1::drive_h1_connection(
                                    conn_future,
                                    &conn_shutdown,
                                    worker_shutdown,
                                )
                                .await;
                            tracing::debug!("HTTP connection outcome: {:?}", outcome);
                            if http_conn_for_task.should_drop() {
                                if let Some(stream) = http_conn_for_task.take_stream() {
                                    drop(stream);
                                }
                            }
                        });
                    }
                    Err(e) => {
                        tracing::error!("Accept error: {}", e);
                    }
                }
            }
        }
    }

    tracing::info!("HTTP server shutdown");

    Ok(())
}
