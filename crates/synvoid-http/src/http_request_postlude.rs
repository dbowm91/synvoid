use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{Mutex, RwLock};

use synvoid_app_server::GranianSupervisor;
use synvoid_config::{HttpConfig, MainConfig};
use synvoid_metrics::bandwidth::{BandwidthProtocol, EgressDirection};
use synvoid_metrics::{WorkerInlineCpuPhase, WorkerMetrics};
use synvoid_proxy::client_registry::UpstreamClientRegistry;
use synvoid_proxy::protocol::trait_def::WafCoreBackend;
use synvoid_proxy::{BackendType, Router};

use crate::backend_dispatch::{
    handle_pass_backend_dispatch, BackendDispatchContext, BackendDispatchMetrics,
};
use crate::body_policy::MAX_WAF_BODY_SIZE;
use crate::buffered_request_waf_dispatch::maybe_handle_buffered_request_waf_core;
use crate::http_request_flow::RequestLogFn;
use crate::request_log_sink::RequestLogSinkHandle;
use crate::request_preparation::PreparedRequest;
use crate::response_helpers::{into_wire_response, WireResponse};
use crate::upload_validation_dispatch::UploadValidationWaf;
use crate::wasm_filter_dispatch::WafErrorPageRenderer;
use crate::BufferedRequestWaf;

#[derive(Clone)]
struct RequestMetricsAdapter {
    site_id: String,
    metrics: Arc<WorkerMetrics>,
}

impl RequestMetricsAdapter {
    fn record_start(&self) {
        self.metrics.record_site_request_start(&self.site_id);
    }

    fn record_blocked(&self) {
        self.metrics.record_site_blocked(&self.site_id);
    }

    fn record_challenged(&self) {
        self.metrics.record_site_challenged(&self.site_id);
    }

    fn record_proxied(&self) {
        self.metrics.record_site_proxied(&self.site_id);
    }

    fn record_upstream_success(&self) {
        self.metrics.record_site_upstream_success(&self.site_id);
    }

    fn record_upstream_failure(&self) {
        self.metrics.record_site_upstream_failure(&self.site_id);
    }

    fn record_request_end(&self, latency_ms: u64) {
        self.metrics
            .record_site_request_end(&self.site_id, latency_ms);
    }

    fn record_egress(&self, bytes: u64, direction: EgressDirection) {
        self.metrics
            .bandwidth
            .record_egress(bytes, BandwidthProtocol::Http, direction);
        self.metrics
            .bandwidth
            .record_site_egress(&self.site_id, bytes);
    }
}

impl BackendDispatchMetrics for RequestMetricsAdapter {
    fn record_proxied(&self) {
        self.record_proxied();
    }

    fn record_upstream_success(&self) {
        self.record_upstream_success();
    }

    fn record_upstream_failure(&self) {
        self.record_upstream_failure();
    }

    fn record_egress(&self, bytes: u64, direction: EgressDirection) {
        self.record_egress(bytes, direction);
    }
}

#[allow(clippy::type_complexity)] // reason: nested Arc<RwLock<HashMap<...>>> composition root type
pub struct HttpRequestPostludeContext<W> {
    pub prepared: PreparedRequest,
    pub client_ip: IpAddr,
    pub router: Arc<Router>,
    pub waf: Arc<W>,
    pub alt_svc: Option<String>,
    pub main_config: Arc<MainConfig>,
    pub http_config: HttpConfig,
    pub metrics: Option<Arc<WorkerMetrics>>,
    pub ipc: Option<Arc<Mutex<synvoid_ipc::AsyncIpcStream>>>,
    pub worker_id: Option<synvoid_ipc::WorkerId>,
    pub start: Instant,
    pub app_servers: Option<Arc<RwLock<HashMap<String, Arc<GranianSupervisor>>>>>,
    pub axum_router_lookup: Option<Arc<dyn crate::AxumDynamicRouterLookup + Send + Sync>>,
    pub plugin_backend: Option<Arc<dyn crate::WasmFilterBackend + Send + Sync>>,
    pub upstream_client_registry: Arc<UpstreamClientRegistry>,
    pub request_drop: Arc<dyn Fn() + Send + Sync>,
    pub request_log: RequestLogFn,
    pub request_log_sink: RequestLogSinkHandle,
    /// Phase 01 (TLS convergence): JA4 fingerprint from the TLS handshake.
    /// `None` on plaintext HTTP; `Some` on HTTPS so the buffered WAF check
    /// keeps the same signal `HttpsServer` previously passed directly.
    pub ja4_hash: Option<String>,
    /// Phase 01: downstream scheme reported to upstreams via
    /// `X-Forwarded-Proto`. `Http` preserves existing plaintext behavior;
    /// HTTPS passes `Https`.
    pub forwarded_protocol: synvoid_proxy::ForwardedProtocol,
    #[cfg(feature = "mesh")]
    pub serverless_manager: Option<Arc<synvoid_serverless::ServerlessManager>>,
    #[cfg(feature = "mesh")]
    pub mesh_transport: Option<Arc<synvoid_mesh::mesh::transports::MeshTransportManager>>,
    #[cfg(feature = "mesh")]
    pub mesh_proxy: Option<Arc<synvoid_mesh::MeshProxy>>,
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_http_request_postlude<
    W,
    QuicTunnelFn,
    MarkImageRightsFn,
    MarkImageRightsFut,
    RecordLatencyFn,
>(
    ctx: HttpRequestPostludeContext<W>,
    quic_tunnel_request: QuicTunnelFn,
    mark_image_rights: MarkImageRightsFn,
    record_http_request_latency: RecordLatencyFn,
) -> Result<WireResponse, hyper::Error>
where
    W: BufferedRequestWaf
        + WafCoreBackend
        + UploadValidationWaf
        + WafErrorPageRenderer
        + Send
        + Sync
        + 'static,
    QuicTunnelFn: Fn(
            http::Method,
            &str,
            Option<http::HeaderMap>,
            Option<Bytes>,
            Option<Duration>,
        )
            -> futures::future::BoxFuture<'static, anyhow::Result<synvoid_http_client::HttpResponse>>
        + Send
        + 'static,
    MarkImageRightsFn: Fn(
            Bytes,
            String,
            Option<String>,
            Option<synvoid_config::site::SiteImageRightsConfig>,
        ) -> MarkImageRightsFut
        + Clone
        + Send
        + 'static,
    MarkImageRightsFut: std::future::Future<Output = Bytes> + Send + 'static,
    RecordLatencyFn: Fn(u64) + Send + 'static,
{
    let HttpRequestPostludeContext {
        prepared,
        client_ip,
        router,
        waf,
        alt_svc,
        main_config,
        http_config,
        metrics,
        ipc,
        worker_id,
        start,
        app_servers,
        axum_router_lookup,
        plugin_backend,
        upstream_client_registry,
        request_drop,
        request_log,
        request_log_sink,
        ja4_hash,
        forwarded_protocol,
        #[cfg(feature = "mesh")]
        serverless_manager,
        #[cfg(feature = "mesh")]
        mesh_transport,
        #[cfg(feature = "mesh")]
        mesh_proxy,
    } = ctx;

    let PreparedRequest {
        conn_guard,
        upgrade,
        target,
        parts,
        method,
        path,
        user_agent,
        skip_waf,
        full_body_arc,
        request_body_size,
        body_slice,
    } = prepared;

    let site_id = target.site_id.to_string();
    let method_str = method.to_string();
    let target_for_waf = target.clone();
    let parts_for_waf = parts.clone();
    let query_string = parts_for_waf.uri.query();
    // Phase 51: only the header snapshot consumed by the WAF check closure is
    // built. The compatibility-only snapshots (second HeaderMap clone, body
    // Bytes clone, query/user-agent Strings for the public dispatch wrapper)
    // are gone: the canonical path calls the internal decision core directly.
    let headers_for_waf_for_check = parts_for_waf.headers.clone();
    let site_bot_config_for_waf = target_for_waf.site_config.bot.clone();
    let site_attack_config_for_waf = target_for_waf.site_config.attack_detection.clone();
    let site_id_for_log = site_id.clone();
    let method_str_for_log = method_str.clone();
    let path_for_log = path.clone();
    let user_agent_for_log = user_agent.clone();

    let req_metrics = metrics.as_ref().map(|m| RequestMetricsAdapter {
        site_id: site_id.clone(),
        metrics: Arc::clone(m),
    });

    if let Some(ref rm) = req_metrics {
        rm.record_start();
    }
    if let Some(metrics) = &metrics {
        metrics.record_body_buffering_bytes(request_body_size);
    }

    let buffered_waf_started_at = Instant::now();
    let site_id_for_closure = site_id.clone();
    let method_str_for_closure = method_str.clone();
    let path_for_closure = path.clone();
    let user_agent_for_closure = user_agent.clone();
    let headers_for_waf_for_check_for_closure = headers_for_waf_for_check.clone();
    let site_bot_config_for_waf_for_closure = site_bot_config_for_waf.clone();
    let site_attack_config_for_waf_for_closure = site_attack_config_for_waf.clone();
    let query_string_for_closure = query_string.map(|s| s.to_string());
    let body_for_closure = buffered_waf_body_for_check(body_slice.as_ref());
    let ja4_for_closure = ja4_hash.clone();
    let waf_for_closure = Arc::clone(&waf);
    // Phase 51: call the internal decision core directly. `method_str`/`path`
    // borrow (debug logging only); no owned query/header/body/user-agent
    // snapshots are constructed for the compatibility wrapper.
    if let Some(response) = maybe_handle_buffered_request_waf_core(
        target_for_waf,
        skip_waf,
        client_ip,
        &method_str,
        &path,
        http_config.clone(),
        alt_svc.clone(),
        Arc::clone(&main_config),
        move || {
            let waf = Arc::clone(&waf_for_closure);
            let site_id = site_id_for_closure.clone();
            let method_str = method_str_for_closure.clone();
            let path = path_for_closure.clone();
            let user_agent = user_agent_for_closure.clone();
            let headers_for_waf_for_check = headers_for_waf_for_check_for_closure.clone();
            let site_bot_config_for_waf = site_bot_config_for_waf_for_closure.clone();
            let site_attack_config_for_waf = site_attack_config_for_waf_for_closure.clone();
            let query_string = query_string_for_closure.clone();
            let body = body_for_closure.clone();
            let ja4_hash = ja4_for_closure.clone();
            async move {
                waf.check_request_full_owned(
                    Some(site_id),
                    client_ip,
                    method_str,
                    path,
                    query_string,
                    headers_for_waf_for_check,
                    body,
                    user_agent,
                    ja4_hash,
                    Some(site_bot_config_for_waf),
                    Some(site_attack_config_for_waf),
                )
                .await
            }
        },
        {
            let request_drop = Arc::clone(&request_drop);
            move || {
                (request_drop.as_ref())();
            }
        },
        {
            let ipc = ipc.clone();
            let main_config = Arc::clone(&main_config);
            let site_id = site_id_for_log.clone();
            let method_str = method_str_for_log.clone();
            let path = path_for_log.clone();
            let user_agent = user_agent_for_log.clone();
            let request_log_sink = request_log_sink.get().cloned();
            move |status, latency_ms| {
                request_log(
                    ipc.clone(),
                    worker_id,
                    &main_config,
                    client_ip,
                    &method_str,
                    &path,
                    status,
                    latency_ms,
                    &site_id,
                    user_agent.as_deref(),
                    false,
                    request_log_sink.clone(),
                );
            }
        },
        {
            let req_metrics = req_metrics.clone();
            move || {
                if let Some(ref rm) = req_metrics {
                    rm.record_blocked();
                }
            }
        },
        {
            // Phase 52: single egress write per blocked response. The adapter
            // already records global + per-site egress; the previous direct
            // `bandwidth` writes below double-counted every blocked byte.
            let req_metrics = req_metrics.clone();
            move |body_len| {
                if let Some(ref rm) = req_metrics {
                    rm.record_egress(body_len, EgressDirection::Blocked);
                }
            }
        },
        {
            let req_metrics = req_metrics.clone();
            move |body_len| {
                if let Some(ref rm) = req_metrics {
                    rm.record_challenged();
                    rm.record_egress(body_len, EgressDirection::Challenged);
                }
            }
        },
        || start.elapsed().as_millis() as u64,
        {
            let waf = Arc::clone(&waf);
            move |status, message| waf.render_page_with_theme(status, Some(message), None)
        },
        {
            let waf = Arc::clone(&waf);
            move |tar_path| waf.generate_tarpit_response(tar_path)
        },
    )
    .await
    {
        record_inline_phase(
            &metrics,
            WorkerInlineCpuPhase::BufferedWaf,
            buffered_waf_started_at,
        );
        return Ok(crate::traffic_control::hold_wire_response(
            into_wire_response(response),
            conn_guard,
        ));
    }
    record_inline_phase(
        &metrics,
        WorkerInlineCpuPhase::BufferedWaf,
        buffered_waf_started_at,
    );

    let backend_dispatch_started_at = Instant::now();
    if let Some(ref rm) = req_metrics {
        rm.record_proxied();
    }

    let is_appserver = matches!(target.backend_type, BackendType::AppServer);
    let appserver_socket_path = if is_appserver {
        if let Some(servers) = app_servers.clone() {
            let servers_read = servers.read().await;
            servers_read
                .get(&site_id)
                .map(|supervisor| supervisor.config().resolve_socket_path())
        } else {
            None
        }
    } else {
        None
    };

    let backend_ctx = BackendDispatchContext {
        is_appserver,
        appserver_socket_path,
        app_servers,
        axum_router_lookup,
        plugin_backend,
        target,
        site_id: site_id.clone(),
        path: path.clone(),
        waf,
        client_ip,
        router,
        parts,
        method,
        full_body_arc,
        ipc: ipc.clone(),
        worker_id,
        main_config: Arc::clone(&main_config),
        method_str: method_str.clone(),
        start,
        user_agent: user_agent.clone(),
        alt_svc: alt_svc.clone(),
        req_metrics: req_metrics
            .clone()
            .map(|rm| Arc::new(rm) as Arc<dyn BackendDispatchMetrics>),
        metrics: metrics.clone(),
        request_body_size,
        body_slice,
        upstream_client_registry,
        forwarded_protocol,
        #[cfg(feature = "mesh")]
        serverless_manager,
        #[cfg(feature = "mesh")]
        mesh_transport,
        #[cfg(feature = "mesh")]
        mesh_proxy,
    };

    // Capture the worker-local sink once: the backend dispatcher's `OnLogFn`
    // stays an 11-argument callable while the 12th argument (the sink) rides
    // along in the closure.
    let backend_log_sink = request_log_sink.get().cloned();
    let response = handle_pass_backend_dispatch(
        upgrade,
        backend_ctx,
        move |ipc,
              worker_id,
              main_config,
              client_ip,
              method,
              path,
              status,
              latency_ms,
              site_id,
              user_agent,
              is_internal| {
            request_log(
                ipc,
                worker_id,
                main_config,
                client_ip,
                method,
                path,
                status,
                latency_ms,
                site_id,
                user_agent,
                is_internal,
                backend_log_sink.clone(),
            );
        },
        quic_tunnel_request,
        mark_image_rights,
    )
    .await?;

    record_inline_phase(
        &metrics,
        WorkerInlineCpuPhase::BackendDispatch,
        backend_dispatch_started_at,
    );

    let latency_ms = start.elapsed().as_millis() as u64;
    if let Some(ref rm) = req_metrics {
        rm.record_request_end(latency_ms);
    }
    record_http_request_latency(latency_ms);

    let status = response.status().as_u16();
    request_log(
        ipc,
        worker_id,
        &main_config,
        client_ip,
        &method_str,
        &path,
        status,
        latency_ms,
        &site_id,
        user_agent.as_deref(),
        false,
        request_log_sink.get().cloned(),
    );

    Ok(crate::traffic_control::hold_wire_response(
        response, conn_guard,
    ))
}

/// Select the buffered body slice passed to full WAF inspection.
///
/// Bodies above `MAX_WAF_BODY_SIZE` were already stream-scanned during
/// collection; smaller buffered bodies skipped the streaming threshold and
/// must be inspected here.
fn buffered_waf_body_for_check(body_slice: Option<&Arc<Bytes>>) -> Option<Bytes> {
    body_slice
        .filter(|arc| !arc.is_empty() && arc.len() <= MAX_WAF_BODY_SIZE)
        .map(|arc| arc.as_ref().clone())
}

fn record_inline_phase(
    metrics: &Option<Arc<WorkerMetrics>>,
    phase: WorkerInlineCpuPhase,
    started_at: Instant,
) {
    if let Some(metrics) = metrics {
        metrics.record_inline_cpu_phase_time_ms(phase, started_at.elapsed().as_millis() as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffered_waf_body_for_check_keeps_bounded_non_empty_bodies() {
        assert_eq!(buffered_waf_body_for_check(None), None);

        let empty = Arc::new(Bytes::new());
        assert_eq!(buffered_waf_body_for_check(Some(&empty)), None);

        let payload = Arc::new(Bytes::from_static(b"id=1' OR 1=1--"));
        assert_eq!(
            buffered_waf_body_for_check(Some(&payload)),
            Some(Bytes::from_static(b"id=1' OR 1=1--"))
        );

        let at_limit = Arc::new(Bytes::from(vec![b'a'; MAX_WAF_BODY_SIZE]));
        assert_eq!(
            buffered_waf_body_for_check(Some(&at_limit)).map(|b| b.len()),
            Some(MAX_WAF_BODY_SIZE)
        );

        let over_limit = Arc::new(Bytes::from(vec![b'a'; MAX_WAF_BODY_SIZE + 1]));
        assert_eq!(buffered_waf_body_for_check(Some(&over_limit)), None);
    }
}
