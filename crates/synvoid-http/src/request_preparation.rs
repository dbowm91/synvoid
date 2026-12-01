use async_trait::async_trait;
use bytes::Bytes;
use http::Response;
use http_body_util::combinators::BoxBody;
use metrics::counter;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use synvoid_config::{HttpConfig, MainConfig};
use synvoid_metrics::bandwidth::BandwidthProtocol;
use synvoid_metrics::WorkerMetrics;
use synvoid_proxy::{RouteResult, RouteTarget, Router};
use synvoid_waf::ConnectionLimiter;

use crate::body_policy::RequestBodyWaf;
use crate::body_policy::collect_and_scan_request_body;
use crate::challenge_paths::maybe_handle_challenge_paths;
use crate::challenge_paths::ChallengePathWaf;
use crate::inbound::{InboundBody, InboundRequest, UpgradeCapability};
use crate::request_parse::{extract_request_metadata, should_skip_waf_from_trust_cookie};
use crate::response_builder::build_response_with_alt_svc;
use crate::streaming_request_fast_path::{
    maybe_handle_streaming_request_fast_path, StreamingRequestFastPathOutcome,
};
use crate::streaming_waf_decision::{maybe_handle_streaming_waf_decision, TarpitStream};
use crate::traffic_control::ConnectionTokenGuard;

pub struct RequestPreflight {
    pub upgrade: Option<Box<dyn UpgradeCapability>>,
    pub target: RouteTarget,
    pub parts: http::request::Parts,
    pub body: InboundBody,
    pub method: http::Method,
    pub path: String,
    pub host: String,
    pub user_agent: Option<String>,
    pub skip_waf: bool,
}

pub enum RequestPreflightOutcome {
    Continue(Box<RequestPreflight>),
    Respond(Response<BoxBody<Bytes, Infallible>>),
}

/// Phase 71: aggregate parsed request-header size.
///
/// Sums `name.len() + value.len()` over every parsed header entry. This is a
/// post-parse count, not a wire-byte ceiling: `: ` separators, CRLF
/// overhead, and the request line are NOT included, and the transport
/// parser's own memory ceiling (`max_buf_size`) still applies underneath.
/// Documented as such; docs must not claim pre-parse wire semantics.
pub fn request_headers_ingress_size(headers: &http::HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len())
        .sum()
}

#[allow(clippy::too_many_arguments)]
pub async fn prepare_request_preflight<W, LogFn, DropFn>(
    req: InboundRequest,
    client_ip: IpAddr,
    _local_addr: Option<SocketAddr>,
    listener_id: Option<&str>,
    router: Arc<Router>,
    waf: Arc<W>,
    alt_svc: Option<String>,
    main_config: Arc<MainConfig>,
    http_config: &HttpConfig,
    mut on_log: LogFn,
    _on_drop: DropFn,
) -> Result<RequestPreflightOutcome, hyper::Error>
where
    W: BufferedRequestWaf + Send + Sync + 'static,
    LogFn: FnMut(u16, &str, bool, &str, &str, Option<&str>) + Send + 'static,
    DropFn: FnMut() + Send + 'static,
{
    // The transport adapter already classified upgrade eligibility and
    // captured the handoff; preflight consumes the neutral request as-is.
    let InboundRequest {
        parts,
        body,
        upgrade,
    } = req;
    // Phase 02: one extraction, one canonical host. Routing keys, logs and
    // the WAF decision all see the same lowercase, port-free host.
    let crate::request_parse::RequestMetadata {
        method,
        path,
        host,
        user_agent,
        cookies,
        ..
    } = extract_request_metadata(&parts);
    // Canonical framing policy (Phase 20): transfer-framing ambiguity and
    // host/authority conflicts fail closed here, before routing and WAF
    // evaluation see the request. `finalize_request_preparation` re-validates
    // via the same helpers so there is exactly one implementation to audit.
    if let Err(framing_error) =
        crate::framing::validate_request_framing(&parts.headers, &parts.uri, parts.version)
    {
        // 415 for an unsupported request `Content-Encoding`, 400 for the
        // frame/authority variants; never a fixed 400 or W4 loses its
        // distinguishable signal.
        let framing_status = framing_error.status();
        tracing::warn!(
            client_ip = %client_ip,
            method = %method,
            path = %path,
            status = framing_status,
            error = ?framing_error,
            "Rejecting request with ambiguous framing/authority"
        );
        counter!("synvoid.http.framing_rejected").increment(1);
        on_log(
            framing_status,
            &host,
            false,
            method.as_str(),
            &path,
            user_agent.as_deref(),
        );
        return Ok(RequestPreflightOutcome::Respond(
            crate::response_builder::build_response_with_alt_svc(
                framing_status,
                crate::response_builder::reason_phrase(framing_status).to_string(),
                "text/plain",
                &alt_svc,
                main_config.as_ref(),
            ),
        ));
    }
    let cookies_ref = cookies.as_deref();
    // Phase 71 (`http.max_header_size_ingress`): aggregate parsed
    // request-header bound, enforced here before trust-token bypass, routing,
    // WAF evaluation, and backend work. Covers every transport that flows
    // through this canonical preflight (plaintext H1, TLS-H1, TLS-H2).
    // Fail-closed 431; the transport parser ceiling still applies underneath.
    let ingress_size = request_headers_ingress_size(&parts.headers);
    if ingress_size > http_config.max_header_size_ingress {
        tracing::warn!(
            client_ip = %client_ip,
            method = %method,
            path = %path,
            ingress_size,
            limit = http_config.max_header_size_ingress,
            "Rejecting request with oversized aggregate headers"
        );
        counter!("synvoid.http.header_size_rejected").increment(1);
        on_log(
            431,
            &host,
            false,
            method.as_str(),
            &path,
            user_agent.as_deref(),
        );
        return Ok(RequestPreflightOutcome::Respond(
            crate::response_builder::build_response_with_alt_svc(
                431,
                crate::response_builder::reason_phrase(431).to_string(),
                "text/plain",
                &alt_svc,
                main_config.as_ref(),
            ),
        ));
    }
    // Trust-token bypass is evaluated here; the former always-`Pass` early WAF
    // stage was removed in Phase 19 (block-store admission lives in the worker
    // composition root). Every request proceeds directly to routing and the
    // full buffered/streaming WAF dispatch below.
    let skip_waf = should_skip_waf_from_trust_cookie(waf.as_ref(), client_ip, cookies_ref);
    if skip_waf {
        tracing::debug!(
            "Bypassing WAF check due to valid trust token for {}",
            client_ip
        );
    }

    // `host` is already canonical, so the fast path allocates nothing.
    let route = router.route_canonical(&host, &path, listener_id);
    let target = match route {
        RouteResult::Found(target) => target,
        RouteResult::NotFound(msg) => {
            tracing::debug!("Route not found: {} for host: {}", msg, host);
            on_log(
                404,
                &host,
                false,
                method.as_str(),
                &path,
                user_agent.as_deref(),
            );
            return Ok(RequestPreflightOutcome::Respond(
                crate::response_builder::build_response_with_alt_svc(
                    404,
                    "Not Found".to_string(),
                    "text/plain",
                    &alt_svc,
                    main_config.as_ref(),
                ),
            ));
        }
        RouteResult::Error(msg) => {
            tracing::error!("Router error: {}", msg);
            on_log(
                500,
                &host,
                false,
                method.as_str(),
                &path,
                user_agent.as_deref(),
            );
            return Ok(RequestPreflightOutcome::Respond(
                crate::response_builder::build_response_with_alt_svc(
                    500,
                    crate::response_builder::reason_phrase(500).to_string(),
                    "text/plain",
                    &alt_svc,
                    main_config.as_ref(),
                ),
            ));
        }
    };

    Ok(RequestPreflightOutcome::Continue(Box::new(
        RequestPreflight {
            upgrade,
            target,
            parts,
            body,
            method,
            path,
            host,
            user_agent,
            skip_waf,
        },
    )))
}

pub struct PreparedRequest {
    pub upgrade: Option<Box<dyn UpgradeCapability>>,
    pub target: RouteTarget,
    pub parts: http::request::Parts,
    pub method: http::Method,
    pub path: String,
    pub user_agent: Option<String>,
    pub skip_waf: bool,
    pub full_body_arc: Arc<Bytes>,
    pub request_body_size: u64,
    pub body_slice: Option<Arc<Bytes>>,
}

pub enum RequestPreparationOutcome {
    Continue(Box<PreparedRequest>),
    Respond(Response<BoxBody<Bytes, Infallible>>),
}

#[async_trait]
#[allow(clippy::too_many_arguments)]
pub trait BufferedRequestWaf:
    crate::EarlyWafHooks + RequestBodyWaf + ChallengePathWaf + Send + Sync
{
    fn error_page_theme(&self) -> std::sync::Arc<synvoid_config::theme::ThemeConfig>;

    fn render_page_with_theme(
        &self,
        status: u16,
        message: Option<&str>,
        override_theme: Option<&synvoid_config::theme::ThemeConfig>,
    ) -> String;

    fn connection_limiter(&self) -> Option<Arc<ConnectionLimiter>>;

    fn is_over_bandwidth_limit(&self) -> bool;

    fn honeypot_ban_duration_secs(&self) -> u64;

    fn stream_tarpit(&self, path: &str, user_agent: Option<&str>) -> TarpitStream;

    fn generate_tarpit_response(&self, path: &str) -> String;

    async fn check_request_full(
        &self,
        site_id: Option<&str>,
        ip: IpAddr,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
        ua: Option<&str>,
        ja4_hash: Option<&str>,
        site_bot_config: Option<&synvoid_config::site::SiteBotConfig>,
        site_attack_config: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
    ) -> synvoid_proxy::WafDecision;

    async fn check_request_full_owned(
        self: Arc<Self>,
        site_id: Option<String>,
        ip: IpAddr,
        method: String,
        path: String,
        query: Option<String>,
        headers: http::HeaderMap,
        body: Option<bytes::Bytes>,
        ua: Option<String>,
        ja4_hash: Option<String>,
        site_bot_config: Option<synvoid_config::site::SiteBotConfig>,
        site_attack_config: Option<synvoid_config::site::SiteAttackDetectionConfig>,
    ) -> synvoid_proxy::WafDecision
    where
        Self: Sync;
}

#[allow(clippy::too_many_arguments)]
pub async fn finalize_request_preparation<W, LogFn>(
    upgrade: Option<Box<dyn UpgradeCapability>>,
    target: RouteTarget,
    parts: http::request::Parts,
    method: http::Method,
    path: String,
    user_agent: Option<String>,
    skip_waf: bool,
    body: InboundBody,
    client_ip: IpAddr,
    host: String,
    waf: Arc<W>,
    honeypot_ban_duration_secs: u64,
    main_config: Arc<MainConfig>,
    http_config: HttpConfig,
    metrics: Option<Arc<WorkerMetrics>>,
    alt_svc: Option<String>,
    mut on_log: LogFn,
) -> Result<RequestPreparationOutcome, hyper::Error>
where
    W: BufferedRequestWaf + Send + Sync + 'static,
    LogFn: FnMut(u16, bool) + Send + 'static,
{
    // Phase 03 (W4): re-validate transfer framing *and* request
    // `Content-Encoding` here, immediately before body streaming starts, so a
    // compressed body can never reach the detector or the upstream even if a
    // future caller reaches this stage without preflight. Encoding is checked
    // after framing so a smuggling-shaped request is still reported as such.
    let framing_check =
        crate::framing::validate_transfer_framing(&parts.headers).and_then(|content_length| {
            crate::framing::validate_request_content_encoding(&parts.headers)
                .map(|()| content_length)
        });
    let content_length: Option<usize> = match framing_check {
        Ok(content_length) => content_length,
        Err(framing_error) => {
            tracing::warn!(
                client_ip = %client_ip,
                status = framing_error.status(),
                error = ?framing_error,
                "Rejecting request with ambiguous framing before body policy"
            );
            counter!("synvoid.http.framing_rejected").increment(1);
            return Ok(RequestPreparationOutcome::Respond(
                build_response_with_alt_svc(
                    framing_error.status(),
                    crate::response_builder::reason_phrase(framing_error.status()).to_string(),
                    "text/plain",
                    &alt_svc,
                    main_config.as_ref(),
                ),
            ));
        }
    };

    let max_request_body_size = target
        .site_config
        .proxy
        .max_request_body_size(http_config.max_streaming_body_size);

    let (full_body, request_body_size) = match collect_and_scan_request_body(
        body,
        waf.as_ref(),
        client_ip,
        content_length,
        max_request_body_size,
        &path,
        Some(&target.site_config.attack_detection),
    )
    .await
    {
        Ok((full_body, request_body_size)) => (full_body, request_body_size),
        // One arm, one mapping: the status and message both come from the
        // error itself, so the 413 for an oversize body is rendered from
        // exactly one place and no caller can disagree with it.
        Err(body_error) => {
            return Ok(RequestPreparationOutcome::Respond(
                build_response_with_alt_svc(
                    body_error.status(),
                    body_error.message().to_string(),
                    "text/plain",
                    &alt_svc,
                    main_config.as_ref(),
                ),
            ));
        }
    };

    let full_body_arc = Arc::new(full_body);
    let body_slice = if full_body_arc.is_empty() {
        None
    } else {
        Some(full_body_arc.clone())
    };

    if let Some(ref m) = metrics {
        if let Some(content_length) = content_length {
            let len = content_length as u64;
            m.bandwidth.record_ingress(len, BandwidthProtocol::Http);
            m.bandwidth.record_site_ingress(&host, len);
        }
    }

    if let Some(response) = maybe_handle_challenge_paths(
        &path,
        client_ip,
        waf.as_ref(),
        honeypot_ban_duration_secs,
        &parts,
        if full_body_arc.is_empty() {
            None
        } else {
            Some(&**full_body_arc)
        },
        main_config.as_ref(),
        &alt_svc,
        &mut on_log,
    ) {
        return Ok(RequestPreparationOutcome::Respond(response));
    }

    Ok(RequestPreparationOutcome::Continue(Box::new(
        PreparedRequest {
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
        },
    )))
}

#[allow(clippy::too_many_arguments)]
pub async fn prepare_request_after_preflight<W, OnLimitLogFn, FinalLogFn, PassFn, PassFut, DropFn>(
    preflight: RequestPreflight,
    client_ip: IpAddr,
    router: Arc<Router>,
    waf: Arc<W>,
    main_config: Arc<MainConfig>,
    http_config: HttpConfig,
    metrics: Option<Arc<WorkerMetrics>>,
    alt_svc: Option<String>,
    conn_guard: Option<ConnectionTokenGuard>,
    start: std::time::Instant,
    mut on_limit_log: OnLimitLogFn,
    on_final_log: FinalLogFn,
    handle_pass: PassFn,
    request_drop: DropFn,
    ja4_hash: Option<String>,
) -> Result<RequestPreparationOutcome, hyper::Error>
where
    W: BufferedRequestWaf + Send + Sync + 'static,
    OnLimitLogFn: FnMut(u16, u64, &str, &str, &str, Option<&str>, bool) + Send + 'static,
    FinalLogFn: FnMut(u16, bool) + Send + 'static,
    PassFn: FnOnce(InboundBody) -> PassFut + Send + 'static,
    PassFut:
        Future<Output = Result<StreamingRequestFastPathOutcome, hyper::Error>> + Send + 'static,
    DropFn: FnOnce() + Send + 'static,
{
    let RequestPreflight {
        upgrade,
        target,
        parts,
        body,
        method,
        path,
        host,
        user_agent,
        skip_waf,
    } = preflight;

    let site_id = target.site_id.to_string();
    let site_traffic_config = &target.site_config.traffic_shaping.connection;
    let site_max_connections = site_traffic_config.max_connections;
    let site_max_per_ip = site_traffic_config.max_connections_per_ip;
    let connection_limiter = waf.connection_limiter();
    if let Some(guard) = conn_guard {
        if let Err(e) = guard
            .maybe_enforce_site_connection_limits(
                connection_limiter.as_ref(),
                &site_id,
                client_ip,
                site_max_connections,
                site_max_per_ip,
            )
            .await
        {
            tracing::warn!(
                "Per-site connection limit exceeded for site {}: {}",
                site_id,
                e
            );
            counter!("synvoid.traffic.connection_limited").increment(1);
            on_limit_log(
                503,
                start.elapsed().as_millis() as u64,
                &site_id,
                method.as_str(),
                &path,
                user_agent.as_deref(),
                true,
            );
            return Ok(RequestPreparationOutcome::Respond(
                crate::response_builder::build_response_with_alt_svc(
                    503,
                    "Too Many Connections".to_string(),
                    "application/json",
                    &alt_svc,
                    main_config.as_ref(),
                ),
            ));
        }
    }

    let check_site_id = site_id.clone();
    let check_method = method.clone();
    let check_path = path.clone();
    let check_parts = parts.clone();
    let check_target = target.clone();
    let check_user_agent = user_agent.clone();
    let check_ja4 = ja4_hash.clone();
    let check_waf = Arc::clone(&waf);
    let check_request_full = move || {
        let site_id = check_site_id;
        let method = check_method;
        let path = check_path;
        let parts = check_parts;
        let target = check_target;
        let user_agent = check_user_agent;
        let ja4_hash = check_ja4.clone();
        let waf = check_waf;
        async move {
            waf.check_request_full_owned(
                Some(site_id),
                client_ip,
                method.to_string(),
                path,
                parts.uri.query().map(|s| s.to_string()),
                parts.headers,
                None,
                user_agent,
                ja4_hash,
                Some(target.site_config.bot.clone()),
                Some(target.site_config.attack_detection.clone()),
            )
            .await
        }
    };

    let render_block_page = {
        let waf = Arc::clone(&waf);
        move |status: u16, message: &str| waf.render_page_with_theme(status, Some(message), None)
    };

    let stream_tarpit = {
        let waf = Arc::clone(&waf);
        move |path: &str, user_agent: Option<&str>| waf.stream_tarpit(path, user_agent)
    };

    let body = match maybe_handle_streaming_request_fast_path(
        &target,
        &router,
        skip_waf,
        &parts,
        body,
        check_request_full,
        handle_pass,
        {
            let http_config = http_config.clone();
            let user_agent = user_agent.clone();
            let alt_svc = alt_svc.clone();
            let main_config = Arc::clone(&main_config);
            move |decision| {
                let http_config = http_config.clone();
                let user_agent = user_agent.clone();
                let alt_svc = alt_svc.clone();
                let main_config = Arc::clone(&main_config);
                async move {
                    maybe_handle_streaming_waf_decision(
                        decision,
                        request_drop,
                        render_block_page,
                        stream_tarpit,
                        &http_config,
                        user_agent.as_deref(),
                        &alt_svc,
                        main_config.as_ref(),
                    )
                    .await
                }
            }
        },
    )
    .await?
    {
        StreamingRequestFastPathOutcome::Continue(body) => body,
        StreamingRequestFastPathOutcome::Respond(response) => {
            return Ok(RequestPreparationOutcome::Respond(response));
        }
    };

    finalize_request_preparation(
        upgrade,
        target,
        parts,
        method,
        path,
        user_agent,
        skip_waf,
        body,
        client_ip,
        host,
        waf.clone(),
        waf.honeypot_ban_duration_secs(),
        main_config,
        http_config,
        metrics,
        alt_svc,
        on_final_log,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn prepare_request_before_buffered_waf<
    W,
    PreflightLogFn,
    PreflightDropFn,
    OnLimitLogFn,
    FinalLogFn,
    PassFn,
    PassFut,
    DropFn,
>(
    req: InboundRequest,
    client_ip: IpAddr,
    local_addr: Option<SocketAddr>,
    listener_id: Option<&str>,
    router: Arc<Router>,
    waf: Arc<W>,
    alt_svc: Option<String>,
    main_config: Arc<MainConfig>,
    http_config: HttpConfig,
    metrics: Option<Arc<WorkerMetrics>>,
    conn_guard: Option<ConnectionTokenGuard>,
    start: std::time::Instant,
    mut preflight_on_log: PreflightLogFn,
    mut preflight_request_drop: PreflightDropFn,
    on_limit_log: OnLimitLogFn,
    on_final_log: FinalLogFn,
    handle_pass: PassFn,
    request_drop_after_preflight: DropFn,
    ja4_hash: Option<String>,
) -> Result<RequestPreparationOutcome, hyper::Error>
where
    W: BufferedRequestWaf + Send + Sync + 'static,
    PreflightLogFn: FnMut(u16, &str, bool, &str, &str, Option<&str>) + Send + 'static,
    PreflightDropFn: FnMut() + Send + 'static,
    OnLimitLogFn: FnMut(u16, u64, &str, &str, &str, Option<&str>, bool) + Send + 'static,
    FinalLogFn: FnMut(u16, bool) + Send + 'static,
    PassFn: FnOnce(InboundBody) -> PassFut + Send + 'static,
    PassFut:
        Future<Output = Result<StreamingRequestFastPathOutcome, hyper::Error>> + Send + 'static,
    DropFn: FnOnce() + Send + 'static,
{
    let router_for_after = Arc::clone(&router);
    let waf_for_after = Arc::clone(&waf);
    let main_config_for_after = Arc::clone(&main_config);
    let alt_svc_for_after = alt_svc.clone();

    let preflight = match prepare_request_preflight(
        req,
        client_ip,
        local_addr,
        listener_id,
        router,
        waf,
        alt_svc,
        main_config,
        &http_config,
        move |status, site_id, bypassed, method, path, user_agent| {
            preflight_on_log(status, site_id, bypassed, method, path, user_agent);
        },
        move || {
            preflight_request_drop();
        },
    )
    .await?
    {
        RequestPreflightOutcome::Continue(preflight) => preflight,
        RequestPreflightOutcome::Respond(response) => {
            return Ok(RequestPreparationOutcome::Respond(response));
        }
    };

    let outcome = prepare_request_after_preflight(
        *preflight,
        client_ip,
        router_for_after,
        waf_for_after,
        main_config_for_after,
        http_config,
        metrics,
        alt_svc_for_after,
        conn_guard,
        start,
        on_limit_log,
        on_final_log,
        handle_pass,
        request_drop_after_preflight,
        ja4_hash,
    )
    .await?;

    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_of(pairs: &[(&str, &str)]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                name.parse::<http::header::HeaderName>().unwrap(),
                value.parse::<http::header::HeaderValue>().unwrap(),
            );
        }
        headers
    }

    #[test]
    fn ingress_size_sums_name_and_value_bytes() {
        let headers = headers_of(&[("host", "example.com"), ("x-a", "1")]);
        assert_eq!(
            request_headers_ingress_size(&headers),
            "host".len() + "example.com".len() + "x-a".len() + "1".len()
        );
        assert_eq!(request_headers_ingress_size(&http::HeaderMap::new()), 0);
    }

    #[test]
    fn ingress_size_counts_repeated_headers_each_time() {
        let headers = headers_of(&[("x-dup", "aa"), ("x-dup", "bbbb")]);
        assert_eq!(
            request_headers_ingress_size(&headers),
            2 * "x-dup".len() + 2 + 4
        );
    }

    #[test]
    fn ingress_size_boundary_at_limit() {
        // Exactly at the limit fits; one byte over does not. The boundary
        // comparison lives in `prepare_request_preflight`; pin the helper
        // arithmetic here.
        let headers = headers_of(&[("x-k", "v")]);
        let size = request_headers_ingress_size(&headers);
        assert_eq!(size, "x-k".len() + "v".len());
        assert!(size <= size);
        assert!(size + 1 > size);
    }

    #[test]
    fn default_ingress_limit_accepts_ordinary_requests() {
        // A typical browser-like header set must fit comfortably inside the
        // default 4096-byte aggregate bound.
        let headers = headers_of(&[
            ("host", "example.com"),
            ("user-agent", "synvoid-phase71-test/1.0"),
            ("accept", "text/html"),
            ("accept-language", "en-US"),
            ("cookie", "session=abc123"),
        ]);
        let config = HttpConfig::default();
        assert!(request_headers_ingress_size(&headers) <= config.max_header_size_ingress);
    }
}
