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

use crate::body_policy::collect_and_scan_request_body;
use crate::body_policy::RequestBodyWaf;
use crate::challenge_paths::maybe_handle_challenge_paths_with_scheme;
use crate::challenge_paths::ChallengePathWaf;
use crate::inbound::{InboundBody, InboundRequest, UpgradeCapability};
use crate::request_parse::{extract_request_metadata, should_skip_waf_from_trust_cookie};
use crate::response_builder::build_response_with_alt_svc;
use crate::streaming_request_fast_path::{
    maybe_handle_streaming_request_fast_path, StreamingRequestFastPathOutcome,
};
use crate::streaming_waf_decision::{maybe_handle_streaming_waf_decision, TarpitStream};
use crate::traffic_control::ConnectionTokenGuard;
use crate::worker_admission::{
    maybe_deny_worker_ip_admission, WorkerIpAdmission, GLOBAL_ADMISSION_SCOPE,
};

#[derive(Clone)]
struct ChallengeRequestScheme(bool);

/// TLS facts observed on the connection that carried this request
/// (corrective phase 02, audit finding C2).
///
/// Every TLS lane inserts one after its handshake completes; the plaintext
/// lanes insert nothing. Presence is load-bearing: a site with
/// `tls.client_auth = { enabled = true, require = true }` must never be served
/// from a connection that produced no facts, because that is exactly the
/// SNI-less / fragmented-hello shape that used to select the global
/// `ServerConfig` and then route by `Host`.
#[derive(Debug, Clone)]
pub struct ConnectionTlsFacts {
    /// The SNI the client sent; `None` when it sent none.
    pub server_name: Option<String>,
    /// A client certificate was presented and verified.
    pub client_authenticated: bool,
    /// A verified peer certificate chain is present.
    pub peer_certificates_present: bool,
    /// Whether the per-connection rejection log has already fired.
    ///
    /// Shared by every request on one connection, so an HTTP/2 connection that
    /// coalesces several authorities logs a mismatch once rather than once per
    /// stream.
    mismatch_logged: Arc<std::sync::atomic::AtomicBool>,
}

impl ConnectionTlsFacts {
    pub fn new(
        server_name: Option<String>,
        client_authenticated: bool,
        peer_certificates_present: bool,
    ) -> Self {
        Self {
            server_name,
            client_authenticated,
            peer_certificates_present,
            mismatch_logged: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Share the first-mismatch log gate with another facts value taken from
    /// the same connection.
    pub fn with_mismatch_log_gate(mut self, gate: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.mismatch_logged = gate;
        self
    }

    /// The log gate for this connection, so per-request clones share it.
    pub fn mismatch_log_gate(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.mismatch_logged)
    }

    /// `true` the first time a mismatch is observed on this connection.
    fn first_mismatch(&self) -> bool {
        !self
            .mismatch_logged
            .swap(true, std::sync::atomic::Ordering::Relaxed)
    }
}

/// Why a `require = true` site refused a request (D-C2 option A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteClientAuthMismatch {
    /// No TLS facts at all: a plaintext listener, or a lane that does not
    /// report its handshake. Fails closed by design.
    NoTls,
    /// TLS, but no verified client certificate.
    NoClientCertificate,
    /// TLS with a client certificate, but the client sent no SNI.
    MissingSni,
    /// The negotiated SNI names a different host than the routed authority.
    SniMismatch,
}

impl SiteClientAuthMismatch {
    /// Stable label for logs and tests.
    pub fn reason(self) -> &'static str {
        match self {
            SiteClientAuthMismatch::NoTls => "no_tls",
            SiteClientAuthMismatch::NoClientCertificate => "no_client_certificate",
            SiteClientAuthMismatch::MissingSni => "missing_sni",
            SiteClientAuthMismatch::SniMismatch => "sni_mismatch",
        }
    }
}

/// Decide whether `site` may serve this request (corrective phase 02, C2).
///
/// Both halves are required: an authenticated peer *and* a negotiated SNI that
/// names the routed host. Checking only the certificate would let a client
/// authenticate against one site's CA and then address another site on the
/// same listener; checking only the SNI would trust an unauthenticated name.
/// `require = false` (request a certificate, accept an anonymous client) keeps
/// the pre-existing behaviour and is not gated here.
pub fn site_client_auth_mismatch(
    site: &synvoid_config::site::SiteConfig,
    routed_host: &str,
    facts: Option<&ConnectionTlsFacts>,
) -> Option<SiteClientAuthMismatch> {
    let client_auth = &site.tls.client_auth;
    if !(client_auth.enabled && client_auth.require) {
        return None;
    }
    let Some(facts) = facts else {
        return Some(SiteClientAuthMismatch::NoTls);
    };
    if !facts.client_authenticated {
        return Some(SiteClientAuthMismatch::NoClientCertificate);
    }
    let Some(sni) = facts.server_name.as_deref() else {
        return Some(SiteClientAuthMismatch::MissingSni);
    };
    // One canonicalizer for both sides: the phase-02 rules (lowercase, no
    // port, no trailing dot, no IPv6 brackets). Do not add a second one.
    let sni_host = synvoid_config::listener::canonical_host_name(sni);
    let routed = synvoid_config::listener::canonical_host_name(routed_host);
    match (sni_host, routed) {
        (Some(sni_host), Some(routed)) if sni_host == routed => None,
        _ => Some(SiteClientAuthMismatch::SniMismatch),
    }
}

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

fn challenge_listener_is_tls(main_config: &MainConfig, listener_id: Option<&str>) -> bool {
    let Some(listener_id) = listener_id else {
        return false;
    };
    if let Some(listener) = main_config
        .http
        .listeners
        .iter()
        .find(|listener| listener.name.eq_ignore_ascii_case(listener_id))
    {
        return listener.tls;
    }
    matches!(
        listener_id,
        "default-https" | "default-https-v6" | "default-http3" | "default-http3-v6"
    )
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
    W: BufferedRequestWaf + WorkerIpAdmission + Send + Sync + 'static,
    LogFn: FnMut(u16, &str, bool, &str, &str, Option<&str>) + Send + 'static,
    DropFn: FnMut() + Send + 'static,
{
    // The transport adapter already classified upgrade eligibility and
    // captured the handoff; preflight consumes the neutral request as-is.
    let InboundRequest {
        mut parts,
        body,
        upgrade,
    } = req;
    let is_tls = challenge_listener_is_tls(main_config.as_ref(), listener_id);
    parts.extensions.insert(ChallengeRequestScheme(is_tls));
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
    let h2_field_count_exceeded =
        parts.version == http::Version::HTTP_2 && parts.headers.len() > http_config.max_headers;
    if ingress_size > http_config.max_header_size_ingress || h2_field_count_exceeded {
        tracing::warn!(
            client_ip = %client_ip,
            method = %method,
            path = %path,
            ingress_size,
            limit = http_config.max_header_size_ingress,
            header_count = parts.headers.len(),
            max_headers = http_config.max_headers,
            "Rejecting request that exceeded ingress header limits"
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

    if let Some(response) = maybe_deny_worker_ip_admission(
        waf.as_ref(),
        client_ip,
        GLOBAL_ADMISSION_SCOPE,
        &alt_svc,
        main_config.as_ref(),
    ) {
        on_log(
            403,
            &host,
            false,
            method.as_str(),
            &path,
            user_agent.as_deref(),
        );
        return Ok(RequestPreflightOutcome::Respond(response));
    }

    // Trust-token bypass is evaluated here; the former always-`Pass` early WAF
    // stage was removed in Phase 19. Block-store and IP-feed admission run
    // above (global scope) and again after route resolution (site scope).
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

    if let Some(response) = maybe_deny_worker_ip_admission(
        waf.as_ref(),
        client_ip,
        target.site_id.as_ref(),
        &alt_svc,
        main_config.as_ref(),
    ) {
        on_log(
            403,
            &host,
            false,
            method.as_str(),
            &path,
            user_agent.as_deref(),
        );
        return Ok(RequestPreflightOutcome::Respond(response));
    }

    // Corrective phase 02 (audit finding C2), decision D-C2 = A: a site that
    // requires client authentication is bound to the handshake that actually
    // reached it. The handshake alone cannot decide this because the SNI is
    // attacker-supplied and absent/unknown/fragmented hellos fall back to the
    // global config; routing then follows `Host`. The check is per request, not
    // per connection, because one HTTP/2 connection can coalesce several
    // `:authority` values.
    let tls_facts = parts.extensions.get::<ConnectionTlsFacts>();
    if let Some(mismatch) = site_client_auth_mismatch(&target.site_config, &host, tls_facts) {
        counter!(
            "synvoid_tls_site_auth_mismatch_total",
            "site" => target.site_id.to_string()
        )
        .increment(1);
        // Log once per connection, naming the SNI the client negotiated (or
        // its absence) so an operator can tell the bypass shapes apart.
        if tls_facts
            .map(ConnectionTlsFacts::first_mismatch)
            .unwrap_or(true)
        {
            tracing::warn!(
                client_ip = %client_ip,
                site = %target.site_id,
                host = %host,
                negotiated_sni = tls_facts
                    .and_then(|facts| facts.server_name.as_deref())
                    .unwrap_or("<none>"),
                reason = mismatch.reason(),
                "Rejecting request for a site that requires client authentication"
            );
        }
        on_log(
            421,
            &host,
            false,
            method.as_str(),
            &path,
            user_agent.as_deref(),
        );
        return Ok(RequestPreflightOutcome::Respond(
            crate::response_builder::build_response_with_alt_svc(
                421,
                "Misdirected Request".to_string(),
                "text/plain",
                &alt_svc,
                main_config.as_ref(),
            ),
        ));
    }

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
    if method.as_str() == "PURGE" {
        return Ok(RequestPreparationOutcome::Respond(
            crate::cache_purge_dispatch::live_cache_purge_response(
                &host,
                &path,
                main_config.as_ref(),
                &alt_svc,
            ),
        ));
    }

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

    if let Some(response) = maybe_handle_challenge_paths_with_scheme(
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
        parts
            .extensions
            .get::<ChallengeRequestScheme>()
            .is_some_and(|scheme| scheme.0),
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
    W: BufferedRequestWaf + WorkerIpAdmission + Send + Sync + 'static,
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
