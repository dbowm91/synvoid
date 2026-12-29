//! Narrow trait covering WafCore capabilities needed by HTTP/3 and future
//! HTTP server movement, but not already covered by [`WafProcessor`](crate::traits::WafProcessor).

use std::sync::Arc;

use crate::traffic_shaper::ConnectionLimiter;

/// Accept-path outcome for the worker global sliding-window budget
/// (`defaults.ratelimit.global`), shared across reverse-proxy listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptGlobalRateAction {
    Allow,
    DropBlackhole,
    DropLimited,
}

/// Access to WAF infrastructure that HTTP/3 and HTTP server dispatch code needs
/// but which [`WafProcessor`](crate::traits::WafProcessor) does not cover.
///
/// This trait is intentionally narrow (3 methods). It covers:
/// - Connection limiting (rate-limiting new connections)
/// - Bandwidth limit checks (monthly bandwidth caps)
/// - Streaming WAF scanner access (body-scanning for chunked uploads)
///
/// Methods like `check_request_full`, `generate_tarpit_response`, and
/// `stream_tarpit` are already covered by traits in `synvoid-http`
/// (`Http3RequestWaf`, `BufferedRequestWaf`) and do not belong here.
pub trait WafAccess: Send + Sync + 'static {
    /// Returns the connection limiter, if configured.
    ///
    /// Callers use this to enforce per-IP and global connection rate limits
    /// before accepting a new HTTP/3 or HTTP/2 connection.
    fn connection_limiter(&self) -> Option<Arc<ConnectionLimiter>>;

    /// Returns `true` if the site has exceeded its monthly bandwidth limit.
    fn is_over_bandwidth_limit(&self) -> bool;

    /// Returns a streaming WAF scanner for body/chunk inspection, if attack
    /// detection is enabled.
    fn streaming(&self) -> Option<Box<dyn synvoid_core::streaming_waf::StreamingWafScanner>>;

    /// Reverse-proxy accept gate: blackhole short-circuit, then global window.
    ///
    /// Plain HTTP, HTTPS, and QUIC listeners call this before handshake or
    /// session work so all transports share one `defaults.ratelimit.global`
    /// budget on the worker `RateLimiterManager`.
    fn accept_global_rate_action(&self) -> AcceptGlobalRateAction {
        AcceptGlobalRateAction::Allow
    }
}
