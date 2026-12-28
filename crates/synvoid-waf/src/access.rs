//! Narrow trait covering WafCore capabilities needed by HTTP/3 and future
//! HTTP server movement, but not already covered by [`WafProcessor`](crate::traits::WafProcessor).

use std::sync::Arc;

use crate::traffic_shaper::ConnectionLimiter;

/// Narrow infrastructure access for HTTP/3 and HTTP dispatch beyond
/// [`WafProcessor`](crate::traits::WafProcessor): connection and bandwidth
/// limits, plus streaming body scanning. Request checks and tarpitting remain
/// in the HTTP-owned traits.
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
}
