//! Compatibility re-export over the canonical [`synvoid_rate_limit`] crate.
//!
//! Neutral admission vocabulary (`RateLimitResult`, `IpRateLimiter`,
//! `KeyedRateLimiter`, `RateLimitStats`, `RateLimitStatsProvider`) lives in
//! `synvoid-rate-limit` so WAF and mesh share one definition. New domain code
//! imports `synvoid_rate_limit` directly; this path stays for compatibility.

pub use synvoid_rate_limit::{
    IpRateLimiter, KeyedRateLimiter, RateLimitResult, RateLimitStats, RateLimitStatsProvider,
};
