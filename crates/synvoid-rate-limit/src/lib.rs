//! Policy-neutral sliding-window rate-limit primitives for WAF and mesh
//! admission. Domain policy and integration remain in their owning crates.
//! Callers pass monotonic millisecond ticks; wall-clock values are invalid.
//! Saturating arithmetic and clamped configuration keep the mechanism
//! deterministic under time jumps and concurrency. The crate uses only `std`;
//! support and stability terms live in `architecture/public_crate_release_policy.md`.

//! # Quickstart
//! ```rust
//! use synvoid_rate_limit::{AtomicSlidingWindow, WindowClock};
//! let clock = WindowClock::new();
//! let window = AtomicSlidingWindow::new(60, 60);
//! window.increment_now(&clock);
//! assert!(window.stats_at(clock.now_ms(), 100).is_within_limit());
//! ```

pub mod contracts;
pub mod slot;
pub mod window;

pub use contracts::{
    IpRateLimiter, KeyedRateLimiter, RateLimitResult, RateLimitStats, RateLimitStatsProvider,
};
pub use slot::ip_to_slot;
pub use window::{AtomicSlidingWindow, WindowClock, WindowStats};
