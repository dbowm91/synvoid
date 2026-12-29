use crate::utils::ip_to_slot;
use crate::RunningFlag;
use arc_swap::ArcSwap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use synvoid_rate_limit::{
    AtomicSlidingWindow, IpRateLimiter, RateLimitResult, RateLimitStats, RateLimitStatsProvider,
};

const SHARD_COUNT: usize = 16;

static RATE_LIMITER_START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

fn get_monotonic_time_ms() -> u64 {
    let start = RATE_LIMITER_START.get_or_init(Instant::now);
    start.elapsed().as_millis() as u64
}

pub struct ShardedRateLimiter {
    shards: Box<[RateLimitShard]>,
    // SAFETY_REASON: Debugging - stored for introspection
    #[allow(dead_code)]
    config: RateLimitConfig,
}

struct RateLimitShard {
    window: AtomicSlidingWindow,
    per_ip_limit: u32,
}

#[derive(Clone)]
pub struct RateLimitConfig {
    pub per_second: u32,
    pub per_minute: u32,
    pub shard_count: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_second: 10,
            per_minute: 60,
            shard_count: SHARD_COUNT,
        }
    }
}

impl ShardedRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        let shard_count = config.shard_count.max(1);
        let per_shard_limit = config.per_second / shard_count as u32;

        let shards: Vec<RateLimitShard> = (0..shard_count)
            .map(|_| RateLimitShard {
                window: AtomicSlidingWindow::new(1, 10),
                per_ip_limit: per_shard_limit.max(1),
            })
            .collect();

        Self {
            shards: shards.into_boxed_slice(),
            config,
        }
    }

    pub fn check(&self, client_ip: IpAddr) -> RateLimitDecision {
        let shard_idx = ip_to_slot(client_ip, self.shards.len()).unwrap_or(0);
        let shard = &self.shards[shard_idx];

        let now_ms = get_monotonic_time_ms();

        let count = shard.window.increment_at(now_ms);

        if count > shard.per_ip_limit as u64 {
            RateLimitDecision::Limited {
                limit_type: "per_ip_second",
            }
        } else {
            RateLimitDecision::Allowed
        }
    }

    pub fn get_shard_count(&self) -> usize {
        self.shards.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Limited { limit_type: &'static str },
    Blackholed,
}

#[derive(Debug, Clone, Copy)]
pub struct GlobalRateLimitConfig {
    pub per_second: u32,
    pub per_minute: u32,
    pub per_5min: u32,
    pub max_connections: u32,
    pub blackhole_entry_threshold: f64,
    pub blackhole_exit_threshold: f64,
    pub blackhole_exit_samples: u32,
    pub blackhole_sample_rate: u32,
    pub blackhole_max_backoff_secs: u32,
}

impl Default for GlobalRateLimitConfig {
    fn default() -> Self {
        Self {
            per_second: 500,
            per_minute: 5000,
            per_5min: 20000,
            max_connections: 1000,
            blackhole_entry_threshold: 1.0,
            blackhole_exit_threshold: 0.7,
            blackhole_exit_samples: 3,
            blackhole_sample_rate: 1000,
            blackhole_max_backoff_secs: 30,
        }
    }
}

pub struct GlobalRateLimiter {
    second_window: AtomicSlidingWindow,
    minute_window: AtomicSlidingWindow,
    five_min_window: AtomicSlidingWindow,

    blackhole_active: RunningFlag,
    sample_rate: AtomicU32,
    probe_backoff_secs: AtomicU32,
    consecutive_low_samples: AtomicU32,

    config: ArcSwap<GlobalRateLimitConfig>,

    start_instant: Instant,
}

impl GlobalRateLimiter {
    pub fn new(config: GlobalRateLimitConfig) -> Self {
        Self {
            second_window: AtomicSlidingWindow::new(1, 10),
            minute_window: AtomicSlidingWindow::new(60, 60),
            five_min_window: AtomicSlidingWindow::new(300, 60),
            blackhole_active: RunningFlag::new(),
            sample_rate: AtomicU32::new(1),
            probe_backoff_secs: AtomicU32::new(1),
            consecutive_low_samples: AtomicU32::new(0),
            config: ArcSwap::from_pointee(config),
            start_instant: Instant::now(),
        }
    }

    pub fn update_config(&self, config: GlobalRateLimitConfig) {
        self.config.store(Arc::new(config));
    }

    pub fn check_and_increment(&self) -> RateLimitDecision {
        // One policy snapshot per decision: `update_config` may publish a new
        // policy concurrently with a reload.
        let config = self.config.load();
        let now_ms = self.start_instant.elapsed().as_millis() as u64;

        let second_count = self.second_window.increment_at(now_ms);
        // All three windows must record the event: `count_at` only rotates and
        // reads `running_sum`, so using it here left the minute and 5-minute
        // windows permanently at 0 and both tiers (plus their blackhole
        // escalation) unreachable.
        let minute_count = self.minute_window.increment_at(now_ms);
        let five_min_count = self.five_min_window.increment_at(now_ms);

        if !self.blackhole_active.is_running() {
            return self.handle_blackhole_mode(now_ms, second_count);
        }

        let entry_threshold = config.blackhole_entry_threshold;

        if second_count > (config.per_second as f64 * entry_threshold) as u64 {
            self.enter_blackhole();
            return RateLimitDecision::Blackholed;
        }

        if minute_count > (config.per_minute as f64 * entry_threshold) as u64 {
            self.enter_blackhole();
            return RateLimitDecision::Blackholed;
        }

        if five_min_count > (config.per_5min as f64 * entry_threshold) as u64 {
            self.enter_blackhole();
            return RateLimitDecision::Blackholed;
        }

        if second_count > config.per_second as u64 {
            return RateLimitDecision::Limited {
                limit_type: "global_per_second",
            };
        }

        if minute_count > config.per_minute as u64 {
            return RateLimitDecision::Limited {
                limit_type: "global_per_minute",
            };
        }

        if five_min_count > config.per_5min as u64 {
            return RateLimitDecision::Limited {
                limit_type: "global_per_5min",
            };
        }

        RateLimitDecision::Allowed
    }

    fn handle_blackhole_mode(&self, now_ms: u64, current_rate: u64) -> RateLimitDecision {
        let sample_rate = self.sample_rate.load(Ordering::Relaxed);
        // `increment_at` above already rotated for this tick, so a rotating
        // read observes the same value the unrotated read used to return.
        let sample_counter = self.second_window.count_at(now_ms);

        if sample_counter.is_multiple_of(sample_rate as u64) {
            let config = self.config.load();
            let exit_threshold =
                (config.per_second as f64 * config.blackhole_exit_threshold) as u64;
            let estimated_rate = current_rate.saturating_mul(sample_rate as u64);

            if estimated_rate < exit_threshold {
                let low_samples = self.consecutive_low_samples.fetch_add(1, Ordering::Relaxed) + 1;

                if low_samples >= config.blackhole_exit_samples {
                    self.exit_blackhole();
                    return RateLimitDecision::Allowed;
                }
            } else {
                self.consecutive_low_samples.store(0, Ordering::Relaxed);
                self.increase_backoff();
            }
        }

        RateLimitDecision::Blackholed
    }

    fn enter_blackhole(&self) {
        self.blackhole_active.stop();
        let config = self.config.load();
        self.sample_rate
            .store(config.blackhole_sample_rate, Ordering::Relaxed);
        self.probe_backoff_secs.store(1, Ordering::Relaxed);
        self.consecutive_low_samples.store(0, Ordering::Relaxed);

        tracing::warn!(
            "Global rate limit exceeded - entering blackhole mode (sample rate: 1/{})",
            config.blackhole_sample_rate
        );
    }

    fn exit_blackhole(&self) {
        self.blackhole_active.set(true);
        self.sample_rate.store(1, Ordering::Relaxed);
        self.probe_backoff_secs.store(1, Ordering::Relaxed);
        self.consecutive_low_samples.store(0, Ordering::Relaxed);

        self.second_window.reset();

        tracing::info!("Exiting blackhole mode - traffic normalized");
    }

    fn increase_backoff(&self) {
        let current = self.probe_backoff_secs.load(Ordering::Relaxed);
        let config = self.config.load();
        let next = std::cmp::min(current * 2, config.blackhole_max_backoff_secs);
        self.probe_backoff_secs.store(next, Ordering::Relaxed);

        let new_sample_rate = std::cmp::min(config.blackhole_sample_rate * next, u32::MAX / 2);
        self.sample_rate.store(new_sample_rate, Ordering::Relaxed);
    }

    pub fn is_in_blackhole(&self) -> bool {
        !self.blackhole_active.is_running()
    }

    pub fn get_stats(&self) -> GlobalRateLimitStats {
        let now_ms = self.start_instant.elapsed().as_millis() as u64;

        GlobalRateLimitStats {
            per_second: self.second_window.count_at(now_ms),
            per_minute: self.minute_window.count_at(now_ms),
            per_5min: self.five_min_window.count_at(now_ms),
            blackhole_active: self.is_in_blackhole(),
            sample_rate: self.sample_rate.load(Ordering::Relaxed),
            consecutive_low_samples: self.consecutive_low_samples.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GlobalRateLimitStats {
    pub per_second: u64,
    pub per_minute: u64,
    pub per_5min: u64,
    pub blackhole_active: bool,
    pub sample_rate: u32,
    pub consecutive_low_samples: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct IpRateLimitConfig {
    pub per_second: u32,
    pub per_minute: u32,
    pub per_5min: u32,
    pub per_10min: u32,
    pub per_hour: u32,
    pub per_day: u32,
}

impl Default for IpRateLimitConfig {
    fn default() -> Self {
        Self {
            per_second: 10,
            per_minute: 60,
            per_5min: 200,
            per_10min: 350,
            per_hour: 500,
            per_day: 1000,
        }
    }
}

pub const IP_RATE_LIMIT_SLOTS: usize = 65536;

/// Which counter region of a [`SharedRateLimitTable`] a [`CounterArray`] views.
///
/// Which counter region of a shared rate-limit table a [`CounterArray`] views.
///
/// Phase 42 (Workstream F): the root WAF composition no longer computes mmap
/// offsets or holds raw mappings. Offsets live in the upstream crate's
/// `RateLimitTableLayout`; this enum only selects the typed accessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedCounterRegion {
    Second,
    Minute,
    FiveMin,
    Dirty,
}

pub enum CounterArray {
    Local(Box<[AtomicU32]>),
    Shared {
        table: crate::upstream::shared_state::SharedRateLimitTable,
        region: SharedCounterRegion,
    },
}

impl CounterArray {
    pub fn get_slice(&self) -> &[AtomicU32] {
        match self {
            CounterArray::Local(b) => b,
            // No unsafe here: bounds/alignment are enforced inside the
            // upstream crate's typed accessors.
            CounterArray::Shared { table, region } => match region {
                SharedCounterRegion::Second => table.second_counters(),
                SharedCounterRegion::Minute => table.minute_counters(),
                SharedCounterRegion::FiveMin => table.five_min_counters(),
                SharedCounterRegion::Dirty => table.dirty_words(),
            },
        }
    }
}

pub struct SlottedIpRateLimiter {
    second_counters: CounterArray,
    minute_counters: CounterArray,
    five_min_counters: CounterArray,
    config: ArcSwap<IpRateLimitConfig>,

    current_second: AtomicU64,
    current_minute: AtomicU64,
    current_five_min: AtomicU64,

    start_instant: Instant,

    dirty_bits: CounterArray,
}

impl SlottedIpRateLimiter {
    pub fn new(config: IpRateLimitConfig) -> Self {
        let dirty_bits: Vec<AtomicU32> = (0..IP_RATE_LIMIT_SLOTS / 32)
            .map(|_| AtomicU32::new(0))
            .collect();
        Self {
            second_counters: CounterArray::Local(
                (0..IP_RATE_LIMIT_SLOTS)
                    .map(|_| AtomicU32::new(0))
                    .collect::<Vec<_>>()
                    .into(),
            ),
            minute_counters: CounterArray::Local(
                (0..IP_RATE_LIMIT_SLOTS)
                    .map(|_| AtomicU32::new(0))
                    .collect::<Vec<_>>()
                    .into(),
            ),
            five_min_counters: CounterArray::Local(
                (0..IP_RATE_LIMIT_SLOTS)
                    .map(|_| AtomicU32::new(0))
                    .collect::<Vec<_>>()
                    .into(),
            ),
            config: ArcSwap::from_pointee(config),
            current_second: AtomicU64::new(0),
            current_minute: AtomicU64::new(0),
            current_five_min: AtomicU64::new(0),
            start_instant: Instant::now(),
            dirty_bits: CounterArray::Local(dirty_bits.into()),
        }
    }

    /// Create a SlottedIpRateLimiter backed by a shared-memory rate-limit table.
    ///
    /// Phase 42 (Workstream F): takes the typed [`SharedRateLimitTable`]
    /// instead of a raw `MmapMut` so offset/layout invariants stay inside
    /// `synvoid-upstream`. A slot-count mismatch fails closed to a
    /// process-local limiter rather than misinterpreting the mapping.
    pub fn from_shared_table(
        config: IpRateLimitConfig,
        table: crate::upstream::shared_state::SharedRateLimitTable,
        require_shared: bool,
    ) -> Self {
        if table.num_slots() != IP_RATE_LIMIT_SLOTS {
            if require_shared {
                panic!(
                    "shared rate-limit table has {} slots; multi-worker requires {}",
                    table.num_slots(),
                    IP_RATE_LIMIT_SLOTS
                );
            }
            tracing::error!(
                "SharedRateLimitTable slots {} != IP_RATE_LIMIT_SLOTS {}; using local counters",
                table.num_slots(),
                IP_RATE_LIMIT_SLOTS
            );
            return Self::new(config);
        }
        Self {
            second_counters: CounterArray::Shared {
                table: table.clone(),
                region: SharedCounterRegion::Second,
            },
            minute_counters: CounterArray::Shared {
                table: table.clone(),
                region: SharedCounterRegion::Minute,
            },
            five_min_counters: CounterArray::Shared {
                table: table.clone(),
                region: SharedCounterRegion::FiveMin,
            },
            config: ArcSwap::from_pointee(config),
            current_second: AtomicU64::new(0),
            current_minute: AtomicU64::new(0),
            current_five_min: AtomicU64::new(0),
            start_instant: Instant::now(),
            dirty_bits: CounterArray::Shared {
                table,
                region: SharedCounterRegion::Dirty,
            },
        }
    }

    pub fn update_config(&self, config: IpRateLimitConfig) {
        self.config.store(Arc::new(config));
    }

    pub fn check_and_increment(&self, ip: IpAddr) -> RateLimitDecision {
        // One policy snapshot per decision: `update_config` may publish a new
        // policy concurrently with a reload.
        let config = self.config.load();
        let slot = self.ip_to_slot(ip);
        let now_secs = self.start_instant.elapsed().as_secs();

        self.rotate_windows(now_secs);

        let word_idx = slot / 32;
        let bit_idx = slot % 32;
        let dirty_slice = self.dirty_bits.get_slice();
        if word_idx < dirty_slice.len() {
            dirty_slice[word_idx].fetch_or(1u32 << bit_idx, Ordering::Relaxed);
        }

        let second_count =
            self.second_counters.get_slice()[slot].fetch_add(1, Ordering::Relaxed) + 1;
        if second_count > config.per_second {
            return RateLimitDecision::Limited {
                limit_type: "ip_per_second",
            };
        }

        let minute_count =
            self.minute_counters.get_slice()[slot].fetch_add(1, Ordering::Relaxed) + 1;
        if minute_count > config.per_minute {
            return RateLimitDecision::Limited {
                limit_type: "ip_per_minute",
            };
        }

        let five_min_count =
            self.five_min_counters.get_slice()[slot].fetch_add(1, Ordering::Relaxed) + 1;
        if five_min_count > config.per_5min {
            return RateLimitDecision::Limited {
                limit_type: "ip_per_5min",
            };
        }

        RateLimitDecision::Allowed
    }

    fn ip_to_slot(&self, ip: IpAddr) -> usize {
        ip_to_slot(ip, IP_RATE_LIMIT_SLOTS).unwrap_or(0)
    }

    fn rotate_windows(&self, now_secs: u64) {
        let current_sec = now_secs;
        let current_min = now_secs / 60;
        let current_5min = now_secs / 300;

        let last_sec = self.current_second.load(Ordering::Relaxed);
        if current_sec > last_sec
            && self
                .current_second
                .compare_exchange(last_sec, current_sec, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
        {
            // Per-second resets naturally since we check every second
        }

        let last_min = self.current_minute.load(Ordering::Relaxed);
        if current_min > last_min
            && self
                .current_minute
                .compare_exchange(last_min, current_min, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
        {
            // Reset minute counters would require tracking which slots to reset
            // For simplicity, we use a decay approach in a separate cleanup
        }

        let last_5min = self.current_five_min.load(Ordering::Relaxed);
        if current_5min > last_5min {
            let _ = self.current_five_min.compare_exchange(
                last_5min,
                current_5min,
                Ordering::SeqCst,
                Ordering::Relaxed,
            );
        }
    }

    pub fn reset_slot(&self, slot: usize) {
        self.second_counters.get_slice()[slot].store(0, Ordering::Relaxed);
        self.minute_counters.get_slice()[slot].store(0, Ordering::Relaxed);
        self.five_min_counters.get_slice()[slot].store(0, Ordering::Relaxed);
    }

    pub fn decay_all(&self, factor: u32) {
        let dirty_slice = self.dirty_bits.get_slice();
        for (word_idx, word) in dirty_slice.iter().enumerate() {
            let bits = word.load(Ordering::Relaxed);
            if bits == 0 {
                continue;
            }
            word.store(0, Ordering::Relaxed);

            let base_slot = word_idx * 32;
            let mut remaining = bits;
            while remaining != 0 {
                let bit_idx = remaining.trailing_zeros() as usize;
                let slot = base_slot + bit_idx;
                remaining &= remaining - 1;

                let second = self.second_counters.get_slice()[slot].load(Ordering::Relaxed);
                let minute = self.minute_counters.get_slice()[slot].load(Ordering::Relaxed);
                let five_min = self.five_min_counters.get_slice()[slot].load(Ordering::Relaxed);

                if second == 0 && minute == 0 && five_min == 0 {
                    continue;
                }

                if second > 0 {
                    self.second_counters.get_slice()[slot]
                        .store(second / factor, Ordering::Relaxed);
                }
                if minute > 0 {
                    self.minute_counters.get_slice()[slot]
                        .store(minute / factor, Ordering::Relaxed);
                }
                if five_min > 0 {
                    self.five_min_counters.get_slice()[slot]
                        .store(five_min / factor, Ordering::Relaxed);
                }
            }
        }
    }
}

impl IpRateLimiter for SlottedIpRateLimiter {
    fn check(&self, ip: IpAddr) -> RateLimitResult {
        match self.check_and_increment(ip) {
            RateLimitDecision::Allowed => RateLimitResult::Allowed,
            RateLimitDecision::Limited { limit_type: _ } => RateLimitResult::Limited {
                retry_after_secs: 1,
            },
            RateLimitDecision::Blackholed => RateLimitResult::Limited {
                retry_after_secs: 60,
            },
        }
    }
}

impl RateLimitStatsProvider for GlobalRateLimiter {
    fn get_stats(&self) -> Option<RateLimitStats> {
        let stats = GlobalRateLimiter::get_stats(self);
        let config = self.config.load();
        Some(RateLimitStats {
            current_count: stats.per_second,
            limit: config.per_second as u64,
            remaining: (config.per_second as u64).saturating_sub(stats.per_second),
            reset_at: self.start_instant + std::time::Duration::from_secs(1),
        })
    }
}

impl RateLimitStatsProvider for SlottedIpRateLimiter {
    fn get_stats(&self) -> Option<RateLimitStats> {
        let slot = 0;
        let current_count = self.second_counters.get_slice()[slot].load(Ordering::Relaxed) as u64;
        let config = self.config.load();
        Some(RateLimitStats {
            current_count,
            limit: config.per_second as u64,
            remaining: (config.per_second as u64).saturating_sub(current_count),
            reset_at: self.start_instant + std::time::Duration::from_secs(1),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http,
    Tcp,
}

pub trait RateLimitCheck {
    fn check(&self, protocol: Protocol, ip: IpAddr) -> RateLimitDecision;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_global_rate_limiter_normal() {
        let config = GlobalRateLimitConfig {
            per_second: 10,
            ..Default::default()
        };
        let limiter = GlobalRateLimiter::new(config);

        for _ in 0..5 {
            let decision = limiter.check_and_increment();
            assert_eq!(decision, RateLimitDecision::Allowed);
        }
    }

    #[test]
    fn test_global_rate_limiter_blackhole_entry() {
        let config = GlobalRateLimitConfig {
            per_second: 5,
            per_minute: 1000,
            per_5min: 5000,
            blackhole_entry_threshold: 1.0,
            ..Default::default()
        };
        let limiter = GlobalRateLimiter::new(config);

        for _ in 0..10 {
            let _ = limiter.check_and_increment();
        }

        assert!(limiter.is_in_blackhole());
    }

    #[test]
    fn test_slotted_ip_rate_limiter() {
        let config = IpRateLimitConfig {
            per_second: 5,
            ..Default::default()
        };
        let limiter = SlottedIpRateLimiter::new(config);

        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        for _ in 0..3 {
            let decision = limiter.check_and_increment(ip);
            assert_eq!(decision, RateLimitDecision::Allowed);
        }
    }

    #[test]
    fn test_slotted_ip_rate_limiter_at_limit() {
        let config = IpRateLimitConfig {
            per_second: 5,
            ..Default::default()
        };
        let limiter = SlottedIpRateLimiter::new(config);

        let ip: IpAddr = "192.168.1.2".parse().unwrap();

        for _ in 0..5 {
            let decision = limiter.check_and_increment(ip);
            assert_eq!(decision, RateLimitDecision::Allowed);
        }
    }

    #[test]
    fn test_slotted_ip_rate_limiter_over_limit() {
        let config = IpRateLimitConfig {
            per_second: 5,
            ..Default::default()
        };
        let limiter = SlottedIpRateLimiter::new(config);

        let ip: IpAddr = "192.168.1.3".parse().unwrap();

        for _ in 0..5 {
            assert_eq!(limiter.check_and_increment(ip), RateLimitDecision::Allowed);
        }

        let decision = limiter.check_and_increment(ip);
        assert!(matches!(decision, RateLimitDecision::Limited { .. }));
    }

    #[test]
    fn test_global_rate_limiter_at_limit() {
        let config = GlobalRateLimitConfig {
            per_second: 3,
            ..Default::default()
        };
        let limiter = GlobalRateLimiter::new(config);

        for _ in 0..3 {
            assert_eq!(limiter.check_and_increment(), RateLimitDecision::Allowed);
        }
    }

    #[test]
    fn test_global_rate_limiter_over_limit() {
        let config = GlobalRateLimitConfig {
            per_second: 3,
            blackhole_entry_threshold: 10.0,
            ..Default::default()
        };
        let limiter = GlobalRateLimiter::new(config);

        for _ in 0..3 {
            assert_eq!(limiter.check_and_increment(), RateLimitDecision::Allowed);
        }

        let decision = limiter.check_and_increment();
        assert!(matches!(decision, RateLimitDecision::Limited { .. }));
    }

    #[test]
    fn test_global_rate_limiter_stats() {
        let config = GlobalRateLimitConfig {
            per_second: 100,
            ..Default::default()
        };
        let limiter = GlobalRateLimiter::new(config);

        for _ in 0..10 {
            let _ = limiter.check_and_increment();
        }

        let stats = limiter.get_stats();
        assert!(stats.per_second >= 10);
    }

    /// Regression guard for B-2: the minute and 5-minute tiers must actually
    /// record events. They previously read the window with `count_at`, which
    /// only rotates and reads, leaving the counters permanently 0 so the
    /// configured tiers could never fire. `blackhole_entry_threshold` is raised
    /// to 10.0 so blackhole escalation does not mask the tier under test.
    #[test]
    fn test_global_rate_limiter_minute_tier_enforces() {
        let config = GlobalRateLimitConfig {
            per_second: 1000,
            per_minute: 5,
            per_5min: 1_000_000,
            blackhole_entry_threshold: 10.0,
            ..Default::default()
        };
        let limiter = GlobalRateLimiter::new(config);

        for _ in 0..5 {
            assert_eq!(limiter.check_and_increment(), RateLimitDecision::Allowed);
        }

        let decision = limiter.check_and_increment();
        assert_eq!(
            decision,
            RateLimitDecision::Limited {
                limit_type: "global_per_minute"
            },
            "per-minute tier must fire once its own window records events"
        );

        assert!(limiter.get_stats().per_minute >= 5);
    }

    /// Regression guard for B-2: same for the 5-minute tier.
    #[test]
    fn test_global_rate_limiter_five_minute_tier_enforces() {
        let config = GlobalRateLimitConfig {
            per_second: 1000,
            per_minute: 1_000_000,
            per_5min: 5,
            blackhole_entry_threshold: 10.0,
            ..Default::default()
        };
        let limiter = GlobalRateLimiter::new(config);

        for _ in 0..5 {
            assert_eq!(limiter.check_and_increment(), RateLimitDecision::Allowed);
        }

        assert_eq!(
            limiter.check_and_increment(),
            RateLimitDecision::Limited {
                limit_type: "global_per_5min"
            }
        );

        assert!(limiter.get_stats().per_5min >= 5);
    }

    /// Regression guard for B-17: `blackhole_active` must read true while in
    /// blackhole. It previously reported the raw `RunningFlag`, which uses
    /// inverted polarity (`enter_blackhole` -> `stop()`).
    #[test]
    fn test_global_stats_blackhole_active_polarity() {
        let config = GlobalRateLimitConfig {
            per_second: 3,
            blackhole_entry_threshold: 1.0,
            ..Default::default()
        };
        let limiter = GlobalRateLimiter::new(config);

        assert!(!limiter.get_stats().blackhole_active, "healthy by default");
        assert!(!limiter.is_in_blackhole());

        for _ in 0..3 {
            let _ = limiter.check_and_increment();
        }
        let _ = limiter.check_and_increment();

        assert!(limiter.is_in_blackhole());
        assert!(
            limiter.get_stats().blackhole_active,
            "stat must agree with is_in_blackhole()"
        );
    }

    #[test]
    fn test_slotted_ip_different_ips_independent() {
        let config = IpRateLimitConfig {
            per_second: 2,
            ..Default::default()
        };
        let limiter = SlottedIpRateLimiter::new(config);

        let ip1: IpAddr = "10.1.0.1".parse().unwrap();
        let ip2: IpAddr = "10.2.0.1".parse().unwrap();

        assert_eq!(limiter.check_and_increment(ip1), RateLimitDecision::Allowed);
        assert_eq!(limiter.check_and_increment(ip1), RateLimitDecision::Allowed);
        assert!(matches!(
            limiter.check_and_increment(ip1),
            RateLimitDecision::Limited { .. }
        ));

        assert_eq!(limiter.check_and_increment(ip2), RateLimitDecision::Allowed);
    }
}
