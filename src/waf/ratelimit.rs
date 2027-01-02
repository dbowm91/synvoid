pub mod core;
pub mod sliding;

use metrics::counter;
use parking_lot::RwLock;
use std::collections::{hash_map::Entry, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::interval;

use crate::config::defaults::{GlobalRateLimitConfig, IpRateLimitConfig};
use crate::config::RateLimitMemoryConfig;
pub use core::{
    GlobalRateLimitConfig as CoreGlobalConfig, GlobalRateLimiter,
    IpRateLimitConfig as CoreIpConfig, RateLimitDecision, SlottedIpRateLimiter,
};
pub use sliding::{
    GlobalSlidingStats, MultiWindowSlidingLimiter, SlidingDecision, SlidingGlobalDecision,
    SlidingWindowConfig, SlidingWindowLimiter,
};

use dashmap::DashMap;

pub struct RateLimiterState {
    pub(crate) site_shards: DashMap<String, SiteRateState>,
    pub(crate) global_limiter: Arc<GlobalRateLimiter>,
    pub(crate) slotted_ip_limiter: Arc<SlottedIpRateLimiter>,
    pub(crate) semaphore: Arc<Semaphore>,
    /// Memory topology is startup state: a reload carries the existing shard
    /// layout rather than resizing counters underneath in-flight requests.
    pub(crate) memory_config: RateLimitMemoryConfig,
    entry_slots: Arc<Semaphore>,
}

pub(crate) struct SiteRateState {
    shards: Vec<RateLimiterShard>,
    slots: Option<Arc<Semaphore>>,
}

pub(crate) struct RateLimiterShard {
    pub(crate) ip_requests: RwLock<HashMap<IpAddr, IpRateLimitState>>,
}

pub(crate) struct IpRateLimitState {
    per_second: VecDeque<Instant>,
    _slot: OwnedSemaphorePermit,
    _site_slot: Option<OwnedSemaphorePermit>,
}

impl IpRateLimitState {
    fn remove_expired_windows(&mut self, now: Instant) {
        while self
            .per_second
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= Duration::from_secs(1))
        {
            self.per_second.pop_front();
        }
    }
}

#[derive(Clone)]
pub struct RateLimiterManager {
    state: Arc<RateLimiterState>,
    /// This generation's per-site policy. The counters live in `state` and are
    /// carried across a reload; the limits are generation-local.
    config: RateLimitConfigStore,
}

#[derive(Clone)]
pub struct RateLimitConfigStore {
    pub ip: IpRateLimitConfig,
    pub global: GlobalRateLimitConfig,
    pub cleanup_interval_secs: u64,
}

/// Project application config into the core limiter's global policy.
///
/// The blackhole tuning values are historical fixed defaults, not operator
/// settings; they live here so startup and reload project identically.
fn core_global_config_from(config: &GlobalRateLimitConfig) -> CoreGlobalConfig {
    CoreGlobalConfig {
        per_second: config.per_second,
        per_minute: config.per_minute,
        per_5min: config.per_5min,
        max_connections: config.max_connections,
        blackhole_entry_threshold: 1.0,
        blackhole_exit_threshold: 0.7,
        blackhole_exit_samples: 3,
        blackhole_sample_rate: 1000,
        blackhole_max_backoff_secs: 30,
    }
}

/// Project application config into the core limiter's per-IP policy.
fn core_ip_config_from(config: &IpRateLimitConfig) -> CoreIpConfig {
    CoreIpConfig {
        per_second: config.per_second,
        per_minute: config.per_minute,
        per_5min: config.per_5min,
        per_10min: config.per_10min,
        per_hour: config.per_hour,
        per_day: config.per_day,
    }
}

impl RateLimiterManager {
    /// Rebuild the manager for a reloaded rate-limit policy.
    ///
    /// Carried (shared `Arc`, so counters survive a reload): `site_shards`
    /// (per-IP second windows and their allocation permits), `global_limiter` (sliding windows
    /// and blackhole state), `slotted_ip_limiter` (counter arrays), and the
    /// connection `semaphore`.
    ///
    /// Regenerated: the per-site limits in `config`, and the policy thresholds
    /// inside the two shared limiters, which are updated in place with
    /// `update_config` because their counters are the same objects. A request
    /// already holding the previous generation can therefore evaluate one
    /// decision against the new limits; what a reload must never do is clear
    /// counters, which is the property D1 requires.
    ///
    /// Not carried: `memory_config` (shard topology) is startup state and is
    /// taken from the existing state.
    pub fn with_carried_state(
        ip_config: IpRateLimitConfig,
        global_config: GlobalRateLimitConfig,
        cleanup_interval_secs: u64,
        previous: &RateLimiterManager,
    ) -> Self {
        let state = Arc::clone(&previous.state);
        state
            .global_limiter
            .update_config(core_global_config_from(&global_config));
        state
            .slotted_ip_limiter
            .update_config(core_ip_config_from(&ip_config));
        Self {
            state,
            config: RateLimitConfigStore {
                ip: ip_config,
                global: global_config,
                cleanup_interval_secs,
            },
        }
    }

    pub fn new(
        ip_config: IpRateLimitConfig,
        global_config: GlobalRateLimitConfig,
        cleanup_interval_secs: u64,
        memory_config: RateLimitMemoryConfig,
    ) -> Self {
        let core_global_config = core_global_config_from(&global_config);

        let core_ip_config = core_ip_config_from(&ip_config);

        let global_limiter = Arc::new(GlobalRateLimiter::new(core_global_config));

        // Use shared rate limit table if available (Phase 1 Improvement;
        // Phase 42: typed table handle, never raw mmap).
        let require_shared = crate::worker::fleet_scale::multi_worker_data_plane();
        let slotted_ip_limiter = if let Some(table) =
            crate::upstream::shared_state::SharedRateLimitTable::get_global()
        {
            tracing::info!("Using shared memory for IP rate limiting");
            Arc::new(SlottedIpRateLimiter::from_shared_table(
                core_ip_config,
                table,
                require_shared,
            ))
        } else if require_shared {
            panic!(
                "multi-worker unified server worker requires a shared IP rate-limit table; \
                 attach_worker_shared_tables must run before RateLimiterManager::new"
            );
        } else {
            Arc::new(SlottedIpRateLimiter::new(core_ip_config))
        };

        let semaphore = Arc::new(Semaphore::new(global_config.max_connections as usize));

        let entry_slots = Arc::new(Semaphore::new(
            memory_config.max_ip_entries.min(Semaphore::MAX_PERMITS),
        ));
        let state = Arc::new(RateLimiterState {
            site_shards: DashMap::new(),
            global_limiter,
            slotted_ip_limiter,
            semaphore,
            memory_config,
            entry_slots,
        });

        if cleanup_interval_secs > 0 {
            let cleanup_state = state.clone();
            tokio::spawn(async move {
                let mut cleanup_timer = interval(Duration::from_secs(cleanup_interval_secs));
                loop {
                    cleanup_timer.tick().await;
                    // Isolate each sweep so a panic is logged instead of
                    // silently killing the cleanup loop.
                    let worker = Arc::clone(&cleanup_state);
                    if let Err(e) = tokio::spawn(async move {
                        Self::run_cleanup_sweep(&worker);
                    })
                    .await
                    {
                        tracing::error!("Rate-limit cleanup task panicked: {}", e);
                    }
                }
            });
        }

        RateLimiterManager {
            state,
            config: RateLimitConfigStore {
                ip: ip_config,
                global: global_config,
                cleanup_interval_secs,
            },
        }
    }

    fn run_cleanup_sweep(state: &Arc<RateLimiterState>) {
        let now = Instant::now();
        // A single shard lock at a time. Expired entries return their slots
        // when dropped; active counters are never evicted to make room.
        for site_entry in state.site_shards.iter() {
            for shard in &site_entry.value().shards {
                shard.ip_requests.write().retain(|_, entry| {
                    entry.remove_expired_windows(now);
                    !entry.per_second.is_empty()
                });
            }
        }
        state.slotted_ip_limiter.decay_all(2);
    }

    pub fn check_global(&self) -> RateLimitResult {
        match self.state.global_limiter.check_and_increment() {
            RateLimitDecision::Allowed => RateLimitResult::Allowed,
            RateLimitDecision::Limited { limit_type } => {
                counter!("synvoid.ratelimit.global_limited").increment(1);
                RateLimitResult::Limited {
                    limit_type: limit_type.to_string(),
                    retry_after_millis: 1000,
                }
            }
            RateLimitDecision::Blackholed => {
                counter!("synvoid.ratelimit.blackholed").increment(1);
                RateLimitResult::Blackholed
            }
        }
    }

    pub fn is_in_blackhole(&self) -> bool {
        self.state.global_limiter.is_in_blackhole()
    }

    pub async fn check_rate_limit(&self, site_id: Option<&str>, ip: IpAddr) -> RateLimitResult {
        // Global IP limit check
        if site_id.is_none() || site_id == Some("global") {
            let decision = self.state.slotted_ip_limiter.check_and_increment(ip);
            if !matches!(decision, RateLimitDecision::Allowed) {
                return match decision {
                    RateLimitDecision::Limited { limit_type } => RateLimitResult::Limited {
                        limit_type: limit_type.to_string(),
                        retry_after_millis: 1000,
                    },
                    _ => RateLimitResult::Blackholed,
                };
            }
        }

        let site_id_str = site_id.unwrap_or("global");

        // Per-site IP limit check (Site Isolation)
        let shards_entry = self
            .state
            .site_shards
            .entry(site_id_str.to_string())
            .or_insert_with(|| {
                let num_shards = self.state.memory_config.num_shards.max(1);
                let mut shards = Vec::with_capacity(num_shards);
                for _ in 0..num_shards {
                    shards.push(RateLimiterShard {
                        ip_requests: RwLock::new(HashMap::new()),
                    });
                }
                let slots = self
                    .state
                    .memory_config
                    .max_ip_entries_per_site
                    .map(|cap| Arc::new(Semaphore::new(cap.min(self.get_max_entries()))));
                SiteRateState { shards, slots }
            });

        let site_state = shards_entry.value();
        let shards = &site_state.shards;
        let shard_idx = (u64::from_be_bytes(match ip {
            IpAddr::V4(a) => {
                let octets = a.octets();
                [0, 0, 0, 0, octets[0], octets[1], octets[2], octets[3]]
            }
            IpAddr::V6(a) => {
                let octets = a.octets();
                [
                    octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                    octets[7],
                ]
            }
        }) % shards.len() as u64) as usize;

        let shard = &shards[shard_idx];
        let now = Instant::now();
        let mut requests = shard.ip_requests.write();
        let config = &self.config;
        let ip_state = match requests.entry(ip) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let site_slot = match &site_state.slots {
                    Some(slots) => {
                        let Ok(slot) = slots.clone().try_acquire_owned() else {
                            counter!("synvoid.ratelimit.per_site_ip_capacity_limited").increment(1);
                            return RateLimitResult::Limited {
                                limit_type: "per_site_ip_capacity".to_string(),
                                retry_after_millis: 1000,
                            };
                        };
                        Some(slot)
                    }
                    None => None,
                };
                let Ok(slot) = self.state.entry_slots.clone().try_acquire_owned() else {
                    counter!("synvoid.ratelimit.site_ip_capacity_limited").increment(1);
                    return RateLimitResult::Limited {
                        limit_type: "site_ip_capacity".to_string(),
                        retry_after_millis: 1000,
                    };
                };
                entry.insert(IpRateLimitState {
                    per_second: VecDeque::new(),
                    _slot: slot,
                    _site_slot: site_slot,
                })
            }
        };

        ip_state.remove_expired_windows(now);

        if ip_state.per_second.len() >= config.ip.per_second as usize {
            return RateLimitResult::Limited {
                limit_type: "site_ip_per_second".to_string(),
                retry_after_millis: 1000,
            };
        }

        ip_state.per_second.push_back(now);

        RateLimitResult::Allowed
    }

    #[allow(clippy::result_unit_err)] // reason: semaphore-closed signal only; callers treat any error as unavailable
    pub async fn acquire_global_connection(&self) -> Result<GlobalConnectionPermit, ()> {
        match self.state.semaphore.clone().acquire_owned().await {
            Ok(permit) => Ok(GlobalConnectionPermit { _permit: permit }),
            Err(_) => Err(()),
        }
    }

    pub fn get_global_available(&self) -> usize {
        self.state.semaphore.available_permits()
    }

    pub fn get_global_limit(&self) -> u32 {
        self.config.global.max_connections
    }

    pub fn get_total_entries(&self) -> usize {
        self.get_max_entries() - self.state.entry_slots.available_permits()
    }

    pub fn get_max_entries(&self) -> usize {
        self.state
            .memory_config
            .max_ip_entries
            .min(Semaphore::MAX_PERMITS)
    }

    pub fn get_global_stats(&self) -> core::GlobalRateLimitStats {
        self.state.global_limiter.get_stats()
    }

    /// Accept-path gate for reverse-proxy listeners (plain HTTP, HTTPS).
    ///
    /// Matches the optional raw TCP pool (`src/tcp/listener.rs`): blackhole
    /// short-circuit, then global sliding-window accounting per accepted
    /// connection.
    pub fn accept_global_rate_action(&self) -> AcceptGlobalRateAction {
        if self.is_in_blackhole() {
            return AcceptGlobalRateAction::DropBlackhole;
        }
        match self.check_global() {
            RateLimitResult::Allowed => AcceptGlobalRateAction::Allow,
            RateLimitResult::Blackholed => AcceptGlobalRateAction::DropBlackhole,
            RateLimitResult::Limited { .. } => AcceptGlobalRateAction::DropLimited,
        }
    }
}

pub use synvoid_waf::access::AcceptGlobalRateAction;

pub struct GlobalConnectionPermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

#[derive(Debug, Clone)]
pub enum RateLimitResult {
    Allowed,
    Limited {
        limit_type: String,
        retry_after_millis: u64,
    },
    Blackholed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unresolved_route_global_bucket_keeps_ip_guard_and_known_site_state() {
        let memory = RateLimitMemoryConfig {
            max_ip_entries: 3,
            max_ip_entries_per_site: Some(1),
            cleanup_interval_secs: 0,
            num_shards: 2,
        };
        let manager = RateLimiterManager::new(
            IpRateLimitConfig {
                per_second: 1,
                per_minute: 10,
                per_5min: 50,
                per_10min: 100,
                per_hour: 500,
                per_day: 1000,
                burst: 0,
            },
            GlobalRateLimitConfig {
                per_second: 100,
                per_minute: 1000,
                per_5min: 5000,
                max_connections: 100,
            },
            0,
            memory,
        );
        let client = "192.0.2.1".parse().unwrap();
        // Unknown routes deliberately share the existing None/global fallback.
        assert!(matches!(
            manager.check_rate_limit(None, client).await,
            RateLimitResult::Allowed
        ));
        assert!(
            matches!(manager.check_rate_limit(None, client).await, RateLimitResult::Limited { limit_type, .. } if limit_type == "ip_per_second")
        );
        assert!(matches!(
            manager.check_rate_limit(None, client).await,
            RateLimitResult::Limited { .. }
        ));
        assert_eq!(manager.state.site_shards.len(), 1);
        assert!(manager.state.site_shards.contains_key("global"));
        assert_eq!(manager.get_total_entries(), 1);
        // Already configured sites retain independent windows and quota ownership.
        for site in ["a.example", "b.example"] {
            assert!(matches!(
                manager.check_rate_limit(Some(site), client).await,
                RateLimitResult::Allowed
            ));
            assert!(
                matches!(manager.check_rate_limit(Some(site), client).await, RateLimitResult::Limited { limit_type, .. } if limit_type == "site_ip_per_second")
            );
        }
        assert_eq!(manager.state.site_shards.len(), 3);
        assert_eq!(manager.get_total_entries(), 3);
    }

    #[tokio::test]
    async fn site_ip_entry_budget_backpressures_and_recovers() {
        let mut memory = RateLimitMemoryConfig::default();
        memory.max_ip_entries = 1;
        let manager = RateLimiterManager::new(
            IpRateLimitConfig {
                per_second: 1,
                per_minute: 10,
                per_5min: 50,
                per_10min: 100,
                per_hour: 500,
                per_day: 1000,
                burst: 0,
            },
            GlobalRateLimitConfig {
                per_second: 100,
                per_minute: 1000,
                per_5min: 5000,
                max_connections: 100,
            },
            0,
            memory,
        );
        let first = "192.0.2.1".parse().unwrap();
        let second = "192.0.2.2".parse().unwrap();
        assert!(matches!(
            manager.check_rate_limit(Some("site1"), first).await,
            RateLimitResult::Allowed
        ));
        assert!(
            matches!(manager.check_rate_limit(Some("site2"), second).await,
            RateLimitResult::Limited { limit_type, .. } if limit_type == "site_ip_capacity")
        );
        assert!(
            matches!(manager.check_rate_limit(Some("site1"), first).await,
            RateLimitResult::Limited { limit_type, .. } if limit_type == "site_ip_per_second")
        );
        assert_eq!(manager.get_total_entries(), 1);

        {
            let shards = manager.state.site_shards.get("site1").unwrap();
            for shard in &shards.value().shards {
                if let Some(entry) = shard.ip_requests.write().get_mut(&first) {
                    entry.per_second[0] = Instant::now() - Duration::from_secs(2);
                }
            }
        }
        RateLimiterManager::run_cleanup_sweep(&manager.state);
        assert_eq!(manager.get_total_entries(), 0);
        assert!(matches!(
            manager.check_rate_limit(Some("site2"), second).await,
            RateLimitResult::Allowed
        ));
        assert_eq!(manager.get_total_entries(), 1);
    }

    #[tokio::test]
    async fn per_site_slot_cap_leaves_capacity_for_another_site() {
        let mut memory = RateLimitMemoryConfig::default();
        memory.max_ip_entries = 2;
        memory.max_ip_entries_per_site = Some(1);
        let manager = RateLimiterManager::new(
            IpRateLimitConfig {
                per_second: 1,
                per_minute: 10,
                per_5min: 50,
                per_10min: 100,
                per_hour: 500,
                per_day: 1000,
                burst: 0,
            },
            GlobalRateLimitConfig {
                per_second: 100,
                per_minute: 1000,
                per_5min: 5000,
                max_connections: 100,
            },
            0,
            memory,
        );
        let first = "192.0.2.1".parse().unwrap();
        let second = "192.0.2.2".parse().unwrap();
        assert!(matches!(
            manager.check_rate_limit(Some("site1"), first).await,
            RateLimitResult::Allowed
        ));
        assert!(
            matches!(manager.check_rate_limit(Some("site1"), second).await,
            RateLimitResult::Limited { limit_type, .. } if limit_type == "per_site_ip_capacity")
        );
        assert!(
            matches!(manager.check_rate_limit(Some("site1"), first).await,
            RateLimitResult::Limited { limit_type, .. } if limit_type == "site_ip_per_second")
        );
        assert!(matches!(
            manager.check_rate_limit(Some("site2"), second).await,
            RateLimitResult::Allowed
        ));
        assert_eq!(manager.get_total_entries(), 2);

        {
            let shards = manager.state.site_shards.get("site1").unwrap();
            for shard in &shards.value().shards {
                if let Some(entry) = shard.ip_requests.write().get_mut(&first) {
                    entry.per_second[0] = Instant::now() - Duration::from_secs(2);
                }
            }
        }
        RateLimiterManager::run_cleanup_sweep(&manager.state);
        assert_eq!(manager.get_total_entries(), 1);
        assert!(matches!(
            manager.check_rate_limit(Some("site1"), second).await,
            RateLimitResult::Allowed
        ));
        assert_eq!(manager.get_total_entries(), 2);
    }

    #[test]
    fn accept_global_rate_action_denies_after_global_budget() {
        let manager = RateLimiterManager::new(
            IpRateLimitConfig {
                per_second: 100,
                per_minute: 1000,
                per_5min: 5000,
                per_10min: 10_000,
                per_hour: 50_000,
                per_day: 500_000,
                burst: 0,
            },
            GlobalRateLimitConfig {
                per_second: 5,
                per_minute: 10_000,
                per_5min: 50_000,
                max_connections: 100,
            },
            0,
            RateLimitMemoryConfig::default(),
        );
        let mut saw_allow = false;
        let mut saw_deny = false;
        for _ in 0..20 {
            match manager.accept_global_rate_action() {
                AcceptGlobalRateAction::Allow => saw_allow = true,
                AcceptGlobalRateAction::DropLimited | AcceptGlobalRateAction::DropBlackhole => {
                    saw_deny = true;
                }
            }
        }
        assert!(saw_allow && saw_deny);
    }

    #[tokio::test]
    async fn test_site_isolation_ratelimit() {
        let manager = RateLimiterManager::new(
            IpRateLimitConfig {
                per_second: 1,
                per_minute: 10,
                per_5min: 50,
                per_10min: 100,
                per_hour: 500,
                per_day: 1000,
                burst: 0,
            },
            GlobalRateLimitConfig {
                per_second: 100,
                per_minute: 1000,
                per_5min: 5000,
                max_connections: 100,
            },
            0,
            RateLimitMemoryConfig::default(),
        );

        let ip: IpAddr = "1.1.1.1".parse().unwrap();

        // Site 1 allowed first request
        assert!(matches!(
            manager.check_rate_limit(Some("site1"), ip).await,
            RateLimitResult::Allowed
        ));
        // Site 1 limited second request
        assert!(matches!(
            manager.check_rate_limit(Some("site1"), ip).await,
            RateLimitResult::Limited { .. }
        ));

        // Site 2 allowed first request for same IP (Isolation!)
        assert!(matches!(
            manager.check_rate_limit(Some("site2"), ip).await,
            RateLimitResult::Allowed
        ));
    }
}
