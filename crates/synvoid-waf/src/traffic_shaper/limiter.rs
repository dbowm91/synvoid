use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::time::timeout;

use synvoid_config::ConnectionLimitsConfig;

pub struct ConnectionLimiter {
    config: ConnectionLimitsConfig,
    total_connections: AtomicU32,
    connection_queue: RwLock<Vec<mpsc::Sender<ConnectionToken>>>,
    ip_connections: DashMap<IpAddr, AtomicU32>,
    ip_burst_tokens: DashMap<IpAddr, AtomicU32>,
    site_connections: Mutex<HashMap<String, SiteConnections>>,
    owner: Arc<()>,
}

#[derive(Default)]
struct SiteConnections {
    total: u32,
    ips: HashMap<IpAddr, u32>,
}

#[derive(Debug)]
pub struct ConnectionToken {
    pub site_id: String,
    pub client_ip: IpAddr,
    pub acquired_at: Instant,
    owner: Arc<()>,
    // The global address is pinned at initial admission; site attribution can
    // use the trusted client address resolved by the routed request.
    global_ip: IpAddr,
    site: Option<(String, IpAddr)>,
}

impl ConnectionLimiter {
    pub fn new(config: ConnectionLimitsConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            total_connections: AtomicU32::new(0),
            connection_queue: RwLock::new(Vec::new()),
            ip_connections: DashMap::new(),
            ip_burst_tokens: DashMap::new(),
            site_connections: Mutex::new(HashMap::new()),
            owner: Arc::new(()),
        })
    }

    pub async fn try_acquire(
        &self,
        site_id: &str,
        client_ip: IpAddr,
    ) -> Result<ConnectionToken, ConnectionLimitError> {
        self.try_acquire_global(site_id, client_ip)
    }

    pub async fn try_acquire_with_limits(
        &self,
        site_id: &str,
        client_ip: IpAddr,
        max_per_site: Option<u32>,
        max_per_ip: Option<u32>,
    ) -> Result<ConnectionToken, ConnectionLimitError> {
        let mut token = self.try_acquire_global(site_id, client_ip)?;
        if let Err(error) =
            self.attribute_site(&mut token, site_id, client_ip, max_per_site, max_per_ip)
        {
            self.release(token);
            return Err(error);
        }
        Ok(token)
    }

    fn try_acquire_global(
        &self,
        site_id: &str,
        client_ip: IpAddr,
    ) -> Result<ConnectionToken, ConnectionLimitError> {
        let config = &self.config;
        let total_prev = self.total_connections.fetch_add(1, Ordering::AcqRel);
        if total_prev >= config.max_connections {
            self.total_connections.fetch_sub(1, Ordering::Release);
            return Err(ConnectionLimitError::GlobalLimitExceeded);
        }

        let ip_prev = self
            .ip_connections
            .entry(client_ip)
            .or_insert_with(|| AtomicU32::new(0))
            .fetch_add(1, Ordering::AcqRel);
        if ip_prev >= config.max_connections_per_ip {
            if let Some(c) = self.ip_connections.get(&client_ip) {
                c.fetch_sub(1, Ordering::Release);
            }
            self.total_connections.fetch_sub(1, Ordering::Release);
            return Err(ConnectionLimitError::PerIpLimitExceeded);
        }

        let can_burst = self
            .ip_burst_tokens
            .get(&client_ip)
            .map(|t| t.load(Ordering::Acquire))
            .unwrap_or(0);

        if ip_prev > config.connection_burst && can_burst == 0 {
            if let Some(c) = self.ip_connections.get(&client_ip) {
                c.fetch_sub(1, Ordering::Release);
            }
            self.total_connections.fetch_sub(1, Ordering::Release);
            return Err(ConnectionLimitError::BurstExceeded);
        }

        if can_burst > 0 {
            if let Some(tokens) = self.ip_burst_tokens.get(&client_ip) {
                let _ =
                    tokens.fetch_update(Ordering::Release, Ordering::Relaxed, |v| v.checked_sub(1));
            }
        }

        Ok(ConnectionToken {
            site_id: site_id.to_string(),
            client_ip,
            acquired_at: Instant::now(),
            owner: self.owner.clone(),
            global_ip: client_ip,
            site: None,
        })
    }

    /// Add site-local attribution to an existing global lease, never acquiring
    /// a second global or IP unit. Denial leaves the original token intact.
    pub fn attribute_site(
        &self,
        token: &mut ConnectionToken,
        site_id: &str,
        client_ip: IpAddr,
        max_per_site: Option<u32>,
        max_per_ip: Option<u32>,
    ) -> Result<(), ConnectionLimitError> {
        if !Arc::ptr_eq(&self.owner, &token.owner) || token.site.is_some() || site_id.is_empty() {
            return Err(ConnectionLimitError::InvalidAttribution);
        }
        if max_per_site.is_none() && max_per_ip.is_none() {
            return Ok(());
        }
        let mut sites = self.site_connections.lock();
        let (total, ip_count) = sites.get(site_id).map_or((0, 0), |site| {
            (site.total, site.ips.get(&client_ip).copied().unwrap_or(0))
        });
        if max_per_site.is_some_and(|limit| total >= limit) {
            return Err(ConnectionLimitError::SiteLimitExceeded);
        }
        if max_per_ip.is_some_and(|limit| ip_count >= limit) {
            return Err(ConnectionLimitError::PerIpLimitExceeded);
        }
        let site = sites.entry(site_id.to_string()).or_default();
        site.total += 1;
        *site.ips.entry(client_ip).or_default() += 1;
        token.site_id = site_id.to_string();
        token.site = Some((site_id.to_string(), client_ip));
        Ok(())
    }

    pub async fn check_site_limit(
        &self,
        site_id: &str,
        max_per_site: Option<u32>,
    ) -> Result<(), ConnectionLimitError> {
        let effective_max_per_site = max_per_site.unwrap_or(10000);
        let site_count = self
            .site_connections
            .lock()
            .get(site_id)
            .map(|site| site.total)
            .unwrap_or(0);

        if site_count >= effective_max_per_site {
            return Err(ConnectionLimitError::SiteLimitExceeded);
        }
        Ok(())
    }

    pub async fn acquire_with_queue(
        &self,
        site_id: &str,
        client_ip: IpAddr,
    ) -> Result<ConnectionToken, ConnectionLimitError> {
        let config = &self.config;

        if let Ok(token) = self.try_acquire(site_id, client_ip).await {
            return Ok(token);
        }

        let (tx, mut rx) = mpsc::channel(1);

        {
            let mut queue = self.connection_queue.write();
            if queue.len() >= config.connection_queue_size as usize {
                return Err(ConnectionLimitError::QueueFull);
            }
            queue.push(tx);
        }

        let result = timeout(
            Duration::from_millis(config.connection_queue_timeout_ms),
            rx.recv(),
        )
        .await;

        {
            let mut queue = self.connection_queue.write();
            queue.retain(|tx| !tx.is_closed());
        }

        match result {
            Ok(Some(_)) => self.try_acquire(site_id, client_ip).await,
            Ok(None) => Err(ConnectionLimitError::QueueClosed),
            Err(_) => Err(ConnectionLimitError::QueueTimeout),
        }
    }

    pub fn release(&self, token: ConnectionToken) {
        if !Arc::ptr_eq(&self.owner, &token.owner) {
            tracing::error!("refusing to release a connection token from another limiter");
            return;
        }
        if let Some((site_id, client_ip)) = token.site {
            let mut sites = self.site_connections.lock();
            if let Some(site) = sites.get_mut(&site_id) {
                site.total -= 1;
                if let Some(count) = site.ips.get_mut(&client_ip) {
                    *count -= 1;
                    if *count == 0 {
                        site.ips.remove(&client_ip);
                    }
                }
                if site.total == 0 {
                    sites.remove(&site_id);
                }
            }
        }
        let _ = self
            .total_connections
            .fetch_update(Ordering::Release, Ordering::Relaxed, |v| v.checked_sub(1));

        {
            if let Some(counter) = self.ip_connections.get(&token.global_ip) {
                let prev = counter
                    .fetch_update(Ordering::Release, Ordering::Relaxed, |v| v.checked_sub(1));
                if prev == Ok(1) {
                    drop(counter);
                    let removed = self
                        .ip_connections
                        .remove_if(&token.global_ip, |_, v| v.load(Ordering::Acquire) == 0);
                    if removed.is_some() {
                        self.ip_burst_tokens.insert(
                            token.global_ip,
                            AtomicU32::new(self.config.connection_burst),
                        );
                    }
                }
            }
        }
    }

    pub fn active_connections(&self) -> u32 {
        self.total_connections.load(Ordering::Acquire)
    }

    pub fn active_connections_for_ip(&self, ip: IpAddr) -> u32 {
        self.ip_connections
            .get(&ip)
            .map(|c| c.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    pub fn config(&self) -> &ConnectionLimitsConfig {
        &self.config
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionLimitError {
    GlobalLimitExceeded,
    PerIpLimitExceeded,
    BurstExceeded,
    SiteLimitExceeded,
    InvalidAttribution,
    QueueFull,
    QueueTimeout,
    QueueClosed,
}

impl std::fmt::Display for ConnectionLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectionLimitError::GlobalLimitExceeded => {
                write!(f, "global connection limit exceeded")
            }
            ConnectionLimitError::PerIpLimitExceeded => {
                write!(f, "per-IP connection limit exceeded")
            }
            ConnectionLimitError::BurstExceeded => {
                write!(f, "connection burst limit exceeded")
            }
            ConnectionLimitError::QueueFull => {
                write!(f, "connection queue full")
            }
            ConnectionLimitError::QueueTimeout => {
                write!(f, "connection queue timeout")
            }
            ConnectionLimitError::QueueClosed => {
                write!(f, "connection queue closed")
            }
            ConnectionLimitError::SiteLimitExceeded => {
                write!(f, "per-site connection limit exceeded")
            }
            ConnectionLimitError::InvalidAttribution => {
                write!(f, "invalid connection token attribution")
            }
        }
    }
}

impl std::error::Error for ConnectionLimitError {}

#[cfg(test)]
mod tests {
    use super::*;
    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[tokio::test]
    async fn promotion_uses_one_global_lease_at_capacity_and_releases_exactly_once() {
        let limiter = ConnectionLimiter::new(ConnectionLimitsConfig {
            max_connections: 1,
            max_connections_per_ip: 1,
            ..Default::default()
        });
        for _ in 0..3 {
            let mut token = limiter.try_acquire("_http_", ip(1)).await.unwrap();
            limiter
                .attribute_site(&mut token, "site-a", ip(1), Some(1), Some(1))
                .unwrap();
            assert_eq!(limiter.active_connections(), 1);
            assert_eq!(limiter.active_connections_for_ip(ip(1)), 1);
            assert_eq!(
                limiter.check_site_limit("site-a", Some(1)).await,
                Err(ConnectionLimitError::SiteLimitExceeded)
            );
            assert_eq!(
                limiter.try_acquire("_http_", ip(2)).await.unwrap_err(),
                ConnectionLimitError::GlobalLimitExceeded
            );
            limiter.release(token);
            assert_eq!(limiter.active_connections(), 0);
            assert_eq!(limiter.active_connections_for_ip(ip(1)), 0);
            assert!(limiter.site_connections.lock().is_empty());
        }
    }

    #[tokio::test]
    async fn site_limits_isolate_sites_and_preserve_global_ip_and_denied_lease() {
        let limiter = ConnectionLimiter::new(ConnectionLimitsConfig {
            max_connections: 4,
            max_connections_per_ip: 3,
            ..Default::default()
        });
        let a = limiter
            .try_acquire_with_limits("site-a", ip(1), Some(2), Some(1))
            .await
            .unwrap();
        let b = limiter
            .try_acquire_with_limits("site-b", ip(1), Some(1), Some(1))
            .await
            .unwrap();
        let mut denied = limiter.try_acquire("_http3_", ip(1)).await.unwrap();
        assert_eq!(
            limiter.attribute_site(&mut denied, "site-a", ip(1), Some(2), Some(1)),
            Err(ConnectionLimitError::PerIpLimitExceeded)
        );
        assert_eq!(limiter.active_connections(), 3);
        assert_eq!(
            limiter.try_acquire("_http_", ip(1)).await.unwrap_err(),
            ConnectionLimitError::PerIpLimitExceeded
        );
        assert_eq!(
            limiter.attribute_site(&mut denied, "site-b", ip(2), Some(1), Some(1)),
            Err(ConnectionLimitError::SiteLimitExceeded)
        );
        // Trusted client IP differs from pre-header transport address; the latter remains charged globally.
        limiter
            .attribute_site(&mut denied, "site-a", ip(2), Some(2), Some(1))
            .unwrap();
        assert_eq!(limiter.active_connections_for_ip(ip(1)), 3);
        assert_eq!(limiter.active_connections_for_ip(ip(2)), 0);
        assert_eq!(
            limiter.attribute_site(&mut denied, "site-b", ip(2), Some(1), Some(1)),
            Err(ConnectionLimitError::InvalidAttribution)
        );
        for token in [a, b, denied] {
            limiter.release(token);
        }
        assert!(limiter.site_connections.lock().is_empty());
        assert_eq!(limiter.active_connections(), 0);
    }

    #[tokio::test]
    async fn wrong_limiter_cannot_attribute_existing_token() {
        let old = ConnectionLimiter::new(ConnectionLimitsConfig::default());
        let new = ConnectionLimiter::new(ConnectionLimitsConfig::default());
        let mut token = old.try_acquire("_http3_", ip(1)).await.unwrap();
        assert_eq!(
            new.attribute_site(&mut token, "site-a", ip(1), Some(1), None),
            Err(ConnectionLimitError::InvalidAttribution)
        );
        assert_eq!(old.active_connections(), 1);
        assert_eq!(new.active_connections(), 0);
        old.attribute_site(&mut token, "site-a", ip(1), Some(1), None)
            .unwrap();
        old.release(token);
        assert_eq!(old.active_connections(), 0);
        assert!(old.site_connections.lock().is_empty());
    }

    #[tokio::test]
    async fn site_ip_only_cap_tracks_and_evicts_state() {
        let limiter = ConnectionLimiter::new(ConnectionLimitsConfig::default());
        let a = limiter
            .try_acquire_with_limits("site-a", ip(1), None, Some(1))
            .await
            .unwrap();
        assert_eq!(
            limiter
                .try_acquire_with_limits("site-a", ip(1), None, Some(1))
                .await
                .unwrap_err(),
            ConnectionLimitError::PerIpLimitExceeded
        );
        assert_eq!(limiter.active_connections(), 1);
        limiter.release(a);
        assert!(limiter.site_connections.lock().is_empty());
        assert_eq!(limiter.active_connections(), 0);
    }
    #[tokio::test]
    async fn concurrent_site_attribution_has_one_winner_per_site() {
        let limiter = ConnectionLimiter::new(ConnectionLimitsConfig {
            max_connections: 4,
            ..Default::default()
        });
        let mut tokens = Vec::new();
        for n in 1..=4 {
            tokens.push(limiter.try_acquire("_http_", ip(n)).await.unwrap());
        }
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let workers: Vec<_> = tokens
            .into_iter()
            .enumerate()
            .map(|(n, mut token)| {
                let barrier = barrier.clone();
                let limiter = limiter.clone();
                std::thread::spawn(move || {
                    let site = if n < 2 { "site-a" } else { "site-b" };
                    let client_ip = token.client_ip;
                    barrier.wait();
                    let result =
                        limiter.attribute_site(&mut token, site, client_ip, Some(1), Some(1));
                    (site, result, token)
                })
            })
            .collect();
        let mut outcomes = Vec::new();
        for worker in workers {
            outcomes.push(worker.join().unwrap());
        }
        for site in ["site-a", "site-b"] {
            assert_eq!(
                outcomes
                    .iter()
                    .filter(|(name, result, _)| *name == site && result.is_ok())
                    .count(),
                1
            );
            assert!(limiter.check_site_limit(site, Some(1)).await.is_err());
        }
        assert_eq!(limiter.active_connections(), 4);
        for (_, _, token) in outcomes {
            limiter.release(token);
        }
        assert_eq!(limiter.active_connections(), 0);
        assert!(limiter.site_connections.lock().is_empty());
    }
}
