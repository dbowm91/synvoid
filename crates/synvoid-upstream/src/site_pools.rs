//! Per-site upstream pool registry for health observation and metrics.
//!
//! Composition roots register one [`UpstreamPool`] per site after config load.
//! Active health checks update backend state; heartbeats and Prometheus gauges
//! read snapshots through this registry.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

use dashmap::DashMap;
use metrics::gauge;

use crate::health::HealthCheckConfig;
use crate::pool::{UpstreamMetrics, UpstreamPool};

static SITE_POOLS: LazyLock<DashMap<String, Arc<UpstreamPool>>> = LazyLock::new(DashMap::new);

/// Backends to place in an site's upstream pool.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SitePoolSpec {
    pub primaries: Vec<String>,
    pub backups: Vec<String>,
}

/// Replace the registry with `specs`, stopping health tasks for removed sites.
pub fn sync_site_pools(specs: impl IntoIterator<Item = (String, SitePoolSpec)>) {
    let specs: Vec<_> = specs.into_iter().collect();
    let keep: HashSet<String> = specs.iter().map(|(id, _)| id.clone()).collect();
    SITE_POOLS.retain(|id, _| keep.contains(id));

    let health_config = HealthCheckConfig::default();
    for (site_id, spec) in specs {
        let pool = Arc::new(build_pool(&spec));
        pool.enable_health_check(health_config.clone());
        if let Some((_, previous)) = SITE_POOLS.remove(&site_id) {
            previous.stop_health_check();
        }
        SITE_POOLS.insert(site_id, pool);
    }
}

/// Start active health polling for every registered site pool (composition root).
pub fn start_site_pool_health_checks() {
    for entry in SITE_POOLS.iter() {
        entry.value().clone().start_health_check();
    }
}

fn build_pool(spec: &SitePoolSpec) -> UpstreamPool {
    use crate::pool::LoadBalanceAlgorithm;
    let primaries = if spec.primaries.is_empty() {
        vec!["http://127.0.0.1:1".to_string()]
    } else {
        spec.primaries.clone()
    };
    if spec.backups.is_empty() {
        UpstreamPool::new(primaries, LoadBalanceAlgorithm::RoundRobin)
    } else {
        UpstreamPool::new_with_backup(
            primaries,
            spec.backups.clone(),
            LoadBalanceAlgorithm::RoundRobin,
        )
    }
}

pub fn site_pool(site_id: &str) -> Option<Arc<UpstreamPool>> {
    SITE_POOLS.get(site_id).map(|e| Arc::clone(e.value()))
}

pub fn site_upstream_metrics(site_id: &str) -> Option<UpstreamMetrics> {
    site_pool(site_id).map(|pool| pool.get_metrics())
}

/// Fraction of backends marked unhealthy across all registered site pools (0.0–1.0).
pub fn upstream_unhealthy_fraction() -> f32 {
    let mut total = 0usize;
    let mut unhealthy = 0usize;
    for entry in SITE_POOLS.iter() {
        let m = entry.value().get_metrics();
        total = total.saturating_add(m.total_backends);
        unhealthy = unhealthy.saturating_add(m.unhealthy_backends);
    }
    if total == 0 {
        return 0.0;
    }
    unhealthy as f32 / total as f32
}

/// Publish per-backend and per-site aggregate gauges for Prometheus scraping.
pub fn publish_prometheus_health_metrics() {
    for entry in SITE_POOLS.iter() {
        let site_id = entry.key().clone();
        let pool = entry.value();
        let metrics = pool.get_metrics();
        gauge!("synvoid_upstream_healthy_backends", "site" => site_id.clone())
            .set(metrics.healthy_backends as f64);
        gauge!("synvoid_upstream_unhealthy_backends", "site" => site_id.clone())
            .set(metrics.unhealthy_backends as f64);
        gauge!("synvoid_upstream_total_backends", "site" => site_id.clone())
            .set(metrics.total_backends as f64);

        let backends = pool.get_backends();
        for backend in backends.iter() {
            let healthy = if backend.is_healthy.is_running() {
                1.0
            } else {
                0.0
            };
            gauge!(
                "synvoid_upstream_backend_healthy",
                "site" => site_id.clone(),
                "backend" => backend.url.to_string()
            )
            .set(healthy);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::LoadBalanceAlgorithm;

    #[test]
    fn sync_replaces_pool_for_site() {
        let spec_a = SitePoolSpec {
            primaries: vec!["http://127.0.0.1:9001".into()],
            backups: vec![],
        };
        sync_site_pools([("a".into(), spec_a.clone())]);
        let first = site_pool("a").expect("pool");
        sync_site_pools([("a".into(), spec_a)]);
        let second = site_pool("a").expect("pool");
        assert!(!Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn metrics_reflect_mark_unhealthy() {
        sync_site_pools([(
            "s".into(),
            SitePoolSpec {
                primaries: vec!["http://127.0.0.1:9002".into()],
                backups: vec![],
            },
        )]);
        let pool = site_pool("s").unwrap();
        pool.mark_unhealthy("http://127.0.0.1:9002");
        let m = site_upstream_metrics("s").unwrap();
        assert_eq!(m.healthy_backends, 0);
        assert_eq!(m.unhealthy_backends, 1);
    }

    #[test]
    fn unhealthy_fraction_counts_all_sites() {
        sync_site_pools([
            (
                "one".into(),
                SitePoolSpec {
                    primaries: vec!["http://127.0.0.1:9010".into()],
                    backups: vec![],
                },
            ),
            (
                "two".into(),
                SitePoolSpec {
                    primaries: vec!["http://127.0.0.1:9011".into()],
                    backups: vec![],
                },
            ),
        ]);
        site_pool("one")
            .unwrap()
            .mark_unhealthy("http://127.0.0.1:9010");
        assert!((upstream_unhealthy_fraction() - 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn build_pool_uses_backup_constructor() {
        let pool = build_pool(&SitePoolSpec {
            primaries: vec!["http://127.0.0.1:1".into()],
            backups: vec!["http://127.0.0.1:2".into()],
        });
        assert_eq!(pool.get_metrics().total_backends, 2);
        let _ = LoadBalanceAlgorithm::RoundRobin;
    }
}
