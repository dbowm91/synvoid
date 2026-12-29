//! Wire per-site upstream pools from loaded site configuration.

use std::collections::HashMap;

use synvoid_config::site::SiteConfig;
use synvoid_metrics::payloads::{HealthStatus, SiteMetricsPayload};
use synvoid_upstream::{sync_site_pools, SitePoolSpec};

pub fn pool_spec_from_site(site: &SiteConfig) -> SitePoolSpec {
    if let Some(upstream) = site.proxy.upstream.as_ref() {
        let mut primaries = upstream.servers.clone();
        if primaries.is_empty() {
            primaries.push(site.site.upstream.default.clone());
        }
        return SitePoolSpec {
            primaries,
            backups: upstream.backup_servers.clone(),
        };
    }
    SitePoolSpec {
        primaries: vec![site.site.upstream.default.clone()],
        backups: Vec::new(),
    }
}

pub fn sync_upstream_pools_from_sites(sites: &HashMap<String, SiteConfig>) {
    let specs = sites
        .iter()
        .map(|(id, cfg)| (id.clone(), pool_spec_from_site(cfg)))
        .collect::<Vec<_>>();
    sync_site_pools(specs);
    synvoid_upstream::start_site_pool_health_checks();
}

pub fn enrich_site_metrics_payload(site_payload: &mut SiteMetricsPayload, site_id: &str) {
    let Some(m) = synvoid_upstream::site_upstream_metrics(site_id) else {
        return;
    };
    site_payload.healthy_backends = m.healthy_backends;
    site_payload.unhealthy_backends = m.unhealthy_backends;
    site_payload.total_backends = m.total_backends;
    site_payload.upstream_healthy = if m.total_backends == 0 {
        HealthStatus::Unknown
    } else if m.healthy_backends == 0 {
        HealthStatus::Unhealthy
    } else if m.unhealthy_backends == 0 {
        HealthStatus::Healthy
    } else {
        HealthStatus::Unhealthy
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_metrics::payloads::SiteMetricsPayload;

    #[test]
    fn enrich_fills_backend_counts_from_pool() {
        synvoid_upstream::sync_site_pools([(
            "site-x".into(),
            synvoid_upstream::SitePoolSpec {
                primaries: vec!["http://127.0.0.1:9200".into()],
                backups: vec![],
            },
        )]);
        synvoid_upstream::site_pool("site-x")
            .unwrap()
            .mark_unhealthy("http://127.0.0.1:9200");
        let mut payload = SiteMetricsPayload {
            total_requests: 0,
            blocked: 0,
            challenged: 0,
            proxied: 0,
            errors: 0,
            current_concurrent: 0,
            peak_concurrent: 0,
            avg_latency_ms: 0.0,
            p50_latency_ms: 0.0,
            p95_latency_ms: 0.0,
            p99_latency_ms: 0.0,
            blocked_by_type: Default::default(),
            upstream_healthy: HealthStatus::Unknown,
            proxy_cache_hits: 0,
            proxy_cache_misses: 0,
            static_cache_hits: 0,
            static_cache_misses: 0,
            bytes_received: 0,
            bytes_sent: 0,
            proxied_bytes_sent: 0,
            proxied_bytes_received: 0,
            mesh_bytes_sent: 0,
            mesh_bytes_received: 0,
            healthy_backends: 0,
            unhealthy_backends: 0,
            total_backends: 0,
            metrics_timestamp_ms: 0,
        };
        enrich_site_metrics_payload(&mut payload, "site-x");
        assert_eq!(payload.unhealthy_backends, 1);
        assert_eq!(payload.upstream_healthy, HealthStatus::Unhealthy);
    }
}
