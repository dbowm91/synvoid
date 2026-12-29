//! Health checker state is visible through site pool metrics snapshots.

use synvoid_upstream::{site_upstream_metrics, sync_site_pools, SitePoolSpec};

#[test]
fn active_health_state_surfaces_in_site_metrics() {
    sync_site_pools([(
        "edge".into(),
        SitePoolSpec {
            primaries: vec!["http://127.0.0.1:9100".into()],
            backups: vec![],
        },
    )]);
    synvoid_upstream::site_pool("edge")
        .expect("registered")
        .mark_unhealthy("http://127.0.0.1:9100");
    let metrics = site_upstream_metrics("edge").expect("metrics");
    assert_eq!(metrics.healthy_backends, 0);
    assert_eq!(metrics.unhealthy_backends, 1);
}
