pub mod address;
pub mod health;
pub mod pool;
pub mod shared_state;
pub mod site_pools;
pub mod tls_adapter;
pub mod tunnel;

pub use address::{QuicTunnelStream, SocketErrorTracker, UpstreamAddress, UpstreamError};
pub use health::{HealthCheckConfig, HealthCheckMethod, HealthChecker};
pub use pool::{Backend, BackendProtocol, LoadBalanceAlgorithm, UpstreamMetrics, UpstreamPool};
pub use shared_state::{
    ConnectionTableLayout, RateLimitTableLayout, SharedConnectionTable, SharedRateLimitTable,
    CONNECTION_HEADER_LEN, CONNECTION_TABLE_MAGIC, CONNECTION_TABLE_VERSION, MAX_MAPPING_BYTES,
    MAX_RATELIMIT_SLOTS, MAX_TABLE_BACKENDS, MAX_TABLE_WORKERS, RATELIMIT_HEADER_LEN,
    RATELIMIT_TABLE_MAGIC, RATELIMIT_TABLE_VERSION,
};
pub use site_pools::{
    publish_prometheus_health_metrics, site_pool, site_upstream_metrics,
    start_site_pool_health_checks, sync_site_pools, upstream_unhealthy_fraction, SitePoolSpec,
};
pub use tls_adapter::upstream_tls_from_site_config;
pub use tunnel::{NoopTunnelConnector, TunnelConnector};
