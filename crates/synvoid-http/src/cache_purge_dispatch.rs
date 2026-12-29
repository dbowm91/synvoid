//! Live PURGE handling for per-site proxy caches (all lanes on this worker).

use std::convert::Infallible;

use bytes::Bytes;
use http::Response;
use http_body_util::combinators::BoxBody;
use synvoid_config::MainConfig;

use crate::response_builder::build_response_with_alt_svc;

/// Apply a host-scoped proxy cache purge across every registered lane registry.
pub fn execute_live_cache_purge(host: &str, path: &str, announce_mesh: bool) -> usize {
    synvoid_proxy::local_proxy_cache_purge_hub().purge_host_on_worker(host, path, announce_mesh)
}

pub fn live_cache_purge_response(
    host: &str,
    path: &str,
    main_config: &MainConfig,
    alt_svc: &Option<String>,
) -> Response<BoxBody<Bytes, Infallible>> {
    let purge_path = if path.is_empty() { "*" } else { path };
    let count = execute_live_cache_purge(host, purge_path, true);
    tracing::info!(
        host = %host,
        path = %purge_path,
        removed = count,
        "Live proxy cache PURGE completed"
    );
    let body = format!("Purged {count} entries\n");
    build_response_with_alt_svc(200, body, "text/plain", alt_svc, main_config)
}
