//! Apply in-memory site configuration to the live data plane without a full
//! disk reload or global WAF policy rebuild.
//!
//! Agent site CRUD already updates `ConfigManager` and on-disk TOML. This path
//! swaps routing tables and invalidates upstream client caches for the touched
//! sites only. It reuses minifier and plugin infrastructure from the previous
//! router generation so hot paths are not re-created on every site write.

use std::collections::HashMap;

use serde::Serialize;
use utoipa::ToSchema;

use crate::config::{site::SiteConfig, MainConfig};

use super::service_assembly;
use super::PolicyReloadShared;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SiteRoutingApplyOutcome {
    pub applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

impl SiteRoutingApplyOutcome {
    fn skipped(reason: impl Into<String>) -> Self {
        Self {
            applied: false,
            router_epoch: None,
            skipped_reason: Some(reason.into()),
        }
    }
}

/// Publish routing for the current in-memory site set on the worker data plane.
pub fn apply_in_memory(
    main: &MainConfig,
    sites: HashMap<String, SiteConfig>,
    policy_reload: &PolicyReloadShared,
    touched_site_ids: &[String],
) -> SiteRoutingApplyOutcome {
    let previous = policy_reload.router.load();
    let router = service_assembly::assemble_router_preserving_infra(
        main,
        sites.clone(),
        policy_reload.plugin_manager.clone(),
        &previous,
    );
    let epoch = router.epoch();
    policy_reload.router.store(router);

    for site_id in touched_site_ids {
        policy_reload.upstream_clients.invalidate(site_id);
    }

    let desired_site_logs = crate::log_controller::desired_site_log_specs(&sites);
    let site_logs = crate::log_controller::global_site_log_registry().reconcile(&desired_site_logs);
    if !site_logs.opened.is_empty() || !site_logs.closed.is_empty() {
        tracing::info!(
            opened = ?site_logs.opened,
            closed = ?site_logs.closed,
            kept = site_logs.kept,
            touched = ?touched_site_ids,
            "Per-site access logs reconciled after in-memory routing apply"
        );
    }

    tracing::info!(
        router_epoch = epoch,
        touched = ?touched_site_ids,
        site_count = sites.len(),
        "In-memory site routing applied to data plane"
    );

    SiteRoutingApplyOutcome {
        applied: true,
        router_epoch: Some(epoch),
        skipped_reason: None,
    }
}

/// Apply when the admin worker has no attached data plane (tests, standalone admin).
pub fn apply_if_attached(
    main: &MainConfig,
    sites: HashMap<String, SiteConfig>,
    policy_reload: Option<&PolicyReloadShared>,
    touched_site_ids: &[String],
) -> SiteRoutingApplyOutcome {
    match policy_reload {
        Some(shared) => apply_in_memory(main, sites, shared, touched_site_ids),
        None => SiteRoutingApplyOutcome::skipped(
            "no worker data plane attached; persist site config and reload/rehash to serve",
        ),
    }
}
