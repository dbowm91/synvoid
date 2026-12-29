//! Composition-root wiring: application ICMP config → enforcement manager.

use crate::icmp_filter::{self, IcmpFilterManager};
use synvoid_config::icmp_filter::{
    Direction, FilterType, IcmpAction, IcmpFilterConfig as AppIcmpFilterConfig,
    IcmpTypeRule as AppIcmpTypeRule, InterfaceSpec as AppInterfaceSpec,
};

/// Map the application config DTO to the enforcement crate DTO (typed, no JSON).
pub fn app_config_to_enforcement(
    app_config: &AppIcmpFilterConfig,
) -> Result<icmp_filter::config::IcmpFilterConfig, String> {
    app_config
        .validate()
        .map_err(|e| format!("config validation error: {e}"))?;

    let (policy, backend) = icmp_filter::adapt::adapt_app_config_to_policy(app_config)
        .map_err(|e| format!("policy adaptation error: {e}"))?;

    let map_rule = |r: &AppIcmpTypeRule| icmp_filter::config::IcmpTypeRule {
        icmp_type: r.icmp_type,
        icmp_code: r.icmp_code,
        action: match r.action {
            IcmpAction::Block => icmp_filter::config::IcmpAction::Block,
            IcmpAction::Allow => icmp_filter::config::IcmpAction::Allow,
        },
        description: r.description.clone(),
    };

    let enforcement = icmp_filter::config::IcmpFilterConfig {
        enabled: app_config.enabled,
        filter_type: match app_config.filter_type {
            FilterType::Auto => icmp_filter::config::FilterType::Auto,
            FilterType::Nftables => icmp_filter::config::FilterType::Nftables,
            FilterType::Ebpf => icmp_filter::config::FilterType::Ebpf,
            FilterType::Pf => icmp_filter::config::FilterType::Pf,
            FilterType::WindowsFirewall => icmp_filter::config::FilterType::WindowsFirewall,
            FilterType::Wfp => icmp_filter::config::FilterType::Wfp,
        },
        direction: match app_config.direction {
            Direction::Both => icmp_filter::config::Direction::Both,
            Direction::Inbound => icmp_filter::config::Direction::Inbound,
            Direction::Outbound => icmp_filter::config::Direction::Outbound,
        },
        interfaces: match &app_config.interfaces {
            AppInterfaceSpec::All => icmp_filter::config::InterfaceSpec::All,
            AppInterfaceSpec::Specific(ifaces) => {
                icmp_filter::config::InterfaceSpec::Specific(ifaces.clone())
            }
        },
        rate_limit: policy
            .rate_limit
            .map(|rl| icmp_filter::config::RateLimitConfig {
                enabled: true,
                packets_per_second: rl.packets_per_second,
                burst: rl.burst,
            }),
        exempt_ips: policy.exempt_ips.clone(),
        table_name: backend.table_name.clone(),
        icmp_type_rules: app_config.icmp_type_rules.iter().map(map_rule).collect(),
        icmpv6_type_rules: app_config.icmpv6_type_rules.iter().map(map_rule).collect(),
        ebpf_bytecode_path: backend.ebpf_bytecode_path.clone(),
    };

    enforcement
        .validate()
        .map_err(|e| format!("enforcement config validation error: {e}"))?;

    Ok(enforcement)
}

/// Construct a live manager from the application config section.
///
/// Host usability probes run in `IcmpFilterManager::new`; when privileges are
/// missing the admin control plane still needs a manager so operators can
/// inspect backends and retry enable after fixing the host.
pub fn build_manager_from_app_config(
    app_config: &AppIcmpFilterConfig,
) -> Result<IcmpFilterManager, String> {
    let enforcement = app_config_to_enforcement(app_config)?;
    match IcmpFilterManager::new(enforcement.clone()) {
        Ok(manager) => Ok(manager),
        Err(
            icmp_filter::IcmpFilterError::BackendUnavailable(detail)
            | icmp_filter::IcmpFilterError::FeatureNotEnabled(detail),
        ) => build_manager_without_usability_probe(&enforcement)
            .map_err(|e| format!("ICMP filter manager init (fallback after probe): {detail}; {e}")),
        Err(other) => Err(format!("ICMP filter manager init: {other}")),
    }
}

#[cfg(target_os = "linux")]
fn build_manager_without_usability_probe(
    enforcement: &icmp_filter::config::IcmpFilterConfig,
) -> Result<IcmpFilterManager, icmp_filter::IcmpFilterError> {
    use icmp_filter::nftables::NftablesFilter;
    use icmp_filter::traits::IcmpFilter;

    match enforcement.filter_type {
        icmp_filter::config::FilterType::Nftables | icmp_filter::config::FilterType::Auto => {}
        other => {
            return Err(icmp_filter::IcmpFilterError::Config(format!(
                "{other:?} composition fallback is only defined for nftables/auto on Linux"
            )));
        }
    }

    let filter: Box<dyn IcmpFilter> = Box::new(NftablesFilter::new(enforcement.clone())?);
    IcmpFilterManager::with_filter(enforcement.clone(), filter)
}

#[cfg(not(target_os = "linux"))]
fn build_manager_without_usability_probe(
    enforcement: &icmp_filter::config::IcmpFilterConfig,
) -> Result<IcmpFilterManager, icmp_filter::IcmpFilterError> {
    let _ = enforcement;
    Err(icmp_filter::IcmpFilterError::UnsupportedPlatform)
}

/// Apply `[icmp_filter].enabled` at startup without failing the worker when
/// privileges or the host cannot install rules.
pub fn apply_startup_desired_state(manager: &mut IcmpFilterManager, desired_enabled: bool) {
    if !desired_enabled {
        icmp_filter::metrics::icmp_filter_enabled(false);
        icmp_filter::metrics::icmp_filter_status("disabled");
        return;
    }
    match manager.enable() {
        Ok(_receipt) => {
            icmp_filter::metrics::icmp_filter_enabled(true);
            icmp_filter::metrics::icmp_filter_status("enabled");
            tracing::info!("ICMP filter rules applied from startup configuration");
        }
        Err(e) => {
            icmp_filter::metrics::icmp_filter_enabled(false);
            icmp_filter::metrics::icmp_filter_status("error");
            tracing::warn!(
                error = %e,
                "ICMP filter is enabled in configuration but could not be applied; \
                 admin can retry enable after fixing privileges or backend availability"
            );
        }
    }
}
