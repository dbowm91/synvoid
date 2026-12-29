//! Composition-root factory for listener flood protection (userspace + optional XDP).

use std::sync::Arc;

use crate::config::MainConfig;
use crate::waf::flood::{FloodBackend, FloodConfig, FloodProtector, SynFloodBackendWrapper};

pub fn flood_config_from_main(main_config: &MainConfig) -> FloodConfig {
    FloodConfig {
        syn_rate_per_ip: main_config.tcp.syn_rate_per_ip,
        syn_rate_global: main_config.tcp.syn_rate_global,
        connection_rate_per_ip: main_config.tcp.connection_rate_per_ip,
        connection_rate_global: main_config.tcp.connection_rate_global,
        half_open_max: main_config.tcp.half_open_max,
        half_open_per_ip_max: main_config.tcp.half_open_per_ip_max,
        udp_rate_per_ip: main_config.udp.rate_per_ip,
        udp_rate_global: main_config.udp.rate_global,
        ..Default::default()
    }
}

/// Build the shared listener `FloodProtector` used by HTTP(S)/HTTP3 accept loops,
/// optional raw TCP/UDP pools, and `WafCore::check_flood`.
pub fn build_listener_flood_protector(main_config: &MainConfig) -> Arc<FloodProtector> {
    let config = flood_config_from_main(main_config);
    Arc::new(build_listener_flood_protector_from_config(config))
}

fn build_listener_flood_protector_from_config(config: FloodConfig) -> FloodProtector {
    let syn_protector = syn_flood_backend_for_config(&config);
    FloodProtector::from_syn_protector(config, syn_protector)
}

fn syn_flood_backend_for_config(config: &FloodConfig) -> SynFloodBackendWrapper {
    #[cfg(all(target_os = "linux", feature = "flood-ebpf"))]
    if let Some(backend) = try_ebpf_syn_backend(config) {
        return backend;
    }

    SynFloodBackendWrapper::new(config, FloodBackend::Userspace)
}

#[cfg(all(target_os = "linux", feature = "flood-ebpf"))]
fn try_ebpf_syn_backend(config: &FloodConfig) -> Option<SynFloodBackendWrapper> {
    use super::ebpf_flood::EbpfSynFloodProtector;

    let mut protector = match EbpfSynFloodProtector::new(config.clone()) {
        Ok(p) => p,
        Err(error) => {
            tracing::info!(
                %error,
                "eBPF SYN flood protection unavailable; using userspace flood backend"
            );
            return None;
        }
    };

    match protector.enable() {
        Ok(()) => {
            let loaded = protector.is_ebpf_loaded();
            if loaded {
                tracing::info!("eBPF XDP SYN flood filter active on public interfaces");
            } else {
                tracing::warn!(
                    "eBPF SYN flood protector constructed but kernel program is not loaded; \
                     accept-path checks use userspace fallback"
                );
            }
            let backend_type = if loaded {
                FloodBackend::Ebpf
            } else {
                FloodBackend::Userspace
            };
            Some(SynFloodBackendWrapper::from_backend(
                Box::new(protector),
                backend_type,
            ))
        }
        Err(error) => {
            tracing::warn!(
                %error,
                "failed to attach eBPF SYN flood filter; using userspace flood backend"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MainConfig;

    #[test]
    #[cfg(not(feature = "flood-ebpf"))]
    fn build_uses_userspace_when_flood_ebpf_feature_disabled() {
        let main_config = MainConfig::default_config();
        let protector = build_listener_flood_protector(&main_config);
        assert_eq!(protector.backend(), FloodBackend::Userspace);
    }

    #[test]
    fn flood_config_tracks_tcp_udp_thresholds() {
        let mut main_config = MainConfig::default_config();
        main_config.tcp.syn_rate_per_ip = 42;
        main_config.udp.rate_global = 99_999;
        let config = flood_config_from_main(&main_config);
        assert_eq!(config.syn_rate_per_ip, 42);
        assert_eq!(config.udp_rate_global, 99_999);
    }

    #[cfg(all(target_os = "linux", feature = "flood-ebpf"))]
    #[test]
    fn ebpf_feature_binary_still_starts_when_kernel_unavailable() {
        let config = FloodConfig::default();
        let protector = build_listener_flood_protector_from_config(config);
        assert_eq!(protector.backend(), FloodBackend::Userspace);
    }
}
