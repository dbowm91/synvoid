#[allow(unused_imports)]
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Persisted `[honeypot_port]` configuration.
///
/// Only the operator-facing knobs live here. The runtime
/// (`synvoid_honeypot::PortHoneypotConfig`) owns timeouts, payload limits,
/// services, AI, and threat-intel settings; `runtime_config_from_persisted`
/// maps these fields onto it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, ToSchema)]
pub struct HoneypotPortConfig {
    /// Opt-in. The honeypot opens sockets, so a default install must not.
    #[serde(default)]
    pub enabled: bool,
    /// Exact ports to serve simultaneously. Empty falls back to a random
    /// selection over the runtime range.
    #[serde(default = "default_honeypot_ports")]
    pub ports: Vec<u16>,
    /// Requested transports. Only `tcp` is served; validation rejects others.
    #[serde(default = "default_protocols")]
    pub protocols: Vec<String>,
    #[serde(default = "default_site_scope")]
    pub site_scope: String,
    /// Overrides the data-dir default (`<data_dir>/honeypot.db`). Relative
    /// paths resolve against the configuration directory.
    #[serde(default)]
    pub storage_path: Option<String>,
    /// Bind address. `None` keeps the runtime default (`0.0.0.0`) when enabled.
    #[serde(default)]
    pub bind_address: Option<String>,
    /// Random-mode rotation interval. Exact `ports` do not rotate.
    #[serde(default)]
    pub rotation_interval_secs: Option<u64>,
    /// Accept signed honeypot-control commands from a registered global mesh
    /// node. Default `false`; only a receiver that opts in acts on them.
    #[serde(default)]
    pub mesh_control_enabled: bool,
}

fn default_honeypot_ports() -> Vec<u16> {
    vec![10022, 10080, 13306, 16379]
}

fn default_protocols() -> Vec<String> {
    vec!["tcp".to_string()]
}

fn default_site_scope() -> String {
    "global".to_string()
}

impl Default for HoneypotPortConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ports: default_honeypot_ports(),
            protocols: default_protocols(),
            site_scope: default_site_scope(),
            storage_path: None,
            bind_address: None,
            rotation_interval_secs: None,
            mesh_control_enabled: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::HoneypotPortConfig;

    #[test]
    fn defaults_are_disabled_and_tcp_only() {
        let config = HoneypotPortConfig::default();
        assert!(!config.enabled, "the honeypot must be opt-in");
        assert_eq!(config.ports, [10022, 10080, 13306, 16379]);
        assert_eq!(config.protocols, ["tcp"]);
        assert_eq!(config.site_scope, "global");
        assert!(config.storage_path.is_none());
        assert!(config.bind_address.is_none());
        assert!(config.rotation_interval_secs.is_none());
        assert!(!config.mesh_control_enabled, "mesh control must be opt-in");

        let json = serde_json::to_value(config).unwrap();
        assert_eq!(json["enabled"], false);
        assert_eq!(json["mesh_control_enabled"], false);
        assert_eq!(json["ports"][0], 10022);
        assert_eq!(json["protocols"][0], "tcp");
        assert_eq!(json["site_scope"], "global");
    }

    #[test]
    fn legacy_four_field_toml_parses_with_defaults() {
        let config: HoneypotPortConfig = serde_json::from_str(
            r#"{"enabled":true,"ports":[10022,10080],"protocols":["tcp"],"site_scope":"edge"}"#,
        )
        .expect("legacy config parses");
        assert!(config.enabled);
        assert_eq!(config.ports, [10022, 10080]);
        assert_eq!(config.protocols, ["tcp"]);
        assert_eq!(config.site_scope, "edge");
        assert!(config.storage_path.is_none());
        assert!(config.bind_address.is_none());
        assert!(config.rotation_interval_secs.is_none());
    }

    #[test]
    fn new_fields_round_trip() {
        let config: HoneypotPortConfig = serde_json::from_str(
            r#"{"enabled":true,"ports":[10022],"protocols":["tcp"],"storage_path":"honeypot.db","bind_address":"127.0.0.1","rotation_interval_secs":900}"#,
        )
        .expect("config parses");
        assert_eq!(config.storage_path.as_deref(), Some("honeypot.db"));
        assert_eq!(config.bind_address.as_deref(), Some("127.0.0.1"));
        assert_eq!(config.rotation_interval_secs, Some(900));
    }
}
