#![allow(
    clippy::redundant_closure,
    clippy::manual_range_contains,
    clippy::collapsible_if
)]

use anyhow::{Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::validation::ConfigValidationError;

mod app_server;
mod attack_detection;
mod backend;
mod defensive;
mod error_pages;
mod file_manager;
mod listen;
mod misc;
mod network;
mod ownership;
mod protocol_features;
pub mod proxy;
mod ratelimit;
mod security;
mod static_files;
mod tls;
mod traffic_shaping;
mod upload;

pub use app_server::SiteAppServerConfig;
pub use attack_detection::{
    SiteAttackDetectionConfig, SiteAttackPathRule, SiteHeaderScanConfig, SitePathTraversalConfig,
    SiteRfiConfig, SiteSqliConfig, SiteSsrfConfig, SiteXssConfig,
};
pub use backend::{
    BackendConfig, CgiConfig, CgiLocationConfig, FastCgiConfig, FastCgiLocationConfig,
    HeaderOverride, LocationConfig, LocationProxyConfig, PhpConfig, PhpLocationConfig,
};
pub use defensive::{
    SiteBotConfig, SiteCssBlockConfig, SiteCssChallengeConfig, SiteProbeConfig, SiteTarpitConfig,
};
pub use error_pages::{SiteErrorPagesConfig, SiteThemeConfig};
pub use file_manager::SiteFileManagerConfig;
pub use listen::{SiteInfo, UpstreamConfig};
pub use misc::{
    SiteImagePoisonConfig, SiteImageRightsConfig, SiteLogRotation, SiteLoggingConfig,
    SiteWorkerPoolConfig, DEFAULT_SITE_LOG_FORMAT, DEFAULT_SITE_LOG_KEEP,
    DEFAULT_SITE_LOG_MAX_SIZE_MB,
};
pub use network::{
    SitePortConfig, SiteProtocolFilterConfig, SiteTcpConfig, SiteTunnelConfig, SiteUdpConfig,
    SiteUdpPortConfig,
};
pub use ownership::SiteOwnershipConfig;
pub use protocol_features::{SiteGrpcConfig, SiteWebSocketConfig};
pub use proxy::{
    BufferingConfig, ProxyCacheConfig, ProxyHeadersConfig, ProxyUpstreamConfig, RetryConfig,
    SiteProxyConfig, UpstreamTlsConfig, WasmOnError,
};
pub use ratelimit::{
    EndpointRateLimitConfig, GlobalRateLimitOverride, IpRateLimitOverride, SiteRateLimitConfig,
};
pub use security::{
    SiteAuthConfig, SiteBasicAuthConfig, SiteBlockedConfig, SiteCookieConfig, SiteCorsConfig,
    SiteGeoipConfig, SiteSecurityConfig, SiteSecurityHeadersConfig, SiteUpstreamConfig,
    SiteUpstreamTlsConfig, SiteWhitelistConfig,
};
pub use static_files::{SiteStaticConfig, SiteStaticThemeConfig, StaticLocation};
pub use tls::SiteTlsConfig;
pub use traffic_shaping::{SiteTrafficConnectionConfig, SiteTrafficShapingConfig};
pub use upload::{SiteAllowedTypesConfig, SitePathUploadConfig, SiteUploadConfig};

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteConfig {
    pub site: SiteInfo,
    #[serde(default)]
    pub ratelimit: SiteRateLimitConfig,
    #[serde(default)]
    pub blocked: SiteBlockedConfig,
    #[serde(default)]
    pub bot: SiteBotConfig,
    #[serde(default)]
    pub honeypot_probe: SiteProbeConfig,
    #[serde(default)]
    pub error_pages: SiteErrorPagesConfig,
    #[serde(default)]
    pub css_challenge: SiteCssChallengeConfig,
    #[serde(default)]
    pub whitelist: SiteWhitelistConfig,
    #[serde(default)]
    pub worker_pool: SiteWorkerPoolConfig,
    #[serde(default)]
    pub logging: SiteLoggingConfig,
    #[serde(default)]
    pub proxy: SiteProxyConfig,
    // Retired listener schema: parsed only so validation can reject it with a
    // typed error, never serialized or published in the JSON schema.
    #[serde(default, skip_serializing)]
    #[schemars(skip)]
    pub tcp: SiteTcpConfig,
    #[serde(default, skip_serializing)]
    #[schemars(skip)]
    pub udp: SiteUdpConfig,
    #[serde(default)]
    pub tarpit: SiteTarpitConfig,
    #[serde(default)]
    pub attack_detection: SiteAttackDetectionConfig,
    #[serde(default)]
    pub upload: SiteUploadConfig,
    #[serde(default)]
    pub auth: SiteAuthConfig,
    #[serde(default)]
    pub r#static: SiteStaticConfig,
    #[serde(default)]
    pub security: SiteSecurityConfig,
    #[serde(default)]
    pub security_headers: SiteSecurityHeadersConfig,
    #[serde(default)]
    pub traffic_shaping: SiteTrafficShapingConfig,
    #[serde(default)]
    pub grpc: SiteGrpcConfig,
    #[serde(default)]
    pub websocket: SiteWebSocketConfig,
    /// Per-site TLS policy: client auth and minimum version (M3 designs B/C).
    #[serde(default)]
    pub tls: SiteTlsConfig,
    #[serde(default)]
    pub tunnel: SiteTunnelConfig,

    #[serde(default)]
    pub app_server: SiteAppServerConfig,
    #[serde(default)]
    pub serverless: Option<super::serverless::ServerlessConfig>,
    #[serde(default)]
    pub serverless_only: bool,
    #[serde(default, alias = "image_poison")]
    pub image_rights: SiteImageRightsConfig,
    #[serde(default)]
    pub file_manager: SiteFileManagerConfig,
    #[serde(default)]
    pub ownership: SiteOwnershipConfig,
}

impl SiteConfig {
    pub fn default_fallback_site(upstream: String) -> Self {
        SiteConfig {
            site: crate::site::SiteInfo {
                domains: vec!["_fallback_".to_string()],
                listen: (),
                listeners: Vec::new(),
                upstream: crate::site::UpstreamConfig {
                    default: upstream,
                    routes: HashMap::new(),
                    tunnel_mappings: HashMap::new(),
                },
            },
            ratelimit: Default::default(),
            blocked: Default::default(),
            bot: Default::default(),
            honeypot_probe: Default::default(),
            error_pages: Default::default(),
            css_challenge: Default::default(),
            whitelist: Default::default(),
            worker_pool: Default::default(),
            logging: Default::default(),
            proxy: Default::default(),
            tcp: Default::default(),
            udp: Default::default(),
            tarpit: Default::default(),
            attack_detection: Default::default(),
            upload: Default::default(),
            auth: Default::default(),
            r#static: Default::default(),
            security: Default::default(),
            security_headers: Default::default(),
            traffic_shaping: Default::default(),
            grpc: Default::default(),
            websocket: Default::default(),
            tls: Default::default(),
            tunnel: Default::default(),
            app_server: Default::default(),
            serverless: Default::default(),
            serverless_only: Default::default(),
            image_rights: Default::default(),
            file_manager: Default::default(),
            ownership: Default::default(),
        }
    }

    /// Parse and validate a site config from a TOML string.
    ///
    /// In-memory seam shared by [`SiteConfig::from_file`] and the
    /// `config_parse_validation` fuzz target: no filesystem reads, no
    /// environment access, no randomness, no socket creation.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let config: SiteConfig = toml::from_str(input)?;

        if config.site.domains.is_empty() {
            anyhow::bail!("Site config must have at least one domain");
        }

        config.validate()?;
        Ok(config)
    }

    pub fn from_file<P: AsRef<std::path::Path>>(path: P) -> Result<Self> {
        let content = std::fs::read_to_string(&path).with_context(|| {
            format!(
                "Failed to read site config from {}",
                path.as_ref().display()
            )
        })?;
        Self::from_toml_str(&content)
    }

    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        self.site.validate()?;
        self.ratelimit.validate()?;
        self.attack_detection.validate()?;
        self.proxy.validate()?;
        self.upload.validate()?;
        self.security_headers.validate()?;
        self.security.validate()?;
        self.app_server.validate()?;
        self.grpc.validate()?;
        self.websocket.validate()?;
        self.file_manager.validate()?;
        self.logging.validate()?;
        self.tls.validate(&self.site_id())?;
        self.tcp.validate_retired()?;
        self.udp.validate_retired()?;
        Ok(())
    }

    pub fn site_id(&self) -> String {
        self.site.domains.first().cloned().unwrap_or_default()
    }
    pub fn app_server_config(&self) -> crate::app_server::AppServerConfig {
        let site_config = &self.app_server;

        crate::app_server::AppServerConfig {
            enabled: site_config.enabled.unwrap_or(false),
            app_path: site_config.app_path.clone().unwrap_or_default(),
            interface: site_config
                .interface
                .as_ref()
                .map(|s| crate::app_server::GranianInterface::from(s.as_str()))
                .unwrap_or(crate::app_server::GranianInterface::Asgi),
            workers: site_config.workers.unwrap_or(1),
            blocking_threads: site_config.blocking_threads.unwrap_or(4),
            socket_path: site_config
                .socket_path
                .as_ref()
                .map(std::path::PathBuf::from),
            port: site_config.port,
            host: site_config.host.clone(),
            python_path: site_config
                .python_path
                .as_ref()
                .map(std::path::PathBuf::from),
            working_directory: site_config
                .working_directory
                .as_ref()
                .map(std::path::PathBuf::from),
            env: site_config.env.clone().unwrap_or_default(),
            restart_on_failure: site_config.restart_on_failure.unwrap_or(true),
            max_restarts: site_config.max_restarts.unwrap_or(5),
            health_check_path: site_config
                .health_check_path
                .clone()
                .unwrap_or_else(|| "/".to_string()),
            health_check_interval_secs: site_config.health_check_interval_secs.unwrap_or(10),
            health_check_timeout_secs: site_config.health_check_timeout_secs.unwrap_or(5),
            auto_install_granian: site_config.auto_install_granian.unwrap_or(true),
            auto_detect_venv: site_config.auto_detect_venv.unwrap_or(true),
            auto_detect_app: site_config.auto_detect_app.unwrap_or(true),
            auto_install_requirements: site_config.auto_install_requirements.unwrap_or(true),
            log_level: site_config
                .log_level
                .as_ref()
                .map(|s| crate::app_server::GranianLogLevel::from(s.as_str()))
                .unwrap_or(crate::app_server::GranianLogLevel::Info),
            log_format: site_config
                .log_format
                .as_ref()
                .map(|s| crate::app_server::GranianLogFormat::from(s.as_str()))
                .unwrap_or(crate::app_server::GranianLogFormat::Text),
            log_verbose: site_config.log_verbose.unwrap_or(false),
            // Fail-closed: pip installs require hashes unless explicitly opted out.
            require_hashes: site_config.require_hashes.unwrap_or(true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SITE_TOML: &str = r#"
[site]
domains = ["example.com"]

[site.upstream]
default = "http://localhost:3000"
"#;

    #[test]
    fn from_toml_str_accepts_valid_site() {
        let parsed = SiteConfig::from_toml_str(VALID_SITE_TOML).expect("valid TOML must parse");
        assert_eq!(parsed.site_id(), "example.com");
    }

    #[test]
    fn per_site_listen_is_rejected_with_typed_error() {
        let toml = format!("{VALID_SITE_TOML}\n[[site.listen]]\nport = 8081\n");
        let err = SiteConfig::from_toml_str(&toml)
            .expect_err("per-site listen must be rejected, not silently routed");
        let text = err.to_string();
        assert!(
            text.contains("site.listen is retired")
                && text.contains("[[http.listeners]]")
                && text.contains("[site].listeners"),
            "error must name the canonical listener schema, got: {text}"
        );
    }

    #[test]
    fn per_site_listen_rejects_every_legacy_field() {
        for field in [
            "address = \"127.0.0.1\"",
            "ssl = true",
            "http2 = false",
            "http3 = true",
            "default_server = true",
            "proxy_protocol = true",
        ] {
            let toml = format!("{VALID_SITE_TOML}\n[[site.listen]]\n{field}\n");
            let err = SiteConfig::from_toml_str(&toml)
                .expect_err("every per-site listen claim must be rejected");
            assert!(err.to_string().contains("site.listen is retired"));
        }
    }

    #[test]
    fn from_toml_str_rejects_garbage_without_panicking() {
        assert!(SiteConfig::from_toml_str("").is_err());
        assert!(SiteConfig::from_toml_str("\x00\x01\x02{{{").is_err());
        assert!(SiteConfig::from_toml_str("[unclosed").is_err());
    }

    #[test]
    fn from_toml_str_rejects_empty_domains() {
        let input = r#"
[site]
domains = []

[site.upstream]
default = "http://localhost:3000"
"#;
        assert!(SiteConfig::from_toml_str(input).is_err());
    }

    #[test]
    fn from_file_delegates_to_toml_str_seam() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("site.toml");
        std::fs::write(&path, VALID_SITE_TOML).unwrap();
        let via_file = SiteConfig::from_file(&path).expect("from_file must succeed");
        let via_str =
            SiteConfig::from_toml_str(VALID_SITE_TOML).expect("from_toml_str must succeed");
        assert_eq!(via_file.site_id(), via_str.site_id());
    }

    #[test]
    fn configtest_rejects_skip_verify_without_a_reason() {
        let toml_str = r#"
[site]
domains = ["example.com"]

[site.upstream]
default = "https://localhost:8443"

[security.upstream.tls]
skip_verify = true
"#;
        let error = SiteConfig::from_toml_str(toml_str)
            .expect_err("a site config must not accept an unjustified skip_verify");
        assert!(
            error.to_string().contains("skip_verify_reason"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn configtest_rejects_unknown_tls12_cipher_names() {
        let mut config = crate::TlsConfig {
            tls12_ciphers: vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string()],
            ..crate::TlsConfig::default()
        };
        config.validate().expect("a known suite name is accepted");

        config.tls12_ciphers = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_XX".to_string()];
        let error = config
            .validate()
            .expect_err("a typo must not silently fall back to provider defaults");
        assert_eq!(error.field, "tls.tls12_ciphers");
    }

    #[test]
    fn require_hashes_defaults_true_but_explicit_false_honored() {
        // Missing [app_server] entirely -> fail-closed true.
        let missing = SiteConfig::from_toml_str(VALID_SITE_TOML).expect("valid TOML must parse");
        assert!(missing.app_server_config().require_hashes);
        assert!(crate::app_server::AppServerConfig::default().require_hashes);

        // Explicit opt-out still honored.
        let explicit_false = format!(
            "{VALID_SITE_TOML}\n[app_server]\nenabled = true\napp_path = \"main:app\"\nrequire_hashes = false\n"
        );
        let parsed = SiteConfig::from_toml_str(&explicit_false).expect("explicit false must parse");
        assert!(!parsed.app_server_config().require_hashes);
    }
}
