use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::validation::ConfigValidationError;

/// TLS 1.2 cipher suites enforced by default when
/// [`TlsConfig::enable_tls_12_fallback`] is on and [`TlsConfig::tls12_ciphers`]
/// is empty (audit finding S6b). Ephemeral ECDHE for forward secrecy, AEAD
/// only: no CBC, no static RSA key exchange.
pub const DEFAULT_TLS12_CIPHER_SUITES: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

/// CBC-mode TLS 1.2 suites accepted for legacy interop but warned about
/// (S6b): they are nameable so an operator can express intent, and
/// `synvoid-tls` reports the ones this build cannot actually offer.
pub const CBC_TLS12_CIPHER_SUITES: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
];

/// Whether `name` is a TLS 1.2 suite name this build understands. Unknown
/// names are a validation error, so a typo cannot silently fall back to the
/// provider defaults (S6b).
pub fn is_known_tls12_cipher_suite(name: &str) -> bool {
    DEFAULT_TLS12_CIPHER_SUITES.contains(&name) || CBC_TLS12_CIPHER_SUITES.contains(&name)
}

/// Whether `name` is a CBC-mode suite. Accepted, but warned about at
/// validation time (S6b).
pub fn is_cbc_tls12_cipher_suite(name: &str) -> bool {
    CBC_TLS12_CIPHER_SUITES.contains(&name)
}
fn default_tls_1_3_only() -> bool {
    true
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema, ToSchema)]
pub struct TlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub cert_path: Option<String>,
    #[serde(default)]
    pub key_path: Option<String>,
    #[serde(default)]
    pub watch_dir: Option<String>,
    /// **Telemetry only — this setting selects nothing.**
    ///
    /// It does not enable or disable post-quantum TLS key exchange. Availability
    /// comes from the compiled-in rustls `prefer-post-quantum` cargo feature,
    /// which `synvoid-tls` always enables — *not* from this key, and *not* from
    /// the root `post-quantum` marker feature, which only wires outbound
    /// http-client and admin egress. There is no configuration file value that
    /// turns hybrid key exchange off.
    ///
    /// The default is `true`, so existing configuration parses unchanged; the
    /// value is read only to emit a debug log and a counter. Do not document
    /// this as a switch, and do not add a `validate()` rejection for it: it
    /// defaults to `true`, so rejecting it would break every default config.
    ///
    /// Phase 140 recorded and documented the gap between the name and the
    /// behaviour (`architecture/dns_provider_inversion_phase140_closeout.md`).
    #[serde(default = "default_prefer_post_quantum")]
    pub prefer_post_quantum: bool,
    #[serde(default = "default_tls_1_3_only")]
    pub tls_1_3_only: bool,
    #[serde(default)]
    pub enable_tls_12_fallback: bool,
    /// Rustls cipher-suite names allowed for the TLS 1.2 fallback (audit
    /// finding S6b). Applied only when [`Self::enable_tls_12_fallback`] is
    /// true; empty means [`DEFAULT_TLS12_CIPHER_SUITES`]. An unknown name is a
    /// validation error, so a typo cannot silently fall back to the
    /// provider defaults.
    #[serde(default)]
    pub tls12_ciphers: Vec<String>,
    #[serde(default = "default_ocsp_stapling_enabled")]
    pub ocsp_stapling_enabled: bool,
    #[serde(default)]
    pub ocsp_response_path: Option<String>,
    /// Require a loaded OCSP staple (audit finding S4).
    ///
    /// With `ocsp_stapling_enabled = true` and no loadable
    /// `ocsp_response_path`, startup fails instead of silently serving an
    /// unstapled handshake. `/health` reports the realized state as
    /// `tls.ocsp = "off" | "active" | "configured_but_inactive"`.
    #[serde(default)]
    pub ocsp_required: bool,
    #[serde(default = "default_tls_port")]
    pub port: u16,
    #[serde(default)]
    pub acme: AcmeConfig,
    #[serde(default)]
    pub client_auth: ClientAuthConfig,
    #[serde(default)]
    pub strict_protocol_validation: bool,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cert_path: None,
            key_path: None,
            watch_dir: None,
            prefer_post_quantum: true,
            tls_1_3_only: true,
            enable_tls_12_fallback: false,
            tls12_ciphers: Vec::new(),
            ocsp_stapling_enabled: default_ocsp_stapling_enabled(),
            ocsp_response_path: None,
            ocsp_required: false,
            port: default_tls_port(),
            acme: AcmeConfig::default(),
            client_auth: ClientAuthConfig::default(),
            strict_protocol_validation: false,
        }
    }
}

fn default_tls_port() -> u16 {
    443
}

fn default_ocsp_stapling_enabled() -> bool {
    true
}

fn default_prefer_post_quantum() -> bool {
    true
}

impl TlsConfig {
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if self.enabled {
            if self.port == 0 {
                return Err(ConfigValidationError {
                    field: "tls.port".to_string(),
                    message: "TLS port cannot be 0 when enabled".to_string(),
                });
            }
            if self.cert_path.is_none() && !self.acme.enabled {
                return Err(ConfigValidationError {
                    field: "tls.cert_path".to_string(),
                    message: "TLS enabled but no cert_path provided and ACME is disabled"
                        .to_string(),
                });
            }
            if self.key_path.is_none() && !self.acme.enabled {
                return Err(ConfigValidationError {
                    field: "tls.key_path".to_string(),
                    message: "TLS enabled but no key_path provided and ACME is disabled"
                        .to_string(),
                });
            }
            if let Some(ref cert_path) = self.cert_path {
                if !std::path::Path::new(cert_path).exists() {
                    return Err(ConfigValidationError {
                        field: "tls.cert_path".to_string(),
                        message: format!("Certificate file not found: {}", cert_path),
                    });
                }
            }
            if let Some(ref key_path) = self.key_path {
                if !std::path::Path::new(key_path).exists() {
                    return Err(ConfigValidationError {
                        field: "tls.key_path".to_string(),
                        message: format!("Key file not found: {}", key_path),
                    });
                }
            }
        }
        // Audit finding S6b: the TLS 1.2 allowlist is validated even when TLS
        // is disabled, because `configtest` must reject a typo without a live
        // listener. Names are resolved to rustls suites by `synvoid-tls`.
        for raw_name in &self.tls12_ciphers {
            let name = raw_name.trim();
            if name.is_empty() {
                return Err(ConfigValidationError {
                    field: "tls.tls12_ciphers".to_string(),
                    message: "tls12_ciphers contains an empty cipher suite name".to_string(),
                });
            }
            if !is_known_tls12_cipher_suite(name) {
                return Err(ConfigValidationError {
                    field: "tls.tls12_ciphers".to_string(),
                    message: format!(
                        concat!(
                            "unknown TLS 1.2 cipher suite \"{}\"; expected a rustls suite ",
                            "name such as TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
                        ),
                        name
                    ),
                });
            }
            if is_cbc_tls12_cipher_suite(name) {
                tracing::warn!(
                    cipher = name,
                    "CBC-mode TLS 1.2 cipher suite accepted but discouraged: use CBC only for a legacy client that cannot negotiate AEAD"
                );
            }
        }
        if !self.tls12_ciphers.is_empty() && !self.enable_tls_12_fallback {
            tracing::warn!(
                "tls.tls12_ciphers is set but tls.enable_tls_12_fallback = false, so the allowlist is unused; set enable_tls_12_fallback = true to apply it"
            );
        }

        // Audit finding S4: `ocsp_required` turns a silent unstapled handshake
        // into a startup failure.
        if self.ocsp_required {
            if !self.ocsp_stapling_enabled {
                return Err(ConfigValidationError {
                    field: "tls.ocsp_required".to_string(),
                    message: "tls.ocsp_required = true needs tls.ocsp_stapling_enabled = true"
                        .to_string(),
                });
            }
            match self.ocsp_response_path.as_deref().map(str::trim) {
                Some(path) if !path.is_empty() => {}
                _ => {
                    return Err(ConfigValidationError {
                        field: "tls.ocsp_response_path".to_string(),
                        message: "tls.ocsp_required = true but no tls.ocsp_response_path is configured, so no staple can be loaded"
                            .to_string(),
                    });
                }
            }
        }

        if self.acme.enabled {
            self.acme.validate()?;
        }
        Ok(())
    }

    /// The TLS 1.2 suite names to enforce, or an empty vector when the
    /// fallback is disabled (S6b). An empty `tls12_ciphers` selects
    /// [`DEFAULT_TLS12_CIPHER_SUITES`].
    pub fn resolved_tls12_cipher_suites(&self) -> Vec<String> {
        if !self.enable_tls_12_fallback {
            return Vec::new();
        }
        if self.tls12_ciphers.is_empty() {
            return DEFAULT_TLS12_CIPHER_SUITES
                .iter()
                .map(|name| (*name).to_string())
                .collect();
        }
        self.tls12_ciphers
            .iter()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
            .collect()
    }
}

impl AcmeConfig {
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if self.email.is_none() {
            return Err(ConfigValidationError {
                field: "tls.acme.email".to_string(),
                message: "ACME enabled but no email provided".to_string(),
            });
        }
        if self.domains.is_empty() {
            return Err(ConfigValidationError {
                field: "tls.acme.domains".to_string(),
                message: "ACME enabled but no domains specified".to_string(),
            });
        }
        if let Some(ref cache_dir) = self.cache_dir {
            let path = std::path::Path::new(cache_dir);
            if !path.exists() {
                if let Err(e) = std::fs::create_dir_all(path) {
                    return Err(ConfigValidationError {
                        field: "tls.acme.cache_dir".to_string(),
                        message: format!(
                            "ACME cache_dir does not exist and could not be created: {}",
                            e
                        ),
                    });
                }
            }
            let temp_file = path.join(".synvoid_acme_write_test");
            if let Err(e) = std::fs::write(&temp_file, b"") {
                return Err(ConfigValidationError {
                    field: "tls.acme.cache_dir".to_string(),
                    message: format!("ACME cache_dir is not writable: {}", e),
                });
            }
            let _ = std::fs::remove_file(&temp_file);
        }
        if self.enabled && !self.terms_of_service_agreed {
            tracing::warn!(
                "ACME is enabled but terms_of_service_agreed is false. \
                ACME will not be able to obtain certificates until the terms of service are agreed. \
                Set tls.acme.terms_of_service_agreed = true after reviewing the ACME terms of service."
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema, ToSchema)]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub cache_dir: Option<String>,
    #[serde(default)]
    pub staging: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub challenge_type: AcmeChallengeType,
    #[serde(default)]
    pub terms_of_service_agreed: bool,
}

#[derive(
    Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, JsonSchema, ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum AcmeChallengeType {
    #[default]
    Http01,
    Dns01,
}

/// Minimum TLS protocol version carried by a per-site or per-listener policy
/// (audit finding M3, design C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, JsonSchema, ToSchema)]
pub enum TlsMinVersion {
    /// TLS 1.2 floor — the same range `enable_tls_12_fallback` selects.
    Tls12,
    /// TLS 1.3 floor — the process default (`tls_1_3_only = true`).
    #[default]
    Tls13,
}

impl TlsMinVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            TlsMinVersion::Tls12 => "tls12",
            TlsMinVersion::Tls13 => "tls13",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "tls12" | "tls1.2" | "1.2" => Some(TlsMinVersion::Tls12),
            "tls13" | "tls1.3" | "1.3" => Some(TlsMinVersion::Tls13),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema, ToSchema)]
pub struct ClientAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub ca_cert_path: Option<String>,
    /// `true` (the default) refuses a handshake that presents no certificate.
    /// `false` requests one and accepts an anonymous client.
    ///
    /// The default is `true` so that adding this field does not silently
    /// downgrade an existing `enabled = true` deployment from "require" to
    /// "request".
    #[serde(default = "default_client_auth_require")]
    pub require: bool,
}

fn default_client_auth_require() -> bool {
    true
}

impl Default for ClientAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ca_cert_path: None,
            require: default_client_auth_require(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocsp_required_without_a_path_fails_startup() {
        let mut config = TlsConfig {
            ocsp_required: true,
            ..TlsConfig::default()
        };
        assert!(config.ocsp_stapling_enabled, "stapling defaults on");

        let error = config
            .validate()
            .expect_err("required stapling without a staple must not start");
        assert_eq!(error.field, "tls.ocsp_response_path");
        assert!(
            error.message.contains("ocsp_response_path"),
            "the error names the missing file: {} ",
            error.message
        );

        // A blank path is not a path, and a path makes the requirement
        // satisfiable as far as configuration is concerned.
        config.ocsp_response_path = Some("   ".to_string());
        assert!(config.validate().is_err(), "blank path still fails");

        config.ocsp_response_path = Some("/var/lib/synvoid/ocsp.der".to_string());
        assert!(config.validate().is_ok(), "configured staple is accepted");
    }

    #[test]
    fn ocsp_required_needs_stapling_enabled() {
        let config = TlsConfig {
            ocsp_required: true,
            ocsp_response_path: Some("/var/lib/synvoid/ocsp.der".to_string()),
            ocsp_stapling_enabled: false,
            ..TlsConfig::default()
        };

        let error = config.validate().expect_err("contradictory OCSP config");
        assert_eq!(error.field, "tls.ocsp_required");
    }

    #[test]
    fn tls12_ciphers_default_to_the_aead_list_and_need_the_fallback() {
        let mut config = TlsConfig::default();
        assert!(
            config.resolved_tls12_cipher_suites().is_empty(),
            "off by default"
        );

        config.enable_tls_12_fallback = true;
        assert_eq!(
            config.resolved_tls12_cipher_suites(),
            DEFAULT_TLS12_CIPHER_SUITES
                .iter()
                .map(|name| (*name).to_string())
                .collect::<Vec<_>>()
        );

        config.tls12_ciphers = vec![" TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 ".to_string()];
        assert_eq!(
            config.resolved_tls12_cipher_suites(),
            vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string()]
        );
    }

    #[test]
    fn tls12_cipher_names_are_validated_without_tls_enabled() {
        let mut config = TlsConfig::default();
        assert!(!config.enabled);
        config.tls12_ciphers = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_XX".to_string()];

        let error = config.validate().expect_err("unknown suite name");
        assert_eq!(error.field, "tls.tls12_ciphers");
        assert!(error.message.contains("TLS_ECDHE_RSA_WITH_AES_128_GCM_XX"));

        config.tls12_ciphers = vec!["   ".to_string()];
        assert!(config.validate().is_err(), "empty name fails");

        config.tls12_ciphers = vec!["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256".to_string()];
        assert!(config.validate().is_ok(), "CBC is accepted with a WARN");
    }
}
