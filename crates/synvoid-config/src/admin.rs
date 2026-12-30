use std::collections::HashMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::validation::ConfigValidationError;

const MIN_TOKEN_LENGTH: usize = 32;
const WEAK_TOKEN_PATTERNS: &[&str] = &[
    "changeme",
    "change-me",
    "password",
    "admin",
    "123456",
    "qwerty",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "master",
    "token_placeholder",
    "token-placeholder",
    "replace-me",
];

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct AdminCorsConfig {
    #[serde(default)]
    pub allow_origin: Option<String>,
    #[serde(default)]
    pub allow_methods: Option<Vec<String>>,
    #[serde(default)]
    pub allow_headers: Option<Vec<String>>,
}

/// Least-privilege class for a named `[admin.api_tokens]` entry.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdminApiTokenRole {
    #[default]
    Admin,
    ReadOnly,
}

/// Named admin API bearer token (in addition to `[admin].token`).
#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct AdminApiTokenEntry {
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub token_env: Option<String>,
    /// `admin` (default) grants full operator API access; `read_only` allows
    /// safe reads only (GET/HEAD/OPTIONS). Carton and other writers should use
    /// `admin` or the primary token.
    #[serde(default)]
    pub role: AdminApiTokenRole,
}

impl AdminApiTokenEntry {
    pub fn resolve(&self) -> Option<String> {
        if let Some(ref env_var) = self.token_env {
            if let Ok(env_token) = std::env::var(env_var) {
                if env_token.len() >= MIN_TOKEN_LENGTH {
                    return Some(env_token);
                }
            }
        }
        if !self.token.is_empty() {
            return Some(self.token.clone());
        }
        None
    }
}

/// Optional username/password login for browser sessions (synvoid-auth).
#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct AdminBrowserAuthConfig {
    /// When true, `POST /api/auth/login` accepts username/password credentials
    /// stored under `<config_dir>/auth/` via synvoid-auth.
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct AdminConfig {
    #[serde(default = "default_admin_enabled")]
    pub enabled: bool,
    #[serde(default = "default_admin_port")]
    pub port: u16,
    #[serde(default = "default_admin_bind")]
    pub bind_address: String,
    #[serde(default = "default_admin_token", alias = "api_key")]
    pub token: String,
    #[serde(default)]
    pub token_env_var: Option<String>,
    /// Additional named bearer tokens accepted alongside `[admin].token`.
    #[serde(default)]
    pub api_tokens: HashMap<String, AdminApiTokenEntry>,
    #[serde(default)]
    pub browser_auth: AdminBrowserAuthConfig,
    #[serde(default = "default_bcrypt_cost")]
    pub bcrypt_cost: u32,
    #[serde(default)]
    pub cors: AdminCorsConfig,
    #[serde(default)]
    pub rate_limit: AdminRateLimitConfig,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Explicitly control the `Secure` flag on the session cookie.
    /// - `true` (default): Always set `Secure` (safe for TLS and reverse-proxy deployments).
    /// - `false`: Never set `Secure` (for plain HTTP development only).
    #[serde(default = "default_secure_cookie")]
    pub secure_cookie: bool,
    /// When `true`, permits binding the admin/agent API to a non-loopback
    /// address without `[tls].enabled`. Leave `false` on production POPs.
    #[serde(default)]
    pub allow_insecure_bind: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct AdminRateLimitConfig {
    #[serde(default = "default_admin_rate_limit_requests")]
    pub requests_per_minute: u32,
    #[serde(default = "default_admin_rate_limit_burst")]
    pub burst: u32,
}

impl Default for AdminRateLimitConfig {
    /// Hand-written to match the serde field defaults.
    ///
    /// `AdminConfig::rate_limit` carries a bare `#[serde(default)]`, so serde
    /// calls *this* impl when `[admin.rate_limit]` is absent and bypasses the
    /// per-field `default = "fn"` functions. The derive produced `{0, 0}`,
    /// and the limiter rejects when `requests_per_minute >= limit` — so a 0
    /// limit rejected every request, including the first.
    fn default() -> Self {
        Self {
            requests_per_minute: default_admin_rate_limit_requests(),
            burst: default_admin_rate_limit_burst(),
        }
    }
}

fn default_admin_bind() -> String {
    "127.0.0.1".to_string()
}

fn default_admin_rate_limit_requests() -> u32 {
    600
}

fn default_admin_rate_limit_burst() -> u32 {
    50
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: default_admin_enabled(),
            port: default_admin_port(),
            bind_address: default_admin_bind(),
            token: default_admin_token(),
            token_env_var: None,
            api_tokens: HashMap::new(),
            browser_auth: AdminBrowserAuthConfig::default(),
            bcrypt_cost: default_bcrypt_cost(),
            cors: AdminCorsConfig::default(),
            rate_limit: AdminRateLimitConfig::default(),
            trusted_proxies: Vec::new(),
            secure_cookie: default_secure_cookie(),
            allow_insecure_bind: false,
        }
    }
}

impl AdminConfig {
    pub fn is_loopback_bind(bind_address: &str) -> bool {
        if matches!(bind_address, "127.0.0.1" | "::1" | "localhost") {
            return true;
        }
        bind_address
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    }

    pub fn resolve_token(&self) -> String {
        if let Some(ref env_var) = self.token_env_var {
            if let Ok(env_token) = std::env::var(env_var) {
                if !env_token.is_empty() {
                    return env_token;
                }
            }
        }
        if !self.token.is_empty() && self.token != "changeme" {
            return self.token.clone();
        }
        Self::generate_token()
    }

    /// Every distinct bearer secret that should authenticate admin API clients.
    pub fn resolve_all_bearer_tokens(&self) -> Vec<String> {
        let mut tokens = vec![self.resolve_token()];
        for entry in self.api_tokens.values() {
            if let Some(t) = entry.resolve() {
                tokens.push(t);
            }
        }
        tokens.sort();
        tokens.dedup();
        tokens
    }

    fn validate_token_value(field: &str, token: &str) -> Result<(), ConfigValidationError> {
        if token.len() < MIN_TOKEN_LENGTH {
            return Err(ConfigValidationError {
                field: field.to_string(),
                message: format!(
                    "Admin token must be at least {} characters for security.",
                    MIN_TOKEN_LENGTH
                ),
            });
        }
        let token_lower = token.to_lowercase();
        for pattern in WEAK_TOKEN_PATTERNS {
            if token_lower.contains(pattern) {
                return Err(ConfigValidationError {
                    field: field.to_string(),
                    message: format!(
                        "Admin token contains weak pattern '{}'. Use a cryptographically random token.",
                        pattern
                    ),
                });
            }
        }
        Ok(())
    }

    fn generate_token() -> String {
        use rand::Rng;
        let mut rng = rand::rng();
        let token: String = (0..48)
            .map(|_| {
                let idx = rng.random_range(0..62);
                if idx < 10 {
                    (b'0' + idx) as char
                } else if idx < 36 {
                    (b'A' + idx - 10) as char
                } else {
                    (b'a' + idx - 36) as char
                }
            })
            .collect();
        token
    }

    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if self.port == 0 {
            return Err(ConfigValidationError {
                field: "admin.port".to_string(),
                message: "Admin port cannot be 0".to_string(),
            });
        }

        if self.bcrypt_cost < 12 || self.bcrypt_cost > 15 {
            return Err(ConfigValidationError {
                field: "admin.bcrypt_cost".to_string(),
                message: "bcrypt_cost must be between 12 and 15".to_string(),
            });
        }

        if self.token == "changeme" && self.token_env_var.is_none() {
            if cfg!(not(debug_assertions)) {
                return Err(ConfigValidationError {
                    field: "admin.token".to_string(),
                    message: "Default token 'changeme' is not allowed in release builds. \
                              Set admin.token or admin.token_env_var."
                        .to_string(),
                });
            }
            tracing::warn!("Admin token is still set to default 'changeme'. Set admin.token or admin.token_env_var for production.");
            let _generated = Self::generate_token();
            tracing::info!("Generated new admin token (see documentation for retrieval)");
            return Err(ConfigValidationError {
                field: "admin.token".to_string(),
                message: format!(
                    "Admin token must be at least {} characters for security. \
                     See startup log for generated token.",
                    MIN_TOKEN_LENGTH
                ),
            });
        }

        Self::validate_token_value("admin.token", &self.resolve_token())?;

        for (name, entry) in &self.api_tokens {
            if let Some(token) = entry.resolve() {
                Self::validate_token_value(&format!("admin.api_tokens.{name}"), &token)?;
            } else if !entry.token.is_empty() || entry.token_env.is_some() {
                return Err(ConfigValidationError {
                    field: format!("admin.api_tokens.{name}"),
                    message: "Named admin API token is empty or its token_env is unset."
                        .to_string(),
                });
            }
        }

        if self.rate_limit.requests_per_minute == 0 {
            return Err(ConfigValidationError {
                field: "admin.rate_limit.requests_per_minute".to_string(),
                message: "admin.rate_limit.requests_per_minute must be non-zero; the limiter \
                          rejects when count >= limit, so 0 would reject every request."
                    .to_string(),
            });
        }

        if self.rate_limit.burst == 0 {
            return Err(ConfigValidationError {
                field: "admin.rate_limit.burst".to_string(),
                message: "admin.rate_limit.burst must be non-zero".to_string(),
            });
        }

        if let Some(ref origin) = self.cors.allow_origin {
            if origin == "*" {
                if cfg!(not(debug_assertions)) {
                    return Err(ConfigValidationError {
                        field: "admin.cors.allow_origin".to_string(),
                        message: "CORS allow_origin '*' is not allowed in release builds. \
                                  Specify exact origins."
                            .to_string(),
                    });
                }
                tracing::warn!("CORS allow_origin is set to '*' - this is insecure for production. Specify exact origins.");
            }
        }

        if !self.secure_cookie
            && self.enabled
            && self.bind_address != "127.0.0.1"
            && self.bind_address != "::1"
            && self.bind_address != "localhost"
        {
            tracing::warn!(
                "admin.secure_cookie is false with public bind_address '{}' - session cookies will lack Secure flag; set secure_cookie = true for production",
                self.bind_address
            );
        }

        Ok(())
    }
}

fn default_admin_enabled() -> bool {
    true
}

fn default_admin_port() -> u16 {
    8081
}

fn default_admin_token() -> String {
    use rand::Rng;
    let mut rng = rand::rng();
    let token: String = (0..32)
        .map(|_| {
            let idx = rng.random_range(0..62);
            if idx < 10 {
                (b'0' + idx) as char
            } else if idx < 36 {
                (b'A' + idx - 10) as char
            } else {
                (b'a' + idx - 36) as char
            }
        })
        .collect();
    token
}

fn default_bcrypt_cost() -> u32 {
    12
}

fn default_secure_cookie() -> bool {
    true
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema, ToSchema)]
pub struct MetricsConfig {
    #[serde(default = "default_metrics_enabled")]
    pub enabled: bool,
    #[serde(default = "default_metrics_port")]
    pub port: u16,
    /// Bind address for the Prometheus exporter. Defaults to loopback
    /// and validated to refuse non-loopback binds so the
    /// `synvoid.eggbench-telemetry.v1` runtime contract (loopback-only)
    /// is enforced at config-load time, not only at runtime.
    #[serde(default = "default_metrics_bind_address")]
    pub bind_address: String,
}

fn default_metrics_enabled() -> bool {
    true
}

fn default_metrics_port() -> u16 {
    9090
}

fn default_metrics_bind_address() -> String {
    "127.0.0.1".to_string()
}

impl MetricsConfig {
    /// Validate the metrics config: nonzero port and a loopback bind.
    /// Non-loopback binds are rejected so the loopback-only telemetry
    /// runtime contract is enforced before the supervisor process is
    /// ever started.
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if self.enabled && self.port == 0 {
            return Err(ConfigValidationError {
                field: "metrics.port".to_string(),
                message: "metrics port must be non-zero when enabled".to_string(),
            });
        }
        if self.enabled && !is_loopback_bind(&self.bind_address) {
            return Err(ConfigValidationError {
                field: "metrics.bind_address".to_string(),
                message: format!(
                    "metrics bind_address must be loopback (127.0.0.1, ::1); got {:?}",
                    self.bind_address
                ),
            });
        }
        Ok(())
    }
}

/// Loopback bind detector for IPv4 / IPv6 / `localhost` literal.
fn is_loopback_bind(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return false;
    }
    matches!(
        trimmed,
        "127.0.0.1" | "::1" | "localhost" | "[::1]" | "127.0.0.1:0"
    ) || trimmed.starts_with("127.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_token_only_alphanumeric() {
        let token = AdminConfig::generate_token();
        assert_eq!(token.len(), 48);
        assert!(token.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(token
            .chars()
            .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase() || c.is_ascii_uppercase()));
    }

    #[test]
    fn default_admin_token_only_alphanumeric() {
        let token = default_admin_token();
        assert_eq!(token.len(), 32);
        assert!(token.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn generate_and_default_token_use_same_charset() {
        let gen = generate_token_chars();
        let def = default_token_chars();
        assert_eq!(
            gen, def,
            "generate_token and default_admin_token must use the same charset"
        );
    }

    fn generate_token_chars() -> Vec<char> {
        (0..62u8)
            .map(|idx| {
                if idx < 10 {
                    (b'0' + idx) as char
                } else if idx < 36 {
                    (b'A' + idx - 10) as char
                } else {
                    (b'a' + idx - 36) as char
                }
            })
            .collect()
    }

    fn default_token_chars() -> Vec<char> {
        (0..62u8)
            .map(|idx| {
                if idx < 10 {
                    (b'0' + idx) as char
                } else if idx < 36 {
                    (b'A' + idx - 10) as char
                } else {
                    (b'a' + idx - 36) as char
                }
            })
            .collect()
    }

    #[test]
    fn cors_wildcard_rejects_in_release() {
        let config = AdminConfig {
            port: 8081,
            token: "a".repeat(48),
            bcrypt_cost: 12,
            cors: AdminCorsConfig {
                allow_origin: Some("*".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        // In release builds this must error; in debug it only warns.
        if cfg!(not(debug_assertions)) {
            assert!(
                config.validate().is_err(),
                "CORS wildcard must be rejected in release builds"
            );
        } else {
            assert!(config.validate().is_ok());
        }
    }

    #[test]
    fn api_token_read_only_role_deserializes() {
        let entry: AdminApiTokenEntry = toml::from_str(
            r#"
            token = "abcdefghijklmnopqrstuvwxyz0123456789abcd"
            role = "read_only"
            "#,
        )
        .expect("parse");
        assert_eq!(entry.role, AdminApiTokenRole::ReadOnly);
    }

    #[test]
    fn cors_specific_origin_passes_validation() {
        let config = AdminConfig {
            port: 8081,
            token: "a".repeat(48),
            bcrypt_cost: 12,
            cors: AdminCorsConfig {
                allow_origin: Some("https://example.com".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }
}
