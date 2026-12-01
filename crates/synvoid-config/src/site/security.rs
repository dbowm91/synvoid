use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::validation::ConfigValidationError;

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteSecurityConfig {
    #[serde(default)]
    pub reject_unknown_hosts: Option<bool>,
    #[serde(default)]
    pub more_clear_headers: Vec<String>,
    #[serde(default)]
    pub upstream: SiteUpstreamConfig,
}

impl SiteSecurityConfig {
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if let Some(ref tls) = self.upstream.tls {
            tls.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteUpstreamConfig {
    #[serde(default)]
    pub tls: Option<SiteUpstreamTlsConfig>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteUpstreamTlsConfig {
    /// If false, disables TLS certificate verification. WARNING: This disables
    /// hostname verification but certificate chain validation still occurs. Use only for
    /// development or with explicit trust. Always set skip_verify_reason when enabling.
    #[serde(default = "default_tls_verify")]
    pub verify: Option<bool>,
    /// Base64-encoded CA certificate(s) to trust for upstream connections.
    #[serde(default)]
    pub ca_cert: Option<String>,
    /// Override the server name (SNI) for upstream TLS connections.
    #[serde(default)]
    pub server_name: Option<String>,
    /// SKIP TLS VERIFICATION - WARNING: Disables hostname verification.
    /// Only use for local development or trusted internal services.
    /// Chain validation still occurs; this only bypasses hostname check.
    #[serde(default)]
    pub skip_verify: Option<bool>,
    /// REQUIRED when skip_verify is true: Document why verification is bypassed.
    /// Example: "Local development with self-signed cert"
    #[serde(default)]
    pub skip_verify_reason: Option<String>,
}

fn default_tls_verify() -> Option<bool> {
    Some(true)
}

impl SiteUpstreamTlsConfig {
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        crate::validation::validate_upstream_tls_policy(
            "security.upstream.tls",
            self.verify,
            self.skip_verify,
            self.skip_verify_reason.as_deref(),
        )
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteSecurityHeadersConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default = "default_security_headers_enabled")]
    pub strict_transport_security: Option<String>,
    #[serde(default)]
    pub content_security_policy: Option<String>,
    #[serde(default)]
    pub x_frame_options: Option<String>,
    #[serde(default = "default_x_content_type_options")]
    pub x_content_type_options: Option<String>,
    #[serde(default = "default_x_xss_protection")]
    pub x_xss_protection: Option<String>,
    #[serde(default)]
    pub referrer_policy: Option<String>,
    #[serde(default)]
    pub permissions_policy: Option<String>,
    #[serde(default)]
    pub cache_control: Option<String>,
    #[serde(default)]
    pub expect_ct: Option<String>,
    #[serde(default = "default_cross_domain_policy")]
    pub x_permitted_cross_domain_policies: Option<String>,
    #[serde(default = "default_download_options")]
    pub x_download_options: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub more_clear_headers: Vec<String>,
    #[serde(default)]
    pub cors: SiteCorsConfig,
    #[serde(default)]
    pub cookie: SiteCookieConfig,
    /// Harden upstream `Set-Cookie` headers before they reach the client
    /// (audit finding S6a). Off by default: rewriting a cookie can break a
    /// legitimate cross-host `Domain` setup, so the operator opts in.
    ///
    /// When on, `upstream_response_transform::rewrite_upstream_cookies` adds
    /// `Secure` (TLS requests only), `HttpOnly` and `SameSite=Lax` where
    /// absent, and drops a `Domain` attribute that is not the request host or
    /// a parent of it. Responses the WAF itself generates are never touched.
    #[serde(default)]
    pub rewrite_upstream_cookies: bool,

    #[serde(default = "default_some_true")]
    pub date_header: Option<bool>,
    #[serde(default = "default_date_jitter")]
    pub date_jitter_seconds: Option<u32>,
    #[serde(default)]
    pub server_token: Option<String>,
}

fn default_some_true() -> Option<bool> {
    Some(true)
}

fn default_security_headers_enabled() -> Option<String> {
    Some("max-age=31536000; includeSubDomains".to_string())
}

fn default_x_content_type_options() -> Option<String> {
    Some("nosniff".to_string())
}

fn default_x_xss_protection() -> Option<String> {
    Some("0".to_string())
}

fn default_cross_domain_policy() -> Option<String> {
    Some("none".to_string())
}

fn default_download_options() -> Option<String> {
    Some("noopen".to_string())
}

fn default_date_jitter() -> Option<u32> {
    Some(5)
}

impl SiteSecurityHeadersConfig {
    /// The single owner of the security-headers decision (audit finding S5).
    ///
    /// A site that sets `enabled` explicitly wins in both directions: an
    /// unset value inherits `global_security_headers`. This replaces the old
    /// `enabled.unwrap_or(false) || global` expression, under which
    /// `enabled = false` could not turn headers off and `enabled = true`
    /// could not turn them on where only the global flag was consulted.
    pub fn resolved_enabled(&self, global_security_headers: bool) -> bool {
        self.enabled.unwrap_or(global_security_headers)
    }

    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        self.cors.validate()?;
        if let Some(ref samesite) = self.cookie.samesite {
            match samesite.to_lowercase().as_str() {
                "strict" | "lax" | "none" => {}
                _ => {
                    return Err(ConfigValidationError {
                        field: "security_headers.cookie.samesite".to_string(),
                        message: "SameSite must be 'strict', 'lax', or 'none'".to_string(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Site CORS policy.
///
/// A configured origin is an *allowlist entry*, never a blind echo (audit
/// finding S2): the response only carries `Access-Control-Allow-Origin` when
/// the request's own `Origin` matches an entry. Entries are exact origins
/// (`https://app.example.com`) or single-label suffixes
/// (`*.example.com`, which matches `a.example.com` but not
/// `a.b.example.com`). `*` still requires `allow_wildcard_cors`.
#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteCorsConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Legacy single origin or comma-separated list. Ignored when
    /// `allow_origins` is non-empty.
    #[serde(default)]
    pub allow_origin: Option<String>,
    /// Explicit allowlist; entries may be exact origins or `*.suffix`.
    #[serde(default)]
    pub allow_origins: Option<Vec<String>>,
    #[serde(default)]
    pub allow_methods: Option<Vec<String>>,
    #[serde(default)]
    pub allow_headers: Option<Vec<String>>,
    #[serde(default)]
    pub allow_credentials: Option<bool>,
    #[serde(default)]
    pub max_age: Option<u64>,
    #[serde(default)]
    pub expose_headers: Option<Vec<String>>,
    #[serde(default = "default_allow_wildcard_cors")]
    pub allow_wildcard_cors: bool,
}

fn default_allow_wildcard_cors() -> bool {
    false
}

impl SiteCorsConfig {
    /// The effective allowlist: `allow_origins` when non-empty, otherwise
    /// `allow_origin` split on commas.
    pub fn configured_origins(&self) -> Vec<String> {
        let explicit: Vec<String> = self
            .allow_origins
            .iter()
            .flatten()
            .map(|origin| origin.trim())
            .filter(|origin| !origin.is_empty())
            .map(str::to_string)
            .collect();
        if !explicit.is_empty() {
            return explicit;
        }

        self.allow_origin
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|origin| !origin.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Whether at least one non-wildcard origin is configured.
    ///
    /// `allow_credentials` needs this: a wildcard cannot be combined with
    /// credentials, and an empty allowlist would echo nothing.
    pub fn has_explicit_origin(&self) -> bool {
        self.configured_origins().iter().any(|origin| origin != "*")
    }

    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if self.allow_credentials.unwrap_or(false) && !self.has_explicit_origin() {
            return Err(ConfigValidationError {
                field: "security_headers.cors.allow_credentials".to_string(),
                message: "allow_credentials = true requires at least one explicit origin in \
                          allow_origins or allow_origin; a wildcard or an empty allowlist \
                          cannot be combined with credentials"
                    .to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteCookieConfig {
    #[serde(default)]
    pub secure: Option<bool>,
    #[serde(default)]
    pub httponly: Option<bool>,
    #[serde(default)]
    pub samesite: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteBlockedConfig {
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    #[serde(default)]
    pub use_regex: Option<bool>,
    #[serde(default)]
    pub block_methods: Option<Vec<String>>,
    #[serde(default)]
    pub block_response_code: Option<u16>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteWhitelistConfig {
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub user_agents: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteGeoipConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteBasicAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub users: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub realm: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteAuthConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub login_path: Option<String>,
    #[serde(default)]
    pub session_duration_secs: Option<u64>,
    #[serde(default)]
    pub max_login_attempts: Option<u32>,
    #[serde(default)]
    pub lockout_duration_secs: Option<u64>,
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cors_credentials_without_explicit_origin_is_a_config_error() {
        let wildcard_only = SiteCorsConfig {
            allow_origin: Some("*".to_string()),
            allow_wildcard_cors: true,
            allow_credentials: Some(true),
            ..Default::default()
        };
        let error = wildcard_only
            .validate()
            .expect_err("credentials need an explicit origin, not a wildcard");
        assert_eq!(error.field, "security_headers.cors.allow_credentials");

        let empty = SiteCorsConfig {
            allow_credentials: Some(true),
            ..Default::default()
        };
        assert!(
            empty.validate().is_err(),
            "credentials with an empty allowlist cannot work"
        );

        let exact = SiteCorsConfig {
            allow_origin: Some("https://app.example.com".to_string()),
            allow_credentials: Some(true),
            ..Default::default()
        };
        exact
            .validate()
            .expect("an exact origin satisfies credentials");

        let suffix = SiteCorsConfig {
            allow_origins: Some(vec!["*.example.com".to_string()]),
            allow_credentials: Some(true),
            ..Default::default()
        };
        suffix
            .validate()
            .expect("a *.suffix entry is explicit enough for credentials");
    }

    #[test]
    fn cors_allowlist_prefers_allow_origins_over_the_legacy_comma_list() {
        let config = SiteCorsConfig {
            allow_origin: Some("https://legacy.example.com".to_string()),
            allow_origins: Some(vec![
                " https://a.example.com ".to_string(),
                String::new(),
                "https://b.example.com".to_string(),
            ]),
            ..Default::default()
        };
        assert_eq!(
            config.configured_origins(),
            vec![
                "https://a.example.com".to_string(),
                "https://b.example.com".to_string()
            ]
        );

        let comma = SiteCorsConfig {
            allow_origin: Some("https://a.example.com, https://b.example.com".to_string()),
            ..Default::default()
        };
        assert_eq!(comma.configured_origins().len(), 2);
        assert!(comma.has_explicit_origin());
    }

    #[test]
    fn site_can_disable_headers_while_global_is_on() {
        let unset = SiteSecurityHeadersConfig {
            enabled: None,
            ..Default::default()
        };
        assert!(unset.resolved_enabled(true));
        assert!(!unset.resolved_enabled(false));

        let on = SiteSecurityHeadersConfig {
            enabled: Some(true),
            ..Default::default()
        };
        assert!(on.resolved_enabled(false), "site true beats global false");

        let off = SiteSecurityHeadersConfig {
            enabled: Some(false),
            ..Default::default()
        };
        assert!(!off.resolved_enabled(true), "site false beats global true");
    }

    #[test]
    fn rewrite_upstream_cookies_defaults_off_and_parses_explicitly() {
        let parsed: SiteSecurityHeadersConfig = toml::from_str("").expect("empty table parses");
        assert!(!parsed.rewrite_upstream_cookies);
        let on: SiteSecurityHeadersConfig =
            toml::from_str("rewrite_upstream_cookies = true").expect("field parses");
        assert!(on.rewrite_upstream_cookies);
    }

    #[test]
    fn skip_verify_without_reason_is_a_config_error() {
        let security = SiteSecurityConfig {
            upstream: SiteUpstreamConfig {
                tls: Some(SiteUpstreamTlsConfig {
                    skip_verify: Some(true),
                    ..Default::default()
                }),
            },
            ..Default::default()
        };
        let error = security
            .validate()
            .expect_err("skip_verify without a reason must be rejected");
        assert_eq!(error.field, "security.upstream.tls.skip_verify_reason");

        let documented = SiteSecurityConfig {
            upstream: SiteUpstreamConfig {
                tls: Some(SiteUpstreamTlsConfig {
                    skip_verify: Some(true),
                    skip_verify_reason: Some("self-signed staging origin".to_string()),
                    ..Default::default()
                }),
            },
            ..Default::default()
        };
        documented
            .validate()
            .expect("a documented skip_verify is allowed");
    }
}
