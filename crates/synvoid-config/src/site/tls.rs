use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::tls::{ClientAuthConfig, TlsMinVersion};
use crate::validation::ConfigValidationError;

/// `[tls]` — per-site TLS policy for the handshakes that reach this site
/// (audit finding M3, designs B and C).
///
/// The table sits at the root of the site file, beside `[logging]` and
/// `[blocked]`: `[site]` holds only `domains` / `listeners` / `upstream`, and
/// unknown keys there are ignored, so a `[site.tls]` spelling (as the design
/// note writes it) would silently leave the site on the global policy.
///
/// This selects the `rustls::ServerConfig`, not the certificate: the client
/// verifier is a field of `ServerConfig`, so per-site client auth cannot be
/// expressed in `ResolvesServerCert`.
#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteTlsConfig {
    /// Client-certificate policy for this site. Disabled by default, which
    /// keeps the global `[tls.client_auth]` behaviour.
    #[serde(default)]
    pub client_auth: ClientAuthConfig,
    /// `"tls12"` | `"tls13"`. Absent means "inherit the global range"
    /// (`tls.tls_1_3_only` / `tls.enable_tls_12_fallback`).
    #[serde(default)]
    pub min_version: Option<String>,
}

impl SiteTlsConfig {
    /// Whether this site declares no policy of its own.
    ///
    /// A site that declares nothing keeps the global `ServerConfig` pointer,
    /// so existing deployments allocate nothing new (design C).
    pub fn is_inherited(&self) -> bool {
        !self.client_auth.enabled && self.min_version.is_none()
    }

    /// The declared minimum TLS version, or `None` to inherit the global one.
    ///
    /// Returns `None` for an unparseable value; [`Self::validate`] rejects it
    /// before any handshake path can see it.
    pub fn resolved_min_version(&self) -> Option<TlsMinVersion> {
        self.min_version.as_deref().and_then(TlsMinVersion::parse)
    }

    /// Structural validation only: no filesystem access, so the in-memory
    /// `SiteConfig::from_toml_str` seam stays side-effect free.
    ///
    /// The CA file itself is opened by the startup builder that constructs the
    /// `ServerConfig`, which is where a missing file must fail (design B).
    pub fn validate(&self, site_id: &str) -> Result<(), ConfigValidationError> {
        let owner = || format!("site \"{site_id}\": ");

        if let Some(value) = self.min_version.as_deref().map(str::trim) {
            if !value.is_empty() && TlsMinVersion::parse(value).is_none() {
                return Err(ConfigValidationError {
                    field: "site.tls.min_version".to_string(),
                    message: format!(
                        "{}unknown TLS minimum version \"{value}\"; expected one of: tls12, tls13",
                        owner()
                    ),
                });
            }
        }

        if self.client_auth.enabled {
            let configured = self
                .client_auth
                .ca_cert_path
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty());
            if configured.is_none() {
                return Err(ConfigValidationError {
                    field: "site.tls.client_auth.ca_cert_path".to_string(),
                    message: format!(
                        "{}client auth is enabled but ca_cert_path is not set, so no client certificate can be verified",
                        owner()
                    ),
                });
            }
        }
        Ok(())
    }
}
