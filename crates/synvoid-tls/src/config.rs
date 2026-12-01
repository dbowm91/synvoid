use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct InternalTlsConfig {
    pub enabled: bool,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub watch_dir: Option<PathBuf>,
    /// **Telemetry only — this selects nothing.**
    ///
    /// Setting it to `false` does not disable post-quantum key exchange, and
    /// setting it to `true` does not enable it. Which key-exchange groups are
    /// available is decided entirely by the compiled-in rustls
    /// `prefer-post-quantum` cargo feature, which `synvoid-tls` always enables;
    /// there is no second provider to select.
    ///
    /// The field is read in exactly one place, where it emits a debug log and a
    /// counter. It is kept so existing operator configuration keeps parsing and
    /// so the intent stays visible, not because it controls anything.
    ///
    /// Pinned by
    /// `prefer_post_quantum_does_not_gate_the_hybrid_key_exchange`: a client
    /// offering only `X25519MLKEM768` completes a handshake against a server
    /// built with this flag off.
    ///
    /// Phase 140 recorded the gap between this field's name and its behaviour
    /// (`architecture/dns_provider_inversion_phase140_closeout.md`).
    pub prefer_post_quantum: bool,
    pub tls_1_3_only: bool,
    pub enable_tls_12_fallback: bool,
    /// TLS 1.2 suite names allowed when [`Self::enable_tls_12_fallback`] is
    /// on (S6b). Empty means the config-crate defaults.
    pub tls12_ciphers: Vec<String>,
    pub ocsp_stapling_enabled: bool,
    pub ocsp_response_path: Option<PathBuf>,
    /// Fail startup when no OCSP staple can be loaded (S4).
    pub ocsp_required: bool,
    pub port: u16,
    pub acme: InternalAcmeConfig,
    pub client_auth: InternalClientAuthConfig,
}

#[derive(Debug, Clone, Default)]
pub struct InternalAcmeConfig {
    pub enabled: bool,
    pub email: Option<String>,
    pub cache_dir: Option<PathBuf>,
    pub staging: bool,
    pub domains: Vec<String>,
    pub challenge_type: InternalAcmeChallengeType,
    pub terms_of_service_agreed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InternalAcmeChallengeType {
    #[default]
    Http01,
    Dns01,
}

#[derive(Debug, Clone)]
pub struct InternalClientAuthConfig {
    pub enabled: bool,
    pub ca_cert_path: Option<PathBuf>,
    /// `true` refuses a handshake with no client certificate; `false` requests
    /// one and accepts an anonymous client (M3 design B).
    pub require: bool,
}

impl Default for InternalClientAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ca_cert_path: None,
            require: true,
        }
    }
}

impl Default for InternalTlsConfig {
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
            ocsp_stapling_enabled: true,
            ocsp_response_path: None,
            ocsp_required: false,
            port: 443,
            acme: InternalAcmeConfig::default(),
            client_auth: InternalClientAuthConfig::default(),
        }
    }
}

impl From<synvoid_config::TlsConfig> for InternalTlsConfig {
    fn from(config: synvoid_config::TlsConfig) -> Self {
        Self {
            enabled: config.enabled,
            cert_path: config.cert_path.map(PathBuf::from),
            key_path: config.key_path.map(PathBuf::from),
            watch_dir: config.watch_dir.map(PathBuf::from),
            prefer_post_quantum: config.prefer_post_quantum,
            tls_1_3_only: config.tls_1_3_only,
            enable_tls_12_fallback: config.enable_tls_12_fallback,
            tls12_ciphers: config.tls12_ciphers,
            ocsp_stapling_enabled: config.ocsp_stapling_enabled,
            ocsp_response_path: config.ocsp_response_path.map(PathBuf::from),
            ocsp_required: config.ocsp_required,
            port: config.port,
            acme: InternalAcmeConfig::from(config.acme),
            client_auth: InternalClientAuthConfig::from(config.client_auth),
        }
    }
}

impl From<InternalTlsConfig> for synvoid_config::TlsConfig {
    fn from(config: InternalTlsConfig) -> Self {
        Self {
            enabled: config.enabled,
            cert_path: config.cert_path.map(|p| p.to_string_lossy().into_owned()),
            key_path: config.key_path.map(|p| p.to_string_lossy().into_owned()),
            watch_dir: config.watch_dir.map(|p| p.to_string_lossy().into_owned()),
            prefer_post_quantum: config.prefer_post_quantum,
            tls_1_3_only: config.tls_1_3_only,
            enable_tls_12_fallback: config.enable_tls_12_fallback,
            tls12_ciphers: config.tls12_ciphers,
            ocsp_stapling_enabled: config.ocsp_stapling_enabled,
            ocsp_response_path: config
                .ocsp_response_path
                .map(|p| p.to_string_lossy().into_owned()),
            ocsp_required: config.ocsp_required,
            port: config.port,
            acme: synvoid_config::AcmeConfig::from(config.acme),
            client_auth: synvoid_config::ClientAuthConfig::from(config.client_auth),
            strict_protocol_validation: false,
        }
    }
}

impl From<InternalAcmeConfig> for synvoid_config::AcmeConfig {
    fn from(config: InternalAcmeConfig) -> Self {
        Self {
            enabled: config.enabled,
            email: config.email,
            cache_dir: config.cache_dir.map(|p| p.to_string_lossy().into_owned()),
            staging: config.staging,
            domains: config.domains,
            challenge_type: match config.challenge_type {
                InternalAcmeChallengeType::Http01 => synvoid_config::AcmeChallengeType::Http01,
                InternalAcmeChallengeType::Dns01 => synvoid_config::AcmeChallengeType::Dns01,
            },
            terms_of_service_agreed: config.terms_of_service_agreed,
        }
    }
}

impl From<InternalClientAuthConfig> for synvoid_config::ClientAuthConfig {
    fn from(config: InternalClientAuthConfig) -> Self {
        Self {
            enabled: config.enabled,
            ca_cert_path: config
                .ca_cert_path
                .map(|p| p.to_string_lossy().into_owned()),
            require: config.require,
        }
    }
}

impl From<synvoid_config::ClientAuthConfig> for InternalClientAuthConfig {
    fn from(config: synvoid_config::ClientAuthConfig) -> Self {
        Self {
            enabled: config.enabled,
            ca_cert_path: config.ca_cert_path.map(PathBuf::from),
            require: config.require,
        }
    }
}

impl From<synvoid_config::AcmeConfig> for InternalAcmeConfig {
    fn from(config: synvoid_config::AcmeConfig) -> Self {
        Self {
            enabled: config.enabled,
            email: config.email,
            cache_dir: config.cache_dir.map(PathBuf::from),
            staging: config.staging,
            domains: config.domains,
            challenge_type: match config.challenge_type {
                synvoid_config::AcmeChallengeType::Http01 => InternalAcmeChallengeType::Http01,
                synvoid_config::AcmeChallengeType::Dns01 => InternalAcmeChallengeType::Dns01,
            },
            terms_of_service_agreed: config.terms_of_service_agreed,
        }
    }
}
