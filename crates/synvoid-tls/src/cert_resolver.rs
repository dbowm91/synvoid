use metrics::counter;
use notify::Watcher;
use parking_lot::RwLock;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::PrivateKeyDer;
use rustls::version::{TLS12, TLS13};
use rustls::RootCertStore;
use rustls::ServerConfig;
use rustls::SupportedProtocolVersion;
use rustls_pki_types::pem::{self, PemObject};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::broadcast;

use crate::config::InternalTlsConfig;

#[derive(Clone)]
pub struct CertResolver {
    certs: Arc<RwLock<HashMap<String, Arc<rustls::sign::CertifiedKey>>>>,
    default_cert: Arc<RwLock<Option<Arc<rustls::sign::CertifiedKey>>>>,
    config: InternalTlsConfig,
    reload_tx: broadcast::Sender<()>,
}

impl std::fmt::Debug for CertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertResolver")
            .field("config", &self.config)
            .finish()
    }
}

impl CertResolver {
    pub fn new(config: InternalTlsConfig) -> Self {
        let (reload_tx, _) = broadcast::channel(16);
        Self {
            certs: Arc::new(RwLock::new(HashMap::new())),
            default_cert: Arc::new(RwLock::new(None)),
            config,
            reload_tx,
        }
    }

    pub fn reload_tx(&self) -> broadcast::Sender<()> {
        self.reload_tx.clone()
    }

    /// ACME issuance cache (`tls.acme.cache_dir` or the default path).
    pub fn acme_cache_directory(&self) -> Option<PathBuf> {
        if !self.config.acme.enabled {
            return None;
        }
        Some(
            self.config
                .acme
                .cache_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("/var/lib/synvoid/acme")),
        )
    }

    /// Directories that should trigger a reload when files change.
    pub fn certificate_watch_directories(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Some(watch_dir) = &self.config.watch_dir {
            dirs.push(watch_dir.clone());
        }
        if let Some(cache_dir) = self.acme_cache_directory() {
            if dirs.iter().all(|d| d != &cache_dir) {
                dirs.push(cache_dir);
            }
        }
        dirs
    }

    pub fn load_certificates(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if let Some(cache_dir) = self.acme_cache_directory() {
            if let Err(e) = self.load_certs_from_dir(&cache_dir) {
                tracing::warn!("Failed to load certificates from ACME cache: {}", e);
            }
        }

        match self.try_load_default_certificate() {
            Ok(true) => {}
            Ok(false) => {}
            Err(e) => return Err(e),
        }

        if let Some(watch_dir) = &self.config.watch_dir {
            let cache = self.acme_cache_directory();
            if cache.as_ref() != Some(watch_dir) {
                if let Err(e) = self.load_certs_from_dir(watch_dir) {
                    tracing::warn!("Failed to load certificates from watch directory: {}", e);
                }
            }
        }

        if self.default_cert.read().is_none() {
            if let Some(first) = self.certs.read().values().next().cloned() {
                *self.default_cert.write() = Some(first);
            }
        }

        if self.default_cert.read().is_none() && self.certs.read().is_empty() {
            if self.config.acme.enabled {
                self.install_acme_bootstrap_default()?;
            } else {
                return Err("No TLS certificates loaded".into());
            }
        }

        if self.reload_tx.send(()).is_err() {
            counter!("synvoid.tls.reload_events_dropped").increment(1);
            tracing::warn!("Failed to notify TLS reload - receiver dropped");
        }
        Ok(())
    }

    /// Returns `Ok(true)` when a default certificate was loaded, `Ok(false)` when
    /// paths are absent or skipped under ACME, and `Err` on a hard failure.
    fn try_load_default_certificate(
        &self,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        let (cert_path, key_path) = match (&self.config.cert_path, &self.config.key_path) {
            (Some(c), Some(k)) => (c, k),
            _ => return Ok(false),
        };

        if !cert_path.exists() || !key_path.exists() {
            if self.config.acme.enabled {
                return Ok(false);
            }
            return Err(format!(
                "Certificate files not found: {:?}, {:?}",
                cert_path, key_path
            )
            .into());
        }

        let certs = load_certs(cert_path)?;
        if certs.is_empty() {
            if self.config.acme.enabled {
                return Ok(false);
            }
            return Err("No certificates found in file".into());
        }

        let key = load_private_key(key_path)?;
        self.validate_key_strength(&key)?;

        let provider = default_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(key.clone_key())
            .map_err(|e| format!("Failed to load private key: {}", e))?;

        let ocsp_response = if self.config.ocsp_stapling_enabled {
            match self.config.ocsp_response_path.as_deref() {
                Some(ocsp_path) => match load_ocsp_response(ocsp_path) {
                    Ok(resp) => {
                        tracing::info!("OCSP stapling enabled with response from {:?}", ocsp_path);
                        Some(resp)
                    }
                    Err(e) => {
                        if self.config.ocsp_required {
                            return Err(format!(
                                "OCSP stapling is required but {:?} could not be loaded: {}",
                                ocsp_path, e
                            )
                            .into());
                        }
                        tracing::warn!(
                            "Failed to load OCSP response from {:?}: {}, OCSP stapling disabled",
                            ocsp_path,
                            e
                        );
                        None
                    }
                },
                None => {
                    if self.config.ocsp_required {
                        return Err(
                            "OCSP stapling is required but no ocsp_response_path is configured"
                                .into(),
                        );
                    }
                    tracing::warn!("OCSP stapling enabled but no response path configured");
                    None
                }
            }
        } else {
            if self.config.ocsp_required {
                return Err("OCSP stapling is required but ocsp_stapling_enabled = false".into());
            }
            None
        };

        let certified_key = rustls::sign::CertifiedKey {
            cert: certs,
            key: signing_key,
            ocsp: ocsp_response,
        };

        if let Err(e) = self.validate_certified_key(&certified_key) {
            if self.config.acme.enabled {
                tracing::warn!(
                    "Default certificate rejected while ACME is enabled (will bootstrap): {}",
                    e
                );
                return Ok(false);
            }
            return Err(e);
        }

        *self.default_cert.write() = Some(Arc::new(certified_key));
        Ok(true)
    }

    fn install_acme_bootstrap_default(
        &self,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let generated =
            rcgen::generate_simple_self_signed(vec!["acme-bootstrap.invalid".into()])
                .map_err(|e| format!("Failed to generate ACME bootstrap certificate: {}", e))?;
        let certs = load_cert_from_pem(generated.cert.pem().as_bytes())?;
        let key = load_private_key_from_pem(generated.key_pair.serialize_pem().as_bytes())?;
        let provider = default_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(key.clone_key())
            .map_err(|e| format!("Failed to load bootstrap private key: {}", e))?;
        let certified_key = rustls::sign::CertifiedKey::new(certs, signing_key);
        *self.default_cert.write() = Some(Arc::new(certified_key));
        tracing::info!(
            "Installed ephemeral ACME bootstrap certificate (replaced when issuance succeeds)"
        );
        Ok(())
    }

    fn validate_certified_key(
        &self,
        certified_key: &rustls::sign::CertifiedKey,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if certified_key.cert.is_empty() {
            return Err("Certificate chain is empty".into());
        }

        let cert_der = &certified_key.cert[0];
        let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
            .map_err(|e| format!("Failed to parse certificate: {:?}", e))?;

        let now = std::time::SystemTime::now();
        let not_before =
            std::time::SystemTime::from(cert.tbs_certificate.validity.not_before.to_datetime());
        let not_after =
            std::time::SystemTime::from(cert.tbs_certificate.validity.not_after.to_datetime());

        if now < not_before {
            return Err(format!(
                "Certificate is not yet valid (valid from: {:?})",
                not_before
            )
            .into());
        }

        if now > not_after {
            return Err(format!("Certificate has expired (expired at: {:?})", not_after).into());
        }

        tracing::debug!(
            "Certificate validated: subject={:?}, valid_until={:?}",
            cert.tbs_certificate.subject,
            not_after
        );

        Ok(())
    }

    fn validate_key_strength(
        &self,
        key: &PrivateKeyDer<'_>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::traits::PublicKeyParts;

        match key {
            PrivateKeyDer::Pkcs1(pkcs1) => {
                let der = pkcs1.secret_pkcs1_der();
                let mod_len = der.len();
                let rough_bits = mod_len.saturating_sub(10).saturating_mul(8);
                if rough_bits < 2048 {
                    return Err(
                        format!("RSA key too weak: ~{} bits (minimum 2048)", rough_bits).into(),
                    );
                }
                if rough_bits < 3072 {
                    tracing::warn!("RSA key uses ~{} bits (3072+ recommended)", rough_bits);
                } else {
                    tracing::debug!("RSA key validated: ~{} bits", rough_bits);
                }
            }
            PrivateKeyDer::Sec1(_sec1) => {
                tracing::debug!("SEC1 key validated (EC keys are >= 160 bits, inherently strong)");
            }
            PrivateKeyDer::Pkcs8(pkcs8) => {
                let der = pkcs8.secret_pkcs8_der();
                if let Ok(rsa_key) = rsa::RsaPrivateKey::from_pkcs8_der(der) {
                    let bits = rsa_key.n().bits();
                    if bits < 2048 {
                        return Err(
                            format!("RSA key too weak: {} bits (minimum 2048)", bits).into()
                        );
                    }
                    if bits < 3072 {
                        tracing::warn!("RSA key uses {} bits (3072+ recommended)", bits);
                    } else {
                        tracing::debug!("RSA PKCS#8 key validated: {} bits", bits);
                    }
                } else {
                    tracing::debug!("Non-RSA PKCS#8 key validated (Ed25519/EC)");
                }
            }
            _ => {
                tracing::debug!("Unknown key type, skipping strength validation");
            }
        }
        Ok(())
    }

    fn load_certs_from_dir(
        &self,
        dir: &PathBuf,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if !dir.exists() {
            return Ok(());
        }

        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();

            if path.extension().map(|e| e == "pem").unwrap_or(false) {
                if let Some(stem) = path.file_stem() {
                    if let Some(domain) = stem.to_str() {
                        if let Ok(certs) = load_certs(&path) {
                            let key_path = path.with_extension("key");
                            if key_path.exists() {
                                if let Ok(key) = load_private_key(&key_path) {
                                    if let Err(e) = self.validate_key_strength(&key) {
                                        tracing::warn!(
                                            "Certificate for domain '{}' rejected: {}",
                                            domain,
                                            e
                                        );
                                        continue;
                                    }
                                    let provider = default_provider();
                                    if let Ok(signing_key) =
                                        provider.key_provider.load_private_key(key)
                                    {
                                        let certified_key =
                                            rustls::sign::CertifiedKey::new(certs, signing_key);
                                        self.certs
                                            .write()
                                            .insert(domain.to_string(), Arc::new(certified_key));
                                        tracing::info!("Loaded certificate for domain: {}", domain);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub fn build_server_config(
        &self,
        alpn: &[&[u8]],
    ) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
        let policy = crate::tenant::HandshakePolicy::from_global_config(&self.config);
        self.build_server_config_for(alpn, &policy)
    }

    /// Build a `ServerConfig` for an explicit [`crate::tenant::HandshakePolicy`]
    /// (M3 designs B and C).
    ///
    /// The certificate resolver is always `self`, so every policy in a
    /// [`crate::tenant::TenantServerConfigs`] shares one certificate store and
    /// SNI certificate selection is unchanged.
    pub fn build_server_config_for(
        &self,
        alpn: &[&[u8]],
        policy: &crate::tenant::HandshakePolicy,
    ) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
        if self.config.prefer_post_quantum {
            tracing::debug!("TLS: post-quantum hybrid key exchange enabled (TLS 1.3)");
            counter!("synvoid.tls.post_quantum").increment(1);
        }

        let is_quic_h3 = alpn.iter().any(|protocol| *protocol == b"h3");
        // A per-site or per-listener floor overrides the global range; without
        // one the global `tls_1_3_only` / `enable_tls_12_fallback` decision stands.
        let effective_tls_1_3_only = match policy.floor {
            Some(crate::tenant::TlsFloor::Tls13) => true,
            Some(crate::tenant::TlsFloor::Tls12) => false,
            None => self.config.tls_1_3_only,
        };
        let effective_fallback = matches!(policy.floor, Some(crate::tenant::TlsFloor::Tls12))
            || self.config.enable_tls_12_fallback;
        let versions: &[&SupportedProtocolVersion] = if is_quic_h3 || effective_tls_1_3_only {
            tracing::info!("TLS: enforcing TLS 1.3 only (secure mode)");
            counter!("synvoid.tls.config").increment(1);
            &[&TLS13]
        } else if effective_fallback {
            tracing::info!("TLS: allowing TLS 1.2 and TLS 1.3 (fallback enabled)");
            counter!("synvoid.tls.config", "mode" => "fallback_enabled").increment(1);
            tracing::warn!(
                "TLS 1.2 enabled with fallback. CBC cipher suites are vulnerable to BEAST attacks. \
                For secure environments, use tls_1_3_only = true or configure custom cipher suites."
            );
            &[&TLS13, &TLS12]
        } else {
            tracing::warn!(
                "TLS: allowing TLS 1.2 and TLS 1.3 (backward compatibility mode). \
                CBC cipher suites (TLS 1.2) are vulnerable to BEAST attacks. \
                For production, set tls_1_3_only = true to enforce TLS 1.3 only."
            );
            counter!("synvoid.tls.config", "mode" => "backward_compat").increment(1);
            &[&TLS13, &TLS12]
        };

        // Audit finding S6b: the TLS 1.2 allowlist is applied to the crypto
        // provider only when TLS 1.2 is actually negotiable.
        let tls12_enabled = !(is_quic_h3 || effective_tls_1_3_only);
        let provider = std::sync::Arc::new(
            crypto_provider_with_allowlist(
                default_provider(),
                tls12_enabled,
                &self.config.tls12_ciphers,
            )
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?,
        );

        // Configure client authentication (mTLS) if enabled
        if policy.client_auth.enabled {
            if let Some(ref ca_cert_path) = policy.client_auth.ca_cert_path {
                let ca_certs = load_ca_certs(ca_cert_path)?;
                if !ca_certs.is_empty() {
                    // For proper mTLS, use the CA certs to verify clients
                    let mut verifier_builder =
                        rustls::server::WebPkiClientVerifier::builder_with_provider(
                            std::sync::Arc::new(ca_certs),
                            provider.clone(),
                        );
                    if !policy.client_auth.require {
                        // `require = false`: request a certificate and accept a
                        // client that presents none instead of refusing it.
                        verifier_builder = verifier_builder.allow_unauthenticated();
                    }
                    let verifier = verifier_builder
                        .build()
                        .map_err(|e| format!("Failed to build client cert verifier: {}", e))?;

                    let mut server_config = ServerConfig::builder_with_provider(provider)
                        .with_protocol_versions(versions)
                        .map_err(|e| format!("Failed to set protocol versions: {}", e))?
                        .with_client_cert_verifier(verifier)
                        .with_cert_resolver(Arc::new(self.clone()));
                    server_config.alpn_protocols =
                        alpn.iter().map(|protocol| protocol.to_vec()).collect();

                    tracing::info!("mTLS enabled with CA certificate: {:?}", ca_cert_path);
                    return Ok(Arc::new(server_config));
                } else {
                    return Err(format!(
                        "no CA certificates found in {ca_cert_path:?} for client authentication"
                    )
                    .into());
                }
            } else {
                return Err("CA certificate path not configured for client authentication".into());
            }
        }

        // Default: no client authentication (server-only TLS)
        let mut server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|e| format!("Failed to set protocol versions: {}", e))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(self.clone()));
        server_config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();

        Ok(Arc::new(server_config))
    }
}

impl rustls::server::ResolvesServerCert for CertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let certs = self.certs.read();

            if let Some(cert) = certs.get(sni) {
                return Some(cert.clone());
            }

            if let Some(dot_pos) = sni.find('.') {
                let wildcard_key = format!("*.{}", &sni[dot_pos + 1..]);
                if let Some(cert) = certs.get(&wildcard_key) {
                    return Some(cert.clone());
                }
            }
        }

        self.default_cert.read().as_ref().cloned()
    }
}

fn load_certs(
    path: &PathBuf,
) -> Result<Vec<CertificateDer<'static>>, Box<dyn std::error::Error + Send + Sync>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);

    let mut certs = Vec::new();
    while let Ok(Some((kind, der))) = pem::from_buf(&mut reader) {
        if kind == pem::SectionKind::Certificate {
            certs.push(CertificateDer::from(der));
        }
    }

    if certs.is_empty() {
        return Err("No certificates found in file".into());
    }

    Ok(certs)
}

fn load_private_key_from_pem(
    pem_data: &[u8],
) -> Result<PrivateKeyDer<'static>, Box<dyn std::error::Error + Send + Sync>> {
    let mut reader = BufReader::new(pem_data);
    while let Some((kind, der)) = pem::from_buf(&mut reader)? {
        if kind == pem::SectionKind::PrivateKey
            || kind == pem::SectionKind::EcPrivateKey
            || kind == pem::SectionKind::RsaPrivateKey
        {
            if let Some(key) = PrivateKeyDer::from_pem(kind, der) {
                return Ok(key);
            }
        }
    }
    Err("No private key found in PEM data".into())
}

fn load_private_key(
    path: &PathBuf,
) -> Result<PrivateKeyDer<'static>, Box<dyn std::error::Error + Send + Sync>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);

    while let Some((kind, der)) = pem::from_buf(&mut reader)? {
        if kind == pem::SectionKind::PrivateKey
            || kind == pem::SectionKind::EcPrivateKey
            || kind == pem::SectionKind::RsaPrivateKey
        {
            if let Some(key) = PrivateKeyDer::from_pem(kind, der) {
                return Ok(key);
            }
        }
    }

    Err("No private key found in file".into())
}

fn load_ca_certs(path: &Path) -> Result<RootCertStore, Box<dyn std::error::Error + Send + Sync>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);

    let mut certs = Vec::new();
    while let Ok(Some((kind, der))) = pem::from_buf(&mut reader) {
        if kind == pem::SectionKind::Certificate {
            certs.push(CertificateDer::from(der));
        }
    }

    if certs.is_empty() {
        return Err("No CA certificates found in file".into());
    }

    let mut store = RootCertStore::empty();
    for cert in certs {
        store
            .add(cert)
            .map_err(|e| format!("Failed to add CA certificate: {}", e))?;
    }

    Ok(store)
}

pub fn load_cert_from_pem(
    pem_data: &[u8],
) -> Result<Vec<CertificateDer<'static>>, Box<dyn std::error::Error + Send + Sync>> {
    let mut reader = BufReader::new(pem_data);

    let mut certs = Vec::new();
    while let Ok(Some((kind, der))) = pem::from_buf(&mut reader) {
        if kind == pem::SectionKind::Certificate {
            certs.push(CertificateDer::from(der));
        }
    }

    if certs.is_empty() {
        return Err("No certificates found in PEM data".into());
    }

    Ok(certs)
}

fn load_ocsp_response(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    const MAX_OCSP_SIZE: usize = 256 * 1024; // 256KB max

    let ocsp_data = std::fs::read(path)?;

    if ocsp_data.is_empty() {
        return Err("OCSP response file is empty".into());
    }

    if ocsp_data.len() > MAX_OCSP_SIZE {
        return Err(format!(
            "OCSP response exceeds maximum size of {} bytes",
            MAX_OCSP_SIZE
        )
        .into());
    }

    tracing::debug!("Loaded OCSP response: {} bytes", ocsp_data.len());

    Ok(ocsp_data)
}

pub fn watch_for_cert_changes(
    resolver: Arc<CertResolver>,
    watch_dir: PathBuf,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(16);

        let mut watcher =
            match notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
                if res.is_ok() {
                    let _ = tx.blocking_send(());
                }
            }) {
                Ok(w) => w,
                Err(e) => {
                    tracing::error!("Failed to create file watcher: {}", e);
                    return;
                }
            };

        if let Err(e) = watcher.watch(watch_dir.as_path(), notify::RecursiveMode::Recursive) {
            tracing::error!("Failed to watch certificate directory: {}", e);
            return;
        }

        tracing::info!("Watching for certificate changes in {:?}", watch_dir);

        loop {
            let mut needs_reload = tokio::select! {
                Some(_) = rx.recv() => true,
                _ = tokio::time::sleep(std::time::Duration::from_secs(3600)) => {
                    tracing::debug!("Certificate watcher heartbeat");
                    false
                }
            };

            while needs_reload {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                while rx.try_recv().is_ok() {}
                tracing::info!("Certificate change detected, reloading...");
                match resolver.load_certificates() {
                    Err(e) => {
                        tracing::error!("Failed to reload certificates: {}", e);
                    }
                    _ => {
                        tracing::info!("Certificates reloaded successfully");
                    }
                }
                needs_reload = rx.try_recv().is_ok();
            }
        }
    })
}

/// Resolve a rustls TLS 1.2 cipher-suite name to this build's implementation
/// (audit finding S6b).
///
/// CBC suites are nameable in configuration but are not compiled into the
/// aws-lc-rs provider, so they resolve to `None`; callers warn rather than
/// silently dropping the operator's intent.
fn tls12_suite(name: &str) -> Option<rustls::SupportedCipherSuite> {
    use rustls::crypto::aws_lc_rs::cipher_suite as cs;
    Some(match name {
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        _ => return None,
    })
}

/// The TLS 1.2 suites to enforce; an empty `names` selects the config-crate
/// AEAD defaults (audit finding S6b).
pub fn tls12_cipher_allowlist(
    names: &[String],
) -> Result<Vec<rustls::SupportedCipherSuite>, String> {
    let defaults: Vec<String> = synvoid_config::tls::DEFAULT_TLS12_CIPHER_SUITES
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    let requested: &[String] = if names.is_empty() { &defaults } else { names };

    let mut resolved = Vec::new();
    let mut unknown = Vec::new();
    for raw in requested {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        match tls12_suite(name) {
            Some(suite) => resolved.push(suite),
            None if synvoid_config::tls::is_known_tls12_cipher_suite(name) => {
                tracing::warn!(
                    cipher = name,
                    "TLS 1.2 cipher suite is known but not offered by this build: CBC suites are not compiled into the crypto provider, so it will not be negotiated"
                );
            }
            None => unknown.push(name.to_string()),
        }
    }

    if !unknown.is_empty() {
        return Err(format!(
            "unknown TLS 1.2 cipher suite name(s): {}",
            unknown.join(", ")
        ));
    }
    if resolved.is_empty() {
        return Err(
            "none of the configured TLS 1.2 cipher suites is available in this build".to_string(),
        );
    }
    Ok(resolved)
}

/// Filter `base` so TLS 1.3 suites are untouched and the TLS 1.2 set is
/// exactly `names` (audit finding S6b).
///
/// When TLS 1.2 is not negotiable the provider is returned unchanged, so the
/// allowlist can never widen or narrow a TLS 1.3-only listener.
pub fn crypto_provider_with_allowlist(
    base: rustls::crypto::CryptoProvider,
    tls12_enabled: bool,
    names: &[String],
) -> Result<rustls::crypto::CryptoProvider, String> {
    if !tls12_enabled {
        return Ok(base);
    }
    let allowed = tls12_cipher_allowlist(names)?;
    let mut suites: Vec<rustls::SupportedCipherSuite> = base
        .cipher_suites
        .iter()
        .copied()
        .filter(|suite| !matches!(suite, rustls::SupportedCipherSuite::Tls12(_)))
        .collect();
    suites.extend(allowed);
    Ok(rustls::crypto::CryptoProvider {
        cipher_suites: suites,
        ..base
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::SupportedCipherSuite;

    fn tls12_ids(provider: &rustls::crypto::CryptoProvider) -> Vec<rustls::CipherSuite> {
        provider
            .cipher_suites
            .iter()
            .filter(|suite| matches!(suite, SupportedCipherSuite::Tls12(_)))
            .map(|suite| suite.suite())
            .collect()
    }

    fn tls13_count(provider: &rustls::crypto::CryptoProvider) -> usize {
        provider
            .cipher_suites
            .iter()
            .filter(|suite| matches!(suite, SupportedCipherSuite::Tls13(_)))
            .count()
    }

    #[test]
    fn tls12_cipher_allowlist_is_applied_only_with_fallback() {
        let names = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string()];

        let without_fallback =
            crypto_provider_with_allowlist(default_provider(), false, &names).expect("inert");
        assert_eq!(
            tls12_ids(&without_fallback),
            tls12_ids(&default_provider()),
            "the allowlist must not touch a provider while the fallback is off"
        );
        assert!(tls12_ids(&without_fallback).len() > 1);

        let with_fallback =
            crypto_provider_with_allowlist(default_provider(), true, &names).expect("known suite");
        assert_eq!(
            tls12_ids(&with_fallback),
            vec![rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]
        );
        assert_eq!(
            tls13_count(&with_fallback),
            tls13_count(&default_provider()),
            "TLS 1.3 suites are never filtered"
        );
    }

    #[test]
    fn empty_allowlist_selects_the_aead_defaults() {
        let resolved = tls12_cipher_allowlist(&[]).expect("defaults resolve");
        assert_eq!(
            resolved.len(),
            synvoid_config::tls::DEFAULT_TLS12_CIPHER_SUITES.len()
        );
    }

    #[test]
    fn unknown_cipher_name_fails_instead_of_falling_back() {
        let names = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_XX".to_string()];
        let error = tls12_cipher_allowlist(&names).expect_err("typo must fail");
        assert!(
            error.contains("TLS_ECDHE_RSA_WITH_AES_128_GCM_XX"),
            "{}",
            error
        );
    }

    #[test]
    fn cbc_only_allowlist_fails_because_this_build_cannot_offer_it() {
        let names = vec!["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256".to_string()];
        assert!(
            tls12_cipher_allowlist(&names).is_err(),
            "a CBC-only allowlist cannot be honoured, so startup fails instead of downgrading"
        );
    }
}
