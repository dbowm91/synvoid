//! ACME end-to-end wiring: HTTP-01 handler, cache_dir SNI load, bootstrap TLS.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use synvoid_tls::cert_resolver::CertResolver;
use synvoid_tls::{AcmeManager, InternalAcmeChallengeType, InternalAcmeConfig, InternalTlsConfig};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("synvoid-acme-wire-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmpdir");
    dir
}

fn write_pem_pair(dir: &Path, domain: &str) {
    let generated = rcgen::generate_simple_self_signed(vec![domain.to_string()]).expect("rcgen");
    std::fs::write(dir.join(format!("{domain}.pem")), generated.cert.pem()).unwrap();
    std::fs::write(
        dir.join(format!("{domain}.key")),
        generated.key_pair.serialize_pem(),
    )
    .unwrap();
}

#[test]
fn acme_http01_challenge_lookup_uses_standard_path() {
    let resolver = Arc::new(CertResolver::new(InternalTlsConfig::default()));
    let manager = AcmeManager::new(
        InternalAcmeConfig {
            enabled: true,
            ..Default::default()
        },
        resolver,
    );
    manager
        .http_challenges()
        .insert("tok123".to_string(), "key-auth-body".to_string());
    assert_eq!(
        manager.handle_http_challenge("/.well-known/acme-challenge/tok123"),
        Some("key-auth-body".to_string())
    );
    assert!(manager
        .handle_http_challenge("/.well-known/acme-challenge/unknown")
        .is_none());
}

#[test]
fn load_certificates_reads_acme_cache_into_sni_map() {
    let cache = temp_dir("cache");
    write_pem_pair(&cache, "example.com");

    let resolver = Arc::new(CertResolver::new(InternalTlsConfig {
        enabled: true,
        acme: InternalAcmeConfig {
            enabled: true,
            cache_dir: Some(cache.clone()),
            domains: vec!["example.com".into()],
            ..Default::default()
        },
        ..Default::default()
    }));

    resolver.load_certificates().expect("load from cache");
    assert!(resolver.build_server_config(&[]).is_ok());
}

#[test]
fn acme_enabled_without_pem_installs_bootstrap_default() {
    let resolver = Arc::new(CertResolver::new(InternalTlsConfig {
        enabled: true,
        cert_path: Some(PathBuf::from("/nonexistent/cert.pem")),
        key_path: Some(PathBuf::from("/nonexistent/key.pem")),
        acme: InternalAcmeConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    }));

    resolver
        .load_certificates()
        .expect("bootstrap cert allows HTTPS listener startup");
    assert!(resolver.build_server_config(&[]).is_ok());
}

#[tokio::test]
async fn seed_managed_from_cache_registers_domains() {
    let cache = temp_dir("seed");
    write_pem_pair(&cache, "seed.example");

    let resolver = Arc::new(CertResolver::new(InternalTlsConfig::default()));
    let manager = AcmeManager::new(
        InternalAcmeConfig {
            enabled: true,
            cache_dir: Some(cache),
            domains: vec!["seed.example".into()],
            challenge_type: InternalAcmeChallengeType::Http01,
            ..Default::default()
        },
        resolver,
    );
    manager.seed_managed_from_cache();
    let state = manager.get_state().await;
    assert!(state.pending_orders.is_empty());
}
