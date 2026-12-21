use std::{fs, path::PathBuf, sync::Arc, time::Duration};

use quinn::{ClientConfig, Endpoint, ServerConfig};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::crypto::{aws_lc_rs, SupportedKxGroup};
use rustls::pki_types::PrivatePkcs8KeyDer;
use synvoid_tunnel::quic::QuicTlsConfig;

const SERVER_NAME: &str = "mesh-qualification.invalid";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("synvoid-quic-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).expect("create private test fixture");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn strict_quic_builders_interoperate_with_single_group_peers() {
    let scratch = Scratch::new();
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = params.self_signed(&ca_key).unwrap();

    let leaf = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.extended_key_usages = vec![usage];
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        (cert, key)
    };
    let (server_cert, server_key) = leaf(SERVER_NAME, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf("peer.invalid", ExtendedKeyUsagePurpose::ClientAuth);
    let write = |name: &str, pem: String| {
        let path = scratch.0.join(name);
        fs::write(&path, pem).unwrap();
        path
    };
    let ca_path = write("ca.pem", ca.pem());
    let shipped = QuicTlsConfig {
        server_cert_path: Some(write("server.pem", server_cert.pem())),
        server_key_path: Some(write("server-key.pem", server_key.serialize_pem())),
        client_ca_path: Some(ca_path.clone()),
        client_cert_path: Some(write("client.pem", client_cert.pem())),
        client_key_path: Some(write("client-key.pem", client_key.serialize_pem())),
        server_ca_path: Some(ca_path),
        require_client_cert: true,
        verify_server: true,
        auto_generate_certs: false,
        cert_domain: None,
    };

    let provider = |only: &'static dyn SupportedKxGroup| {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![only];
        Arc::new(provider)
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();

    // A successful TLS 1.3 handshake against a single-group peer proves
    // that specific group was negotiated; it doesn't assert the default
    // preference when both peers offer multiple groups.
    for group in [
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ] {
        let pinned_client = rustls::ClientConfig::builder_with_provider(provider(group))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(
                vec![client_cert.der().clone()],
                PrivatePkcs8KeyDer::from(client_key.serialize_der()).into(),
            )
            .unwrap();
        let pinned_client = ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(pinned_client).unwrap(),
        ));
        roundtrip(shipped.build_server_config().unwrap(), pinned_client).await;

        let provider = provider(group);
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            provider.clone(),
        )
        .build()
        .unwrap();
        let pinned_server = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server_cert.der().clone()],
                PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            )
            .unwrap();
        let pinned_server = ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(pinned_server).unwrap(),
        ));
        roundtrip(
            pinned_server,
            shipped.build_client_config(Some(SERVER_NAME)).unwrap(),
        )
        .await;
        println!(
            "Verified {:?} interoperability in both mTLS directions",
            group.name()
        );
    }
}

async fn roundtrip(server_config: ServerConfig, client_config: ClientConfig) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let address = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(server_config, address).unwrap();
        let client = Endpoint::client(address).unwrap();
        let incoming = async { server.accept().await.unwrap().await };
        let outgoing = client
            .connect_with(client_config, server.local_addr().unwrap(), SERVER_NAME)
            .unwrap();
        let (incoming, outgoing) = tokio::join!(incoming, outgoing);
        let incoming = incoming.expect("server must authenticate client");
        let outgoing = outgoing.expect("client must authenticate server");
        let sent = async {
            let mut stream = incoming.open_uni().await.unwrap();
            stream.write_all(b"quic-mtls-ok").await.unwrap();
            stream.finish().unwrap();
        };
        let received = async {
            outgoing
                .accept_uni()
                .await
                .unwrap()
                .read_to_end(32)
                .await
                .unwrap()
        };
        let ((), bytes) = tokio::join!(sent, received);
        assert_eq!(bytes, b"quic-mtls-ok");
    })
    .await
    .expect("loopback QUIC qualification must finish within ten seconds");
}
