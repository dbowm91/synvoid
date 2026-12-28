//! End-to-end tests that declared DNS zones activate and serve answers, invalid
//! zones fail closed, and a server with no zones still starts. The tests assert
//! wire responses rather than only checking the runtime projection. DNS query
//! framing is hand-rolled to avoid adding a root dependency on Hickory.

#![cfg(feature = "dns")]

use std::net::SocketAddr;
use std::time::Duration;

use synvoid::server::dns_runtime_config::dns_runtime_config_from_persisted;
use synvoid_config::dns::{
    DnsConfig, DnsFirewallConfig, DnsRecordEntry, DnsRecordType, DnsZoneEntry,
};
use synvoid_dns::server::DnsServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Attempts allowed before a test reports it could not win a loopback port.
const BIND_ATTEMPTS: usize = 8;

/// Build a query for `name`/`A` with the given message ID.
fn a_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]);
    q.extend_from_slice(&[0x00, 0x01]);
    q.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.').filter(|s| !s.is_empty()) {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
    q
}

/// DNS-over-TCP framing: a 16-bit length prefix.
fn frame(msg: &[u8]) -> Vec<u8> {
    let mut out = (msg.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(msg);
    out
}

async fn read_frame(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_buf))
        .await
        .expect("read length timeout")
        .expect("read length");
    let len = u16::from_be_bytes(len_buf) as usize;
    assert!(len > 0, "server must not send an empty frame");
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .expect("read body timeout")
        .expect("read body");
    buf
}

/// Unwraps the `[dns]` section of a full SynVoid configuration file.
#[derive(serde::Deserialize)]
struct DnsSectionWrapper {
    dns: DnsConfig,
}

/// Loopback-bound defaults; the startup helper overrides the port per attempt.
fn loopback_config() -> DnsConfig {
    DnsConfig {
        bind_address: "127.0.0.1".to_string(),
        ..DnsConfig::default()
    }
}

/// A persisted config declaring `example.com` with the records the served-answer
/// assertions below expect.
fn config_with_zone() -> DnsConfig {
    let mut config = loopback_config();
    config.zones.items = vec![DnsZoneEntry {
        zone: "example.com".to_string(),
        records: vec![
            DnsRecordEntry {
                name: "example.com".to_string(),
                record_type: DnsRecordType::Soa,
                value: "ns1.example.com. admin.example.com. 2026100501 3600 900 604800 3600"
                    .to_string(),
                ttl: None,
                priority: None,
            },
            DnsRecordEntry {
                name: "www.example.com".to_string(),
                record_type: DnsRecordType::A,
                value: "192.0.2.1".to_string(),
                ttl: None,
                priority: None,
            },
        ],
        dnssec: None,
    }];
    config
}

/// Convert config, activate zones, and start the server; return the port that
/// the real UDP/TCP binds successfully claim.
async fn start_with_zones(config: &DnsConfig) -> (DnsServer, u16) {
    let mut last_conflict = String::new();

    for _ in 0..BIND_ATTEMPTS {
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .expect("ask for an ephemeral port")
            .local_addr()
            .expect("local addr")
            .port();

        let attempt = DnsConfig {
            port,
            ..config.clone()
        };

        let runtime = dns_runtime_config_from_persisted(&attempt)
            .expect("persisted config converts to runtime")
            .clone();
        let zones = runtime.zones.clone();

        let mut server = DnsServer::new(runtime, None, None);

        // Zone activation errors must fail startup.
        server
            .load_zones(zones)
            .expect("a valid config must activate cleanly");

        match server.start().await {
            Ok(()) => return (server, port),
            Err(error)
                if (error.starts_with("Failed to bind DNS UDP socket:")
                    || error.starts_with("Failed to bind DNS TCP socket:"))
                    && error.contains("in use") =>
            {
                last_conflict = error;
            }
            Err(error) => panic!("DNS server start failed: {error}"),
        }
    }

    panic!("could not bind a loopback port in {BIND_ATTEMPTS} attempts: {last_conflict}");
}

/// Send `name`/`A` over TCP and return the raw response.
async fn query(server_port: u16, id: u16, name: &str) -> Vec<u8> {
    let mut stream =
        tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], server_port)))
            .await
            .expect("connect to the DNS server");
    stream
        .write_all(&frame(&a_query(id, name)))
        .await
        .expect("write query");
    read_frame(&mut stream).await
}

/// Parse the shipped public authoritative profile, unmodified and validated.
///
/// Returned exactly as the file declares it. Tests that need to query over
/// loopback must override the firewall on the returned value rather than editing
/// the shipped file — the file is the artifact under test, so it stays untouched.
fn shipped_public_dns_config() -> DnsConfig {
    let path = format!(
        "{}/examples/dns/authoritative_public.toml",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("shipped example is readable");
    // The example is a full configuration file, so `[dns]` is unwrapped first.
    let wrapper: DnsSectionWrapper = toml::from_str(&text).expect("shipped example parses");
    let config = wrapper.dns;
    config.validate().expect("shipped example validates");
    config
}

/// A shipped example's declared zone becomes a served authoritative zone.
///
/// Driven from the example profile rather than a hand-built config, so the
/// shipped file cannot drift back into advertising a zone that never loads.
#[tokio::test]
async fn shipped_example_zone_becomes_a_served_authoritative_zone() {
    let config = shipped_public_dns_config();

    // A public authoritative profile blocks internal clients, and the firewall's
    // `block_internal_ips` includes `127.0.0.0/8` (see `server/mod.rs`). That is
    // correct behavior for this profile, and this test dials over loopback, so
    // the internal-client block is relaxed for the test only. The zone data
    // still comes from the shipped file unchanged.
    let config = DnsConfig {
        firewall: DnsFirewallConfig {
            block_internal_ips: false,
            ..config.firewall
        },
        ..config
    };

    // The example must actually declare a zone, otherwise this test would pass
    // vacuously on a profile that had its zone block removed.
    assert_eq!(
        config.zones.items.len(),
        1,
        "the shipped example must still declare a zone"
    );
    assert!(
        !config.zones.items[0].records.is_empty(),
        "the shipped example's zone must declare records"
    );

    let (mut server, port) = start_with_zones(&config).await;

    // The zone reached the *server*, not just the adapter.
    let zones = server.get_zones();
    assert!(
        zones.contains_key("example.com"),
        "declared zone must be activated on the server, got {:?}",
        zones.keys()
    );
    assert_eq!(zones.len(), 1, "exactly the declared zone must be active");

    let id = 0x2a2a;
    let response = query(port, id, "www.example.com").await;

    assert_eq!(
        u16::from_be_bytes([response[0], response[1]]),
        id,
        "response ID must echo the query ID"
    );
    let flags = u16::from_be_bytes([response[2], response[3]]);
    assert_eq!(
        flags & 0x000f,
        0,
        "a served zone must not answer an error rcode"
    );
    assert_ne!(
        flags & 0x0400,
        0,
        "a configured zone must answer authoritatively (AA set)"
    );
    let ancount = u16::from_be_bytes([response[6], response[7]]);
    assert!(
        ancount >= 1,
        "the A record declared for www.example.com must be answered, ancount={ancount}"
    );
    assert!(
        response.windows(4).any(|w| w == [192, 0, 2, 1]),
        "the answer must carry the declared 192.0.2.1 rdata"
    );

    server.shutdown_runtime();
}

/// The public profile blocks loopback at firewall admission and answers with
/// REFUSED on every transport rather than timing out.
#[tokio::test]
async fn the_public_profile_answers_loopback_with_refused() {
    let config = shipped_public_dns_config();

    // Non-vacuity: the shipped profile must enable the firewall and activate its
    // zone, otherwise the REFUSED below could come from anything.
    assert!(
        config.firewall.enabled,
        "the shipped public profile must enable the DNS firewall"
    );
    assert!(
        config.firewall.block_internal_ips,
        "the shipped public profile must enable internal-client blocking"
    );

    let (mut server, port) = start_with_zones(&config).await;
    assert!(
        server.get_zones().contains_key("example.com"),
        "the shipped profile's zone must activate before the firewall can be \
         blamed for the refusal, got {:?}",
        server.get_zones().keys()
    );

    let id = 0x2b2b;
    let response = query(port, id, "www.example.com").await;
    assert_eq!(
        u16::from_be_bytes([response[0], response[1]]),
        id,
        "the REFUSED response must echo the query ID"
    );
    let flags = u16::from_be_bytes([response[2], response[3]]);
    assert_eq!(
        flags & 0x000f,
        5,
        "a blocked loopback client must receive REFUSED, got flags {flags:#06x}"
    );

    server.shutdown_runtime();

    // The same profile and zone data answer normally once the internal-IP block
    // is overridden in memory, attributing the refusal to the firewall.
    let relaxed = DnsConfig {
        firewall: DnsFirewallConfig {
            block_internal_ips: false,
            ..config.firewall
        },
        ..config
    };
    let (mut relaxed_server, relaxed_port) = start_with_zones(&relaxed).await;
    let response = query(relaxed_port, 0x2c2c, "www.example.com").await;

    let flags = u16::from_be_bytes([response[2], response[3]]);
    assert_eq!(
        flags & 0x000f,
        0,
        "the relaxed profile must answer without an error rcode, got flags {flags:#06x}"
    );
    let ancount = u16::from_be_bytes([response[6], response[7]]);
    assert!(
        ancount >= 1,
        "the relaxed profile must answer the declared A record, ancount={ancount}"
    );

    relaxed_server.shutdown_runtime();
}

/// A zone with no records is rejected by config validation, before it can ever
/// reach activation.
#[test]
fn zone_without_soa_fails_config_validation() {
    let mut config = config_with_zone();
    config.zones.items[0].records.clear();

    let error = config
        .validate()
        .expect_err("a zone with no records cannot be activated");
    let message = error.to_string();
    assert!(
        message.contains("SOA"),
        "the error must explain the SOA requirement, got: {message}"
    );
    assert!(
        message.contains("example.com"),
        "the error must name the offending zone, got: {message}"
    );
}

/// A zone that passes validation but still cannot be activated fails
/// `load_zones` rather than being silently skipped.
///
/// Validation only enforces "has at least one record"; the RFC 1035 requirement
/// is that one record is an SOA. This pins the second, later check so a zone can
/// never be dropped without an error.
#[test]
fn zone_that_cannot_activate_is_an_error_not_a_skip() {
    let mut config = config_with_zone();
    // Valid under the config rule (non-empty), invalid for the server (no SOA).
    config.zones.items[0].records = vec![DnsRecordEntry {
        name: "www.example.com".to_string(),
        record_type: DnsRecordType::A,
        value: "192.0.2.1".to_string(),
        ttl: None,
        priority: None,
    }];
    assert!(
        config.validate().is_ok(),
        "a non-empty zone passes config validation; the SOA rule is enforced at activation"
    );

    let runtime = dns_runtime_config_from_persisted(&config).expect("conversion succeeds");
    let zones = runtime.zones.clone();
    let server = DnsServer::new(runtime, None, None);

    let error = server
        .load_zones(zones)
        .expect_err("activation must fail closed, not skip the zone");
    assert!(
        error.contains("SOA"),
        "the failure must name the SOA requirement, got: {error}"
    );
}

/// A server with no declared zones still starts and still answers.
#[tokio::test]
async fn no_declared_zones_starts_and_answers_as_before() {
    let config = loopback_config();
    assert!(config.zones.items.is_empty());
    config.validate().expect("an empty zone list stays valid");

    let (mut server, port) = start_with_zones(&config).await;
    assert!(
        server.get_zones().is_empty(),
        "no declared zone must mean no activated zone"
    );

    let id = 0x3333;
    let response = query(port, id, "nothing.example.org").await;
    assert_eq!(
        u16::from_be_bytes([response[0], response[1]]),
        id,
        "a server with no zones must still answer queries"
    );

    server.shutdown_runtime();
}
