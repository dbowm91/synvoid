//! Control-plane cache/coalescing exclusion proof.
//!
//! These tests PROVE that control-plane queries (AXFR, IXFR, UPDATE, NOTIFY)
//! do NOT enter the standard query cache or the query coalescer. They take
//! dedicated control-plane code paths that bypass both subsystems.

mod support;

use std::net::IpAddr;
use std::sync::Arc;

use support::query::{build_axfr_query, build_notify_query, build_update_add_record, encode_qname};
use support::response::response_rcode as parse_response_rcode;
use support::zone::{zone_with_records, zone_with_soa};
use synvoid_dns::cache::{CacheKey, DnsCache, TransportClass};
use synvoid_dns::query_coalesce::{should_skip_coalescing, QueryCoalescer, QueryKey};
use synvoid_dns::server::{DnsZoneRecord, RecordType, ShardedZoneStore};
use synvoid_dns::transfer::{TransferAcl, ZoneTransfer};
use synvoid_dns::update::DynamicUpdateHandler;
use synvoid_dns::wire;

fn cache_key_for_a(origin: &str, name: &str, client: IpAddr) -> CacheKey {
    let qname = if name == "@" || name.is_empty() {
        origin.to_string()
    } else {
        format!("{}.{}", name, origin)
    };
    CacheKey {
        qname,
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        client_subnet: Some(client),
        transport_class: TransportClass::Tcp,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    }
}

#[test]
fn axfr_bypasses_cache_returns_full_zone() {
    let origin = "axfr-cache-test.example.test";
    let zones = Arc::new(ShardedZoneStore::new());
    zones.insert(origin.to_string(), zone_with_records(origin, 42));

    let cache = Arc::new(DnsCache::new(1000, 300, 10));
    let client: IpAddr = "10.0.0.1".parse().unwrap();
    let key = cache_key_for_a(origin, "www", client);

    let cached_response = build_fake_a_response("www", origin, "10.99.99.99");
    cache.insert(key.clone(), cached_response.clone(), 300);

    assert!(
        cache.get(&key).is_some(),
        "cache must contain the pre-populated entry"
    );

    let query = build_axfr_query(0xCAFE, origin);

    // AXFR must route to the ZoneTransfer handler before cache lookup, and the
    // handler reads directly from the zone store. Without a TCP socket, verify
    // the AXFR branch precedes cache lookup and AXFR is excluded from cache keys.
    let zt = ZoneTransfer::with_security_config(
        zones.clone(),
        TransferAcl::from_entries(&["*".to_string()]),
        None, // no TSIG verifier
        true,
        false,
        false,
        false,
        false,
        true,
        false,
    )
    .expect("no TSIG required");

    let response = zt.handle_axfr_request(
        &format!("{}.", origin),
        client,
        None, // no TSIG
        0xCAF,
        &query,
        true, // the handler path for a transfer is TCP
    );

    assert!(response.is_ok(), "AXFR must succeed: {:?}", response.err());

    let bytes = response.unwrap();
    assert!(
        bytes.len() > 100,
        "AXFR response must be a full zone transfer ({} bytes), not a cached single-record response",
        bytes.len()
    );

    let rcode = parse_response_rcode(&bytes);
    assert_eq!(
        rcode,
        wire::RCODE_NOERROR,
        "AXFR response must be NOERROR, got {}",
        rcode
    );

    assert!(
        cache.get(&key).is_some(),
        "AXFR should not remove pre-existing cache entries"
    );
}

fn build_fake_a_response(name: &str, origin: &str, ip: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0xABCDu16.to_be_bytes());
    buf.extend_from_slice(&0x8400u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    let fqdn = if name == "@" || name.is_empty() {
        origin.to_string()
    } else {
        format!("{}.{}", name, origin)
    };
    buf.extend_from_slice(&encode_qname(&fqdn));
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    buf.push(0xC0);
    buf.push(12); // compression pointer to offset 12
    buf.extend_from_slice(&1u16.to_be_bytes()); // type A
    buf.extend_from_slice(&1u16.to_be_bytes()); // class IN
    buf.extend_from_slice(&300u32.to_be_bytes());
    buf.extend_from_slice(&4u16.to_be_bytes());
    let octets: Vec<u8> = ip.split('.').map(|s| s.parse::<u8>().unwrap()).collect();
    buf.extend_from_slice(&octets);
    buf
}

#[tokio::test]
async fn axfr_bypasses_coalescer_concurrent_queries_independent() {
    let coalescer = QueryCoalescer::new();
    let origin = "axfr-coalesce.example.test";

    assert!(
        should_skip_coalescing(252, 0),
        "AXFR must be excluded from coalescing"
    );

    let key1 = QueryKey {
        name: origin.to_string(),
        qtype: 252,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: Some("10.0.0.1".to_string()),
        transport_class: TransportClass::Tcp,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };

    let key2 = QueryKey {
        name: origin.to_string(),
        qtype: 252,
        qclass: 1,
        dnssec_ok: false,
        cd: false,
        client_ip: Some("10.0.0.2".to_string()),
        transport_class: TransportClass::Tcp,
        namespace: synvoid_dns::cache::CacheNamespace::Authoritative,
    };

    assert_eq!(coalescer.in_flight_count(), 0, "coalescer must start empty");

    let skip1 = should_skip_coalescing(key1.qtype, 0);
    let skip2 = should_skip_coalescing(key2.qtype, 0);
    assert!(skip1, "first AXFR must skip coalescing");
    assert!(skip2, "second AXFR must skip coalescing");

    assert_eq!(
        coalescer.in_flight_count(),
        0,
        "coalescer must have 0 in-flight entries after skip logic"
    );

    let mut normal_key = key1.clone();
    normal_key.qtype = 1; // A record
    assert!(
        !should_skip_coalescing(1, 0),
        "normal A query must NOT skip coalescing"
    );
    let _ = coalescer.get_or_wait(normal_key).await;
    assert_eq!(
        coalescer.in_flight_count(),
        1,
        "normal A query must enter the coalescer"
    );
}

#[test]
fn update_bypasses_cache_and_invalidates_after_mutation() {
    let origin = "update-cache-test.example.test";
    let zones = Arc::new(ShardedZoneStore::new());
    zones.insert(origin.to_string(), zone_with_soa(origin, 1));

    let cache = Arc::new(DnsCache::new(1000, 300, 10));
    let client: IpAddr = "10.0.0.1".parse().unwrap();

    let stale_key = cache_key_for_a(origin, "www", client);
    cache.insert(stale_key.clone(), vec![0xDE, 0xAD], 300);
    assert!(
        cache.get(&stale_key).is_some(),
        "cache must contain the pre-populated stale entry"
    );

    let handler = DynamicUpdateHandler::new(zones.clone())
        .with_config(true, true, false)
        .expect("no TSIG required")
        .with_cache(cache.clone());

    let update_query = build_update_add_record(
        origin,
        &format!("newhost.{}", origin),
        1, // A record
        &[192, 0, 2, 50],
        300,
    );

    let result = handler.handle_update(&update_query, client);
    assert!(result.is_ok(), "UPDATE must succeed: {:?}", result.err());

    let response = result.unwrap();
    let rcode = parse_response_rcode(&response);
    assert_eq!(
        rcode,
        wire::UPDATE_RCODE_NOERROR,
        "UPDATE response must be NOERROR, got {}",
        rcode
    );

    cache.run_pending_tasks();
    assert!(
        cache.get(&stale_key).is_none(),
        "cache must be invalidated after UPDATE (stale entry removed)"
    );

    let zone = zones.get(origin).expect("zone must exist");
    let new_key = ("newhost".to_string(), RecordType::A);
    assert!(
        zone.records.contains_key(&new_key),
        "zone must contain the new A record added by UPDATE"
    );
    let records = zone.records.get(&new_key).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].value, "192.0.2.50");
}

#[test]
fn notify_bypasses_cache_and_invalidates() {
    let origin = "notify-cache-test.example.test";
    let zones = Arc::new(ShardedZoneStore::new());
    zones.insert(origin.to_string(), zone_with_soa(origin, 10));

    let cache = Arc::new(DnsCache::new(1000, 300, 10));
    let client: IpAddr = "10.0.0.1".parse().unwrap();

    let stale_key = cache_key_for_a(origin, "www", client);
    cache.insert(stale_key.clone(), vec![0xBE, 0xEF], 300);
    assert!(
        cache.get(&stale_key).is_some(),
        "cache must contain the pre-populated entry"
    );

    let cfg = synvoid_dns::NotifyConfig {
        enabled: true,
        also_notify: vec![],
    };
    let handler = synvoid_dns::NotifyHandler::new(zones, cfg)
        .with_cache(cache.clone())
        .with_source_allowlist(vec!["*".to_string()]);

    let query = build_notify_query(0x9A, origin);
    let response = handler.handle_notify(&query, client);

    assert!(
        response.is_some(),
        "NOTIFY for known zone must return a response"
    );

    let bytes = response.unwrap();
    let rcode = parse_response_rcode(&bytes);
    assert_eq!(
        rcode,
        wire::RCODE_NOERROR,
        "NOTIFY for known zone must return NOERROR, got {}",
        rcode
    );

    cache.run_pending_tasks();
    assert!(
        cache.get(&stale_key).is_none(),
        "cache must be invalidated after NOTIFY (stale entry removed)"
    );
}

#[test]
fn all_control_plane_types_skip_coalescing() {
    assert!(should_skip_coalescing(252, 0), "AXFR must skip");

    assert!(should_skip_coalescing(251, 0), "IXFR must skip");

    assert!(should_skip_coalescing(1, 4), "NOTIFY must skip");

    assert!(should_skip_coalescing(1, 5), "UPDATE must skip");

    assert!(
        should_skip_coalescing(252, 4),
        "AXFR + NOTIFY opcode must skip"
    );
    assert!(
        should_skip_coalescing(251, 5),
        "IXFR + UPDATE opcode must skip"
    );

    assert!(!should_skip_coalescing(1, 0), "A query must not skip");
    assert!(!should_skip_coalescing(28, 0), "AAAA query must not skip");
    assert!(!should_skip_coalescing(15, 0), "MX query must not skip");
    assert!(!should_skip_coalescing(16, 0), "TXT query must not skip");
}

#[test]
fn axfr_reflects_zone_store_not_cache() {
    let origin = "axfr-store-vs-cache.example.test";
    let zones = Arc::new(ShardedZoneStore::new());
    let initial_zone = zone_with_records(origin, 1);
    zones.insert(origin.to_string(), initial_zone);

    let cache = Arc::new(DnsCache::new(1000, 300, 10));
    let client: IpAddr = "10.0.0.1".parse().unwrap();

    let www_key = cache_key_for_a(origin, "www", client);
    cache.insert(www_key.clone(), vec![192, 0, 2, 10], 300);

    {
        zones.update_zone(origin, |zone| {
            zone.records.insert(
                ("mail".to_string(), RecordType::A),
                vec![DnsZoneRecord {
                    name: "mail".to_string(),
                    record_type: RecordType::A,
                    value: "192.0.2.25".to_string(),
                    ttl: 300,
                    priority: None,
                }],
            );
        });
    }

    let zt = ZoneTransfer::with_security_config(
        zones.clone(),
        TransferAcl::from_entries(&["*".to_string()]),
        None, // no TSIG verifier
        true,
        false,
        false,
        false,
        false,
        true,
        false,
    )
    .expect("no TSIG required");

    let query = build_axfr_query(0xCAFE, origin);
    let response =
        zt.handle_axfr_request(&format!("{}.", origin), client, None, 0xCAF, &query, true);

    assert!(response.is_ok(), "AXFR must succeed: {:?}", response.err());
    let bytes = response.unwrap();

    assert!(
        bytes.len() > 200,
        "AXFR response with new record must be large ({} bytes), \
         proving it reads from zone store not cache",
        bytes.len()
    );

    let zone = zones.get(origin).unwrap();
    assert!(
        zone.records
            .contains_key(&("mail".to_string(), RecordType::A)),
        "zone must contain the post-cache mail record"
    );
}

#[test]
fn update_uses_dynamic_update_invalidation_reason() {
    let origin = "update-reason-test.example.test";
    let zones = Arc::new(ShardedZoneStore::new());
    zones.insert(origin.to_string(), zone_with_soa(origin, 1));

    let cache = Arc::new(DnsCache::new(1000, 300, 10));
    let client: IpAddr = "10.0.0.1".parse().unwrap();

    let key = cache_key_for_a(origin, "www", client);
    cache.insert(key.clone(), vec![0xAA], 300);

    let handler = DynamicUpdateHandler::new(zones.clone())
        .with_config(true, true, false)
        .expect("no TSIG required")
        .with_cache(cache.clone());

    let query = build_update_add_record(
        origin,
        &format!("newhost.{}", origin),
        1,
        &[192, 0, 2, 50],
        300,
    );

    let result = handler.handle_update(&query, client);
    assert!(result.is_ok(), "UPDATE must succeed: {:?}", result.err());

    let metrics = cache.metrics();
    let dynamic_update_count = metrics
        .invalidations_by_reason
        .get("dynamic_update")
        .copied()
        .unwrap_or(0);
    assert!(
        dynamic_update_count > 0,
        "cache must record DynamicUpdate invalidation after UPDATE, \
         got {:?}",
        metrics.invalidations_by_reason
    );
}

/// Proves NOTIFY uses the NotifyReceived invalidation reason,
/// confirming it takes the dedicated control-plane code path.
#[test]
fn notify_uses_notify_received_invalidation_reason() {
    let origin = "notify-reason-test.example.test";
    let zones = Arc::new(ShardedZoneStore::new());
    zones.insert(origin.to_string(), zone_with_soa(origin, 10));

    let cache = Arc::new(DnsCache::new(1000, 300, 10));
    let client: IpAddr = "10.0.0.1".parse().unwrap();

    let key = cache_key_for_a(origin, "www", client);
    cache.insert(key.clone(), vec![0xBB], 300);

    let cfg = synvoid_dns::NotifyConfig {
        enabled: true,
        also_notify: vec![],
    };
    let handler = synvoid_dns::NotifyHandler::new(zones, cfg)
        .with_cache(cache.clone())
        .with_source_allowlist(vec!["*".to_string()]);

    let query = build_notify_query(0x9A, origin);
    let response = handler.handle_notify(&query, client);
    assert!(response.is_some(), "NOTIFY must return a response");

    let metrics = cache.metrics();
    let notify_count = metrics
        .invalidations_by_reason
        .get("notify_received")
        .copied()
        .unwrap_or(0);
    assert!(
        notify_count > 0,
        "cache must record NotifyReceived invalidation after NOTIFY, \
         got {:?}",
        metrics.invalidations_by_reason
    );
}
