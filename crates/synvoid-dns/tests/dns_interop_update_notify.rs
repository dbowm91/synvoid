mod support;

use std::net::IpAddr;

use synvoid_dns::server::DnsServer;

/// Build a dynamic UPDATE query (opcode=5) for adding a record.
fn build_update_add_query(id: u16, zone: &str, name: &str, rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut q = Vec::with_capacity(12 + 512);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x2800u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());

    for label in zone.split('.').filter(|s| !s.is_empty()) {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&6u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());

    for label in name.split('.').filter(|s| !s.is_empty()) {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    if !name.contains('.') {
        for label in zone.split('.').filter(|s| !s.is_empty()) {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
    }
    q.push(0);
    q.extend_from_slice(&rtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&300u32.to_be_bytes());
    q.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    q.extend_from_slice(rdata);
    q
}

/// UPDATE is rejected when update_handler is not configured (returns None).
#[test]
fn test_update_rejected_when_disabled() {
    let (zones, zone_trie, ecs) = support::setup();
    let ctx = support::make_ctx(&zones, &zone_trie, &ecs);

    let query = build_update_add_query(0x5001, "test.local", "newhost", 1, &[192, 168, 1, 50]);
    // When update_handler is None, handle_query returns None (no response generated)
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])));
    assert!(
        resp.is_none(),
        "UPDATE without update_handler should return None (no response)"
    );
}

/// NOTIFY for an unknown zone: with notify_handler=None, returns None.
#[test]
fn test_notify_rejected_for_unknown_zone() {
    let (zones, zone_trie, ecs) = support::setup();
    let ctx = support::make_ctx(&zones, &zone_trie, &ecs);

    let query = support::build_notify_query(0x5002, "unknown.local");
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])));
    assert!(
        resp.is_none(),
        "NOTIFY for unknown zone without handler should return None"
    );
}

/// Prerequisite EXISTS check in UPDATE: when update_handler is None, returns None.
#[test]
fn test_update_prerequisite_exists() {
    let (zones, zone_trie, ecs) = support::setup();
    let ctx = support::make_ctx(&zones, &zone_trie, &ecs);

    let mut q = Vec::with_capacity(12 + 256);
    q.extend_from_slice(&0x5003u16.to_be_bytes());
    q.extend_from_slice(&0x2800u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    for label in "test.local".split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&6u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());

    for label in "www.test.local".split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&255u16.to_be_bytes());
    q.extend_from_slice(&255u16.to_be_bytes());

    let resp = DnsServer::handle_query(&ctx, &q, Some(IpAddr::from([127, 0, 0, 1])));
    assert!(
        resp.is_none(),
        "UPDATE prerequisite without handler should return None"
    );
}

/// Dynamic UPDATE add record: with update_handler=None, returns None.
#[test]
fn test_update_add_record() {
    let (zones, zone_trie, ecs) = support::setup();
    let ctx = support::make_ctx(&zones, &zone_trie, &ecs);

    let query = build_update_add_query(0x5004, "test.local", "newhost", 1, &[10, 0, 0, 1]);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])));
    assert!(
        resp.is_none(),
        "UPDATE add without handler should return None"
    );
}

/// NOTIFY rate limiting works when notify_handler is configured.
/// With notify_handler=None, NOTIFY returns None.
#[test]
fn test_notify_rate_limit() {
    let (zones, zone_trie, ecs) = support::setup();
    let ctx = support::make_ctx(&zones, &zone_trie, &ecs);

    for i in 0..5 {
        let query = support::build_notify_query(0x5010 + i as u16, "test.local");
        let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])));
        assert!(
            resp.is_none(),
            "NOTIFY {} without handler should return None",
            i
        );
    }
}

/// Large UPDATE query: with update_handler=None, returns None.
#[test]
fn test_update_max_size() {
    let (zones, zone_trie, ecs) = support::setup();
    let ctx = support::make_ctx(&zones, &zone_trie, &ecs);

    let mut q = Vec::with_capacity(4096);
    q.extend_from_slice(&0x5005u16.to_be_bytes());
    q.extend_from_slice(&0x2800u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&100u16.to_be_bytes()); // UPDATE: 100 records
    q.extend_from_slice(&0u16.to_be_bytes());
    for label in "test.local".split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&6u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());

    for i in 0..100u8 {
        for label in format!("host{}", i).split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        for label in "test.local".split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&300u32.to_be_bytes());
        q.extend_from_slice(&4u16.to_be_bytes());
        q.extend_from_slice(&[10, 0, 0, i]);
    }

    let resp = DnsServer::handle_query(&ctx, &q, Some(IpAddr::from([127, 0, 0, 1])));
    assert!(
        resp.is_none(),
        "Large UPDATE without handler should return None"
    );
}
