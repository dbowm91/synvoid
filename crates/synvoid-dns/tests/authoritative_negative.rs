mod support;

use std::net::IpAddr;
use std::sync::Arc;

use parking_lot::RwLock;
use synvoid_dns::edns::EcsFilterConfig;
use synvoid_dns::server::RecordType;
use synvoid_dns::server::{DnsServer, DnsZoneRecord, ShardedZoneStore, Zone};
use synvoid_dns::zone_trie::ZoneTrie;

use support::context::{make_ctx, setup};
use support::query::build_query;
use support::response::*;

fn build_test_zone() -> Zone {
    let mut zone = Zone::new("test.local".to_string());
    zone.serial = 2026070201;
    zone.nsec_enabled = false;
    zone.nsec3_enabled = false;

    zone.records.insert(
        ("@".to_string(), RecordType::SOA),
        vec![DnsZoneRecord {
            name: "@".to_string(),
            record_type: RecordType::SOA,
            value: "ns1.test.local. admin.test.local. 2026070201 3600 600 604800 300".to_string(),
            ttl: 300,
            priority: None,
        }],
    );

    zone.records.insert(
        ("@".to_string(), RecordType::NS),
        vec![DnsZoneRecord {
            name: "@".to_string(),
            record_type: RecordType::NS,
            value: "ns1.test.local.".to_string(),
            ttl: 300,
            priority: None,
        }],
    );

    zone.records.insert(
        ("ns1".to_string(), RecordType::A),
        vec![DnsZoneRecord {
            name: "ns1".to_string(),
            record_type: RecordType::A,
            value: "192.0.2.53".to_string(),
            ttl: 300,
            priority: None,
        }],
    );

    zone.records.insert(
        ("www".to_string(), RecordType::A),
        vec![DnsZoneRecord {
            name: "www".to_string(),
            record_type: RecordType::A,
            value: "192.0.2.10".to_string(),
            ttl: 300,
            priority: None,
        }],
    );

    zone.records.insert(
        ("alias".to_string(), RecordType::CNAME),
        vec![DnsZoneRecord {
            name: "alias".to_string(),
            record_type: RecordType::CNAME,
            value: "www.test.local.".to_string(),
            ttl: 300,
            priority: None,
        }],
    );

    zone.records.insert(
        ("_txt".to_string(), RecordType::TXT),
        vec![DnsZoneRecord {
            name: "_txt".to_string(),
            record_type: RecordType::TXT,
            value: "hello".to_string(),
            ttl: 300,
            priority: None,
        }],
    );

    // Hand-built fixtures must rebuild the owner index used by lookup.
    zone.rebuild_denial();

    zone
}

fn skip_question_section(resp: &[u8]) -> usize {
    let mut pos = 12; // skip header
    pos = skip_wire_name(resp, pos);
    pos += 4;
    pos
}

fn first_answer_rr_type(resp: &[u8]) -> Option<u16> {
    let ancount = response_ancount(resp) as usize;
    if ancount == 0 {
        return None;
    }
    let mut pos = skip_question_section(resp);
    pos = skip_wire_name(resp, pos);
    if pos + 10 > resp.len() {
        return None;
    }
    Some(u16::from_be_bytes([resp[pos], resp[pos + 1]]))
}

fn answer_a_records(resp: &[u8]) -> Vec<std::net::Ipv4Addr> {
    let ancount = response_ancount(resp) as usize;
    let mut pos = skip_question_section(resp);
    let mut records = Vec::new();
    for _ in 0..ancount {
        pos = skip_wire_name(resp, pos);
        if pos + 10 > resp.len() {
            break;
        }
        let rr_type = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlength = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        let rdata_start = pos + 10;
        if rr_type == 1 && rdlength == 4 && rdata_start + 4 <= resp.len() {
            records.push(std::net::Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            ));
        }
        pos = rdata_start + rdlength;
    }
    records
}

fn first_answer_a_rdata(resp: &[u8]) -> Option<std::net::Ipv4Addr> {
    let ancount = response_ancount(resp) as usize;
    if ancount == 0 {
        return None;
    }
    let mut pos = skip_question_section(resp);
    pos = skip_wire_name(resp, pos);
    if pos + 10 > resp.len() {
        return None;
    }
    let rdlength = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
    let rdata_start = pos + 10;
    if rdata_start + rdlength > resp.len() {
        return None;
    }
    if rdlength != 4 {
        return None;
    }
    Some(std::net::Ipv4Addr::new(
        resp[rdata_start],
        resp[rdata_start + 1],
        resp[rdata_start + 2],
        resp[rdata_start + 3],
    ))
}

fn first_answer_cname_rdata(resp: &[u8]) -> Option<String> {
    let ancount = response_ancount(resp) as usize;
    if ancount == 0 {
        return None;
    }
    let mut pos = skip_question_section(resp);
    pos = skip_wire_name(resp, pos);
    if pos + 10 > resp.len() {
        return None;
    }
    let rdlength = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
    let rdata_start = pos + 10;
    if rdata_start + rdlength > resp.len() {
        return None;
    }
    decode_wire_name(resp, rdata_start)
}

fn decode_wire_name(resp: &[u8], start: usize) -> Option<String> {
    let mut parts = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut jump_pos = None;
    let max_jumps = 10; // safety limit

    for _ in 0..max_jumps {
        if pos >= resp.len() {
            return None;
        }
        let len = resp[pos] as usize;
        if len == 0 {
            if !jumped {
                jump_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= resp.len() {
                return None;
            }
            let offset = (len & 0x3F) << 8 | resp[pos + 1] as usize;
            if !jumped {
                jump_pos = Some(pos + 2);
            }
            pos = offset;
            jumped = true;
            continue;
        }
        pos += 1;
        if pos + len > resp.len() {
            return None;
        }
        parts.push(String::from_utf8_lossy(&resp[pos..pos + len]).to_string());
        pos += len;
    }

    let _ = jump_pos; // We don't need the return position for now
    Some(parts.join("."))
}

fn response_id(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[0], resp[1]])
}

fn response_qdcount(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[4], resp[5]])
}

const RCODE_NOERROR: u8 = 0;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;

#[test]
fn no_matching_zone_returns_refused() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0xAAAA, "nonexistent.example.com", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for valid query");

    assert!(is_response(&resp), "response bit must be set");
    assert!(is_authoritative(&resp), "AA bit must be set");
    assert_eq!(response_id(&resp), 0xAAAA, "query ID must be preserved");
    assert_eq!(
        response_rcode(&resp),
        RCODE_REFUSED,
        "RCODE must be REFUSED (5) for unknown zone"
    );
    assert_eq!(
        response_qdcount(&resp),
        1,
        "question section must be echoed"
    );
    assert_eq!(
        response_ancount(&resp),
        0,
        "answer count must be 0 for REFUSED"
    );
}

#[test]
fn cname_loop_returns_refused() {
    let (zones, zone_trie, ecs_filter_config) = setup();

    zones.update_zone("test.local", |zone| {
        zone.records.insert(
            ("loop".to_string(), RecordType::CNAME),
            vec![DnsZoneRecord {
                name: "loop".to_string(),
                record_type: RecordType::CNAME,
                value: "loop.test.local.".to_string(),
                ttl: 300,
                priority: None,
            }],
        );
    });

    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0xBBBB, "loop.test.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for CNAME loop");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_id(&resp), 0xBBBB);
    assert_eq!(
        response_rcode(&resp),
        RCODE_REFUSED,
        "CNAME loop must return REFUSED (RCODE=5)"
    );
    assert_eq!(
        response_ancount(&resp),
        0,
        "answer count must be 0 for REFUSED"
    );
}

#[test]
fn positive_a_record_returns_noerror_with_answer() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0x1111, "www.test.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for existing record");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_id(&resp), 0x1111);
    assert_eq!(
        response_rcode(&resp),
        RCODE_NOERROR,
        "RCODE must be NOERROR for existing record"
    );
    assert_eq!(
        response_ancount(&resp),
        1,
        "must have exactly 1 answer record"
    );
    assert_eq!(
        response_qdcount(&resp),
        1,
        "question section must be present"
    );

    let rr_type = first_answer_rr_type(&resp).expect("answer record must exist");
    assert_eq!(rr_type, 1, "answer record type must be A (1)");

    let ip = first_answer_a_rdata(&resp).expect("A record RDATA must be present");
    assert_eq!(
        ip,
        std::net::Ipv4Addr::new(192, 0, 2, 10),
        "A record must contain 192.0.2.10"
    );
}

#[test]
fn existing_name_wrong_type_returns_nodata_with_soa() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0x2222, "www.test.local", 15);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for NODATA");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_id(&resp), 0x2222);
    assert_eq!(
        response_rcode(&resp),
        RCODE_NOERROR,
        "RCODE must be NOERROR for NODATA"
    );
    assert_eq!(
        response_ancount(&resp),
        0,
        "answer count must be 0 for NODATA"
    );
    assert!(
        response_nscount(&resp) >= 1,
        "authority section must contain at least SOA record"
    );

    let mut pos = skip_question_section(&resp);
    let nscount = response_nscount(&resp) as usize;
    let mut found_soa = false;
    for _ in 0..nscount {
        pos = skip_wire_name(&resp, pos);
        if pos + 10 > resp.len() {
            break;
        }
        let rr_type = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlength = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        if rr_type == 6 {
            found_soa = true;
        }
        pos += 10 + rdlength;
    }

    assert!(found_soa, "authority section must contain SOA record");
}

#[test]
fn nonexistent_name_returns_nxdomain_with_soa() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0x3333, "nonexistent.test.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for NXDOMAIN");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_id(&resp), 0x3333);
    assert_eq!(
        response_rcode(&resp),
        RCODE_NXDOMAIN,
        "RCODE must be NXDOMAIN (3)"
    );
    assert_eq!(
        response_ancount(&resp),
        0,
        "answer count must be 0 for NXDOMAIN"
    );
    assert!(
        response_nscount(&resp) >= 1,
        "authority section must contain at least SOA record"
    );

    let mut pos = skip_question_section(&resp);

    let nscount = response_nscount(&resp) as usize;
    let mut found_soa = false;
    for _ in 0..nscount {
        pos = skip_wire_name(&resp, pos);
        if pos + 10 > resp.len() {
            break;
        }
        let rr_type = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlength = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        if rr_type == 6 {
            found_soa = true;
        }
        pos += 10 + rdlength;
    }

    assert!(
        found_soa,
        "NXDOMAIN authority section must contain SOA record"
    );
}

#[test]
fn cname_resolution_returns_target_a_record() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0x4444, "alias.test.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for CNAME resolution");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_id(&resp), 0x4444);
    assert_eq!(
        response_rcode(&resp),
        RCODE_NOERROR,
        "RCODE must be NOERROR for CNAME resolution"
    );
    assert_eq!(
        response_ancount(&resp),
        2,
        "answer count must be 2 (CNAME + target A)"
    );

    let rr_type = first_answer_rr_type(&resp).expect("answer record must exist");
    assert_eq!(rr_type, 5, "first answer record type must be CNAME (5)");

    let cname = first_answer_cname_rdata(&resp).expect("CNAME RDATA must be present");
    assert_eq!(
        cname, "www.test.local",
        "CNAME target must be www.test.local"
    );
    assert_eq!(
        answer_a_records(&resp),
        vec!["192.0.2.10".parse::<std::net::Ipv4Addr>().unwrap()],
        "the in-zone CNAME target's A record must be appended"
    );
}

#[test]
fn zone_origin_soa_query_returns_soa() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0x5555, "test.local", 6);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for SOA query");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_id(&resp), 0x5555);
    assert_eq!(
        response_rcode(&resp),
        RCODE_NOERROR,
        "RCODE must be NOERROR for SOA query"
    );
    assert_eq!(
        response_ancount(&resp),
        1,
        "answer count must be 1 (SOA record)"
    );

    let rr_type = first_answer_rr_type(&resp).expect("answer record must exist");
    assert_eq!(rr_type, 6, "answer record type must be SOA (6)");
}

#[test]
fn txt_record_query_returns_noerror() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0x6666, "_txt.test.local", 16);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for TXT query");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_id(&resp), 0x6666);
    assert_eq!(
        response_rcode(&resp),
        RCODE_NOERROR,
        "RCODE must be NOERROR for TXT query"
    );
    assert_eq!(
        response_ancount(&resp),
        1,
        "answer count must be 1 (TXT record)"
    );

    let rr_type = first_answer_rr_type(&resp).expect("answer record must exist");
    assert_eq!(rr_type, 16, "answer record type must be TXT (16)");

    let ancount = response_ancount(&resp) as usize;
    assert!(ancount >= 1);
    let mut pos = skip_question_section(&resp);
    pos = skip_wire_name(&resp, pos); // skip owner name
    pos += 10;
    if pos < resp.len() {
        let chunk_len = resp[pos] as usize;
        assert_eq!(
            chunk_len, 5,
            "TXT first chunk length must be 5 (len of 'hello')"
        );
        assert_eq!(
            &resp[pos + 1..pos + 1 + chunk_len],
            b"hello",
            "TXT content must be 'hello'"
        );
    }
}

#[test]
fn ns_record_query_returns_noerror() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0x7777, "test.local", 2);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for NS query");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_id(&resp), 0x7777);
    assert_eq!(
        response_rcode(&resp),
        RCODE_NOERROR,
        "RCODE must be NOERROR for NS query"
    );
    assert_eq!(
        response_ancount(&resp),
        1,
        "answer count must be 1 (NS record)"
    );

    let rr_type = first_answer_rr_type(&resp).expect("answer record must exist");
    assert_eq!(rr_type, 2, "answer record type must be NS (2)");
}

#[test]
fn zone_origin_a_query_returns_nodata() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0x8888, "test.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for NODATA");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_id(&resp), 0x8888);
    assert_eq!(
        response_rcode(&resp),
        RCODE_NOERROR,
        "RCODE must be NOERROR for NODATA"
    );
    assert_eq!(
        response_ancount(&resp),
        0,
        "answer count must be 0 for NODATA"
    );
    assert!(
        response_nscount(&resp) >= 1,
        "authority section must contain SOA"
    );
}

#[test]
fn query_id_preserved_in_all_responses() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let test_ids: Vec<u16> = vec![0x0001, 0x1234, 0xABCD, 0xFEED, 0xFFFF];
    for id in &test_ids {
        let query = build_query(*id, "www.test.local", 1);
        let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
            .expect("handle_query should return Some");
        assert_eq!(
            response_id(&resp),
            *id,
            "query ID {} must be preserved in response",
            id
        );
    }
}

#[test]
fn unrelated_domain_returns_refused() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0x9999, "google.com", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some for REFUSED");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(response_rcode(&resp), RCODE_REFUSED);
    assert_eq!(response_ancount(&resp), 0);
}

#[test]
fn subdomain_not_in_records_returns_nxdomain() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0xAAAA, "deep.sub.test.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(
        response_rcode(&resp),
        RCODE_NXDOMAIN,
        "RCODE must be NXDOMAIN for non-existent subdomain"
    );
    assert_eq!(response_ancount(&resp), 0);
    assert!(
        response_nscount(&resp) >= 1,
        "authority section must contain SOA"
    );
}

#[test]
fn nodata_nscount_matches_authority_records() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    // www exists but has no MX → NODATA
    let query = build_query(0xD1A0, "www.test.local", 15);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    let nscount = response_nscount(&resp) as usize;
    assert!(nscount >= 1, "NSCOUNT must be ≥1 for NODATA (SOA)");

    let mut pos = skip_question_section(&resp);
    for _ in 0..response_ancount(&resp) as usize {
        pos = skip_wire_name(&resp, pos);
        if pos + 10 > resp.len() {
            break;
        }
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10 + rdlen;
    }
    let mut actual_authority = 0usize;
    for _ in 0..nscount {
        pos = skip_wire_name(&resp, pos);
        if pos + 10 > resp.len() {
            break;
        }
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10 + rdlen;
        actual_authority += 1;
    }
    assert_eq!(
        nscount, actual_authority,
        "NSCOUNT must equal number of authority RRs on the wire"
    );
}

#[test]
fn nxdomain_nscount_matches_authority_records() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    // nonexistent.test.local does not exist → NXDOMAIN
    let query = build_query(0xD1A1, "nonexistent.test.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    let nscount = response_nscount(&resp) as usize;
    assert!(nscount >= 1, "NSCOUNT must be ≥1 for NXDOMAIN (SOA)");

    let mut pos = skip_question_section(&resp);
    for _ in 0..response_ancount(&resp) as usize {
        pos = skip_wire_name(&resp, pos);
        if pos + 10 > resp.len() {
            break;
        }
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10 + rdlen;
    }
    let mut actual_authority = 0usize;
    for _ in 0..nscount {
        pos = skip_wire_name(&resp, pos);
        if pos + 10 > resp.len() {
            break;
        }
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10 + rdlen;
        actual_authority += 1;
    }
    assert_eq!(
        nscount, actual_authority,
        "NSCOUNT must equal number of authority RRs on the wire"
    );
}

#[test]
fn negative_response_ttl_is_deterministic() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query_nodata = build_query(0xD1A2, "www.test.local", 15);
    let resp_nodata =
        DnsServer::handle_query(&ctx, &query_nodata, Some(IpAddr::from([127, 0, 0, 1])))
            .expect("handle_query should return Some for NODATA");

    let query_nxdomain = build_query(0xD1A3, "nonexistent.test.local", 1);
    let resp_nxdomain =
        DnsServer::handle_query(&ctx, &query_nxdomain, Some(IpAddr::from([127, 0, 0, 1])))
            .expect("handle_query should return Some for NXDOMAIN");

    for (label, resp) in [("NODATA", &resp_nodata), ("NXDOMAIN", &resp_nxdomain)] {
        let nscount = response_nscount(resp) as usize;
        let mut pos = skip_question_section(resp);
        for _ in 0..response_ancount(resp) as usize {
            pos = skip_wire_name(resp, pos);
            if pos + 10 > resp.len() {
                break;
            }
            let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
            pos += 10 + rdlen;
        }
        for _ in 0..nscount {
            pos = skip_wire_name(resp, pos);
            if pos + 10 > resp.len() {
                break;
            }
            let rr_type = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
            let ttl =
                u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
            let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
            pos += 10 + rdlen;

            if rr_type == 6 {
                // SOA record: TTL must be the SOA minimum (300 in test zone)
                assert_eq!(
                    ttl, 300,
                    "{}: SOA authority TTL must be deterministic (expected 300, got {})",
                    label, ttl
                );
            }
        }
    }
}

#[test]
fn example_domain_not_loaded_returns_refused_not_synthetic_nxdomain() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    // foo.example has no zone loaded → should be REFUSED, not NXDOMAIN
    let query = build_query(0xD1A4, "foo.example", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(
        response_rcode(&resp),
        RCODE_REFUSED,
        " unloaded .example must return REFUSED (5), not synthetic NXDOMAIN (3)"
    );
    assert_eq!(response_ancount(&resp), 0);
}

#[test]
fn example_domain_with_loaded_zone_returns_nxdomain() {
    let (zones, zone_trie, ecs_filter_config) = setup();

    let mut example_zone = Zone::new("example".to_string());
    example_zone.serial = 2026070301;
    example_zone.records.insert(
        ("@".to_string(), RecordType::SOA),
        vec![DnsZoneRecord {
            name: "@".to_string(),
            record_type: RecordType::SOA,
            value: "ns1.example. admin.example. 2026070301 3600 600 604800 300".to_string(),
            ttl: 300,
            priority: None,
        }],
    );
    example_zone.records.insert(
        ("@".to_string(), RecordType::NS),
        vec![DnsZoneRecord {
            name: "@".to_string(),
            record_type: RecordType::NS,
            value: "ns1.example.".to_string(),
            ttl: 300,
            priority: None,
        }],
    );
    zones.insert("example".to_string(), example_zone);
    zone_trie.write().insert("example");

    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0xD1A5, "nonexistent.example", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(
        response_rcode(&resp),
        RCODE_NXDOMAIN,
        "loaded .example zone must return NXDOMAIN (3) for missing names"
    );
    assert_eq!(response_ancount(&resp), 0);
    assert!(
        response_nscount(&resp) >= 1,
        "authority section must contain SOA"
    );
}

#[test]
fn cname_owner_queried_for_a_returns_cname() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0xD1A6, "alias.test.local", 1); // A record
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(
        response_rcode(&resp),
        RCODE_NOERROR,
        "CNAME owner queried for A must return NOERROR"
    );
    assert_eq!(
        response_ancount(&resp),
        2,
        "answer count must be 2 (CNAME + target A)"
    );

    let rr_type = first_answer_rr_type(&resp).expect("answer record must exist");
    assert_eq!(rr_type, 5, "first answer record type must be CNAME (5)");

    let cname = first_answer_cname_rdata(&resp).expect("CNAME RDATA must be present");
    assert_eq!(
        cname, "www.test.local",
        "CNAME target must be www.test.local"
    );
    assert_eq!(
        answer_a_records(&resp),
        vec!["192.0.2.10".parse::<std::net::Ipv4Addr>().unwrap()],
        "the in-zone CNAME target's A record must be appended"
    );
}

use synvoid_dns::server::AuthoritativeLookupOutcome;

#[test]
fn lookup_authoritative_exact_a_match() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("www", 1);
    match outcome {
        AuthoritativeLookupOutcome::Positive {
            origin,
            qname,
            qtype,
            records,
        } => {
            assert_eq!(origin, "test.local");
            assert_eq!(qname, "www");
            assert_eq!(qtype, 1);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].value, "192.0.2.10");
        }
        other => panic!("Expected Positive, got {:?}", other),
    }
}

#[test]
fn lookup_authoritative_cname_returns_cname_for_any_qtype() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("alias", 1);
    match outcome {
        AuthoritativeLookupOutcome::Cname {
            origin,
            qname,
            cname_records,
        } => {
            assert_eq!(origin, "test.local");
            assert_eq!(qname, "alias");
            assert_eq!(cname_records.len(), 1);
            assert_eq!(cname_records[0].value, "www.test.local.");
        }
        other => panic!("Expected Cname, got {:?}", other),
    }
}

#[test]
fn lookup_authoritative_cname_returns_cname_for_aaaa() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("alias", 28);
    assert!(
        matches!(outcome, AuthoritativeLookupOutcome::Cname { .. }),
        "AAAA query on CNAME owner must return Cname, got {:?}",
        outcome
    );
}

#[test]
fn lookup_authoritative_name_exists_wrong_type_returns_nodata() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("www", 15);
    match outcome {
        AuthoritativeLookupOutcome::NoData {
            origin,
            qname,
            qtype,
            soa,
        } => {
            assert_eq!(origin, "test.local");
            assert_eq!(qname, "www");
            assert_eq!(qtype, 15);
            assert!(soa.is_some(), "NoData must include SOA");
        }
        other => panic!("Expected NoData, got {:?}", other),
    }
}

#[test]
fn lookup_authoritative_nonexistent_name_returns_nxdomain() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("nonexistent", 1);
    match outcome {
        AuthoritativeLookupOutcome::NxDomain {
            origin,
            qname,
            qtype,
            soa,
        } => {
            assert_eq!(origin, "test.local");
            assert_eq!(qname, "nonexistent");
            assert_eq!(qtype, 1);
            assert!(soa.is_some(), "NxDomain must include SOA");
        }
        other => panic!("Expected NxDomain, got {:?}", other),
    }
}

#[test]
fn lookup_authoritative_deep_subdomain_returns_nxdomain() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("deep.sub", 1);
    assert!(
        matches!(outcome, AuthoritativeLookupOutcome::NxDomain { .. }),
        "Deep subdomain must return NxDomain, got {:?}",
        outcome
    );
}

#[test]
fn lookup_authoritative_txt_match_returns_positive() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("_txt", 16);
    match outcome {
        AuthoritativeLookupOutcome::Positive { records, .. } => {
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].value, "hello");
        }
        other => panic!("Expected Positive, got {:?}", other),
    }
}

#[test]
fn lookup_authoritative_ns_at_origin() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("@", 2);
    match outcome {
        AuthoritativeLookupOutcome::Positive { records, .. } => {
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].value, "ns1.test.local.");
        }
        other => panic!("Expected Positive for @ NS, got {:?}", other),
    }
}

#[test]
fn lookup_authoritative_soa_at_origin() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("@", 6);
    match outcome {
        AuthoritativeLookupOutcome::Positive { records, .. } => {
            assert_eq!(records.len(), 1);
            assert!(records[0].value.contains("ns1.test.local."));
        }
        other => panic!("Expected Positive for @ SOA, got {:?}", other),
    }
}

#[test]
fn lookup_authoritative_ns_nonexistent_type_at_origin_returns_nodata() {
    let zone = build_test_zone();
    let outcome = zone.lookup_authoritative("@", 28);
    match outcome {
        AuthoritativeLookupOutcome::NoData { soa, .. } => {
            assert!(soa.is_some(), "NoData at origin must include SOA");
        }
        other => panic!("Expected NoData, got {:?}", other),
    }
}

#[test]
fn lookup_authoritative_positive_records_cloned_independently() {
    let zone = build_test_zone();
    let outcome1 = zone.lookup_authoritative("www", 1);
    let outcome2 = zone.lookup_authoritative("www", 1);
    if let (
        AuthoritativeLookupOutcome::Positive { records: r1, .. },
        AuthoritativeLookupOutcome::Positive { records: r2, .. },
    ) = (outcome1, outcome2)
    {
        assert_eq!(r1[0].value, r2[0].value);
    } else {
        panic!("Both lookups should return Positive");
    }
}

#[test]
fn zone_without_soa_returns_servfail() {
    let zones = Arc::new(ShardedZoneStore::new());
    let mut zone = Zone::new("nosoa.local".to_string());
    // Intentionally omit SOA record
    zone.records.insert(
        ("@".to_string(), RecordType::NS),
        vec![DnsZoneRecord {
            name: "@".to_string(),
            record_type: RecordType::NS,
            value: "ns1.nosoa.local.".to_string(),
            ttl: 300,
            priority: None,
        }],
    );
    zone.records.insert(
        ("www".to_string(), RecordType::A),
        vec![DnsZoneRecord {
            name: "www".to_string(),
            record_type: RecordType::A,
            value: "192.0.2.10".to_string(),
            ttl: 300,
            priority: None,
        }],
    );
    zones.insert("nosoa.local".to_string(), zone);

    let mut trie = ZoneTrie::new();
    trie.insert("nosoa.local");
    let zone_trie = Arc::new(RwLock::new(trie));

    let ecs_config = EcsFilterConfig::default();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_config);

    // Query for an existing record — defense-in-depth should catch missing SOA
    let query = build_query(0xC0A1, "www.nosoa.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(
        response_rcode(&resp),
        RCODE_SERVFAIL,
        "Zone without SOA must return SERVFAIL (2), not NOERROR or NXDOMAIN"
    );
    assert_eq!(
        response_ancount(&resp),
        0,
        "SERVFAIL must have no answer records"
    );
}

#[test]
fn zone_without_soa_nxdomain_query_returns_servfail() {
    let zones = Arc::new(ShardedZoneStore::new());
    let mut zone = Zone::new("nosoa2.local".to_string());
    // Intentionally omit SOA record
    zone.records.insert(
        ("@".to_string(), RecordType::NS),
        vec![DnsZoneRecord {
            name: "@".to_string(),
            record_type: RecordType::NS,
            value: "ns1.nosoa2.local.".to_string(),
            ttl: 300,
            priority: None,
        }],
    );
    zones.insert("nosoa2.local".to_string(), zone);

    let mut trie = ZoneTrie::new();
    trie.insert("nosoa2.local");
    let zone_trie = Arc::new(RwLock::new(trie));

    let ecs_config = EcsFilterConfig::default();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_config);

    // Query for a non-existent name — defense-in-depth should catch missing SOA
    let query = build_query(0xC0B2, "nonexistent.nosoa2.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp));
    assert_eq!(
        response_rcode(&resp),
        RCODE_SERVFAIL,
        "Zone without SOA must return SERVFAIL (2) for NXDOMAIN queries too"
    );
}

fn flag_ra(resp: &[u8]) -> bool {
    response_flags(resp) & 0x0800 != 0
}

fn flag_ad(resp: &[u8]) -> bool {
    response_flags(resp) & 0x0020 != 0
}

fn flag_rd(resp: &[u8]) -> bool {
    response_flags(resp) & 0x0100 != 0
}

#[test]
fn flag_positive_authoritative() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0xF001, "www.test.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp), "AA must be true");
    assert!(flag_rd(&resp), "RD must be echoed from query");
    assert!(!flag_ra(&resp), "RA must be false for authoritative");
    assert!(!flag_ad(&resp), "AD must be false for authoritative");
}

#[test]
fn flag_unsigned_nodata() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    // www exists but has no MX
    let query = build_query(0xF002, "www.test.local", 15);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp), "AA must be true");
    assert!(!flag_ra(&resp), "RA must be false");
    assert!(!flag_ad(&resp), "AD must be false");
    assert_eq!(response_rcode(&resp), RCODE_NOERROR);
}

#[test]
fn flag_unsigned_nxdomain() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0xF003, "nonexistent.test.local", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp), "AA must be true");
    assert!(!flag_ra(&resp), "RA must be false");
    assert!(!flag_ad(&resp), "AD must be false");
    assert_eq!(response_rcode(&resp), RCODE_NXDOMAIN);
}

#[test]
fn flag_refused_no_zone() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let query = build_query(0xF004, "unknown.example.com", 1);
    let resp = DnsServer::handle_query(&ctx, &query, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp), "AA must be true");
    assert!(!flag_ra(&resp), "RA must be false");
    assert!(!flag_ad(&resp), "AD must be false");
    assert_eq!(response_rcode(&resp), RCODE_REFUSED);
}

#[test]
fn flag_rd_zero_query_rd_echoed() {
    let (zones, zone_trie, ecs_filter_config) = setup();
    let ctx = make_ctx(&zones, &zone_trie, &ecs_filter_config);

    let mut q = build_query(0xF005, "www.test.local", 1);
    q[2] &= !0x01; // Clear RD bit (byte 2, bit 0)
    let resp = DnsServer::handle_query(&ctx, &q, Some(IpAddr::from([127, 0, 0, 1])))
        .expect("handle_query should return Some");

    assert!(is_response(&resp));
    assert!(is_authoritative(&resp), "AA must be true");
    assert!(!flag_rd(&resp), "RD must be echoed as 0");
    assert!(!flag_ra(&resp), "RA must be false");
    assert!(!flag_ad(&resp), "AD must be false");
}
