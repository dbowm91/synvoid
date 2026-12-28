#![no_main]

//! Fuzz target for EDNS option parsing.
//!
//! Exercises the canonical query parser and direct EDNS walkers with
//! attacker-controlled lengths and offsets. Direct offsets need not align with
//! a real question boundary, so bounds regressions remain reachable.

use libfuzzer_sys::fuzz_target;
use synvoid::dns::edns::{additional_section_start, parse_query_edns};
use synvoid::dns::parsed_query::ParsedDnsQuery;

fuzz_target!(|data: &[u8]| {
    // Full path: header counts decide where the OPT record is.
    let _ = ParsedDnsQuery::parse(data);

    // Parser-level path: every offset is hostile, including past the end.
    for start in [0usize, 12, data.len() / 2, data.len()] {
        let _ = additional_section_start(data, start, 1, 1);
        let _ = parse_query_edns(data, start, u16::MAX);
        let _ = parse_query_edns(data, start, 1);
    }
});
