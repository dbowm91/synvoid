#![no_main]

//! Fuzz target for the TSIG RR parser.
//!
//! Exercises TSIG parsing on arbitrary query bytes and several question-end
//! offsets. Parsing occurs before AXFR/IXFR ACL checks, so bounds failures are
//! remotely reachable when transfers are enabled.

use libfuzzer_sys::fuzz_target;
use synvoid::dns::tsig::parse_tsig_from_query;

fuzz_target!(|data: &[u8]| {
    let split = data.last().map(|byte| *byte as usize).unwrap_or(0);
    for qd_end in [0, 12, split.min(data.len()), data.len()] {
        let _ = parse_tsig_from_query(data, qd_end);
    }
});
