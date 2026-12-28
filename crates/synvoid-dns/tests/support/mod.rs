//! Shared fixtures and wire helpers for synvoid-dns integration tests.
//! Listener tests use `runtime_config::start_bound_dns_server` so the server
//! binds the port it returns, avoiding a release-before-bind race. Helpers
//! shared by multiple test files belong here; single-file helpers stay local.

pub mod context;
pub mod dnssec;
#[cfg(feature = "mesh")]
pub mod mesh_dht;
pub mod query;
pub mod response;
pub mod runtime_config;
pub mod zone;

// Re-export the most commonly used items at crate level for convenience.
// Not all re-exports are used by every test file — that's expected.
#[allow(unused_imports)]
pub use context::{make_config, make_ctx, setup};
#[allow(unused_imports)]
pub use query::{
    build_axfr_query, build_ixfr_query, build_notify_query, build_query, build_query_with_do_bit,
    build_query_with_edns, build_query_with_edns_options, build_rr, build_update_add_record,
    build_update_header, build_zone_question, encode_qname,
};
#[allow(unused_imports)]
pub use response::{
    answer_owner, flag_tc, is_authoritative, is_recursion_available, is_response,
    parse_answer_types, parse_axfr_messages, parse_message_answer_types, parse_opt, question_name,
    read_wire_name, response_ancount, response_arcount, response_flags, response_nscount,
    response_qdcount, response_question, response_rcode, skip_name, skip_wire_name, OptRecord,
    ParsedRecord,
};
#[allow(unused_imports)]
pub use runtime_config::{
    authoritative_runtime, circuit_breaker_runtime, disabled_doh, disabled_doq, disabled_dot,
    dns_runtime, dns_runtime_on, dnssec_enabled_runtime, dnssec_runtime, doh_on, doq_on, dot_on,
    recursive_cache_runtime, recursive_disabled, recursive_runtime, recursive_runtime_on,
    recursive_with_acl, recursive_with_upstreams, start_bound_dns_server, tsig_key, zone_spec,
    AuthoritativeRuntimeBuilder, BoundServer, UNBOUND_TEST_PORT,
};
#[allow(unused_imports)]
pub use zone::{build_test_zone, update_soa_value, zone_with_records, zone_with_soa};
