//! Serde defaults and Rust `Default` implementations must agree.
//!
//! A missing or empty `[defaults]` table uses `DefaultsConfig::default()`,
//! which calls `Default::default()` for each field instead of per-field serde
//! functions. For defaultable types, parsing an empty table and calling
//! `Default::default()` must therefore produce the same value.

use serde::{de::DeserializeOwned, Serialize};
use synvoid_config::MainConfig;

/// Assert that `T::default()` matches serde defaults for a minimal valid table.
///
/// `minimal_json` supplies any required fields. Comparison uses serialized
/// `serde_json::Value` because config types need not implement `PartialEq`.
fn assert_parity<T>(type_name: &str, minimal_json: &str)
where
    T: Default + Serialize + DeserializeOwned,
{
    let from_rust_default = serde_json::to_value(T::default())
        .unwrap_or_else(|e| panic!("{type_name}: serializing ::default() failed: {e}"));

    let from_empty_table: T = serde_json::from_str(minimal_json).unwrap_or_else(|e| {
        panic!(
            "{type_name}: {minimal_json} must parse, but it failed ({e}). If this type \
                gained a required field, audit whether `DefaultsConfig::default()` still \
                reaches it correctly."
        )
    });

    let from_serde_defaults = serde_json::to_value(from_empty_table)
        .unwrap_or_else(|e| panic!("{type_name}: serializing the parsed value failed: {e}"));

    assert_eq!(
        from_rust_default, from_serde_defaults,
        "{type_name}: `Default::default()` disagrees with the per-field serde defaults. \
         A `#[serde(default)]` parent that builds this type via `::default()` will hand \
         out different values depending on whether the operator wrote the table out, \
         leaving it empty, or omitted it entirely."
    );
}

// Pin the nonzero rate-limit default that prevents rejecting every request.

#[test]
fn omitted_defaults_ratelimit_does_not_rate_limit_every_request() {
    // The literal numbers from the field-level serde defaults. If someone edits
    // `default_ip_per_second`, this test must be updated in the same commit.
    let cfg = MainConfig::default();

    assert_eq!(
        cfg.defaults.ratelimit.ip.per_second, 10,
        "per_second must not resolve to 0: the limiter's `len() >= per_second` check \
         would then reject 100% of traffic."
    );
    assert_eq!(cfg.defaults.ratelimit.ip.per_minute, 60);
    assert_eq!(cfg.defaults.ratelimit.ip.per_5min, 200);
    assert_eq!(cfg.defaults.ratelimit.ip.per_10min, 350);
    assert_eq!(cfg.defaults.ratelimit.ip.per_hour, 500);
    assert_eq!(cfg.defaults.ratelimit.ip.per_day, 1000);
    assert_eq!(cfg.defaults.ratelimit.ip.burst, 20);

    assert_eq!(cfg.defaults.ratelimit.global.per_second, 500);
    assert_eq!(cfg.defaults.ratelimit.global.per_minute, 5000);
    assert_eq!(cfg.defaults.ratelimit.global.per_5min, 20000);
    assert_eq!(cfg.defaults.ratelimit.global.max_connections, 1000);

    assert_eq!(cfg.defaults.ratelimit.mode, "shared");
}

/// The concrete user-visible symptom: a `main.toml` with an empty `[defaults]`
/// table must not 429. Asserted at the config layer, which is where the bad
/// value was introduced.
#[test]
fn empty_defaults_table_matches_a_fully_defaulted_config() {
    let minimal = r#"
[server]
host = "127.0.0.1"
port = 8080

[fallback]
mode = "return_404"

[admin]
enabled = false
port = 8081
token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[logging]
level = "info"

[metrics]
enabled = false
port = 9090

[defaults]
"#;

    let parsed: MainConfig =
        toml::from_str(minimal).expect("minimal config with an empty [defaults] must parse");

    let full: MainConfig = MainConfig::default();

    assert_eq!(
        serde_json::to_value(&parsed.defaults.ratelimit.ip).unwrap(),
        serde_json::to_value(&full.defaults.ratelimit.ip).unwrap(),
        "an empty `[defaults]` table must resolve to the same IP rate limit as the \
         built-in defaults, not to a zeroed limiter."
    );
    assert_eq!(
        serde_json::to_value(&parsed.defaults.ratelimit.global).unwrap(),
        serde_json::to_value(&full.defaults.ratelimit.global).unwrap(),
        "an empty `[defaults]` table must resolve to the same global rate limit as the \
         built-in defaults."
    );
    assert!(parsed.defaults.ratelimit.ip.per_second > 0);
}

#[test]
fn defaults_subtree_parity() {
    use synvoid_config::defaults::ChallengeDefaults;
    use synvoid_config::{
        AuthDefaults, BlockedDefaults, BotDefaults, CssChallengeDefaults, EndpointRateLimitConfig,
        ErrorPagesDefaults, GlobalRateLimitConfig, HoneypotDefaults, HoneypotProbingDefaults,
        IpRateLimitConfig, PersistenceConfig, PowChallengeDefaults, RateLimitDefaults,
        SuspiciousWordsConfig, TarpitDefaults, TcpDefaults, ThemeDefaults, TrafficShapingDefaults,
        UdpDefaults, UploadDefaults, UpstreamErrorsConfig, WorkerPoolDefaults,
    };

    assert_parity::<IpRateLimitConfig>("IpRateLimitConfig", "{}");
    assert_parity::<GlobalRateLimitConfig>("GlobalRateLimitConfig", "{}");
    assert_parity::<BlockedDefaults>("BlockedDefaults", "{}");
    assert_parity::<HoneypotDefaults>("HoneypotDefaults", "{}");
    assert_parity::<HoneypotProbingDefaults>("HoneypotProbingDefaults", "{}");
    assert_parity::<SuspiciousWordsConfig>("SuspiciousWordsConfig", "{}");
    assert_parity::<UpstreamErrorsConfig>("UpstreamErrorsConfig", "{}");
    assert_parity::<ErrorPagesDefaults>("ErrorPagesDefaults", "{}");
    assert_parity::<BotDefaults>("BotDefaults", "{}");
    assert_parity::<CssChallengeDefaults>("CssChallengeDefaults", r#"{"block":{}}"#);
    assert_parity::<PowChallengeDefaults>("PowChallengeDefaults", r#"{"block":{}}"#);
    assert_parity::<ChallengeDefaults>("ChallengeDefaults", "{}");
    assert_parity::<AuthDefaults>("AuthDefaults", "{}");
    assert_parity::<WorkerPoolDefaults>("WorkerPoolDefaults", "{}");
    assert_parity::<PersistenceConfig>("PersistenceConfig", "{}");
    assert_parity::<TrafficShapingDefaults>("TrafficShapingDefaults", "{}");
    assert_parity::<UdpDefaults>("UdpDefaults", "{}");
    assert_parity::<UploadDefaults>("UploadDefaults", "{}");
    assert_parity::<ThemeDefaults>("ThemeDefaults", "{}");

    // Types whose Rust `Default` supplies real values that a bare
    // `#[serde(default)]` used to erase.
    assert_parity::<synvoid_config::defaults::AsnScrapingConfig>("AsnScrapingConfig", "{}");
    // `TcpDefaults` is the one deliberate exception to a blanket `assert_parity`:
    // `default_tcp_worker_pool_size()` scales with `available_parallelism()` while
    // `TcpDefaults::default()` pins 4. A host-dependent `Default` would make every
    // test that builds a `MainConfig::default()` machine-dependent, so the
    // divergence is kept and the actually-broken part is asserted directly.
    let tcp_from_table: TcpDefaults =
        serde_json::from_str("{}").expect("an empty [defaults.tcp] table must parse");
    assert_eq!(
        serde_json::to_value(&tcp_from_table.protocols).unwrap(),
        serde_json::to_value(&TcpDefaults::default().protocols).unwrap(),
        "an empty `[defaults.tcp]` table must still install the default protocol map. \
         A bare `#[serde(default)]` once parsed it as empty, so an explicit table \
         silently installed no TCP listeners."
    );
    assert!(
        !tcp_from_table.protocols.is_empty(),
        "the default TCP protocol map must never be empty"
    );
    assert_eq!(
        tcp_from_table.worker_pool_size,
        std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4),
        "`[defaults.tcp]` scales the worker pool with available_parallelism()"
    );
    assert_eq!(
        TcpDefaults::default().worker_pool_size,
        4,
        "`TcpDefaults::default()` must stay host-independent"
    );
    assert_parity::<TarpitDefaults>("TarpitDefaults", "{}");

    // `EndpointRateLimitConfig` has a required `path_pattern`, so it is not
    // reachable from an empty table; check it explicitly with a minimal body.
    let endpoint: EndpointRateLimitConfig =
        serde_json::from_str(r#"{"path_pattern": "/api/*"}"#).expect("minimal endpoint config");
    assert_eq!(endpoint.per_minute, 60);
    assert_eq!(endpoint.per_hour, 500);
    assert_eq!(endpoint.burst, 10);

    // `RateLimitDefaults` has required `ip` / `global` sub-tables, so it cannot be
    // checked with `{}`. It is still the exact type `DefaultsConfig::default()`
    // hands out, and an operator writing `[defaults.ratelimit]` with empty
    // `[defaults.ratelimit.ip]` / `[defaults.ratelimit.global]` sub-tables must get
    // the same thing — that is the `mode = "shared"`-only quickstart shape.
    let empty_subtables: RateLimitDefaults = serde_json::from_str(r#"{"ip":{},"global":{}}"#)
        .expect("a `[defaults.ratelimit]` with empty ip/global sub-tables must parse");
    assert_eq!(
        serde_json::to_value(&empty_subtables).unwrap(),
        serde_json::to_value(RateLimitDefaults::default()).unwrap(),
        "`[defaults.ratelimit]` with empty `ip`/`global` sub-tables must resolve to the \
         same values as `RateLimitDefaults::default()`."
    );
    assert_eq!(empty_subtables.ip.per_second, 10);
    assert_eq!(empty_subtables.global.max_connections, 1000);
}

// A parent field with `#[serde(default)]` calls the child type's Rust
// `Default`, bypassing its per-field serde functions. Test omitted and empty
// child tables separately to ensure they produce identical values.

#[test]
fn parent_field_default_types_match_their_serde_field_defaults() {
    use synvoid_config::admin::AdminRateLimitConfig;
    use synvoid_config::protection::IpFeedConfig;
    use synvoid_config::security::MainSecurityConfig;

    assert_parity::<IpFeedConfig>("IpFeedConfig", "{}");
    assert_parity::<AdminRateLimitConfig>("AdminRateLimitConfig", "{}");
    assert_parity::<MainSecurityConfig>("MainSecurityConfig", "{}");
    let _ = &IpFeedConfig::default();
}

#[test]
fn present_but_incomplete_ip_feeds_keeps_the_blocklist_cap() {
    use synvoid_config::protection::IpFeedConfig;

    // An omitted feed cap must retain its nonzero default; zero clears the list.
    let toml = r#"
[ip_feeds]
enabled = true
url = "https://example.invalid/feed.txt"
"#;
    let parsed: IpFeedConfig = toml::from_str(toml).expect("[ip_feeds] must parse");
    assert_eq!(
        parsed.max_permanent_blocks, 1_000_000,
        "a present-but-incomplete `[ip_feeds]` must not parse `max_permanent_blocks` to 0"
    );
    assert!(parsed.max_permanent_blocks > 0);
}

#[test]
fn omitted_admin_rate_limit_does_not_reject_every_request() {
    // An omitted admin rate limit must use nonzero defaults to avoid rejecting
    // every request.
    use synvoid_config::admin::AdminRateLimitConfig;

    let parsed: AdminRateLimitConfig =
        serde_json::from_str("{}").expect("an empty [admin.rate_limit] must parse");
    assert_eq!(parsed.requests_per_minute, 600);
    assert_eq!(parsed.burst, 50);
    assert!(
        parsed.requests_per_minute > 0,
        "a zero limit rejects 100% of admin requests, including the first"
    );
}

#[test]
fn main_security_default_is_fail_closed() {
    use synvoid_config::security::MainSecurityConfig;

    // Security defaults, including IPC signing enforcement, must remain true.
    let def = MainSecurityConfig::default();
    assert!(
        def.ipc_enforce_signing,
        "IPC signing enforcement must default to enforced"
    );
    assert!(def.sanitize_forwarded_headers);
    assert!(def.global_security_headers);
}
