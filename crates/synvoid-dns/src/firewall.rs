use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::time::unix_timestamp_secs;

use crate::geo::CountryLookup;
use crate::parsed_query::ParsedDnsQuery;

#[derive(Debug, Clone)]
pub struct DnsFirewallRule {
    pub id: String,
    pub rule_type: DnsFirewallRuleType,
    pub action: DnsFirewallAction,
    pub target: String,
    pub ttl: u32,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DnsFirewallRuleType {
    Domain,
    IpAddress,
    Subnet,
    QueryType,
    Opcode,
    ResponseCode,
    GeoLocation,
    TimeWindow,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DnsFirewallAction {
    Block,
    Allow,
    Redirect { target: String },
    Sinkhole,
    RateLimit { limit: u32, window: Duration },
    LogOnly,
}

pub struct DnsFirewall {
    rules: Vec<DnsFirewallRule>,
    last_cleanup: u64,
    country_lookup: Option<Arc<dyn CountryLookup>>,
    /// Phase 135 F-2: an unevaluable geo rule is a real condition an operator
    /// must learn about, but it is evaluated per query. Warn once per firewall
    /// instance so the signal survives without becoming a log flood.
    geo_unavailable_warned: AtomicBool,
}

/// Hand-written rather than derived: the country-lookup capability is a trait
/// object with no `Debug` bound (adding one would constrain every provider for
/// no benefit), and printing a provider's internals in a firewall dump is noise.
impl std::fmt::Debug for DnsFirewall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsFirewall")
            .field("rules", &self.rules.len())
            .field("last_cleanup", &self.last_cleanup)
            .field("can_evaluate_geo_rules", &self.can_evaluate_geo_rules())
            .finish()
    }
}

impl Default for DnsFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsFirewall {
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            last_cleanup: 0,
            country_lookup: None,
            geo_unavailable_warned: AtomicBool::new(false),
        }
    }

    /// Attach the country-lookup capability.
    ///
    /// A firewall built without one can still evaluate every non-geo rule. Geo
    /// rules become indeterminate, which is handled fail-closed for restrictive
    /// actions and visibly, rather than silently passing traffic.
    pub fn with_country_lookup(mut self, lookup: Arc<dyn CountryLookup>) -> Self {
        self.country_lookup = Some(lookup);
        self
    }

    /// Whether this firewall can evaluate geo rules at all.
    pub fn can_evaluate_geo_rules(&self) -> bool {
        self.country_lookup.is_some()
    }

    /// Build the firewall a listener enforces from its runtime configuration.
    ///
    /// This is the single definition of the built-in rule set: the
    /// authoritative listener and the recursive listener install the same
    /// policy, so "the firewall is configured" cannot mean two different things
    /// depending on which port a query arrives on. `Err` means a built-in rule
    /// could not be installed; a caller that can fail startup (the recursive
    /// listener) must do so rather than run without the policy.
    pub fn from_runtime(
        config: &crate::runtime_config::DnsFirewallRuntimeConfig,
    ) -> Result<Self, String> {
        let mut firewall = Self::new();

        if config.block_internal_ips {
            for (id, target) in [
                ("block_internal_ips", "10.0.0.0/8"),
                ("block_private_172", "172.16.0.0/12"),
                ("block_private_192", "192.168.0.0/16"),
                ("block_loopback", "127.0.0.0/8"),
                ("block_linklocal", "169.254.0.0/16"),
                ("block_ipv6_loopback", "::1/128"),
                ("block_ipv6_ula", "fc00::/7"),
                ("block_ipv6_linklocal", "fe80::/10"),
            ] {
                firewall.add_rule(Self::builtin_rule(
                    id,
                    DnsFirewallRuleType::Subnet,
                    target.to_string(),
                ))?;
            }
        }

        if config.block_zone_transfers {
            firewall.add_rule(Self::builtin_rule(
                "block_axfr",
                DnsFirewallRuleType::Opcode,
                "0x2".to_string(),
            ))?;
        }

        Ok(firewall)
    }

    /// One built-in block rule. Built-in rules never expire, so `add_rule`
    /// cannot reject them for being already expired.
    fn builtin_rule(id: &str, rule_type: DnsFirewallRuleType, target: String) -> DnsFirewallRule {
        DnsFirewallRule {
            id: id.to_string(),
            rule_type,
            action: DnsFirewallAction::Block,
            target,
            ttl: 300,
            created_at: unix_timestamp_secs(),
            expires_at: None,
            enabled: true,
        }
    }

    pub fn add_rule(&mut self, rule: DnsFirewallRule) -> Result<(), String> {
        if let Some(expires_at) = rule.expires_at {
            if expires_at < unix_timestamp_secs() {
                return Err("Rule has already expired".to_string());
            }
        }

        self.rules.push(rule);
        Ok(())
    }

    pub fn remove_rule(&mut self, rule_id: &str) -> Result<(), String> {
        self.rules.retain(|r| r.id != rule_id);
        Ok(())
    }

    pub fn evaluate_query(
        &self,
        parsed: &ParsedDnsQuery<'_>,
        client_ip: IpAddr,
        qname: &str,
    ) -> Result<DnsFirewallDecision, String> {
        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }

            match self.rule_matches(rule, parsed, client_ip, qname) {
                RuleEvaluation::Yes => {
                    return Ok(DnsFirewallDecision {
                        action: rule.action.clone(),
                        rule_id: rule.id.clone(),
                        reason: format!("Rule {} matched", rule.id),
                    });
                }
                RuleEvaluation::Indeterminate {
                    reason,
                    applied: true,
                } => {
                    self.warn_indeterminate_once(rule, reason);
                    return Ok(DnsFirewallDecision {
                        action: rule.action.clone(),
                        rule_id: rule.id.clone(),
                        reason: format!(
                            "Rule {} could not be evaluated ({}); applied {} because it \
                             is restrictive",
                            rule.id,
                            reason.as_str(),
                            action_name(&rule.action)
                        ),
                    });
                }
                // A permissive rule that cannot be evaluated is skipped, and an
                // unevaluable rule is skipped rather than treated as a match.
                RuleEvaluation::No | RuleEvaluation::Indeterminate { .. } => continue,
            }
        }

        Ok(DnsFirewallDecision {
            action: DnsFirewallAction::Allow,
            rule_id: "default".to_string(),
            reason: "No matching rules, allowing query".to_string(),
        })
    }

    /// Phase 135 F-2: make the unevaluable condition visible once per firewall.
    ///
    /// Silence was half of the original defect: an operator who configured a
    /// country block and had no GeoIP database got no error and no log line, so
    /// the control simply stopped existing. The decision `reason` names the rule
    /// on every affected query; this adds the operator-facing signal without
    /// turning a per-query condition into a log flood.
    fn warn_indeterminate_once(&self, rule: &DnsFirewallRule, reason: RuleIndeterminate) {
        if self.geo_unavailable_warned.swap(true, Ordering::Relaxed) {
            return;
        }
        tracing::warn!(
            rule_id = %rule.id,
            target = %rule.target,
            reason = reason.as_str(),
            "Geo firewall rule cannot be evaluated and is being applied fail-closed. \
             Attach a GeoIP provider, or set the rule disabled to park it"
        );
    }

    pub fn evaluate_response(
        &mut self,
        response: &[u8],
        client_ip: IpAddr,
        qname: &str,
    ) -> Result<DnsFirewallDecision, String> {
        self.cleanup_expired_rules();

        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }

            if !self.response_rule_matches(rule, response, client_ip, qname) {
                continue;
            }

            return Ok(DnsFirewallDecision {
                action: rule.action.clone(),
                rule_id: rule.id.clone(),
                reason: format!("Response rule {} matched", rule.id),
            });
        }

        Ok(DnsFirewallDecision {
            action: DnsFirewallAction::Allow,
            rule_id: "default".to_string(),
            reason: "No matching response rules, allowing response".to_string(),
        })
    }

    fn rule_matches(
        &self,
        rule: &DnsFirewallRule,
        parsed: &ParsedDnsQuery<'_>,
        client_ip: IpAddr,
        qname: &str,
    ) -> RuleEvaluation {
        match &rule.rule_type {
            DnsFirewallRuleType::Domain => {
                if qname.eq_ignore_ascii_case(&rule.target) {
                    return RuleEvaluation::Yes;
                }
                if qname.ends_with(&format!(".{}", rule.target)) {
                    return RuleEvaluation::Yes;
                }
            }
            DnsFirewallRuleType::IpAddress => {
                if let Ok(rule_ip) = rule.target.parse::<IpAddr>() {
                    if client_ip == rule_ip {
                        return RuleEvaluation::Yes;
                    }
                }
            }
            DnsFirewallRuleType::Subnet => {
                if exempt_loopback_client_from_loopback_subnet_rule(&rule.id, client_ip) {
                    return RuleEvaluation::No;
                }
                if let Ok(cidr) = rule.target.parse::<ipnetwork::IpNetwork>() {
                    if cidr.contains(client_ip) {
                        return RuleEvaluation::Yes;
                    }
                }
            }
            DnsFirewallRuleType::QueryType => {
                if rule.target == format!("0x{:x}", parsed.qtype) {
                    return RuleEvaluation::Yes;
                }
            }
            DnsFirewallRuleType::Opcode => {
                if rule.target == format!("0x{:x}", parsed.flags.opcode) {
                    return RuleEvaluation::Yes;
                }
            }
            DnsFirewallRuleType::ResponseCode => {
                if rule.target == format!("0x{:x}", parsed.flags.response_code) {
                    return RuleEvaluation::Yes;
                }
            }
            DnsFirewallRuleType::GeoLocation => {
                let geo = rule.target.parse::<GeoLocation>();
                return match geo {
                    Ok(geo) => match geo.matches_ip(client_ip, self.country_lookup.as_ref()) {
                        GeoMatch::Yes => RuleEvaluation::Yes,
                        GeoMatch::No => RuleEvaluation::No,
                        // Phase 135 F-2: a geo rule that cannot be evaluated is
                        // not "no match". A restrictive action is applied anyway;
                        // a permissive one is skipped.
                        GeoMatch::Unavailable => RuleEvaluation::Indeterminate {
                            reason: RuleIndeterminate::NoCountryLookup,
                            applied: rule.action.fails_closed_when_indeterminate(),
                        },
                    },
                    // F-3: `GeoLocation::from_str` can now actually fail, so this
                    // arm is live rather than defensive — it is the path a
                    // mistyped geo target takes. Phase 133 built it "because a
                    // future validator would land here"; that validator is the
                    // parser. The parse error string is deliberately not
                    // surfaced here: this runs per query, and the decision the
                    // operator needs is the fail-closed/skip posture, which
                    // `RuleIndeterminate::as_str` already names.
                    Err(_reason) => RuleEvaluation::Indeterminate {
                        reason: RuleIndeterminate::UnparseableTarget,
                        applied: rule.action.fails_closed_when_indeterminate(),
                    },
                };
            }
            DnsFirewallRuleType::TimeWindow => {
                if let Ok(time_window) = rule.target.parse::<TimeWindow>() {
                    if time_window.contains(chrono::Utc::now()) {
                        return RuleEvaluation::Yes;
                    }
                }
            }
        }

        RuleEvaluation::No
    }

    fn response_rule_matches(
        &self,
        rule: &DnsFirewallRule,
        response: &[u8],
        client_ip: IpAddr,
        qname: &str,
    ) -> bool {
        match &rule.rule_type {
            DnsFirewallRuleType::ResponseCode => {
                let flags = u16::from_be_bytes([response[2], response[3]]);
                let rcode = flags & 0x000F;
                if rule.target == format!("0x{:x}", rcode) {
                    return true;
                }
            }
            DnsFirewallRuleType::Domain => {
                if qname.eq_ignore_ascii_case(&rule.target) {
                    return true;
                }
                if qname.ends_with(&format!(".{}", rule.target)) {
                    return true;
                }
            }
            DnsFirewallRuleType::IpAddress => {
                if let Ok(rule_ip) = rule.target.parse::<IpAddr>() {
                    if client_ip == rule_ip {
                        return true;
                    }
                }
            }
            _ => return false,
        }

        false
    }

    fn cleanup_expired_rules(&mut self) {
        let now = unix_timestamp_secs();
        if now.saturating_sub(self.last_cleanup) < 60 {
            return;
        }

        self.rules.retain(|r| {
            if let Some(expires_at) = r.expires_at {
                expires_at > now
            } else {
                true
            }
        });

        self.last_cleanup = now;
    }

    pub fn get_stats(&self) -> DnsFirewallStats {
        let active_rules = self.rules.len();
        let blocked_queries = 0; // Would be tracked in real implementation
        let blocked_responses = 0; // Would be tracked in real implementation

        DnsFirewallStats {
            active_rules,
            blocked_queries,
            blocked_responses,
            last_cleanup: self.last_cleanup,
        }
    }

    pub fn export_rules(&self, file_path: &str) -> Result<(), String> {
        let export_data = serde_json::json!({
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "rules": self.rules.iter().map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "rule_type": format!("{:?}", r.rule_type),
                    "action": format!("{:?}", r.action),
                    "target": r.target,
                    "ttl": r.ttl,
                    "created_at": r.created_at,
                    "expires_at": r.expires_at,
                    "enabled": r.enabled,
                })
            }).collect::<Vec<_>>(),
        });

        std::fs::write(
            file_path,
            serde_json::to_string_pretty(&export_data).map_err(|e| format!("JSON error: {}", e))?,
        )
        .map_err(|e| format!("Failed to write firewall rules: {}", e))?;

        Ok(())
    }
}

/// Outcome of evaluating a `GeoLocation` rule against a client address.
///
/// Phase 135 F-2: `bool` could not express the case the plan cares about. With
/// only `true`/`false`, a rule that *cannot be evaluated* was
/// indistinguishable from one that was evaluated and did not match, so a
/// `GeoLocation` **block** rule with no provider silently stopped blocking
/// traffic — no error, no log line, and the decision did not even name the
/// skipped rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoMatch {
    /// The provider answered: the address is in the location.
    Yes,
    /// The provider answered: the address is not in the location.
    No,
    /// The provider is absent or could not answer. The rule is indeterminate.
    Unavailable,
}

impl DnsFirewallAction {
    /// Whether this action should be applied when its rule is indeterminate.
    ///
    /// The posture is deliberately asymmetric: a **restrictive** action fails
    /// closed, because a control that cannot be evaluated must not silently let
    /// traffic through, while a **permissive** action fails open, because
    /// applying "allow" to a rule nobody scoped would be granting access nobody
    /// granted.
    pub fn fails_closed_when_indeterminate(&self) -> bool {
        matches!(
            self,
            DnsFirewallAction::Block
                | DnsFirewallAction::Redirect { .. }
                | DnsFirewallAction::Sinkhole
                | DnsFirewallAction::RateLimit { .. }
        )
    }
}

/// Why a rule's condition could not be evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleIndeterminate {
    /// The rule needs a country lookup and there is no provider.
    NoCountryLookup,
    /// The rule's target could not be parsed, so the rule matches nothing.
    UnparseableTarget,
}

/// How a rule evaluated against one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleEvaluation {
    /// Evaluated, and the condition did not hold.
    No,
    /// Evaluated, and the condition held.
    Yes,
    /// The condition could not be evaluated. `applied` is `true` when the
    /// rule's action was applied anyway because it is restrictive.
    Indeterminate {
        reason: RuleIndeterminate,
        applied: bool,
    },
}

#[derive(Debug, Clone)]
pub struct DnsFirewallDecision {
    pub action: DnsFirewallAction,
    pub rule_id: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct DnsFirewallStats {
    pub active_rules: usize,
    pub blocked_queries: usize,
    pub blocked_responses: usize,
    pub last_cleanup: u64,
}

#[derive(Debug, Clone)]
pub struct GeoLocation {
    pub country: String,
    pub region: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
}

impl GeoLocation {
    /// Evaluate this location against a client address.
    ///
    /// Phase 135: takes the DNS-owned [`CountryLookup`] capability and returns
    /// [`GeoMatch`] rather than `bool`, so an unevaluable rule is
    /// distinguishable from a rule that was evaluated and did not match.
    pub fn matches_ip(&self, ip: IpAddr, lookup: Option<&Arc<dyn CountryLookup>>) -> GeoMatch {
        let Some(lookup) = lookup else {
            return GeoMatch::Unavailable;
        };

        let Some(country_info) = lookup.country_info(ip) else {
            // A provider that exists but cannot answer this address is still an
            // *answer*: the address is not in the location. Reporting
            // `Unavailable` here would make every uncovered address look like a
            // misconfiguration and turn one bad address into a fail-closed
            // block.
            return GeoMatch::No;
        };

        if !country_info.code.eq_ignore_ascii_case(&self.country) {
            return GeoMatch::No;
        }

        if let Some(ref region) = self.region {
            match country_info.subdivision.as_deref() {
                Some(subdivision) if subdivision.eq_ignore_ascii_case(region) => {}
                _ => return GeoMatch::No,
            }
        }

        if let Some(ref city) = self.city {
            match country_info.city.as_deref() {
                Some(found) if found.eq_ignore_ascii_case(city) => {}
                _ => return GeoMatch::No,
            }
        }

        if let Some(asn) = self.asn {
            // A database that carries no ASN cannot satisfy an ASN-scoped rule.
            // That is an evaluated "no", not a misconfiguration.
            match lookup.asn(ip) {
                Some(found) if found == asn => {}
                _ => return GeoMatch::No,
            }
        }

        GeoMatch::Yes
    }

    /// Whether the address is in this location.
    ///
    /// Convenience wrapper for callers that do not care *why* a rule did not
    /// match. Prefer [`GeoLocation::matches_ip`] in the evaluation path, where
    /// collapsing `Unavailable` into `false` is the Phase 135 F-2 defect.
    pub fn contains(&self, ip: IpAddr, lookup: Option<&Arc<dyn CountryLookup>>) -> bool {
        self.matches_ip(ip, lookup) == GeoMatch::Yes
    }
}

impl RuleIndeterminate {
    /// Stable operator-facing wording. Kept as one place so the log line and
    /// the decision `reason` cannot drift apart.
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleIndeterminate::NoCountryLookup => "no country lookup is configured",
            RuleIndeterminate::UnparseableTarget => "the rule target could not be parsed",
        }
    }
}

/// Loopback subnet rules exist for public authoritative rebinding posture
/// (`block_loopback`, `block_ipv6_loopback`). A client whose address is already
/// loopback is local/mesh debugging traffic, not an off-host rebinding source.
fn exempt_loopback_client_from_loopback_subnet_rule(rule_id: &str, client_ip: IpAddr) -> bool {
    client_ip.is_loopback() && matches!(rule_id, "block_loopback" | "block_ipv6_loopback")
}

/// Stable short name for an action, for decision reasons.
fn action_name(action: &DnsFirewallAction) -> &'static str {
    match action {
        DnsFirewallAction::Block => "block",
        DnsFirewallAction::Allow => "allow",
        DnsFirewallAction::Redirect { .. } => "redirect",
        DnsFirewallAction::Sinkhole => "sinkhole",
        DnsFirewallAction::RateLimit { .. } => "rate-limit",
        DnsFirewallAction::LogOnly => "log-only",
    }
}

#[derive(Debug, Clone)]
pub struct TimeWindow {
    pub start: chrono::DateTime<chrono::Utc>,
    pub end: chrono::DateTime<chrono::Utc>,
}

impl TimeWindow {
    pub fn contains(&self, time: chrono::DateTime<chrono::Utc>) -> bool {
        time >= self.start && time <= self.end
    }
}

impl std::str::FromStr for GeoLocation {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split(',').map(|p| p.trim()).collect();

        // F-3 (`plans/dns_geo_firewall_residual_closure.md`, Workstream A):
        // this parser used to be infallible. `"".split(',')` always yields one
        // element, so the `parts.is_empty()` guard below could never fire, and a
        // spec with no country parsed into a rule that matched nothing — a typo
        // with no diagnostic. A parser that cannot fail cannot report a typo,
        // so a missing country is now rejected.
        let country = parts[0];
        if country.is_empty() {
            return Err(
                "Invalid geo location format: a country code is required, expected \
                 `country[,region][,city][,asn]`"
                    .to_string(),
            );
        }

        // F-3: the ASN was parsed with `.parse::<u32>().ok()`, which *discards*
        // the error. A typo'd or out-of-range ASN therefore produced `None` and
        // silently broadened an ASN-scoped rule to country-only — for an `Allow`
        // action, a silent widening of the grant.

        // Phase 135 F-16 stands: an empty field is a *placeholder*, not a
        // value, so `"RU, , , 64500"` and a trailing `"RU, , , "` must both keep
        // parsing. Empty stays lenient; a non-empty field that is not a number
        // is an error.
        let asn = match parts.get(3).copied() {
            None | Some("") => None,
            Some(raw) => Some(raw.parse::<u32>().map_err(|_| {
                format!(
                    "Invalid geo location ASN `{raw}`: expected a u32 ASN number, \
                     e.g. \"US, , , 64500\""
                )
            })?),
        };

        // Phase 135 F-16: an empty field is a *placeholder*, not a value. The
        // ASN lives at index 3, so a country+ASN rule has to spell out indices
        // 1 and 2 — and those used to become `Some("")`, which then failed the
        // region and city comparisons against a provider that has neither. The
        // result was that an ASN-scoped rule could never match, however the
        // target was written.
        let optional = |index: usize| -> Option<String> {
            parts
                .get(index)
                .map(|part| part.trim())
                .filter(|part| !part.is_empty())
                .map(str::to_string)
        };

        Ok(GeoLocation {
            country: country.to_string(),
            region: optional(1),
            city: optional(2),
            asn,
        })
    }
}

impl std::str::FromStr for TimeWindow {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split('-').map(|p| p.trim()).collect();
        if parts.len() != 2 {
            return Err("Invalid time window format".to_string());
        }

        let start = chrono::DateTime::parse_from_rfc3339(parts[0])
            .map_err(|e| format!("Invalid start time: {}", e))?;
        let end = chrono::DateTime::parse_from_rfc3339(parts[1])
            .map_err(|e| format!("Invalid end time: {}", e))?;

        Ok(TimeWindow {
            start: start.into(),
            end: end.into(),
        })
    }
}

// F-3 / P-2 (`plans/dns_geo_firewall_residual_closure.md`, Workstream B):
// `create_default_firewall_rules` and `create_rate_limit_rules` used to live
// here. Both had zero callers anywhere in `src/`, `crates/`, `tests/`, or
// `tools/`, and both described behavior the live path does not implement.
//
// `create_default_firewall_rules` shipped 6 rules that are *not* a stale copy of
// the live internal-IP set. It included `block_multicast`,
// `block_reserved_domains`, `block_example_domains`, `block_zone_transfer`, and
// `block_ixfr` — none of which the live path installs — while omitting
// `block_loopback`, `block_linklocal`, `block_ipv6_loopback`, `block_ipv6_ula`,
// `block_ipv6_linklocal`, `block_private_172`, and `block_private_192`. A
// reader who trusted it would conclude that multicast, reserved domains, and
// IXFR are blocked in production and that loopback is not. Every one of those
// conclusions is wrong.
//
// `create_rate_limit_rules` described per-domain and per-IP limiting as firewall
// `RateLimit` rules. Production rate limiting is a separate `[dns.rrl]`
// mechanism, not firewall rules.
//
// Deleting rather than correcting: a second copy of the internal-IP rule set
// would need manual synchronisation forever and would be a subtler trap than
// the divergent one it replaces. The live, config-driven rules are defined in
// exactly one place — `DnsFirewall::from_runtime` in this module — and that
// stays the single source of truth.

#[cfg(test)]
mod block_internal_ips_tests {
    use super::*;
    use crate::parsed_query::ParsedDnsQuery;
    use crate::runtime_config::DnsFirewallRuntimeConfig;
    use std::net::IpAddr;

    fn sample_query() -> ParsedDnsQuery<'static> {
        let bytes: &'static [u8] = &[
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        ParsedDnsQuery::parse(bytes).expect("fixture query")
    }

    fn firewall_with_internal_blocks() -> DnsFirewall {
        let config = DnsFirewallRuntimeConfig {
            enabled: true,
            block_internal_ips: true,
            block_zone_transfers: false,
        };
        DnsFirewall::from_runtime(&config).expect("built-in rules")
    }

    #[test]
    fn block_internal_ips_allows_loopback_client() {
        let fw = firewall_with_internal_blocks();
        let parsed = sample_query();
        let client: IpAddr = "127.0.0.1".parse().unwrap();
        let decision = fw
            .evaluate_query(&parsed, client, "www.example.com")
            .unwrap();
        assert_eq!(decision.action, DnsFirewallAction::Allow);
    }

    #[test]
    fn block_internal_ips_blocks_private_client() {
        let fw = firewall_with_internal_blocks();
        let parsed = sample_query();
        let client: IpAddr = "10.1.2.3".parse().unwrap();
        let decision = fw
            .evaluate_query(&parsed, client, "www.example.com")
            .unwrap();
        assert_eq!(decision.action, DnsFirewallAction::Block);
        assert_eq!(decision.rule_id, "block_internal_ips");
    }

    #[test]
    fn block_internal_ips_allows_public_client() {
        let fw = firewall_with_internal_blocks();
        let parsed = sample_query();
        let client: IpAddr = "203.0.113.50".parse().unwrap();
        let decision = fw
            .evaluate_query(&parsed, client, "www.example.com")
            .unwrap();
        assert_eq!(decision.action, DnsFirewallAction::Allow);
    }
}
