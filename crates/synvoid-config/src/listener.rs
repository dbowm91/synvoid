use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::validation::ConfigValidationError;
use crate::{MainConfig, SiteConfig};

/// Stable identity for a configured HTTP listener.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema, ToSchema,
)]
pub struct ListenerId(pub String);

impl ListenerId {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ListenerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ListenerId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// One explicit `[[http.listeners]]` entry.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, ToSchema)]
pub struct HttpListenerConfig {
    pub name: String,
    pub address: String,
    pub port: u16,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub http2: bool,
    #[serde(default)]
    pub http3: bool,
    #[serde(default)]
    pub default_site: Option<String>,
    #[serde(default)]
    pub ipv6_only: bool,
}

/// Normalized, validated listener consumed by runtime composition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpListenerPlan {
    pub id: ListenerId,
    /// Whether this plan owns the TCP HTTP/HTTPS socket. Legacy HTTP/3-only
    /// synthesis sets this false because its UDP endpoint is already paired
    /// with the legacy HTTPS TCP listener.
    pub tcp: bool,
    pub addr: SocketAddr,
    pub tls: bool,
    pub http2: bool,
    pub http3: bool,
    pub ipv6_only: bool,
    pub default_site: Option<String>,
    pub site_ids: Vec<String>,
}

impl HttpListenerPlan {
    pub fn name(&self) -> &str {
        self.id.as_str()
    }

    pub fn transport(&self) -> &'static str {
        match (self.tcp, self.http3) {
            (true, true) => "tcp+udp",
            (false, true) => "udp",
            _ => "tcp",
        }
    }
}

fn err(field: impl Into<String>, message: impl Into<String>) -> ConfigValidationError {
    ConfigValidationError {
        field: field.into(),
        message: message.into(),
    }
}

fn parse_ip(address: &str, field: &str) -> Result<IpAddr, ConfigValidationError> {
    let ip = address.parse::<IpAddr>().map_err(|e| {
        err(
            field,
            format!("listener address '{address}' is not a literal IP address: {e}"),
        )
    })?;
    Ok(normalize_ip(ip))
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(_) => ip,
    }
}

fn normalize_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(addr.ip()), addr.port())
}

/// Canonical `Host`/authority value (Phase 02).
///
/// This is the single form that request framing, vhost routing and site
/// validation agree on: a lowercase host with no port, no IPv6 brackets and
/// no trailing dot, plus the port carried beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalAuthority {
    /// Lowercase host; no port, no IPv6 brackets, no trailing dot.
    pub host: String,
    /// Port from the authority, for logs, redirects and alt-svc decisions.
    pub port: Option<u16>,
}

/// Strip a `userinfo@` prefix (the last `@` wins, matching RFC 3986).
fn strip_userinfo(authority: &str) -> &str {
    authority.rsplit('@').next().unwrap_or(authority)
}

/// Split an authority into `(host, port)`.
///
/// Brackets are removed from the returned host. `None` means the authority is
/// malformed (unbalanced IPv6 bracket, empty port, or trailing garbage after a
/// bracketed literal) and the caller must reject it.
fn split_authority(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        if port == Some("") {
            return None;
        }
        return Some((&rest[..end], port));
    }
    match authority.rfind(':') {
        Some(idx) => {
            let port = &authority[idx + 1..];
            if port.is_empty() {
                return None;
            }
            Some((&authority[..idx], Some(port)))
        }
        None => Some((authority, None)),
    }
}

/// Normalize a host segment: brackets off, one trailing dot off, lowercase.
fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    // A bare IP literal is already canonical (`::1` stays `::1`).
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Canonicalize a `Host` header value or an absolute-form authority.
///
/// Applies the Phase 02 rules exactly once: strip `userinfo@`, strip IPv6
/// brackets, strip a single trailing dot, ASCII-lowercase, then split and
/// validate the port. The `www.` equivalence is **not** applied here — it is a
/// key-building concern so the raw name stays available for logs.
///
/// Returns `None` for values that cannot be canonicalized (unbalanced
/// brackets, empty or non-numeric port, empty host). Request-path callers must
/// reject those instead of routing an empty host.
pub fn canonical_authority(raw: &str) -> Option<CanonicalAuthority> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let authority = strip_userinfo(trimmed);
    if let Ok(ip) = authority.parse::<IpAddr>() {
        return Some(CanonicalAuthority {
            host: ip.to_string(),
            port: None,
        });
    }
    let (host_part, port_part) = split_authority(authority)?;
    let host = normalize_host(host_part)?;
    let port = match port_part {
        Some(port) => Some(port.parse::<u16>().ok()?),
        None => None,
    };
    Some(CanonicalAuthority { host, port })
}

/// Canonicalize a configured site domain or wildcard pattern.
///
/// Same rules as [`canonical_authority`], except that a declared port is
/// validated and then dropped (`example.com:8080` and `example.com` are the
/// same vhost) and the wildcard prefixes `*.` / `.` survive untouched.
pub fn canonical_host_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let (host_part, port_part) = split_authority(trimmed)?;
    if let Some(port) = port_part {
        port.parse::<u16>().ok()?;
    }
    normalize_host(host_part)
}

fn addresses_conflict(a: SocketAddr, b: SocketAddr, a_v6_only: bool, b_v6_only: bool) -> bool {
    let a = normalize_addr(a);
    let b = normalize_addr(b);
    if a.port() != b.port() {
        return false;
    }
    let a_ip = a.ip();
    let b_ip = b.ip();
    if a_ip == b_ip {
        return true;
    }
    match (a_ip, b_ip) {
        // A dual-stack `[::]` claims IPv4 too; `ipv6_only` removes that claim.
        (IpAddr::V4(_), IpAddr::V6(bv6)) => bv6.is_unspecified() && !b_v6_only,
        (IpAddr::V6(av6), IpAddr::V4(_)) => av6.is_unspecified() && !a_v6_only,
        (IpAddr::V4(av4), IpAddr::V4(bv4)) => av4.is_unspecified() || bv4.is_unspecified(),
        (IpAddr::V6(av6), IpAddr::V6(bv6)) => av6.is_unspecified() || bv6.is_unspecified(),
    }
}

fn validate_listener_name(name: &str) -> Result<(), ConfigValidationError> {
    if name.trim().is_empty() {
        return Err(err("http.listeners.name", "listener name cannot be empty"));
    }
    if name.len() > 128 {
        return Err(err(
            "http.listeners.name",
            format!("listener name '{name}' is too long (max 128)"),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(err(
            "http.listeners.name",
            format!(
                "listener name '{name}' may only contain ASCII letters, digits, '-', '_' and '.'"
            ),
        ));
    }
    Ok(())
}

fn parse_listener(
    config: &HttpListenerConfig,
    main: &MainConfig,
    sites: Option<&HashMap<String, SiteConfig>>,
) -> Result<HttpListenerPlan, ConfigValidationError> {
    validate_listener_name(&config.name)?;
    let field = format!("http.listeners.{}", config.name);
    if config.port == 0 {
        return Err(err(format!("{field}.port"), "port cannot be 0"));
    }
    let ip = parse_ip(&config.address, &format!("{field}.address"))?;
    if config.ipv6_only && !ip.is_ipv6() {
        return Err(err(
            format!("{field}.ipv6_only"),
            "ipv6_only is only valid for an IPv6 listener address",
        ));
    }
    if config.http2 && !config.tls {
        return Err(err(
            format!("{field}.http2"),
            "http2 = true requires tls = true; cleartext HTTP/2 (h2c) is not supported",
        ));
    }
    if config.http3 && !config.tls {
        return Err(err(
            format!("{field}.http3"),
            "http3 = true requires tls = true",
        ));
    }
    if config.tls && !main.tls.enabled {
        return Err(err(
            format!("{field}.tls"),
            "listener requires TLS but [tls].enabled = false",
        ));
    }

    let addr = SocketAddr::new(ip, config.port);
    let (site_ids, default_site) = if let Some(sites) = sites {
        let mut site_ids = Vec::new();
        for (id, site) in sites {
            let membership = &site.site.listeners;
            if membership.is_empty() || membership.iter().any(|name| name == &config.name) {
                site_ids.push(id.clone());
            }
        }
        site_ids.sort();
        site_ids.dedup();

        if let Some(default) = &config.default_site {
            if !sites.contains_key(default) {
                return Err(err(
                    format!("{field}.default_site"),
                    format!("default_site '{default}' is not a configured site"),
                ));
            }
            if !site_ids.iter().any(|id| id == default) {
                return Err(err(
                    format!("{field}.default_site"),
                    format!(
                        "default_site '{default}' is not a member of listener '{}'",
                        config.name
                    ),
                ));
            }
        }
        if site_ids.is_empty() && config.default_site.is_none() {
            return Err(err(
                field.to_string(),
                "listener has no sites and no default_site",
            ));
        }
        (site_ids, config.default_site.clone())
    } else {
        (Vec::new(), config.default_site.clone())
    };

    Ok(HttpListenerPlan {
        id: ListenerId::new(config.name.clone()),
        tcp: true,
        addr,
        tls: config.tls,
        http2: config.http2,
        http3: config.http3,
        ipv6_only: config.ipv6_only,
        default_site,
        site_ids,
    })
}

fn parse_legacy_bind(
    host: &str,
    port: u16,
    field: &str,
) -> Result<SocketAddr, ConfigValidationError> {
    let ip = parse_ip(host, field)?;
    Ok(SocketAddr::new(ip, port))
}

fn legacy_plans(
    main: &MainConfig,
    sites: Option<&HashMap<String, SiteConfig>>,
) -> Result<Vec<HttpListenerPlan>, ConfigValidationError> {
    let site_ids = sites
        .map(|sites| {
            let mut ids: Vec<String> = sites.keys().cloned().collect();
            ids.sort();
            ids
        })
        .unwrap_or_default();

    let mut plans = Vec::new();
    let v4 = parse_legacy_bind(&main.server.host, main.server.port, "server.host")?;
    plans.push(HttpListenerPlan {
        id: ListenerId::new("default-http"),
        tcp: true,
        addr: v4,
        tls: false,
        http2: false,
        http3: false,
        ipv6_only: false,
        default_site: None,
        site_ids: site_ids.clone(),
    });
    if let Some(host_v6) = main.server.host_v6.as_deref() {
        let v6 = parse_legacy_bind(host_v6, main.server.port, "server.host_v6")?;
        if !v6.ip().is_ipv4() {
            plans.push(HttpListenerPlan {
                id: ListenerId::new("default-http-v6"),
                tcp: true,
                addr: v6,
                tls: false,
                http2: false,
                http3: false,
                ipv6_only: false,
                default_site: None,
                site_ids: site_ids.clone(),
            });
        }
    }

    if main.tls.enabled {
        let https = parse_legacy_bind(&main.server.host, main.tls.port, "tls.port")?;
        plans.push(HttpListenerPlan {
            id: ListenerId::new("default-https"),
            tcp: true,
            addr: https,
            tls: true,
            http2: true,
            http3: false,
            ipv6_only: false,
            default_site: None,
            site_ids: site_ids.clone(),
        });
        if let Some(host_v6) = main.server.host_v6.as_deref() {
            let v6 = parse_legacy_bind(host_v6, main.tls.port, "server.host_v6")?;
            if !v6.ip().is_ipv4() {
                plans.push(HttpListenerPlan {
                    id: ListenerId::new("default-https-v6"),
                    tcp: true,
                    addr: v6,
                    tls: true,
                    http2: true,
                    http3: false,
                    ipv6_only: false,
                    default_site: None,
                    site_ids: site_ids.clone(),
                });
            }
        }
    }

    if main.http3.enabled {
        if !main.tls.enabled {
            // HTTP/3 defaults on, but plain-HTTP deployments stay valid until TLS is enabled.
            return Ok(plans);
        }
        let v4 = parse_legacy_bind(&main.server.host, main.http3.port, "http3.port")?;
        plans.push(HttpListenerPlan {
            id: ListenerId::new("default-http3"),
            tcp: false,
            addr: v4,
            tls: true,
            http2: false,
            http3: true,
            ipv6_only: false,
            default_site: None,
            site_ids: site_ids.clone(),
        });
        if let Some(host_v6) = main.http3.host_v6.as_deref() {
            let v6 = parse_legacy_bind(host_v6, main.http3.port, "http3.host_v6")?;
            if !v6.ip().is_ipv4() {
                plans.push(HttpListenerPlan {
                    id: ListenerId::new("default-http3-v6"),
                    tcp: false,
                    addr: v6,
                    tls: true,
                    http2: false,
                    http3: true,
                    ipv6_only: false,
                    default_site: None,
                    site_ids,
                });
            }
        }
    }

    Ok(plans)
}

/// Wildcard depth a canonical key promises (Phase 02, finding S6c).
///
/// The reversed `matchit` table treated `*.example.com` and `.example.com` as
/// the same pattern; they are not the same promise, so the kind is part of the
/// key's meaning for routing and for validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WildcardKind {
    /// `*.example.com` claims exactly one leading label and never the apex.
    OneLabel,
    /// `.example.com` claims the apex and any depth beneath it.
    AnyDepth,
}

/// Validate and canonicalize one declared domain or wildcard pattern.
///
/// Key building must never silently drop a declared name: a typo that
/// yields no key is a site answering 404 behind a green `configtest`, the
/// exact failure mode this phase removes. The error text is
/// operator-facing; the caller prefixes the site id.
pub fn canonical_domain_key(raw: &str) -> Result<String, String> {
    let canonical = canonical_host_name(raw).ok_or_else(|| {
        format!("{raw}: not a valid host authority (bad port, bracket or character)")
    })?;
    if canonical.contains('*') {
        let wildcard_ok = canonical
            .strip_prefix("*.")
            .or_else(|| canonical.strip_prefix('.'))
            .is_some_and(|suffix| !suffix.is_empty() && !suffix.contains('*'));
        if !wildcard_ok {
            return Err(format!(
                "{raw}: not a wildcard shape; use `*.example.com` for one label or `.example.com` for any depth"
            ));
        }
    }
    if canonical.contains('@')
        || canonical.contains('[')
        || canonical.contains(']')
        || canonical.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "{raw} normalizes to \"{canonical}\", which can never match a request Host"
        ));
    }
    Ok(canonical)
}

/// Canonical vhost keys one site claims (Phase 02 §B).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CanonicalDomainKeys {
    /// Exact keys, `www.`-expanded so apex and `www` stay equivalent.
    pub exact: Vec<String>,
    /// Wildcard keys, keyed by suffix, with the depth they promise.
    pub wildcards: Vec<(String, WildcardKind)>,
}

/// Build the canonical vhost keys for a site's declared domains.
///
/// This is the single key builder: `synvoid_proxy::router` registers exactly
/// these keys as its lookup keys and validation rejects collisions on the same
/// set, so routing and validation cannot drift. Ports, IPv6 brackets, trailing
/// dots and case are canonicalized away, wildcards keep their suffix (with the
/// depth they promise), and the exact set is `www.`-expanded so apex and
/// `www` stay equivalent without rewriting the request host into a lie.
pub fn canonical_domain_keys(domains: &[String]) -> CanonicalDomainKeys {
    let mut keys = CanonicalDomainKeys::default();
    for raw in domains {
        // Routing keys come from validated names; the skip keeps this
        // builder total for callers that skip validation.
        let Ok(canonical) = canonical_domain_key(raw) else {
            continue;
        };
        if let Some(suffix) = canonical.strip_prefix("*.") {
            if !suffix.is_empty() {
                keys.wildcards
                    .push((suffix.to_string(), WildcardKind::OneLabel));
            }
        } else if let Some(suffix) = canonical.strip_prefix('.') {
            if !suffix.is_empty() {
                keys.wildcards
                    .push((suffix.to_string(), WildcardKind::AnyDepth));
            }
        } else if canonical.contains('*') {
            // Only `*.example.com` and `.example.com` are wildcards; any other
            // shape is never a routing key.
            continue;
        } else {
            keys.exact.push(canonical.clone());
            // `www.` equivalence is a DNS-name convention. Expanding an IP
            // literal would fabricate `www.127.0.0.1` and make two distinct
            // literal hosts collide.
            if canonical.parse::<IpAddr>().is_err() {
                match canonical.strip_prefix("www.") {
                    Some(apex) if !apex.is_empty() => keys.exact.push(apex.to_string()),
                    _ => keys.exact.push(format!("www.{canonical}")),
                }
            }
        }
    }
    keys.exact.sort();
    keys.exact.dedup();
    keys.wildcards.sort();
    keys.wildcards.dedup();
    keys
}

/// Canonical vhost keys a site claims: `(exact, wildcard suffixes)`.
///
/// The tuple form is what collision validation compares; the suffix alone is
/// enough there because `*.example.com` and `.example.com` overlap.
fn canonical_site_keys(site: &SiteConfig) -> (Vec<String>, Vec<String>) {
    let keys = canonical_domain_keys(&site.site.domains);
    let wildcard = keys
        .wildcards
        .into_iter()
        .map(|(suffix, _)| suffix)
        .collect();
    (keys.exact, wildcard)
}

/// Reject two sites that claim the same canonical vhost key on one listener.
///
/// Before Phase 02 the second `HashMap::insert` won silently, so an apex and a
/// `www` site (or `example.com` and `example.com:8080` declared by different
/// sites) left one of them unreachable, and `validate_site_membership` only
/// rejected identical first domains. The check is per listener: two sites may
/// still publish the same name on different listeners.
/// Reject a declared domain that cannot become a routing key.
///
/// Returns the operator-facing reason; the caller names the site.
fn validate_declared_domains(site: &SiteConfig) -> Result<(), ConfigValidationError> {
    if site.site.domains.is_empty() {
        return Ok(());
    }
    for raw in &site.site.domains {
        canonical_domain_key(raw).map_err(|message| {
            err(
                "site.domains",
                format!(
                    "site \"{}\" declares \"{}\": {message}",
                    site.site_id(),
                    raw
                ),
            )
        })?;
    }
    let keys = canonical_domain_keys(&site.site.domains);
    if keys.exact.is_empty() && keys.wildcards.is_empty() {
        return Err(err(
            "site.domains",
            format!(
                "site \"{}\" declares no routable domain after canonicalization",
                site.site_id()
            ),
        ));
    }
    Ok(())
}

fn validate_vhost_key_collisions(
    plans: &[HttpListenerPlan],
    sites: &HashMap<String, SiteConfig>,
) -> Result<(), ConfigValidationError> {
    // Validate every site once, in a stable order, before per-listener
    // collision checks: a domain that cannot become a key is an error, not
    // a silently unreachable vhost.
    let mut site_ids: Vec<&String> = sites.keys().collect();
    site_ids.sort();
    for site_id in site_ids {
        if let Some(site) = sites.get(site_id) {
            validate_declared_domains(site)?;
        }
    }
    for plan in plans {
        let mut exact: HashMap<String, String> = HashMap::new();
        let mut wildcard: HashMap<String, String> = HashMap::new();
        for site_id in &plan.site_ids {
            let Some(site) = sites.get(site_id) else {
                continue;
            };
            let owner = site.site_id();
            let (exact_keys, wildcard_keys) = canonical_site_keys(site);
            for (keys, claimed) in [(exact_keys, &mut exact), (wildcard_keys, &mut wildcard)] {
                for key in keys {
                    match claimed.get(&key) {
                        Some(existing) if existing != &owner => {
                            return Err(err(
                                "site.domains",
                                format!(
                                    "dedupe: site \"{existing}\" and site \"{owner}\" both claim \"{key}\"; declare one of them or split the listeners"
                                ),
                            ));
                        }
                        Some(_) => {}
                        None => {
                            claimed.insert(key, owner.clone());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_site_membership(
    main: &MainConfig,
    sites: &HashMap<String, SiteConfig>,
) -> Result<(), ConfigValidationError> {
    let names: HashSet<&str> = main
        .http
        .listeners
        .iter()
        .map(|l| l.name.as_str())
        .collect();
    let mut seen_site_ids: BTreeSet<String> = BTreeSet::new();
    for (id, site) in sites {
        if !seen_site_ids.insert(site.site_id()) {
            return Err(err(
                "site.domains",
                format!(
                    "duplicate site identity '{}' (first domain is the site id)",
                    site.site_id()
                ),
            ));
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for listener in &site.site.listeners {
            if listener.trim().is_empty() {
                return Err(err(
                    "site.listeners",
                    format!("site '{id}' contains an empty listener name"),
                ));
            }
            if !seen.insert(listener.as_str()) {
                return Err(err(
                    "site.listeners",
                    format!("site '{id}' lists listener '{listener}' more than once"),
                ));
            }
            if !names.contains(listener.as_str()) {
                return Err(err(
                    "site.listeners",
                    format!("site '{id}' references unknown listener '{listener}'"),
                ));
            }
        }
        for listener in site.proxy.listener_backends.keys() {
            if !names.contains(listener.as_str()) {
                return Err(err(
                    "site.proxy.listener_backends",
                    format!("site '{id}' references unknown listener '{listener}'"),
                ));
            }
            let is_member = site.site.listeners.is_empty()
                || site.site.listeners.iter().any(|name| name == listener);
            if !is_member {
                return Err(err(
                    "site.proxy.listener_backends",
                    format!(
                        "site '{id}' sets a mesh service override for listener '{listener}' \
                         but is not a member of that listener"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn validate_plan_conflicts(plans: &[HttpListenerPlan]) -> Result<(), ConfigValidationError> {
    for (i, a) in plans.iter().enumerate() {
        for b in plans.iter().skip(i + 1) {
            let tcp_conflict =
                a.tcp && b.tcp && addresses_conflict(a.addr, b.addr, a.ipv6_only, b.ipv6_only);
            if tcp_conflict {
                return Err(err(
                    "http.listeners",
                    format!(
                        "listeners '{}' ({}) and '{}' ({}) claim the same TCP endpoint",
                        a.id, a.addr, b.id, b.addr
                    ),
                ));
            }
            if a.http3 && b.http3 && addresses_conflict(a.addr, b.addr, a.ipv6_only, b.ipv6_only) {
                return Err(err(
                    "http.listeners",
                    format!(
                        "HTTP/3 listeners '{}' ({}) and '{}' ({}) claim the same UDP endpoint",
                        a.id, a.addr, b.id, b.addr
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn external_tcp_addrs(main: &MainConfig) -> Vec<(String, SocketAddr)> {
    let mut out = Vec::new();
    let mut push = |label: String, host: &str, port: u16| {
        if let Ok(ip) = host.parse::<IpAddr>() {
            out.push((label, SocketAddr::new(normalize_ip(ip), port)));
        }
    };

    if main.admin.enabled {
        push(
            "admin".to_string(),
            &main.admin.bind_address,
            main.admin.port,
        );
    }
    if main.metrics.enabled {
        push(
            "metrics".to_string(),
            &main.metrics.bind_address,
            main.metrics.port,
        );
    }
    if main.tcp.enabled {
        for (protocol, config) in &main.tcp.protocols {
            for port in &config.ports {
                push(format!("tcp:{protocol}"), &main.server.host, *port);
                if let Some(host_v6) = main.server.host_v6.as_deref() {
                    push(format!("tcp:{protocol}:v6"), host_v6, *port);
                }
            }
        }
    }
    #[cfg(feature = "dns")]
    if main.dns.enabled {
        push("dns".to_string(), &main.dns.bind_address, main.dns.port);
        if main.dns.dot.enabled {
            push(
                "dns.dot".to_string(),
                &main.dns.dot.bind_address,
                main.dns.dot.port,
            );
        }
        if main.dns.doh.enabled {
            push(
                "dns.doh".to_string(),
                &main.dns.doh.bind_address,
                main.dns.doh.port,
            );
        }
    }
    #[cfg(feature = "mesh")]
    if let Some(mesh) = main.mesh.as_ref().filter(|m| m.enabled) {
        let host = mesh.bind_address.as_deref().unwrap_or(&main.server.host);
        push("mesh".to_string(), host, mesh.port);
    }
    if main.tunnel.enabled {
        if main.tunnel.vpn.enabled {
            push(
                "tunnel.vpn".to_string(),
                &main.tunnel.vpn.bind_address,
                main.tunnel.vpn.port,
            );
        }
        if main.tunnel.quic.enabled {
            push(
                "tunnel.quic".to_string(),
                &main.tunnel.quic.bind_address,
                main.tunnel.quic.port,
            );
        }
    }
    out
}

fn external_udp_addrs(main: &MainConfig) -> Vec<(String, SocketAddr)> {
    let mut out = Vec::new();
    let mut push = |label: String, host: &str, port: u16| {
        if let Ok(ip) = host.parse::<IpAddr>() {
            out.push((label, SocketAddr::new(normalize_ip(ip), port)));
        }
    };
    if main.udp.enabled {
        for (protocol, config) in &main.udp.protocols {
            for port in &config.ports {
                push(format!("udp:{protocol}"), &main.server.host, *port);
                if let Some(host_v6) = main.server.host_v6.as_deref() {
                    push(format!("udp:{protocol}:v6"), host_v6, *port);
                }
            }
        }
    }
    #[cfg(feature = "dns")]
    if main.dns.enabled {
        push("dns".to_string(), &main.dns.bind_address, main.dns.port);
        if main.dns.doq.enabled {
            push(
                "dns.doq".to_string(),
                &main.dns.doq.bind_address,
                main.dns.doq.port,
            );
        }
    }
    #[cfg(feature = "mesh")]
    if let Some(mesh) = main.mesh.as_ref().filter(|m| m.enabled) {
        let host = mesh.bind_address.as_deref().unwrap_or(&main.server.host);
        if let Some(port) = mesh.quic_port {
            push("mesh.quic".to_string(), host, port);
        }
    }
    if main.tunnel.enabled {
        if main.tunnel.vpn.enabled {
            push(
                "tunnel.vpn".to_string(),
                &main.tunnel.vpn.bind_address,
                main.tunnel.vpn.port,
            );
        }
        if main.tunnel.quic.enabled {
            push(
                "tunnel.quic".to_string(),
                &main.tunnel.quic.bind_address,
                main.tunnel.quic.port,
            );
        }
    }
    out
}

fn validate_cross_family(
    main: &MainConfig,
    plans: &[HttpListenerPlan],
) -> Result<(), ConfigValidationError> {
    let tcp = external_tcp_addrs(main);
    let udp = external_udp_addrs(main);
    for plan in plans {
        if plan.tcp {
            for (label, addr) in &tcp {
                if addresses_conflict(plan.addr, *addr, plan.ipv6_only, false) {
                    return Err(err(
                        "http.listeners",
                        format!(
                            "listener '{}' ({}) conflicts with {label} on {}",
                            plan.id, plan.addr, addr
                        ),
                    ));
                }
            }
        }
        if plan.http3 {
            for (label, addr) in &udp {
                if addresses_conflict(plan.addr, *addr, plan.ipv6_only, false) {
                    return Err(err(
                        "http.listeners",
                        format!(
                            "HTTP/3 listener '{}' ({}) conflicts with {label} on {}",
                            plan.id, plan.addr, addr
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// When `[http3].enabled` (default true) and TLS is on, canonical `[[http.listeners]]`
/// TLS sockets also bind QUIC unless the operator set `http3 = false`. Legacy synthesis
/// already adds `default-http3` in [`legacy_plans`].
fn apply_http3_defaults(main: &MainConfig, plans: &mut [HttpListenerPlan]) {
    if !main.http3.enabled || !main.tls.enabled || main.http.listeners.is_empty() {
        return;
    }
    for plan in plans.iter_mut() {
        if plan.tls && plan.tcp && !plan.http3 {
            plan.http3 = true;
        }
    }
}

fn build_plans(
    main: &MainConfig,
    sites: Option<&HashMap<String, SiteConfig>>,
) -> Result<Vec<HttpListenerPlan>, ConfigValidationError> {
    if main.http.listeners.is_empty() {
        return legacy_plans(main, sites);
    }

    let mut names: HashSet<String> = HashSet::new();
    let mut plans = Vec::with_capacity(main.http.listeners.len());
    for config in &main.http.listeners {
        let key = config.name.to_ascii_lowercase();
        if !names.insert(key) {
            return Err(err(
                "http.listeners.name",
                format!(
                    "duplicate listener name '{}' (names are case-insensitive)",
                    config.name
                ),
            ));
        }
        plans.push(parse_listener(config, main, sites)?);
    }
    Ok(plans)
}

/// Validate listener declarations without site membership.
///
/// Called by `MainConfig::validate()`; `configtest` and runtime composition
/// call [`normalize_http_listeners`] with the loaded sites as well.
pub fn validate_listener_declarations(main: &MainConfig) -> Result<(), ConfigValidationError> {
    let plans = build_plans(main, None)?;
    validate_plan_conflicts(&plans)?;
    validate_cross_family(main, &plans)?;
    Ok(())
}

/// Normalize the canonical schema (or synthesize the legacy listeners) into
/// the single runtime listener plan.
pub fn normalize_http_listeners(
    main: &MainConfig,
    sites: &HashMap<String, SiteConfig>,
) -> Result<Vec<HttpListenerPlan>, ConfigValidationError> {
    if !main.http.listeners.is_empty() {
        validate_site_membership(main, sites)?;
    } else if let Some((id, _)) = sites
        .iter()
        .find(|(_, site)| !site.site.listeners.is_empty())
    {
        return Err(err(
            "site.listeners",
            format!(
                "site '{id}' lists listeners but [[http.listeners]] is absent; \
                 declare the process-wide listeners first"
            ),
        ));
    }
    let mut plans = build_plans(main, Some(sites))?;
    apply_http3_defaults(main, &mut plans);
    validate_plan_conflicts(&plans)?;
    validate_cross_family(main, &plans)?;
    validate_vhost_key_collisions(&plans, sites)?;
    Ok(plans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site::UpstreamConfig;

    fn site(domain: &str, listeners: Vec<&str>) -> SiteConfig {
        let mut site = SiteConfig::default();
        site.site.domains = vec![domain.to_string()];
        site.site.listeners = listeners.into_iter().map(String::from).collect();
        site.site.upstream = UpstreamConfig::default();
        site
    }

    fn main_with(listeners: Vec<HttpListenerConfig>) -> MainConfig {
        let mut main = MainConfig::default_config();
        main.http.listeners = listeners;
        main
    }

    fn listener(name: &str, address: &str, port: u16) -> HttpListenerConfig {
        HttpListenerConfig {
            name: name.to_string(),
            address: address.to_string(),
            port,
            tls: false,
            http2: false,
            http3: false,
            default_site: None,
            ipv6_only: false,
        }
    }

    #[test]
    fn two_listeners_normalize() {
        let main = main_with(vec![
            listener("public-http", "0.0.0.0", 8080),
            listener("internal-http", "127.0.0.1", 18081),
        ]);
        let mut sites = HashMap::new();
        sites.insert("example.com".to_string(), site("example.com", vec![]));
        let plans = normalize_http_listeners(&main, &sites).unwrap();
        assert_eq!(plans.len(), 2);
        assert_eq!(plans[0].site_ids, vec!["example.com"]);
        assert_eq!(plans[1].id.as_str(), "internal-http");
    }

    #[test]
    fn http3_defaults_on_and_attaches_to_canonical_tls_listener() {
        let mut main = main_with(vec![HttpListenerConfig {
            tls: true,
            http2: true,
            ..listener("public-https", "127.0.0.1", 8443)
        }]);
        main.tls.enabled = true;
        assert!(main.http3.enabled, "HTTP/3 must default to enabled");
        let mut sites = HashMap::new();
        sites.insert("example.com".to_string(), site("example.com", vec![]));
        let plans = normalize_http_listeners(&main, &sites).unwrap();
        let https = plans
            .iter()
            .find(|p| p.id.as_str() == "public-https")
            .expect("https listener");
        assert!(
            https.http3,
            "canonical TLS listener must gain QUIC when [http3] is on"
        );
    }

    #[test]
    fn http3_default_without_tls_stays_inert() {
        let main = MainConfig::default_config();
        assert!(main.http3.enabled);
        let plans = normalize_http_listeners(&main, &HashMap::new()).unwrap();
        assert!(
            plans.iter().all(|p| !p.http3),
            "plain HTTP configs must stay valid without QUIC listeners"
        );
    }

    #[test]
    fn legacy_tls_enables_synthesized_http3_listener_by_default() {
        let mut main = MainConfig::default_config();
        main.server.host = "127.0.0.1".to_string();
        main.tls.enabled = true;
        main.tls.port = 8443;
        main.http3.port = 8443;
        let plans = normalize_http_listeners(&main, &HashMap::new()).unwrap();
        assert!(plans.iter().any(|p| p.http3 && !p.tcp));
    }

    #[test]
    fn legacy_config_synthesizes_http() {
        let mut main = MainConfig::default_config();
        main.server.host = "127.0.0.1".to_string();
        main.server.port = 8080;
        main.tls.enabled = false;
        main.http3.enabled = false;
        let plans = normalize_http_listeners(&main, &HashMap::new()).unwrap();
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].id.as_str(), "default-http");
        assert_eq!(plans[0].addr.port(), 8080);
    }

    #[test]
    fn duplicate_name_rejected_case_insensitively() {
        let main = main_with(vec![
            listener("Public", "127.0.0.1", 8080),
            listener("public", "127.0.0.1", 8081),
        ]);
        assert!(normalize_http_listeners(&main, &HashMap::new()).is_err());
    }

    #[test]
    fn wildcard_and_concrete_conflict() {
        let main = main_with(vec![
            listener("all", "0.0.0.0", 8080),
            listener("one", "127.0.0.1", 8080),
        ]);
        assert!(normalize_http_listeners(&main, &HashMap::new()).is_err());
    }

    #[test]
    fn https_and_h3_same_port_allowed() {
        let mut main = main_with(vec![
            HttpListenerConfig {
                tls: true,
                http2: true,
                ..listener("https", "0.0.0.0", 443)
            },
            HttpListenerConfig {
                tls: true,
                http3: true,
                ..listener("h3", "127.0.0.1", 1443)
            },
        ]);
        main.tls.enabled = true;
        let mut sites = HashMap::new();
        sites.insert("example.com".to_string(), site("example.com", vec![]));
        assert!(normalize_http_listeners(&main, &sites).is_ok());
    }

    #[test]
    fn plaintext_h2_rejected() {
        let main = main_with(vec![HttpListenerConfig {
            http2: true,
            ..listener("h2c", "127.0.0.1", 8080)
        }]);
        assert!(normalize_http_listeners(&main, &HashMap::new()).is_err());
    }

    #[test]
    fn h3_without_tls_rejected() {
        let main = main_with(vec![HttpListenerConfig {
            http3: true,
            ..listener("h3", "127.0.0.1", 443)
        }]);
        assert!(normalize_http_listeners(&main, &HashMap::new()).is_err());
    }

    #[test]
    fn unknown_site_membership_rejected() {
        let mut main = main_with(vec![listener("public", "127.0.0.1", 8080)]);
        main.http.listeners[0].default_site = Some("example.com".to_string());
        let mut sites = HashMap::new();
        sites.insert(
            "example.com".to_string(),
            site("example.com", vec!["missing"]),
        );
        assert!(normalize_http_listeners(&main, &sites).is_err());
    }

    #[test]
    fn default_site_must_be_member() {
        let mut main = main_with(vec![
            listener("public", "127.0.0.1", 8080),
            listener("other", "127.0.0.1", 8081),
        ]);
        main.http.listeners[0].default_site = Some("example.com".to_string());
        let mut sites = HashMap::new();
        sites.insert(
            "example.com".to_string(),
            site("example.com", vec!["other"]),
        );
        assert!(normalize_http_listeners(&main, &sites).is_err());
    }

    #[test]
    fn listener_without_sites_rejected() {
        let main = main_with(vec![listener("public", "127.0.0.1", 8080)]);
        assert!(normalize_http_listeners(&main, &HashMap::new()).is_err());
    }

    #[test]
    fn http_and_raw_tcp_conflict() {
        let mut main = main_with(vec![listener("public", "127.0.0.1", 8080)]);
        main.tcp.enabled = true;
        main.tcp.protocols.clear();
        main.tcp.protocols.insert(
            "smtp".to_string(),
            crate::network::TcpProtocolConfig {
                ports: vec![8080],
                upstream_format: Some("127.0.0.1:25".to_string()),
                upstream_format_v6: None,
                filter_enabled: None,
                strict_mode: None,
            },
        );
        assert!(normalize_http_listeners(&main, &HashMap::new()).is_err());
    }

    fn two_sites(first: &str, second: &str) -> HashMap<String, SiteConfig> {
        let mut sites = HashMap::new();
        for domain in [first, second] {
            sites.insert(domain.to_string(), site(domain, vec![]));
        }
        sites
    }

    #[test]
    fn config_rejects_apex_and_www_collision() {
        let main = main_with(vec![listener("public", "127.0.0.1", 8080)]);
        let sites = two_sites("example.com", "www.example.com");
        let error = normalize_http_listeners(&main, &sites).unwrap_err();
        assert_eq!(error.field, "site.domains");
        assert!(
            error.message.contains("dedupe:"),
            "message must name the dedupe rule: {}",
            error.message
        );
        assert!(error.message.contains("example.com"));
        assert!(error.message.contains("www.example.com"));
        assert!(error.message.contains("both claim"));
    }

    #[test]
    fn config_dedupes_port_variants() {
        // The shipped workaround enumerated port variants beside every
        // declared name; the port is no longer part of the key, so both
        // spellings collapse into one site key set with no validation error.
        let mut multi = site("example.com", vec![]);
        multi.site.domains = vec!["example.com".to_string(), "example.com:8080".to_string()];
        let (exact, wildcard) = canonical_site_keys(&multi);
        assert_eq!(exact, vec!["example.com", "www.example.com"]);
        assert!(wildcard.is_empty());

        let main = main_with(vec![listener("public", "127.0.0.1", 8080)]);
        let mut sites = HashMap::new();
        sites.insert(multi.site_id(), multi);
        assert!(normalize_http_listeners(&main, &sites).is_ok());
    }

    #[test]
    fn apex_and_www_on_distinct_listeners_is_allowed() {
        // The collision is per listener: the same published name on two
        // different listeners is legal, the same name on one is not.
        let main = main_with(vec![
            listener("one", "127.0.0.1", 8091),
            listener("two", "127.0.0.1", 8092),
        ]);
        let mut sites = HashMap::new();
        let apex = site("example.com", vec!["one"]);
        let www = site("www.example.com", vec!["two"]);
        sites.insert(apex.site_id(), apex);
        sites.insert(www.site_id(), www);
        assert!(normalize_http_listeners(&main, &sites).is_ok());

        let main = main_with(vec![listener("public", "127.0.0.1", 8080)]);
        assert!(
            normalize_http_listeners(&main, &two_sites("example.com", "www.example.com")).is_err()
        );
    }

    #[test]
    fn canonical_authority_applies_phase_02_rules() {
        let with_port = canonical_authority("Example.COM.:8443").unwrap();
        assert_eq!(with_port.host, "example.com");
        assert_eq!(with_port.port, Some(8443));

        let ipv6 = canonical_authority("[::1]:8443").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, Some(8443));
        let ipv6_no_port = canonical_authority("[::1]").unwrap();
        assert_eq!(ipv6_no_port.host, "::1");
        assert_eq!(ipv6_no_port.port, None);

        let trailing = canonical_authority("example.com.").unwrap();
        assert_eq!(trailing.host, "example.com");
        assert_eq!(trailing.port, None);

        assert_eq!(canonical_authority("example.com:abc"), None);
        assert_eq!(canonical_authority("example.com:"), None);
        assert_eq!(canonical_authority("[::1"), None);
        assert_eq!(canonical_authority(""), None);
    }

    #[test]
    fn canonical_host_name_keeps_wildcards_and_drops_ports() {
        assert_eq!(
            canonical_host_name("*.Example.COM."),
            Some("*.example.com".to_string())
        );
        assert_eq!(
            canonical_host_name(".example.com"),
            Some(".example.com".to_string())
        );
        assert_eq!(
            canonical_host_name("example.com:8080"),
            Some("example.com".to_string())
        );
        assert_eq!(canonical_host_name("example.com:notaport"), None);
    }

    #[test]
    fn canonical_domain_keys_separate_wildcard_depth() {
        let keys = canonical_domain_keys(&[
            "*.api.example.com".to_string(),
            ".example.com".to_string(),
            "Example.COM:8080".to_string(),
        ]);
        assert_eq!(
            keys.exact,
            vec!["example.com".to_string(), "www.example.com".to_string()]
        );
        assert_eq!(
            keys.wildcards,
            vec![
                ("api.example.com".to_string(), WildcardKind::OneLabel),
                ("example.com".to_string(), WildcardKind::AnyDepth),
            ]
        );
    }

    #[test]
    fn ip_literal_domains_do_not_expand_www() {
        // `www.` equivalence is a DNS-name rule: expanding a literal would
        // fabricate a host and make two distinct literals collide.
        let keys = canonical_domain_keys(&["127.0.0.1".to_string()]);
        assert_eq!(keys.exact, vec!["127.0.0.1".to_string()]);

        let keys = canonical_domain_keys(&["[::1]:8080".to_string()]);
        assert_eq!(keys.exact, vec!["::1".to_string()]);
    }

    #[test]
    fn declared_domains_that_cannot_route_are_rejected() {
        for bad in [
            "example.com:notaport",
            "*example.com",
            "foo.*.example.com",
            "user@example.com",
        ] {
            assert!(
                canonical_domain_key(bad).is_err(),
                "{bad} must be rejected instead of silently dropped"
            );
        }
        assert_eq!(
            canonical_domain_key("Example.COM.:8080").unwrap(),
            "example.com"
        );
    }
}
