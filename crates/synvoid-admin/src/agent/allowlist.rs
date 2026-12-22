//! Upstream allowlist checks for agent site deploy.

/// Returns true when `upstream` is allowed by at least one allowlist entry.
///
/// Entries are prefix matches on the normalized upstream string after trimming.
/// Operators should list explicit origins, e.g. `http://127.0.0.1:3000`.
pub fn upstream_allowed(upstream: &str, allowlist: &[String]) -> bool {
    let upstream = upstream.trim();
    if upstream.is_empty() {
        return false;
    }
    allowlist
        .iter()
        .any(|prefix| upstream.starts_with(prefix.trim()))
}

/// Reject site configs that introduce disallowed upstreams for agents.
pub fn site_proxy_upstream(site: &synvoid_config::site::SiteConfig, allowlist: &[String]) -> bool {
    if !upstream_allowed(&site.site.upstream.default, allowlist) {
        return false;
    }
    for url in site.site.upstream.routes.values() {
        if !upstream_allowed(url, allowlist) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_match_allows_loopback() {
        let list = vec!["http://127.0.0.1".to_string()];
        assert!(upstream_allowed("http://127.0.0.1:8080/app", &list));
        assert!(!upstream_allowed("http://evil.example", &list));
    }
}
