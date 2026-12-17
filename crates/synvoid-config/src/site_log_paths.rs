//! Cross-site validation for per-site access-log paths.
//!
//! [`crate::site::SiteLoggingConfig::validate`] sees one site at a time, so it
//! cannot notice that two sites name the same file: that is a property of the
//! assembled site table. Two writers on one path interleave lines and fight
//! over rotation, so the collision is rejected at load instead of being served
//! (corrective phase 04, decision D-C4 = A; audit finding C5).

use std::collections::{BTreeMap, HashMap};

use crate::site::SiteConfig;

/// One `[logging] path` declared by more than one site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateSiteLogPath {
    /// The path as configured (trimmed), shared by every id in `sites`.
    pub path: String,
    /// Site ids declaring it, sorted so the report is stable between runs.
    pub sites: Vec<String>,
}

impl DuplicateSiteLogPath {
    /// The text `configtest`, the reload report and
    /// [`crate::ConfigManager::load_site`] show the operator. It names every
    /// site involved and the path.
    pub fn message(&self) -> String {
        let ids: Vec<String> = self.sites.iter().map(|id| format!("`{id}`")).collect();
        let joined = match ids.len() {
            0 | 1 => ids.join(""),
            2 => format!("{} and {}", ids[0], ids[1]),
            _ => format!(
                "{} and {}",
                ids[..ids.len() - 1].join(", "),
                ids[ids.len() - 1]
            ),
        };
        format!(
            "sites {joined} declare the same [logging] path `{path}`; give each site its own file, because two writers on one file interleave lines and overwrite each other's rotated segments",
            path = self.path
        )
    }
}

/// Every path declared by two or more sites, ordered by path.
///
/// The predicate is [`crate::site::SiteLoggingConfig::has_own_path`]: a site
/// without a `path` keeps the global sink and participates in no collision.
pub fn duplicate_site_log_paths(sites: &HashMap<String, SiteConfig>) -> Vec<DuplicateSiteLogPath> {
    let mut by_path: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (site_id, site) in sites {
        if let Some(path) = site.logging.own_path() {
            by_path.entry(path).or_default().push(site_id.clone());
        }
    }

    by_path
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(path, mut ids)| {
            ids.sort();
            DuplicateSiteLogPath {
                path: path.to_string(),
                sites: ids,
            }
        })
        .collect()
}

/// The first collision message for a site table, if any.
///
/// Used where one error is enough (a `ConfigManager` load or reload) rather
/// than the whole report.
pub fn first_duplicate_site_log_path(sites: &HashMap<String, SiteConfig>) -> Option<String> {
    duplicate_site_log_paths(sites)
        .into_iter()
        .next()
        .map(|duplicate| duplicate.message())
}
