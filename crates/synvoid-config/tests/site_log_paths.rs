//! Two sites declaring one `[logging] path` are rejected at load, naming both
//! site ids (corrective phase 04, decision D-C4 = A). Two writers on one file
//! interleave lines and overwrite each other's rotated segments, and per-site
//! validation cannot see the collision because it is a property of the
//! assembled table.

use std::collections::HashMap;
use std::path::Path;

use synvoid_config::site::SiteConfig;
use synvoid_config::site_log_paths::duplicate_site_log_paths;
use synvoid_config::ConfigManager;

const UPSTREAM: &str = "[site.upstream]\ndefault = \"http://localhost:3000\"\n";

fn site(domain: &str, log_path: Option<&str>) -> SiteConfig {
    let logging = match log_path {
        Some(path) => format!("\n[logging]\npath = \"{path}\"\n"),
        None => String::new(),
    };
    let toml = format!("[site]\ndomains = [\"{domain}\"]\n\n{UPSTREAM}{logging}");
    SiteConfig::from_toml_str(&toml).unwrap_or_else(|error| panic!("{domain} must parse: {error}"))
}

#[test]
fn duplicate_site_log_paths_are_rejected() {
    let mut sites = HashMap::new();
    sites.insert(
        "blog".to_string(),
        site("blog.example", Some("/var/log/synvoid/shared.access.log")),
    );
    sites.insert(
        "shop".to_string(),
        site("shop.example", Some("/var/log/synvoid/shared.access.log")),
    );

    let duplicates = duplicate_site_log_paths(&sites);
    assert_eq!(
        duplicates.len(),
        1,
        "one shared path, one report: {duplicates:?}"
    );
    assert_eq!(duplicates[0].path, "/var/log/synvoid/shared.access.log");
    assert_eq!(
        duplicates[0].sites,
        vec!["blog".to_string(), "shop".to_string()]
    );

    let message = duplicates[0].message();
    assert!(message.contains("`blog`"), "{message}");
    assert!(message.contains("`shop`"), "{message}");
    assert!(
        message.contains("/var/log/synvoid/shared.access.log"),
        "{message}"
    );
}

#[test]
fn distinct_paths_and_sites_without_a_path_are_not_duplicates() {
    let mut sites = HashMap::new();
    sites.insert(
        "blog".to_string(),
        site("blog.example", Some("/var/log/blog.access.log")),
    );
    sites.insert(
        "shop".to_string(),
        site("shop.example", Some("/var/log/shop.access.log")),
    );
    sites.insert("docs".to_string(), site("docs.example", None));
    sites.insert("wiki".to_string(), site("wiki.example", None));
    assert!(duplicate_site_log_paths(&sites).is_empty());
}

#[test]
fn discovery_rejects_both_sites_that_share_a_log_path() {
    let dir = tempfile::tempdir().expect("temp config dir");
    let sites_dir = dir.path().join("sites");
    std::fs::create_dir_all(&sites_dir).expect("create sites dir");
    for (file, domain) in [
        ("blog.toml", "blog.example"),
        ("shop.toml", "shop.example"),
    ] {
        write_site_file(
            &sites_dir.join(file),
            domain,
            "/var/log/synvoid/shared.access.log",
        );
    }

    let mut manager = ConfigManager::new(dir.path().to_path_buf());
    let results = manager.discover_sites();

    for site_id in ["blog.example", "shop.example"] {
        let (_, result) = results
            .iter()
            .find(|(id, _)| id == site_id)
            .unwrap_or_else(|| panic!("{site_id} must be reported"));
        let error = result
            .as_ref()
            .expect_err("a shared log path must reject the site");
        assert!(
            error.contains("blog.example") && error.contains("shop.example"),
            "{error}"
        );
        assert!(
            error.contains("/var/log/synvoid/shared.access.log"),
            "{error}"
        );
    }
    assert!(
        manager.sites.is_empty(),
        "neither site is served while the collision stands: {:?}",
        manager.sites.keys().collect::<Vec<_>>()
    );
}

fn write_site_file(path: &Path, domain: &str, log_path: &str) {
    let toml = format!(
        "[site]\ndomains = [\"{domain}\"]\n\n{UPSTREAM}\n[logging]\npath = \"{log_path}\"\n"
    );
    std::fs::write(path, toml).expect("write site file");
}
