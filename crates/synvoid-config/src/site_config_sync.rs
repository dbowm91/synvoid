//! Site identifier → on-disk filename mapping for synced and local site configs.

use std::path::{Path, PathBuf};

/// Produce a single-segment filename stem from a site id.
///
/// Dots, slashes, and backslashes are normalized to underscores so a synced id
/// cannot escape the sites directory via path separators.
pub fn site_filename_for_id(site_id: &str) -> String {
    site_id
        .chars()
        .map(|c| match c {
            '.' | '/' | '\\' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect()
}

/// Path to the TOML file for `site_id` under `sites_dir`.
pub fn site_config_path(sites_dir: &Path, site_id: &str) -> PathBuf {
    sites_dir.join(format!("{}.toml", site_filename_for_id(site_id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_filename_sanitizes_slashes_and_dots() {
        assert_eq!(site_filename_for_id("example.com"), "example_com");
        assert_eq!(site_filename_for_id("../evil"), "___evil");
        assert_eq!(site_filename_for_id("a/b\\c"), "a_b_c");
    }

    #[test]
    fn site_config_path_stays_under_sites_dir() {
        let dir = Path::new("/var/config/sites");
        let path = site_config_path(dir, "../../etc/passwd");
        assert_eq!(
            path,
            PathBuf::from("/var/config/sites/______etc_passwd.toml")
        );
        assert!(path.starts_with(dir));
    }
}
