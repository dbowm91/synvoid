//! Signed site-configuration sync across origin peers.
//!
//! `SiteConfigSync` signatures cover a domain-separated, length-prefixed payload
//! that includes the full `config_json` body (empty for tombstones). Receivers
//! verify against the authenticated peer's registered identity key, never the
//! wire-carried `signer_public_key` field (retained for backward compatibility).

/// Domain separator for the signed payload. Changing it invalidates every
/// previously issued signature and is a wire break.
pub const SITE_CONFIG_SYNC_DOMAIN: &str = "site-config-sync-v1";

/// Canonical bytes covered by a `SiteConfigSync` signature.
///
/// Layout (all integers big-endian, every variable-length field prefixed with
/// a `u32` byte length):
///
/// ```text
/// len("site-config-sync-v1") | "site-config-sync-v1"
/// len(site_id)               | site_id
/// config_version (u64)
/// timestamp (u64)
/// len(config_json)           | config_json   // empty for tombstones
/// ```
pub fn site_config_sync_signing_bytes(
    site_id: &str,
    config_version: u64,
    timestamp: u64,
    config_json: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        SITE_CONFIG_SYNC_DOMAIN.len() + site_id.len() + config_json.len() + 32,
    );
    push_len_prefixed(&mut out, SITE_CONFIG_SYNC_DOMAIN.as_bytes());
    push_len_prefixed(&mut out, site_id.as_bytes());
    out.extend_from_slice(&config_version.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    push_len_prefixed(&mut out, config_json);
    out
}

fn push_len_prefixed(out: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_bytes_include_config_body() {
        let without = site_config_sync_signing_bytes("site-a", 1, 9, b"body-a");
        let with_other = site_config_sync_signing_bytes("site-a", 1, 9, b"body-b");
        assert_ne!(
            without, with_other,
            "distinct config bodies must yield distinct signing inputs"
        );

        let tombstone = site_config_sync_signing_bytes("site-a", 2, 9, b"");
        assert_ne!(without, tombstone);
    }

    #[test]
    fn signing_bytes_are_length_prefixed() {
        let a = site_config_sync_signing_bytes("a:b", 1, 7, b"cfg");
        let b = site_config_sync_signing_bytes("a", 1, 7, b"b:cfg");
        assert_ne!(a, b, "field boundaries must be length-prefixed");
    }
}