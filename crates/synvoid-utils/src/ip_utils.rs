use std::net::IpAddr;

/// Maps an IP address to a slot index within `[0, num_slots)`.
///
/// Returns `None` if `num_slots` is 0. Uses a power-of-two fast path
/// when `num_slots` is a power of two.
#[inline]
pub fn ip_to_slot(ip: IpAddr, num_slots: usize) -> Option<usize> {
    if num_slots == 0 {
        return None;
    }
    if num_slots.is_power_of_two() {
        let mask = num_slots - 1;
        match ip {
            IpAddr::V4(ipv4) => {
                let octets = ipv4.octets();
                let hash = ((u32::from(octets[0]) << 24)
                    | (u32::from(octets[1]) << 16)
                    | (u32::from(octets[2]) << 8)
                    | u32::from(octets[3]))
                .wrapping_mul(0x9e3779b9);
                Some(((hash >> 16) as usize) & mask)
            }
            IpAddr::V6(ipv6) => {
                let segments = ipv6.segments();
                // Fold all 128 bits. Hashing only segments[0..4] dropped the
                // interface ID, so every address in one /64 shared a single
                // rate-limit bucket and legitimate hosts throttled each other.
                let hi = ((segments[0] as u64) << 48
                    | (segments[1] as u64) << 32
                    | (segments[2] as u64) << 16
                    | segments[3] as u64)
                    .wrapping_mul(0x9e3779b97f4a7c15);
                let lo = ((segments[4] as u64) << 48
                    | (segments[5] as u64) << 32
                    | (segments[6] as u64) << 16
                    | segments[7] as u64)
                    .wrapping_mul(0x9e3779b97f4a7c15);
                let hash = hi ^ lo.rotate_left(32);
                Some(((hash >> 16) as usize) & mask)
            }
        }
    } else {
        match ip {
            IpAddr::V4(ipv4) => {
                let octets = ipv4.octets();
                let hash = ((u32::from(octets[0]) << 24)
                    | (u32::from(octets[1]) << 16)
                    | (u32::from(octets[2]) << 8)
                    | u32::from(octets[3]))
                .wrapping_mul(0x9e3779b9);
                Some((hash as usize) % num_slots)
            }
            IpAddr::V6(ipv6) => {
                let segments = ipv6.segments();
                // Fold all 128 bits. Hashing only segments[0..4] dropped the
                // interface ID, so every address in one /64 shared a single
                // rate-limit bucket and legitimate hosts throttled each other.
                let hi = ((segments[0] as u64) << 48
                    | (segments[1] as u64) << 32
                    | (segments[2] as u64) << 16
                    | segments[3] as u64)
                    .wrapping_mul(0x9e3779b97f4a7c15);
                let lo = ((segments[4] as u64) << 48
                    | (segments[5] as u64) << 32
                    | (segments[6] as u64) << 16
                    | segments[7] as u64)
                    .wrapping_mul(0x9e3779b97f4a7c15);
                let hash = hi ^ lo.rotate_left(32);
                Some((hash as usize) % num_slots)
            }
        }
    }
}

/// Returns seconds since UNIX_EPOCH, defaulting to 0 on error (e.g. clock skew).
#[inline]
pub fn safe_unix_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Returns milliseconds since UNIX_EPOCH, defaulting to 0 on error.
#[inline]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Returns Duration since UNIX_EPOCH, defaulting to zero duration on error.
#[inline]
pub fn safe_unix_duration() -> std::time::Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// Returns seconds since UNIX_EPOCH (alias for safe_unix_timestamp).
#[inline]
pub fn current_timestamp() -> u64 {
    safe_unix_timestamp()
}

/// Returns the first non-loopback IPv4 address found on this machine.
///
/// Explicitly heuristic (Phase 35): binds a UDP socket and `connect()`s it to
/// a public resolver (`8.8.8.8:53`) to observe the local address. No traffic
/// is sent, but the result depends on routing and requires network access.
/// Callers must treat failure as normal (offline/sandboxed hosts).
pub fn get_first_non_loopback_ip() -> Result<std::net::IpAddr, String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| format!("Failed to bind socket: {}", e))?;
    socket
        .connect("8.8.8.8:53")
        .map_err(|e| format!("Failed to connect: {}", e))?;
    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("Failed to get local addr: {}", e))?;
    Ok(local_addr.ip())
}

/// Compares two feed version strings with an approximate, total ordering (not SemVer).
/// Numeric prefixes of dot-separated segments are compared first; if those vectors
/// tie but the raw strings differ, lexical order breaks the tie. Consequently a
/// prerelease suffix compares above the bare release (`1.1-beta` > `1.0`).
/// Do not advertise this as SemVer; it exists for opportunistic feed-version gating.
fn numeric_parts(version: &str) -> Vec<u32> {
    version
        .split('.')
        .enumerate()
        .filter_map(|(index, segment)| {
            let segment = if index == 0 {
                segment.trim_start_matches(['v', 'V'])
            } else {
                segment
            };
            let leading_digits: String = segment
                .chars()
                .take_while(|character| character.is_ascii_digit())
                .collect();
            (!leading_digits.is_empty())
                .then(|| leading_digits.parse().ok())
                .flatten()
        })
        .collect()
}

pub fn is_newer_version(new: &str, current: &str) -> bool {
    if new == current {
        return false;
    }
    let new_parts = numeric_parts(new);
    let current_parts = numeric_parts(current);
    for i in 0..new_parts.len().max(current_parts.len()) {
        let new_part = new_parts.get(i).unwrap_or(&0);
        let current_part = current_parts.get(i).unwrap_or(&0);
        if new_part > current_part {
            return true;
        }
        if new_part < current_part {
            return false;
        }
    }
    new > current
}

#[cfg(test)]
mod tests {
    use super::{ip_to_slot, is_newer_version};
    use std::net::{IpAddr, Ipv6Addr};

    #[test]
    fn version_compare_handles_prerelease_and_date_forms() {
        assert!(is_newer_version("1.10", "1.9"));
        assert!(is_newer_version("1.1-beta", "1.0"));
        assert!(is_newer_version("2026-11-25", "2026-11-24"));
        assert!(!is_newer_version("1.0", "1.0"));
        assert!(is_newer_version("v2", "v1"));
    }

    /// Mirrors `synvoid-rate-limit`'s guard: the two `ip_to_slot` copies must
    /// stay behaviorally identical, and neither may collapse a /64.
    #[test]
    fn hosts_within_one_prefix_64_get_distinct_slots() {
        let base: u128 = 0x2001_0db8_0000_0000;
        let mut seen = std::collections::HashSet::new();
        for i in 0..256u128 {
            let ip = IpAddr::V6(Ipv6Addr::from(base | i));
            seen.insert(ip_to_slot(ip, 65536).unwrap());
        }
        assert_eq!(
            seen.len(),
            256,
            "256 distinct hosts in one /64 must not collapse to one slot"
        );
    }
}
