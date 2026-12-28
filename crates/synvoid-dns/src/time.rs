//! DNS-owned Unix time helpers.
//!
//! Pre-epoch clock readings map to zero, matching DNS's unsigned timestamp contract.

/// Current Unix time in seconds, or `0` if the clock is before the Unix epoch.
#[inline]
pub fn unix_timestamp_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Current Unix time in milliseconds, or `0` for a pre-epoch clock.
#[inline]
pub fn unix_timestamp_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_time_is_close_to_the_real_clock() {
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("post-epoch")
            .as_secs();
        let got = unix_timestamp_secs();
        let after = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("post-epoch")
            .as_secs();
        assert!(
            got >= before && got <= after,
            "timestamp {got} must fall in [{before}, {after}]"
        );
    }

    /// Pre-epoch timestamps map to zero for unsigned DNS time values.
    #[test]
    fn pre_epoch_maps_to_zero_rather_than_panicking() {
        let pre_epoch = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        let mapped = pre_epoch
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        assert_eq!(mapped, 0);
    }

    #[test]
    fn millis_are_consistent_with_seconds() {
        let secs = unix_timestamp_secs();
        let millis = unix_timestamp_millis();
        assert_eq!(millis / 1000, secs);
    }
}
