//! Local wall-clock helper for key validity and rotation timestamps.
//!
//! Timestamps are `u64` Unix seconds; a pre-epoch clock returns zero.

/// Current Unix timestamp in seconds.
///
/// Returns `0` (with a warning) if the system clock reads before the Unix
/// epoch, mirroring the historical `synvoid-core` helper this replaces.
pub(crate) fn now_secs() -> u64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(e) => {
            tracing::warn!("SystemTime before UNIX EPOCH: {e}; returning 0");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_secs_is_plausible() {
        assert!(now_secs() > 1_769_000_000);
    }
}
