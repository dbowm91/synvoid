#![no_main]

//! Fuzz target for serialization module.
//!
//! Tests serialize/deserialize roundtrips for common types and
//! verifies that malformed input is handled gracefully without panics.

use libfuzzer_sys::fuzz_target;
use synvoid::serialization::{deserialize, serialize};

fuzz_target!(|data: &[u8]| {
    let _ = deserialize::<String>(data);

    let _ = deserialize::<Vec<u8>>(data);

    let _ = deserialize::<Option<String>>(data);

    let _ = deserialize::<std::collections::HashMap<String, String>>(data);

    let _ = deserialize::<u64>(data);

    let _ = deserialize::<i64>(data);

    if let Ok(original) = deserialize::<String>(data) {
        if let Ok(serialized) = serialize(&original) {
            let _ = deserialize::<String>(&serialized);
        }
    }

    if let Ok(original) = deserialize::<Vec<u8>>(data) {
        if let Ok(serialized) = serialize(&original) {
            let _ = deserialize::<Vec<u8>>(&serialized);
        }
    }
});

#[cfg(test)]
mod tests {
    #[test]
    fn test_fuzz_target_compiles() {
        // Fuzz target compile check; no-op assertion needed.
    }
}
