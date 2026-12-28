#![no_main]

//! Fuzz target for serialization roundtrips.
//!
//! Feeds arbitrary byte slices into postcard deserialization for common
//! types (String, Vec\<u8\>, HashMap, integers) and verifies that
//! serialize/deserialize roundtrips do not panic on malformed input.

use libfuzzer_sys::fuzz_target;
use synvoid::serialization::{deserialize, serialize};

fuzz_target!(|data: &[u8]| {
    // Test postcard deserialization with various message types
    // These should all handle malformed input gracefully

    let _ = deserialize::<String>(data);

    let _ = deserialize::<Vec<u8>>(data);

    let _ = deserialize::<Option<String>>(data);

    // Test deserializing as std::collections::HashMap<String, String>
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
