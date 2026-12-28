//! Postcard serialization helpers for IPC and QUIC message payloads.
//!
//! ```rust
//! use synvoid_utils::serialization::{serialize, deserialize};
//!
//! let value = 42u32;
//! let data = serialize(&value).unwrap();
//! let round_trip = deserialize::<u32>(&data).unwrap();
//! assert_eq!(round_trip, value);
//! ```

use std::io::{self, ErrorKind};

/// Serialize a value to bytes using postcard
pub fn serialize<T: serde::Serialize>(value: &T) -> io::Result<Vec<u8>> {
    postcard::to_allocvec(value).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

/// Deserialize bytes to a value using postcard
pub fn deserialize<T: serde::de::DeserializeOwned>(data: &[u8]) -> io::Result<T> {
    postcard::from_bytes(data).map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))
}

/// Zero-copy deserialization using rkyv.
/// Returns a reference to the archived data, avoiding allocation and copying.
pub fn deserialize_rkyv<'a, T>(data: &'a [u8]) -> io::Result<&'a rkyv::Archived<T>>
where
    T: rkyv::Archive,
    T::Archived: rkyv::Portable
        + for<'b> rkyv::bytecheck::CheckBytes<
            rkyv::rancor::Strategy<
                rkyv::validation::Validator<
                    rkyv::validation::archive::ArchiveValidator<'b>,
                    rkyv::validation::shared::SharedValidator,
                >,
                rkyv::rancor::Error,
            >,
        >,
{
    rkyv::access::<rkyv::Archived<T>, rkyv::rancor::Error>(data)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("rkyv check failed: {}", e)))
}

/// Serialize for untrusted data (external sources like QUIC mesh)
/// Currently same as serialize - postcard handles this well
pub fn serialize_checked<T: serde::Serialize>(value: &T) -> io::Result<Vec<u8>> {
    serialize(value)
}

/// Deserialize for untrusted data (external sources like QUIC mesh)
/// Currently same as deserialize
pub fn deserialize_checked<T: serde::de::DeserializeOwned>(data: &[u8]) -> io::Result<T> {
    deserialize(data)
}

/// Legacy API compatibility using postcard
pub fn serialize_bincode<T: serde::Serialize>(value: &T) -> io::Result<Vec<u8>> {
    serialize(value)
}

/// Legacy API compatibility using postcard
pub fn deserialize_bincode<T: serde::de::DeserializeOwned>(data: &[u8]) -> io::Result<T> {
    deserialize(data)
}

/// Get serialized size
pub fn serialized_size<T: serde::Serialize>(value: &T) -> io::Result<usize> {
    let bytes = serialize(value)?;
    Ok(bytes.len())
}
