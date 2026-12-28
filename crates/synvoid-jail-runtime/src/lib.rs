//! Child-side WASM/YARA jail services and entry points. The protocol lives in
//! `synvoid-jail-protocol`; parent supervision and exe-dir-only binary
//! resolution live in `synvoid-ipc`.
//!
//! Jail startup captures stdio, applies required isolation, then serves framed
//! IPC. Logs use stderr; stdout is reserved for frames. Each binary links only
//! its own engine, and this crate does not depend on root, supervisor, admin,
//! or mesh implementation paths.

pub mod headers;
pub mod sandbox_entry;
#[cfg(feature = "wasm")]
pub mod wasm_service;
#[cfg(feature = "yara")]
pub mod yara_service;

pub use headers::headers_to_guest_json;
#[cfg(feature = "wasm")]
pub use sandbox_entry::run_wasm_jail_main;
#[cfg(feature = "yara")]
pub use sandbox_entry::run_yara_jail_main;
pub use sandbox_entry::{
    init_jail_logging_stderr, JAIL_PERMIT_NO_SANDBOX_ENV, JAIL_RUNTIME_VERSION,
};
#[cfg(feature = "wasm")]
pub use wasm_service::WasmJailService;
#[cfg(feature = "yara")]
pub use yara_service::YaraJailService;
