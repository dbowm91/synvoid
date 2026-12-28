//! Compatibility facade over `synvoid-jail-runtime`.
//!
//! Canonical owner: `synvoid_jail_runtime::WasmJailService`. This root module
//! is a pure re-export so existing `synvoid::sandbox::` paths compile; new code
//! imports `synvoid_jail_runtime` directly. Root must not reintroduce engine
//! implementation here (enforced by `jail_runtime_boundary` repo guards).

pub use synvoid_jail_runtime::WasmJailService;
