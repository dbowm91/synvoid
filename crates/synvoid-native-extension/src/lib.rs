//! Explicit unsafe in-process native extension loading.
//!
//! Shared-library authority lives here, outside the sandboxed WASM runtime.
//! Compile-time gates require this crate and the `unsafe-native-extensions`
//! feature. Runtime gates require enablement, production acknowledgement,
//! allowed paths, symlink/world-writable policy, extension allowlist and hash
//! checks, generation-aware handles, and a separate hot-reload gate.
//!
//! Native code has full host authority and is unsandboxed; `catch_unwind` catches
//! Rust panics only, and undefined behavior can corrupt or crash the process.

pub mod backend;
pub mod error;
pub mod external_seam;
pub mod loader;
pub mod metrics;

pub use backend::{InProcessNativeBackend, NativeExtensionBackend, NativeExtensionHandle};
pub use error::{AxumPluginError, UnsafeNativePluginError};
pub use external_seam::{
    validate_external_host_request, ExternalHostCapabilities, ExternalHostDecision,
    ExternalHostRequest, ExternalSeamError, DEFAULT_EXTERNAL_HOST_MAX_INFLIGHT,
    DEFAULT_EXTERNAL_HOST_TIMEOUT_MS, EXTERNAL_HOST_CONTRACT_VERSION,
    MAX_EXTERNAL_REQUEST_BODY_BYTES, MAX_EXTERNAL_REQUEST_HEADERS_BYTES,
};
pub use loader::{
    create_plugin_library_example, current_generation, drain_audit_events,
    get_global_unsafe_native_config, is_production_env, load_plugin, peek_audit_events,
    record_audit_event, set_global_unsafe_native_config, UnsafeNativeAuditEvent,
    UnsafeNativeAuditEventKind, UnsafeNativeExtension, UnsafeNativeExtensionConfig,
    UnsafeNativeExtensionStatus, UnsafeNativeGlobalStatus, RISK_ACKNOWLEDGEMENT,
};
pub use metrics::{
    record_unsafe_native_extension_load_failed, record_unsafe_native_extension_loaded,
    record_unsafe_native_extension_reloaded, record_unsafe_native_extension_request,
};
