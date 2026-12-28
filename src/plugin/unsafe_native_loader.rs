//! Pure-facade re-export of the canonical unsafe native loader.
//!
//! Loading authority lives in `synvoid-native-extension` and is re-exported
//! through `synvoid_plugin_runtime::unsafe_native_loader`; this module holds no
//! loading logic. Without `unsafe-native-extensions`, loading reports
//! `Unsupported`.

pub use synvoid_plugin_runtime::unsafe_native_loader::UnsafeNativeExtension;
pub use synvoid_plugin_runtime::unsafe_native_loader::UnsafeNativeExtensionStatus;

/// Load an unsafe native extension, delegating entirely to the runtime facade.
pub fn load_plugin_full(
    path: &std::path::Path,
    allowed_dirs: &[String],
    expected_hash: Option<&str>,
) -> Result<UnsafeNativeExtension, super::UnsafeNativePluginError> {
    synvoid_plugin_runtime::unsafe_native_loader::load_plugin(path, allowed_dirs, expected_hash)
}
