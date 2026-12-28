//! DNS adapters for the keystore HSM contract.
//!
//! PKCS#11 establishment failures fail closed; they never fall back to software keys.

pub use synvoid_dnssec_keystore::hsm::{
    HsmAlgorithm as HsmKeyAlgorithm, HsmConfig as KeystoreHsmConfig, HsmError, HsmManager,
    HsmProvider as KeystoreHsmProvider, HsmSigner, SoftHsm,
};
#[cfg(feature = "hsm")]
pub use synvoid_dnssec_keystore::Pkcs11Hsm;

pub use synvoid_dnssec_keystore::hsm::HsmAlgorithm as Algorithm;

/// Convert DNS runtime HSM values into the keystore config without logging PIN material.
pub fn keystore_config_from_runtime(
    config: &crate::runtime_config::HsmRuntimeConfig,
) -> KeystoreHsmConfig {
    let provider = match config.provider {
        crate::runtime_config::HsmProviderRuntime::Pkcs11 => KeystoreHsmProvider::Pkcs11,
        crate::runtime_config::HsmProviderRuntime::Soft => KeystoreHsmProvider::Soft,
    };
    // Preserve the caller's fail-closed requirement so DNS and the keystore cannot disagree.
    KeystoreHsmConfig::from_string_parts(
        config.enabled,
        provider,
        config.module_path.clone(),
        config.slot_id,
        config.pin.clone(),
        config.key_label.clone(),
        config.key_id.clone(),
        config.require_hsm,
    )
}

/// Back-compat backend enum: PKCS#11 variant only exists with the `hsm`
/// feature; software is always available.
pub enum HsmBackend {
    #[cfg(feature = "hsm")]
    Pkcs11(Pkcs11Hsm),
    Soft(SoftHsm),
}
