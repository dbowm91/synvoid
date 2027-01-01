use ml_kem::{Decapsulate, KeyExport};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

const CIPHERTEXT_SIZE: usize = 1568;

/// Single-use ML-KEM-1024 decapsulation key for controlled future protocols.
///
/// The private key is owned by Rust rather than copied into a JavaScript
/// value. WASM memory is not a security boundary against hostile JavaScript.
/// Decapsulation alone does not authenticate the peer or confirm a session.
#[wasm_bindgen]
pub struct MlKem1024Client {
    key: ml_kem::DecapsulationKey1024,
}

impl MlKem1024Client {
    fn from_seed(seed: ml_kem::Seed) -> Self {
        Self {
            key: ml_kem::DecapsulationKey1024::from_seed(seed),
        }
    }

    fn decapsulate_once(self, ciphertext: &[u8]) -> Result<Vec<u8>, &'static str> {
        if ciphertext.len() != CIPHERTEXT_SIZE {
            return Err("invalid ML-KEM-1024 ciphertext length");
        }
        let ciphertext: ml_kem::Ciphertext<ml_kem::MlKem1024> = ciphertext
            .try_into()
            .map_err(|_| "invalid ML-KEM-1024 ciphertext")?;
        Ok(self.key.decapsulate(&ciphertext).as_slice().to_vec())
    }
}

#[wasm_bindgen]
impl MlKem1024Client {
    pub fn generate() -> Result<MlKem1024Client, JsValue> {
        let mut seed = Zeroizing::new([0u8; 64]);
        getrandom::getrandom(&mut *seed)
            .map_err(|_| JsValue::from_str("ML-KEM-1024 key generation failed"))?;
        let seed: ml_kem::Seed = seed
            .as_slice()
            .try_into()
            .map_err(|_| JsValue::from_str("invalid ML-KEM-1024 seed"))?;
        Ok(Self::from_seed(seed))
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.key.encapsulation_key().to_bytes().as_slice().to_vec()
    }

    /// Consume the key even if ciphertext parsing fails. Valid-sized tampered
    /// ciphertext yields an implicit-rejection secret per FIPS 203.
    pub fn decapsulate(self, ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.decapsulate_once(ciphertext).map_err(JsValue::from_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_1024_public_key_and_length_contract() {
        let key = MlKem1024Client::from_seed([0x42; 64].into());
        let other = MlKem1024Client::from_seed([0x42; 64].into());
        assert_eq!(key.public_key().len(), 1568);
        assert_eq!(key.public_key(), other.public_key());
        assert!(key.decapsulate_once(&[0u8; 1088]).is_err());
        assert!(other.decapsulate_once(&[0u8; 1569]).is_err());
    }
}
