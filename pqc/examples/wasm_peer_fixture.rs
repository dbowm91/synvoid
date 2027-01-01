use pqc::{MlKem768, PublicKey};
use std::io::{self, Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut key = Vec::new();
    io::stdin()
        .take((MlKem768::PUBLIC_KEY_SIZE + 1) as u64)
        .read_to_end(&mut key)?;
    let key = PublicKey::from_bytes(&key)?;
    let (ciphertext, secret) = MlKem768::encapsulate(&key)?;
    let mut output = io::stdout().lock();
    output.write_all(ciphertext.as_bytes())?;
    output.write_all(secret.as_bytes())?;
    Ok(())
}
