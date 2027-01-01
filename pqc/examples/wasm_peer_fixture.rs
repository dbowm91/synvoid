use pqc::{MlKem1024, MlKem768, PublicKey};
use std::io::{self, Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let variant = std::env::args().nth(1);
    let size = match variant.as_deref() {
        None => MlKem768::PUBLIC_KEY_SIZE,
        Some("1024") => MlKem1024::PUBLIC_KEY_SIZE,
        Some(_) => return Err("unsupported fixture variant".into()),
    };
    let mut key = Vec::new();
    io::stdin()
        .take((size + 1) as u64)
        .read_to_end(&mut key)?;
    let key = PublicKey(key);
    let (ciphertext, secret) = match variant.as_deref() {
        None => MlKem768::encapsulate(&key)?,
        Some("1024") => MlKem1024::encapsulate(&key)?,
        Some(_) => unreachable!(),
    };
    let mut output = io::stdout().lock();
    output.write_all(ciphertext.as_bytes())?;
    output.write_all(secret.as_bytes())?;
    Ok(())
}
