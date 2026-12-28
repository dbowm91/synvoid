#![no_main]

//! Fuzzes operator config parsing and validation through the production
//! in-memory entry points shared with file loaders. Inputs over 16 KiB or
//! shorter than two bytes are skipped to bound TOML allocation; the leading
//! byte selects main or site config parsing. Invalid UTF-8 is skipped, and
//! accepted inputs must not panic, access the filesystem, create sockets, or
//! allocate without bound.

use libfuzzer_sys::fuzz_target;
use synvoid_config::{MainConfig, SiteConfig};

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > 16384 {
        return;
    }
    let text = match std::str::from_utf8(&data[1..]) {
        Ok(s) => s,
        Err(_) => return,
    };
    match data[0] % 2 {
        0 => {
            let _ = MainConfig::from_toml_str(text);
        }
        _ => {
            let _ = SiteConfig::from_toml_str(text);
        }
    }
});

#[cfg(test)]
mod tests {
    #[test]
    fn test_fuzz_target_compiles() {}
}
