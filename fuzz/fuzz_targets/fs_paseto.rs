//! PASETO tokens: `v5.local` decryption and `v5` / `v6.public`
//! verification with fixed keys; no panic on any token.
#![no_main]

use formats_store::paseto::{self, LocalKey, SecretKey, Version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(token) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(k) = LocalKey::new(&[7; 32]) {
        let _ = paseto::decrypt(&k, token, None, b"");
    }
    for v in [Version::V5, Version::V6] {
        if let Ok(pk) = SecretKey::from_seed(v, &[9; 32]).public_key() {
            let _ = paseto::verify(&pk, token, None, b"");
        }
    }
});
