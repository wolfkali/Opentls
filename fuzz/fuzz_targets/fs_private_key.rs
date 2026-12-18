//! Private keys: PKCS#8 (plain and PBES2-encrypted, low PBKDF2 bounds),
//! PKCS#1, SEC 1, PEM. An accepted key re-encodes and reads back.
#![no_main]

use formats_store::key::PrivateKey;
use formats_store::pkcs5::DecryptLimits;
use libfuzzer_sys::fuzz_target;

/// Bounds kept low: the target measures parsing, not PBKDF2.
const LIMITS: DecryptLimits = DecryptLimits {
    max_pbkdf2_iterations: 16,
    max_total_pbkdf2_iterations: 64,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(k) = PrivateKey::from_der(data) {
        let der = k.to_der().expect("accepted key cannot be re-encoded");
        PrivateKey::from_der(der.expose_secret()).expect("re-encoding unreadable");
    }
    let _ = PrivateKey::from_encrypted_der_with_limits(data, b"pw", &LIMITS);
    let _ = PrivateKey::from_pem(data);
    let _ = formats_store::pkcs1::decode_private(data);
    let _ = formats_store::sec1::decode_private(data, None);
});
