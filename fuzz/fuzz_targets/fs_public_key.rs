//! Public keys: SPKI and bare PKCS#1. An accepted key re-encodes and
//! reads back.
#![no_main]

use formats_store::key::PublicKey;
use formats_store::spki::SubjectPublicKeyInfo;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(spki) = SubjectPublicKeyInfo::parse(data) {
        let _ = spki.key_bytes();
    }
    if let Ok(k) = PublicKey::from_der(data) {
        let der = k.to_der().expect("accepted key cannot be re-encoded");
        PublicKey::from_der(&der).expect("re-encoding unreadable");
    }
    let _ = formats_store::pkcs1::decode_public(data);
    let _ = PublicKey::from_pem(data);
});
