//! Merkle Tree Certificates log side (experimental): persisted CA and
//! witness states must load without panicking. The digest check comes
//! first, so the input is also tried re-sealed with its own SHA-256 to
//! reach the parser; one fixed key is used, so that inputs carrying its
//! public key get past the key check. Whatever loads re-encodes to the same
//! bytes.
#![no_main]

use std::sync::OnceLock;

use crypto_core::digest::Sha256;
use formats_store::key::{KeySpec, PrivateKey};
use libfuzzer_sys::fuzz_target;
use pki_x509::experimental::mtc::state::{decode_ca, decode_witness, encode_ca, encode_witness};

/// PKCS#8 DER of the fixed Ed25519 key (fuzzing only).
fn key_der() -> &'static Option<Vec<u8>> {
    static K: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    K.get_or_init(|| {
        let k = PrivateKey::generate(KeySpec::Ed25519).ok()?;
        Some(k.to_der().ok()?.expose_secret().to_vec())
    })
}

fn key() -> Option<PrivateKey> {
    PrivateKey::from_der(key_der().as_deref()?).ok()
}

fuzz_target!(|data: &[u8]| {
    let mut sealed = data.to_vec();
    sealed.extend_from_slice(&Sha256::digest(data));
    for input in [data, sealed.as_slice()] {
        if let Some(k) = key() {
            if let Ok(ca) = decode_ca(input, k) {
                assert_eq!(encode_ca(&ca).expect("re-encode"), input);
            }
        }
        if let Some(k) = key() {
            if let Ok(w) = decode_witness(input, k) {
                assert_eq!(encode_witness(&w).expect("re-encode"), input);
            }
        }
    }
});
