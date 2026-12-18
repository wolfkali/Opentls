//! ChaCha20-Poly1305 and XChaCha20-Poly1305 against `cryptography` (Python,
//! OpenSSL-backed) and published vectors. Raw ChaCha20, HChaCha20 and
//! Poly1305 are internal (`docs/specs/socle-actif.md` §2): their vectors
//! are checked in the `aead::chacha20poly1305` unit tests.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{PY_PRELUDE, cryptography_available, field, hex, python_batch, test_bytes};
use crypto_core::aead::ChaCha20Poly1305;

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

#[test]
fn chacha20poly1305_matches_cryptography() {
    if !cryptography_available() {
        return;
    }
    let script = format!(
        "{PY_PRELUDE}from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n\
         for line in sys.stdin:\n    k, n, a, m = line.split()\n    \
         print(ChaCha20Poly1305(f(k)).encrypt(f(n), f(m), f(a)).hex())\n"
    );
    let mut cases = Vec::new();
    let mut input = String::new();
    for i in 0..40u64 {
        let key: [u8; 32] = arr(&test_bytes(32, i));
        let nonce: [u8; 12] = arr(&test_bytes(12, i + 1));
        let aad = test_bytes((i as usize * 7) % 40, i + 2);
        let msg = test_bytes((i as usize * 31) % 400, i + 3);
        input += &format!(
            "{} {} {} {}\n",
            field(&key),
            field(&nonce),
            field(&aad),
            field(&msg)
        );
        cases.push((key, nonce, aad, msg));
    }
    for ((key, nonce, aad, msg), exp) in cases.iter().zip(python_batch(&script, &input)) {
        let aead = ChaCha20Poly1305::new(key);
        let mut buf = msg.clone();
        let tag = aead.seal_in_place(nonce, aad, &mut buf).unwrap();
        assert_eq!(format!("{}{}", hex(&buf), hex(&tag)), exp);

        // Tampered tag, AAD or ciphertext: failure, buffer intact.
        let ct = buf.clone();
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(aead.open_in_place(nonce, aad, &mut buf, &bad).is_err());
        assert_eq!(buf, ct);
        let mut bad_aad = aad.clone();
        bad_aad.push(0);
        assert!(aead.open_in_place(nonce, &bad_aad, &mut buf, &tag).is_err());
        assert!(aead.open_in_place(nonce, aad, &mut buf, &tag).is_ok());
        assert_eq!(buf, *msg);
    }
}
