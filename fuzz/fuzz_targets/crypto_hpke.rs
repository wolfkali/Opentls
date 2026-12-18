//! HPKE receiver (RFC 9180 base mode, the ECH-internal suites): arbitrary
//! encapsulated keys and ciphertexts never panic and are never accepted
//! (an acceptance would be a forgery); a context set up to the receiver's
//! own public key round-trips and refuses a tampered ciphertext.
#![no_main]

use crypto_core::hpke::{Aead, Kdf, Kem, PrivateKey, Suite, setup_base_receiver, setup_base_sender};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let kem = [Kem::X25519Sha256, Kem::P256Sha256][usize::from(sel & 1)];
    let kdf = [Kdf::HkdfSha256, Kdf::HkdfSha384, Kdf::HkdfSha512][usize::from(sel >> 1) % 3];
    let aead = [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305][usize::from(sel >> 3) % 3];
    let suite = Suite { kem, kdf, aead };
    let Ok(sk) = PrivateKey::generate(kem) else { return };
    // Arbitrary encapsulated key (sometimes of the right length).
    let enc_len = if sel & 0x40 == 0 { kem.enc_len() } else { rest.len().min(kem.enc_len() + 1) };
    let (enc, ct) = rest.split_at(enc_len.min(rest.len()));
    let mut enc = enc.to_vec();
    if sel & 0x40 == 0 {
        enc.resize(kem.enc_len(), 0);
    }
    if let Ok(mut r) = setup_base_receiver(suite, &enc, &sk, b"info") {
        assert!(r.open(b"aad", ct).is_err(), "arbitrary HPKE ciphertext accepted");
    }
    // Authentic exchange with the same payload as plaintext.
    let (enc, mut s) = setup_base_sender(suite, &sk.public_key(), b"info").expect("sender setup");
    let mut r = setup_base_receiver(suite, &enc, &sk, b"info").expect("receiver setup");
    let c = s.seal(b"aad", ct).expect("seal");
    let mut bad = c.clone();
    if let Some(b) = bad.get_mut(usize::from(sel) % c.len().max(1)) {
        *b ^= 1;
        assert!(r.open(b"aad", &bad).is_err(), "tampered HPKE ciphertext accepted");
    }
    assert_eq!(r.open(b"aad", &c).expect("authentic ciphertext"), ct, "HPKE round trip mismatch");
});
