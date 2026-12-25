//! FN-DSA (Falcon round 3) through the public API: sign / verify for both
//! parameter sets, encodings, tampering, strict decoding of keys and
//! signatures. Byte-exact KAT replay is in the module's unit tests.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use crypto_core::pqc::{FnDsaParams, FnDsaPrivateKey, FnDsaPublicKey};

const ALL: [FnDsaParams; 2] = [FnDsaParams::FnDsa512, FnDsaParams::FnDsa1024];

#[test]
fn sign_verify_round_trip() {
    for p in ALL {
        let k = FnDsaPrivateKey::generate(p).unwrap();
        let pk = k.public_key();
        assert_eq!(pk.as_bytes().len(), p.pk_len());
        let sig = k.sign(b"message").unwrap();
        assert_eq!(sig.len(), p.sig_len());
        pk.verify(b"message", &sig).unwrap();
        assert!(pk.verify(b"messagf", &sig).is_err());
        // Randomised: two signatures differ (fresh salt).
        assert_ne!(sig, k.sign(b"message").unwrap());

        // Encodings round-trip.
        let sk = k.to_bytes();
        assert_eq!(sk.expose_secret().len(), p.sk_len());
        let k2 = FnDsaPrivateKey::from_bytes(p, sk.expose_secret()).unwrap();
        assert_eq!(k2.public_key(), pk);
        let pk2 = FnDsaPublicKey::from_bytes(p, pk.as_bytes()).unwrap();
        pk2.verify(b"message", &k2.sign(b"message").unwrap())
            .unwrap();

        // Cross-parameter refusal.
        let other = if p == FnDsaParams::FnDsa512 {
            FnDsaParams::FnDsa1024
        } else {
            FnDsaParams::FnDsa512
        };
        assert!(FnDsaPublicKey::from_bytes(other, pk.as_bytes()).is_err());
        assert!(FnDsaPrivateKey::from_bytes(other, sk.expose_secret()).is_err());
    }
}

#[test]
fn tampered_signatures_are_refused() {
    let p = FnDsaParams::FnDsa512;
    let k = FnDsaPrivateKey::from_seed(p, &[3u8; 48]);
    let pk = k.public_key();
    let sig = k.sign(b"m").unwrap();
    // Any flipped bit in the header, salt or compressed s2.
    for i in (0..sig.len()).step_by(17) {
        let mut s = sig.clone();
        s[i] ^= 0x01;
        assert!(pk.verify(b"m", &s).is_err(), "flip at {i}");
    }
    // Wrong lengths (the padded format is fixed-size).
    assert!(pk.verify(b"m", &sig[..sig.len() - 1]).is_err());
    let mut long = sig.clone();
    long.push(0);
    assert!(pk.verify(b"m", &long).is_err());
    assert!(pk.verify(b"m", &[]).is_err());
    // Non-zero padding: find the end of the compressed s2 (last nonzero
    // byte) and set a bit after it.
    let last = sig.iter().rposition(|&b| b != 0).unwrap();
    if last + 1 < sig.len() {
        let mut s = sig.clone();
        *s.last_mut().unwrap() = 1;
        assert!(pk.verify(b"m", &s).is_err());
    }
    // Header with another logn / format.
    for h in [0x30u8 + 10, 0x20 + 9, 0x50 + 9, 0x00] {
        let mut s = sig.clone();
        s[0] = h;
        assert!(pk.verify(b"m", &s).is_err());
    }
}

#[test]
fn strict_key_decoding() {
    let p = FnDsaParams::FnDsa512;
    let k = FnDsaPrivateKey::from_seed(p, &[9u8; 48]);
    let pk = k.public_key().as_bytes().to_vec();
    let sk = k.to_bytes().expose_secret().to_vec();

    // Public key: header, length, coefficient >= q.
    let mut bad = pk.clone();
    bad[0] = 0x0a;
    assert!(FnDsaPublicKey::from_bytes(p, &bad).is_err());
    assert!(FnDsaPublicKey::from_bytes(p, &pk[..pk.len() - 1]).is_err());
    let mut bad = pk.clone();
    bad.push(0);
    assert!(FnDsaPublicKey::from_bytes(p, &bad).is_err());
    let mut bad = pk.clone();
    bad[1] = 0xff;
    bad[2] |= 0xfc; // first 14-bit coefficient = 16383 >= q
    assert!(FnDsaPublicKey::from_bytes(p, &bad).is_err());

    // Private key: header, length, forbidden value -2^(bits-1) (f uses 6
    // bits: 0b100000 in the first coefficient), inconsistent basis.
    let mut bad = sk.clone();
    bad[0] = 0x59 + 1;
    assert!(FnDsaPrivateKey::from_bytes(p, &bad).is_err());
    assert!(FnDsaPrivateKey::from_bytes(p, &sk[..sk.len() - 1]).is_err());
    let mut bad = sk.clone();
    bad[1] = (bad[1] & 0x03) | 0x80;
    assert!(FnDsaPrivateKey::from_bytes(p, &bad).is_err());
    // A modified F no longer satisfies fG - gF = q: G falls out of range
    // or the key is refused; never a silently different valid key with
    // the same public key.
    let mut bad = sk.clone();
    let i = 1 + 6 * 64 + 5 * 64 + 10;
    bad[i] ^= 0x01;
    if let Ok(k2) = FnDsaPrivateKey::from_bytes(p, &bad) {
        let sig = k2.sign(b"m").unwrap();
        assert!(k.public_key().verify(b"m", &sig).is_err());
    }
    // All-zero key: f not invertible.
    let mut zero = vec![0u8; p.sk_len()];
    zero[0] = 0x59;
    assert!(FnDsaPrivateKey::from_bytes(p, &zero).is_err());
}

#[test]
fn seed_is_deterministic() {
    for p in ALL {
        let a = FnDsaPrivateKey::from_seed(p, &[1u8; 48]);
        let b = FnDsaPrivateKey::from_seed(p, &[1u8; 48]);
        assert_eq!(a.to_bytes().expose_secret(), b.to_bytes().expose_secret());
        let c = FnDsaPrivateKey::from_seed(p, &[2u8; 48]);
        assert_ne!(a.public_key(), c.public_key());
    }
}
