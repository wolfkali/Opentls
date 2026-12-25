//! Classic McEliece through the public API: round trips, implicit
//! rejection, strict decoding of keys and ciphertexts. Byte-exact KAT
//! replay is in the module's unit tests.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use crypto_core::Error;
use crypto_core::pqc::{McElieceDecapsKey, McElieceEncapsKey, McElieceParams};

/// The smallest family (fast in tests); the others are covered by the KAT.
const SMALL: [McElieceParams; 2] = [
    McElieceParams::McEliece348864,
    McElieceParams::McEliece348864f,
];

#[test]
fn round_trip() {
    for p in SMALL {
        let k = McElieceDecapsKey::generate(p).unwrap();
        let pk = k.encaps_key().unwrap();
        assert_eq!(pk.as_bytes().len(), p.pk_len());
        assert_eq!(k.to_bytes().expose_secret().len(), p.sk_len());
        let (ct, ss) = pk.encapsulate().unwrap();
        assert_eq!(ct.len(), p.ct_len());
        assert_eq!(
            k.decapsulate(&ct).unwrap().expose_secret(),
            ss.expose_secret()
        );
        // Fresh randomness: another encapsulation differs.
        let (ct2, ss2) = pk.encapsulate().unwrap();
        assert_ne!(ct, ct2);
        assert_ne!(ss.expose_secret(), ss2.expose_secret());

        // Encodings round-trip; the imported key recomputes the same
        // public key.
        let k2 = McElieceDecapsKey::from_bytes(p, k.to_bytes().expose_secret()).unwrap();
        assert_eq!(
            k2.decapsulate(&ct).unwrap().expose_secret(),
            ss.expose_secret()
        );
        assert_eq!(k2.encaps_key().unwrap(), pk);
        let pk2 = McElieceEncapsKey::from_bytes(p, pk.as_bytes()).unwrap();
        assert_eq!(pk2, pk);
        let (ct3, ss3) = pk2.encapsulate().unwrap();
        assert_eq!(
            k.decapsulate(&ct3).unwrap().expose_secret(),
            ss3.expose_secret()
        );
    }
}

#[test]
fn implicit_rejection() {
    let p = McElieceParams::McEliece348864;
    let k = McElieceDecapsKey::from_seed(p, &[5u8; 32]).unwrap();
    let pk = k.encaps_key().unwrap();
    let (ct, ss) = pk.encapsulate().unwrap();
    // Any flipped bit: no error, a different session key, deterministic.
    for i in (0..ct.len()).step_by(7) {
        let mut bad = ct.clone();
        bad[i] ^= 0x10;
        let a = k.decapsulate(&bad).unwrap();
        assert_ne!(a.expose_secret(), ss.expose_secret(), "flip at {i}");
        assert_eq!(
            a.expose_secret(),
            k.decapsulate(&bad).unwrap().expose_secret()
        );
    }
    // All-zero and all-one syndromes are rejected implicitly as well.
    for b in [0x00u8, 0xff] {
        let r = k.decapsulate(&vec![b; p.ct_len()]).unwrap();
        assert_ne!(r.expose_secret(), ss.expose_secret());
    }
    // Another key decapsulates to something else, without error.
    let other = McElieceDecapsKey::from_seed(p, &[6u8; 32]).unwrap();
    assert_ne!(
        other.decapsulate(&ct).unwrap().expose_secret(),
        ss.expose_secret()
    );
}

#[test]
fn malformed_lengths_and_encodings() {
    let p = McElieceParams::McEliece348864;
    let k = McElieceDecapsKey::from_seed(p, &[9u8; 32]).unwrap();
    let pk = k.encaps_key().unwrap();
    let (ct, _) = pk.encapsulate().unwrap();

    // Ciphertext sizes.
    assert_eq!(k.decapsulate(&ct[1..]).unwrap_err(), Error::InvalidLength);
    let mut long = ct.clone();
    long.push(0);
    assert_eq!(k.decapsulate(&long).unwrap_err(), Error::InvalidLength);
    assert_eq!(k.decapsulate(&[]).unwrap_err(), Error::InvalidLength);

    // Public key sizes; cross-parameter refusal.
    let b = pk.as_bytes();
    assert!(McElieceEncapsKey::from_bytes(p, &b[1..]).is_err());
    assert!(McElieceEncapsKey::from_bytes(McElieceParams::McEliece460896, b).is_err());

    // Private key: size, column selection, coefficient of g out of range.
    let sk = k.to_bytes().expose_secret().to_vec();
    assert_eq!(
        McElieceDecapsKey::from_bytes(p, &sk[..sk.len() - 1]).unwrap_err(),
        Error::InvalidLength
    );
    let mut bad = sk.clone();
    bad[32] = 0xfe; // c ≠ 2^32 − 1
    assert_eq!(
        McElieceDecapsKey::from_bytes(p, &bad).unwrap_err(),
        Error::InvalidInput
    );
    let mut bad = sk.clone();
    bad[41] |= 0x10; // g_0 ≥ 2^12
    assert_eq!(
        McElieceDecapsKey::from_bytes(p, &bad).unwrap_err(),
        Error::InvalidInput
    );
    // f set: c must have exactly 32 bits set.
    let pf = McElieceParams::McEliece348864f;
    let kf = McElieceDecapsKey::from_seed(pf, &[9u8; 32]).unwrap();
    let mut skf = kf.to_bytes().expose_secret().to_vec();
    assert_eq!(
        u64::from_le_bytes(skf[32..40].try_into().unwrap()).count_ones(),
        32
    );
    skf[32..40].copy_from_slice(&0xFFFF_FFFFu64.to_le_bytes());
    assert!(McElieceDecapsKey::from_bytes(pf, &skf).is_ok());
    skf[32..40].copy_from_slice(&0x1_FFFF_FFFFu64.to_le_bytes());
    assert_eq!(
        McElieceDecapsKey::from_bytes(pf, &skf).unwrap_err(),
        Error::InvalidInput
    );
}

/// mceliece6960119 is the only family with padding bits (`mt = 1547`,
/// `k = 5413`): non-zero padding is refused (Narrowly Decoded).
#[test]
fn padding_bits_are_refused() {
    let p = McElieceParams::McEliece6960119;
    assert_eq!(p.ct_len(), 194);
    let k = McElieceDecapsKey::from_seed(p, &[1u8; 32]).unwrap();
    let pk = k.encaps_key().unwrap();
    let (ct, ss) = pk.encapsulate().unwrap();
    assert_eq!(
        k.decapsulate(&ct).unwrap().expose_secret(),
        ss.expose_secret()
    );
    let mut bad = ct.clone();
    *bad.last_mut().unwrap() |= 0x80;
    assert_eq!(k.decapsulate(&bad).unwrap_err(), Error::InvalidInput);

    let row = (p.pk_len()) / 1547;
    let mut bpk = pk.as_bytes().to_vec();
    bpk[row - 1] |= 0x80; // last byte of the first row: 5 bits used
    assert_eq!(
        McElieceEncapsKey::from_bytes(p, &bpk).unwrap_err(),
        Error::InvalidInput
    );
    assert!(McElieceEncapsKey::from_bytes(p, pk.as_bytes()).is_ok());
}

#[test]
fn seed_is_deterministic_and_debug_is_redacted() {
    let p = McElieceParams::McEliece348864f;
    let a = McElieceDecapsKey::from_seed(p, &[1u8; 32]).unwrap();
    let b = McElieceDecapsKey::from_seed(p, &[1u8; 32]).unwrap();
    assert_eq!(a.to_bytes().expose_secret(), b.to_bytes().expose_secret());
    let c = McElieceDecapsKey::from_seed(p, &[2u8; 32]).unwrap();
    assert_ne!(a.encaps_key().unwrap(), c.encaps_key().unwrap());
    assert_eq!(format!("{a:?}"), "McElieceDecapsKey(mceliece348864f, ..)");
    assert_eq!(
        format!("{:?}", a.encaps_key().unwrap()),
        "McElieceEncapsKey(mceliece348864f)"
    );
}
