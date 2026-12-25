//! HQC (specification v5.1) through the public API: encapsulation /
//! decapsulation round trips for the three parameter sets, encodings,
//! implicit rejection of modified ciphertexts, strict lengths and key
//! checks. Byte-exact KAT replay is in the module's unit tests.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use crypto_core::Error;
use crypto_core::pqc::{HqcDecapsKey, HqcEncapsKey, HqcParams};

const ALL: [HqcParams; 3] = [HqcParams::Hqc1, HqcParams::Hqc3, HqcParams::Hqc5];

#[test]
fn encaps_decaps_round_trip() {
    for p in ALL {
        let dk = HqcDecapsKey::generate(p).unwrap();
        let ek = dk.encaps_key();
        assert_eq!(ek.as_bytes().len(), p.ek_len());
        assert_eq!(ek.params(), p);
        let (ct, ss) = ek.encapsulate().unwrap();
        assert_eq!(ct.len(), p.ct_len());
        assert_eq!(
            dk.decapsulate(&ct).unwrap().expose_secret(),
            ss.expose_secret()
        );
        // Randomised: fresh m and salt.
        let (ct2, ss2) = ek.encapsulate().unwrap();
        assert_ne!(ct, ct2);
        assert_ne!(ss.expose_secret(), ss2.expose_secret());

        // Encodings round-trip.
        let ek2 = HqcEncapsKey::from_bytes(p, ek.as_bytes()).unwrap();
        assert_eq!(ek2, ek);
        let sk = dk.to_bytes();
        assert_eq!(sk.expose_secret().len(), p.dk_len());
        let dk2 = HqcDecapsKey::from_bytes(p, sk.expose_secret()).unwrap();
        assert_eq!(dk2.encaps_key(), ek);
        assert_eq!(
            dk2.decapsulate(&ct2).unwrap().expose_secret(),
            ss2.expose_secret()
        );
    }
}

#[test]
fn deterministic_paths() {
    let p = HqcParams::Hqc1;
    let a = HqcDecapsKey::from_seed(p, &[5u8; 32]);
    let b = HqcDecapsKey::from_seed(p, &[5u8; 32]);
    assert_eq!(a.encaps_key(), b.encaps_key());
    // The seed binds the parameter set: other sets give unrelated keys.
    let c = HqcDecapsKey::from_seed(HqcParams::Hqc3, &[5u8; 32]);
    assert_ne!(
        &a.encaps_key().as_bytes()[..32],
        &c.encaps_key().as_bytes()[..32]
    );
    let ek = a.encaps_key();
    let (c1, s1) = ek
        .encapsulate_deterministic(&[1u8; 16], &[2u8; 16])
        .unwrap();
    let (c2, s2) = ek
        .encapsulate_deterministic(&[1u8; 16], &[2u8; 16])
        .unwrap();
    assert_eq!(c1, c2);
    assert_eq!(s1.expose_secret(), s2.expose_secret());
    // Wrong message length.
    assert_eq!(
        ek.encapsulate_deterministic(&[1u8; 32], &[2u8; 16])
            .unwrap_err(),
        Error::InvalidLength
    );
}

#[test]
fn implicit_rejection_on_modified_ciphertext() {
    for p in ALL {
        let dk = HqcDecapsKey::from_seed(p, &[9u8; 32]);
        let ek = dk.encaps_key();
        let (ct, ss) = ek.encapsulate().unwrap();
        let mut seen = Vec::new();
        // Flips in u, in v, in the salt and in the unused bits of u.
        let n_bytes = p.ek_len() - 32;
        for (i, bit) in [
            (0usize, 0x01u8),
            (n_bytes / 2, 0x80),
            (n_bytes - 1, 0x80),
            (n_bytes + 3, 0x04),
            (p.ct_len() - 20, 0x10),
            (p.ct_len() - 1, 0x01),
        ] {
            let mut bad = ct.clone();
            bad[i] ^= bit;
            let k = dk.decapsulate(&bad).unwrap();
            assert_ne!(k.expose_secret(), ss.expose_secret(), "{} at {i}", p.name());
            // Deterministic pseudo-random key, distinct per ciphertext.
            assert_eq!(
                dk.decapsulate(&bad).unwrap().expose_secret(),
                k.expose_secret()
            );
            seen.push(*k.expose_secret());
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 6);
        // Another key rejects implicitly too.
        let other = HqcDecapsKey::from_seed(p, &[10u8; 32]);
        assert_ne!(
            other.decapsulate(&ct).unwrap().expose_secret(),
            ss.expose_secret()
        );
    }
}

#[test]
fn malformed_lengths_are_refused() {
    for p in ALL {
        let dk = HqcDecapsKey::from_seed(p, &[1u8; 32]);
        let ek = dk.encaps_key();
        let (ct, _) = ek.encapsulate().unwrap();
        for len in [0, ct.len() - 1, ct.len() + 1] {
            let mut c = ct.clone();
            c.resize(len, 0);
            assert_eq!(dk.decapsulate(&c).unwrap_err(), Error::InvalidLength);
        }
        let e = ek.as_bytes();
        for len in [0, e.len() - 1, e.len() + 1] {
            let mut b = e.to_vec();
            b.resize(len, 0);
            assert_eq!(
                HqcEncapsKey::from_bytes(p, &b).unwrap_err(),
                Error::InvalidLength
            );
        }
        for len in [0, 31, 33, 64] {
            assert_eq!(
                HqcDecapsKey::from_bytes(p, &vec![0u8; len]).unwrap_err(),
                Error::InvalidLength
            );
        }
        // Unused high bits of s set: refused (one encoding per key).
        let mut b = e.to_vec();
        *b.last_mut().unwrap() |= 0x80;
        assert_eq!(
            HqcEncapsKey::from_bytes(p, &b).unwrap_err(),
            Error::InvalidInput
        );
        // Cross-parameter sizes refused.
        for q in ALL {
            if q != p {
                assert!(HqcEncapsKey::from_bytes(q, e).is_err());
                assert_eq!(
                    dk.decapsulate(&vec![0u8; q.ct_len()]).unwrap_err(),
                    Error::InvalidLength
                );
            }
        }
    }
}

#[test]
fn debug_output_is_redacted() {
    let dk = HqcDecapsKey::from_seed(HqcParams::Hqc5, &[0xAB; 32]);
    let s = format!("{dk:?}");
    assert_eq!(s, "HqcDecapsKey(HQC-5, ..)");
    assert_eq!(format!("{:?}", dk.encaps_key()), "HqcEncapsKey(HQC-5)");
}
