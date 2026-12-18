//! ML-KEM against `openssl` (OpenSSL 4.0.3): identical bytes.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::*;
use crypto_core::pqc::{MlKemDecapsKey, MlKemEncapsKey, MlKemParams};

const ALL: [MlKemParams; 3] = [
    MlKemParams::MlKem512,
    MlKemParams::MlKem768,
    MlKemParams::MlKem1024,
];

fn pubkey_bytes(spki: &[u8]) -> Vec<u8> {
    der_items(spki)[1].1[1..].to_vec()
}

#[test]
fn mlkem_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for p in ALL {
        for i in 0..3u64 {
            let seed: [u8; 64] = test_bytes(64, 100 * i + p.ek_len() as u64)
                .try_into()
                .unwrap();
            let ours = MlKemDecapsKey::from_seed(p, &seed);
            let key = openssl(
                &[
                    "genpkey",
                    "-algorithm",
                    p.name(),
                    "-pkeyopt",
                    &format!("hexseed:{}", hex(&seed)),
                    "-outform",
                    "DER",
                ],
                b"",
            );
            let kpath = temp_file("mlkem.der", &key);
            let spki = openssl(
                &[
                    "pkey",
                    "-inform",
                    "DER",
                    "-in",
                    kpath.to_str().unwrap(),
                    "-pubout",
                    "-outform",
                    "DER",
                ],
                b"",
            );
            let ppath = temp_file("mlkem-pub.der", &spki);
            assert_eq!(
                hex(ours.encaps_key().as_bytes()),
                hex(&pubkey_bytes(&spki)),
                "{} ek",
                p.name()
            );
            // Encapsulation with forced randomness (ikme): identical ciphertext and
            // secret.
            let m: [u8; 32] = test_bytes(32, i + 7).try_into().unwrap();
            let (c, k) = ours.encaps_key().encapsulate_deterministic(&m).unwrap();
            let ssp = temp_file("ss", b"");
            let ctp = temp_file("ct", b"");
            openssl(
                &[
                    "pkeyutl",
                    "-encap",
                    "-inkey",
                    ppath.to_str().unwrap(),
                    "-keyform",
                    "DER",
                    "-pubin",
                    "-pkeyopt",
                    &format!("hexikme:{}", hex(&m)),
                    "-secret",
                    ssp.to_str().unwrap(),
                    "-out",
                    ctp.to_str().unwrap(),
                ],
                b"",
            );
            assert_eq!(
                hex(&c),
                hex(&std::fs::read(&ctp).unwrap()),
                "{} ct",
                p.name()
            );
            assert_eq!(
                hex(k.expose_secret()),
                hex(&std::fs::read(&ssp).unwrap()),
                "{} ss",
                p.name()
            );
            // OpenSSL decapsulates our ciphertext, and implicit rejection.
            for (label, ct) in [
                ("valid", c.clone()),
                ("tampered", {
                    let mut b = c.clone();
                    b[11] ^= 0x40;
                    b
                }),
            ] {
                let inp = temp_file("ct-in", &ct);
                let out = temp_file("ss-out", b"");
                openssl(
                    &[
                        "pkeyutl",
                        "-decap",
                        "-inkey",
                        kpath.to_str().unwrap(),
                        "-keyform",
                        "DER",
                        "-in",
                        inp.to_str().unwrap(),
                        "-secret",
                        out.to_str().unwrap(),
                    ],
                    b"",
                );
                let ours_k = ours.decapsulate(&ct).unwrap();
                assert_eq!(
                    hex(ours_k.expose_secret()),
                    hex(&std::fs::read(&out).unwrap()),
                    "{} decaps {label}",
                    p.name()
                );
            }
            // Import of the expanded key: hash check.
            let dk = ours.to_bytes();
            assert!(MlKemDecapsKey::from_bytes(p, dk.expose_secret()).is_ok());
            let mut bad = dk.expose_secret().to_vec();
            let k_ = p.ek_len() / 384;
            bad[768 * k_ + 40] ^= 1;
            assert!(MlKemDecapsKey::from_bytes(p, &bad).is_err());
        }
    }
}

#[test]
fn encaps_key_modulus_check() {
    let dk = MlKemDecapsKey::generate(MlKemParams::MlKem768).unwrap();
    let mut ek = dk.encaps_key().as_bytes().to_vec();
    assert!(MlKemEncapsKey::from_bytes(MlKemParams::MlKem768, &ek).is_ok());
    // Coefficient 0xfff ≥ q in the first polynomial.
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    assert!(MlKemEncapsKey::from_bytes(MlKemParams::MlKem768, &ek).is_err());
    assert!(MlKemEncapsKey::from_bytes(MlKemParams::MlKem768, &ek[..100]).is_err());
}
