//! SLH-DSA against `openssl` (OpenSSL 4.0.3): all 12 parameter sets,
//! byte-identical keys and deterministic signatures.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::*;
use crypto_core::pqc::{SlhDsaParams, SlhDsaPrivateKey, SlhDsaPublicKey};

fn check(p: SlhDsaParams) {
    let seed = test_bytes(3 * p.n(), p.sig_len() as u64);
    let ours = SlhDsaPrivateKey::from_seed(p, &seed).unwrap();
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
    let kpath = temp_file("slh.der", &key);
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
    let pk = &der_items(&spki)[1].1[1..];
    assert_eq!(
        hex(ours.public_key().as_bytes()),
        hex(pk),
        "{} pk",
        p.name()
    );
    let msg = test_bytes(77, 5);
    let ctx = [9u8, 8, 7];
    let msgp = temp_file("slh.msg", &msg);
    let theirs = openssl(
        &[
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            kpath.to_str().unwrap(),
            "-keyform",
            "DER",
            "-in",
            msgp.to_str().unwrap(),
            "-pkeyopt",
            "deterministic:1",
            "-pkeyopt",
            "hexcontext-string:090807",
        ],
        b"",
    );
    let sig = ours.sign(&msg, &ctx, true).unwrap();
    assert_eq!(sig.len(), p.sig_len());
    assert!(
        sig == theirs,
        "{}: deterministic signature differs from OpenSSL",
        p.name()
    );
    let pkk = SlhDsaPublicKey::from_bytes(p, pk).unwrap();
    pkk.verify(&msg, &ctx, &sig).unwrap();
    assert!(pkk.verify(&msg, &[], &sig).is_err());
    let mut bad = sig.clone();
    bad[sig.len() / 2] ^= 1;
    assert!(pkk.verify(&msg, &ctx, &bad).is_err());
    // Randomized signature verified by OpenSSL.
    let rnd = ours.sign(&msg, &ctx, false).unwrap();
    let sigp = temp_file("slh.sig", &rnd);
    assert!(
        try_openssl(
            &[
                "pkeyutl",
                "-verify",
                "-rawin",
                "-inkey",
                kpath.to_str().unwrap(),
                "-keyform",
                "DER",
                "-in",
                msgp.to_str().unwrap(),
                "-sigfile",
                sigp.to_str().unwrap(),
                "-pkeyopt",
                "hexcontext-string:090807"
            ],
            b""
        )
        .is_some(),
        "{} OpenSSL verify",
        p.name()
    );
}

#[test]
fn slhdsa_fast_variants_match_openssl() {
    if !openssl_available() {
        return;
    }
    for p in SlhDsaParams::ALL
        .into_iter()
        .filter(|p| p.name().ends_with('f'))
    {
        check(p);
    }
}

/// "s" variants (slow to sign): only one in debug mode.
#[test]
fn slhdsa_small_variants_match_openssl() {
    if !openssl_available() {
        return;
    }
    let all: Vec<_> = SlhDsaParams::ALL
        .into_iter()
        .filter(|p| p.name().ends_with('s'))
        .collect();
    let chosen = if cfg!(debug_assertions) {
        &all[..1]
    } else {
        &all[..]
    };
    for &p in chosen {
        check(p);
    }
}

/// `message-encoding:0` (internal interface) against OpenSSL.
#[test]
fn slhdsa_raw_encoding_matches_openssl() {
    if !openssl_available() {
        return;
    }
    let p = SlhDsaParams::Sha2_128f;
    let seed = test_bytes(3 * p.n(), 11);
    let ours = SlhDsaPrivateKey::from_seed(p, &seed).unwrap();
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
    let kpath = temp_file("slhraw.der", &key);
    let msg = test_bytes(50, 12);
    let msgp = temp_file("slhraw.msg", &msg);
    let theirs = openssl(
        &[
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            kpath.to_str().unwrap(),
            "-keyform",
            "DER",
            "-in",
            msgp.to_str().unwrap(),
            "-pkeyopt",
            "deterministic:1",
            "-pkeyopt",
            "message-encoding:0",
        ],
        b"",
    );
    let sig = ours.sign_raw(&msg, true).unwrap();
    assert_eq!(hex(&sig), hex(&theirs));
    ours.public_key().verify_raw(&msg, &sig).unwrap();
    assert!(ours.public_key().verify(&msg, &[], &sig).is_err());
}
