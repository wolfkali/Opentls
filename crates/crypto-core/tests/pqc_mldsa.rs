//! ML-DSA against `openssl` (OpenSSL 4.0.3): byte-identical keys and
//! deterministic signatures.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::*;
use crypto_core::pqc::{MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey};

const ALL: [MlDsaParams; 3] = [
    MlDsaParams::MlDsa44,
    MlDsaParams::MlDsa65,
    MlDsaParams::MlDsa87,
];

#[test]
fn mldsa_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for p in ALL {
        for i in 0..2u64 {
            let xi: [u8; 32] = test_bytes(32, 300 * i + p.pk_len() as u64)
                .try_into()
                .unwrap();
            let ours = MlDsaPrivateKey::from_seed(p, &xi);
            let key = openssl(
                &[
                    "genpkey",
                    "-algorithm",
                    p.name(),
                    "-pkeyopt",
                    &format!("hexseed:{}", hex(&xi)),
                    "-outform",
                    "DER",
                ],
                b"",
            );
            let kpath = temp_file("mldsa.der", &key);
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
            for (msg, ctx) in [
                (test_bytes(0, 1), Vec::new()),
                (test_bytes(100, 2), vec![1u8, 2, 3]),
                (test_bytes(1000, 3), vec![0xaa; 255]),
            ] {
                let msgp = temp_file("mldsa.msg", &msg);
                let mut args = vec![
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
                ];
                let ctxopt = format!("hexcontext-string:{}", hex(&ctx));
                if !ctx.is_empty() {
                    args.extend(["-pkeyopt", &ctxopt]);
                }
                let theirs = openssl(&args, b"");
                let sig = ours.sign(&msg, &ctx, true).unwrap();
                assert_eq!(
                    hex(&sig),
                    hex(&theirs),
                    "{} signature ctx={}",
                    p.name(),
                    ctx.len()
                );
                ours.public_key().verify(&msg, &ctx, &sig).unwrap();
                // Randomized signature verified by OpenSSL.
                let rnd_sig = ours.sign(&msg, &ctx, false).unwrap();
                let sigp = temp_file("mldsa.sig", &rnd_sig);
                let mut v = vec![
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
                ];
                if !ctx.is_empty() {
                    v.extend(["-pkeyopt", &ctxopt]);
                }
                assert!(try_openssl(&v, b"").is_some(), "{} OpenSSL check", p.name());
            }
        }
    }
}

#[test]
fn mldsa_rejects_tampering() {
    for p in ALL {
        let k = MlDsaPrivateKey::generate(p).unwrap();
        let sig = k.sign(b"msg", b"ctx", false).unwrap();
        let pk = MlDsaPublicKey::from_bytes(p, k.public_key().as_bytes()).unwrap();
        pk.verify(b"msg", b"ctx", &sig).unwrap();
        assert!(pk.verify(b"msh", b"ctx", &sig).is_err());
        assert!(pk.verify(b"msg", b"", &sig).is_err());
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(pk.verify(b"msg", b"ctx", &bad).is_err());
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] = 0xff; // hint counter out of bounds
        assert!(pk.verify(b"msg", b"ctx", &bad).is_err());
        assert!(pk.verify(b"msg", b"ctx", &sig[..sig.len() - 1]).is_err());
        assert!(k.sign(b"m", &[0u8; 256], true).is_err());
    }
}

/// Deterministic OpenSSL signature with extra options.
fn openssl_sign(kpath: &std::path::Path, input: &[u8], extra: &[&str]) -> Vec<u8> {
    let inp = temp_file("mldsa.in", input);
    let mut args = vec![
        "pkeyutl",
        "-sign",
        "-rawin",
        "-inkey",
        kpath.to_str().unwrap(),
        "-keyform",
        "DER",
        "-in",
        inp.to_str().unwrap(),
        "-pkeyopt",
        "deterministic:1",
    ];
    for e in extra {
        args.extend(["-pkeyopt", e]);
    }
    openssl(&args, b"")
}

/// `message-encoding:0` (internal interface) and `mu:1` (external μ) against
/// OpenSSL; signing an external μ equals signing the original message.
#[test]
fn mldsa_raw_and_external_mu_match_openssl() {
    if !openssl_available() {
        return;
    }
    for p in ALL {
        let xi: [u8; 32] = test_bytes(32, 7 + p.pk_len() as u64).try_into().unwrap();
        let ours = MlDsaPrivateKey::from_seed(p, &xi);
        let key = openssl(
            &[
                "genpkey",
                "-algorithm",
                p.name(),
                "-pkeyopt",
                &format!("hexseed:{}", hex(&xi)),
                "-outform",
                "DER",
            ],
            b"",
        );
        let kpath = temp_file("mldsa.der", &key);
        let msg = test_bytes(123, 9);
        let ctx = [5u8, 6, 7];
        // Internal interface.
        let raw = ours.sign_raw(&msg, true).unwrap();
        let theirs = openssl_sign(&kpath, &msg, &["message-encoding:0"]);
        assert_eq!(hex(&raw), hex(&theirs), "{} raw", p.name());
        ours.public_key().verify_raw(&msg, &raw).unwrap();
        assert!(ours.public_key().verify(&msg, &[], &raw).is_err());
        // External μ.
        let mu = ours.public_key().external_mu(&msg, &ctx).unwrap();
        let sig_mu = ours.sign_mu(&mu, true).unwrap();
        assert_eq!(hex(&sig_mu), hex(&ours.sign(&msg, &ctx, true).unwrap()));
        let theirs = openssl_sign(&kpath, &mu, &["mu:1"]);
        assert_eq!(hex(&sig_mu), hex(&theirs), "{} mu", p.name());
        ours.public_key().verify_mu(&mu, &sig_mu).unwrap();
        ours.public_key().verify(&msg, &ctx, &sig_mu).unwrap();
    }
}
