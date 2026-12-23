//! Project Wycheproof signature vectors through the production path:
//! DER `SubjectPublicKeyInfo` (`PublicKey::from_der`), strict DER ECDSA
//! signature (`ecdsa_signature_from_der`) and `PublicKey::verify`.
//!
//! Files are shared with `crypto-core` (`crates/crypto-core/tests/data/
//! wycheproof/`, Apache-2.0, see `LICENSE` and `SOURCE` there). A `valid`
//! vector must verify, an `invalid` one must be refused (malformed DER,
//! BER encodings, wrong values…), an `acceptable` one may go either way.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

#[path = "../../crypto-core/tests/common/json.rs"]
mod json;

use crypto_core::digest::DigestAlgorithm;
use crypto_core::pqc::mldsa::MlDsaParams;
use formats_store::key::PublicKey;
use formats_store::signature::SignatureAlgorithm;
use json::Value;
use std::path::PathBuf;

fn data(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../crypto-core/tests/data/wycheproof")
        .join(file)
}

fn digest(name: &str) -> DigestAlgorithm {
    match name {
        "SHA-256" => DigestAlgorithm::Sha256,
        "SHA-384" => DigestAlgorithm::Sha384,
        "SHA-512" => DigestAlgorithm::Sha512,
        other => panic!("unexpected digest {other}"),
    }
}

/// Runs every vector of `file`: `alg(group)` gives the signature algorithm.
fn run(file: &str, alg: impl Fn(&Value) -> SignatureAlgorithm) {
    let doc = json::load(&data(file));
    let (mut pass, mut reject, mut either) = (0, 0, 0);
    let mut failures = Vec::new();
    for g in doc.arr("testGroups") {
        let key = PublicKey::from_der(&g.hex("publicKeyDer"));
        let a = alg(g);
        for t in g.arr("tests") {
            let ok = key
                .as_ref()
                .is_ok_and(|k| k.verify(&a, &t.hex("msg"), &t.hex("sig")).is_ok());
            match (t.str("result"), ok) {
                ("valid", true) => pass += 1,
                ("invalid", false) => reject += 1,
                ("acceptable", _) => either += 1,
                (r, _) => failures.push(format!(
                    "tcId {} ({r}, {:?}): verify = {ok}",
                    t.u64("tcId"),
                    t.get("comment").and_then(Value::as_str).unwrap_or("")
                )),
            }
        }
    }
    eprintln!("{file}: {pass} valid, {reject} invalid refused, {either} acceptable");
    assert!(failures.is_empty(), "{file}:\n{}", failures.join("\n"));
    assert!(pass > 0);
}

#[test]
fn ecdsa_der_p256_p384() {
    for file in [
        "ecdsa_secp256r1_sha256_test.json",
        "ecdsa_secp384r1_sha384_test.json",
    ] {
        run(file, |g| SignatureAlgorithm::Ecdsa(digest(g.str("sha"))));
    }
}

#[test]
fn rsa_pkcs1v15_spki() {
    for file in [
        "rsa_signature_2048_sha256_test.json",
        "rsa_signature_3072_sha384_test.json",
    ] {
        run(file, |g| SignatureAlgorithm::RsaPkcs1(digest(g.str("sha"))));
    }
}

#[test]
fn eddsa_spki() {
    run("ed25519_test.json", |_| SignatureAlgorithm::Ed25519);
    run("ed448_test.json", |_| SignatureAlgorithm::Ed448);
}

#[test]
fn mldsa_44_spki() {
    // Only the empty-context vectors go through the X.509 path (pure
    // ML-DSA, empty context): the others are covered by `crypto-core`.
    let doc = json::load(&data("mldsa_44_verify_test.json"));
    let (mut pass, mut reject) = (0, 0);
    for g in doc.arr("testGroups") {
        let key = PublicKey::from_der(&g.hex("publicKeyDer"));
        for t in g.arr("tests") {
            if t.hex_opt("ctx").is_some_and(|c| !c.is_empty()) {
                continue;
            }
            let ok = key.as_ref().is_ok_and(|k| {
                k.verify(
                    &SignatureAlgorithm::MlDsa(MlDsaParams::MlDsa44),
                    &t.hex("msg"),
                    &t.hex("sig"),
                )
                .is_ok()
            });
            match t.str("result") {
                "valid" => {
                    assert!(ok, "tcId {}", t.u64("tcId"));
                    pass += 1;
                }
                _ => {
                    assert!(!ok, "tcId {}", t.u64("tcId"));
                    reject += 1;
                }
            }
        }
    }
    assert!(pass > 0 && reject > 0);
}
