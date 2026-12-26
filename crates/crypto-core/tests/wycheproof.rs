//! Project Wycheproof vectors (C2SP/wycheproof `testvectors_v1`, vendored
//! in `tests/data/wycheproof/`, Apache-2.0, see the `LICENSE` and `SOURCE`
//! files there).
//!
//! Each file is run in full. A `valid` vector must be accepted with the
//! expected output, an `invalid` one must be refused (producing a
//! different output counts as a failure, not as a refusal), and an
//! `acceptable` one may go either way but must never produce a wrong
//! output. Vectors whose parameters the OpenTLS policy refuses (SHA-1,
//! nonces other than 96 bits for ChaCha20-Poly1305, …) are counted as
//! skipped with a reason, and the refusal itself is asserted.
//!
//! ECDSA (DER signatures) runs in `formats-store` (`tests/wycheproof.rs`),
//! where the strict DER signature parser lives.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

#[path = "common/json.rs"]
mod json;

use crypto_core::Error;
use crypto_core::aead::{AesGcm, AesGcmSiv, ChaCha20Poly1305};
use crypto_core::cipher::{Aes, keywrap};
use crypto_core::curve448::{Ed448PublicKey, Ed448Variant, X448PrivateKey};
use crypto_core::curve25519::{Ed25519PublicKey, Ed25519Variant, X25519PrivateKey};
use crypto_core::digest::{DigestAlgorithm, hash};
use crypto_core::ec::{EcCurve, EcPrivateKey, EcPublicKey};
use crypto_core::kdf::hkdf;
use crypto_core::mac::HmacAny;
use crypto_core::pqc::mldsa::{MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey};
use crypto_core::pqc::mlkem::{MlKemDecapsKey, MlKemParams};
use crypto_core::rsa::{PssSaltLen, RsaPrivateKey, RsaPublicKey};
use json::Value;
use std::path::PathBuf;

/// Outcome of one vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Accepted, with the expected output.
    Pass,
    /// Accepted, but with a different output (always a failure).
    Wrong,
    /// Refused.
    Reject,
    /// Parameters refused by the OpenTLS policy or not expressible in the
    /// API (reason).
    Skip(&'static str),
}
use Verdict::{Pass, Reject, Skip, Wrong};

fn data(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/wycheproof")
        .join(file)
}

/// Runs every vector of `file` through `f(group, test)`; panics with the
/// list of failures. Returns the number of skipped vectors.
fn run(file: &str, mut f: impl FnMut(&Value, &Value) -> Verdict) -> usize {
    let doc = json::load(&data(file));
    let (mut pass, mut reject, mut accept_any, mut skipped) = (0, 0, 0, 0);
    let mut failures = Vec::new();
    for g in doc.arr("testGroups") {
        for t in g.arr("tests") {
            let id = t.u64("tcId");
            let expected = t.str("result");
            let v = f(g, t);
            match (expected, v) {
                (_, Skip(_)) => skipped += 1,
                ("valid", Pass) => pass += 1,
                ("invalid", Reject) => reject += 1,
                ("acceptable", Pass | Reject) => accept_any += 1,
                _ => failures.push(format!(
                    "tcId {id} ({expected}, {:?}): {v:?}",
                    t.get("comment").and_then(Value::as_str).unwrap_or("")
                )),
            }
        }
    }
    eprintln!(
        "{file}: {pass} valid passed, {reject} invalid refused, \
         {accept_any} acceptable, {skipped} skipped"
    );
    assert!(
        failures.is_empty(),
        "{file}: {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(pass > 0, "{file}: no valid vector ran");
    skipped
}

/// `true` if `r` produced exactly `expected`.
fn verdict_eq<T: AsRef<[u8]>>(r: Result<T, Error>, expected: &[u8]) -> Verdict {
    match r {
        Ok(out) if out.as_ref() == expected => Pass,
        Ok(_) => Wrong,
        Err(_) => Reject,
    }
}

/// Signature verification result.
fn verdict_ok(r: Result<(), Error>) -> Verdict {
    if r.is_ok() { Pass } else { Reject }
}

/// Wycheproof hash name to the OpenTLS digest; the refused ones (SHA-1,
/// SHA-224, truncated SHA-2) must be refused by name.
fn digest(name: &str) -> Option<DigestAlgorithm> {
    let ours = match name {
        "SHA-256" => DigestAlgorithm::Sha256,
        "SHA-384" => DigestAlgorithm::Sha384,
        "SHA-512" => DigestAlgorithm::Sha512,
        "SHA3-256" => DigestAlgorithm::Sha3_256,
        "SHA3-384" => DigestAlgorithm::Sha3_384,
        "SHA3-512" => DigestAlgorithm::Sha3_512,
        other => {
            assert!(
                matches!(
                    DigestAlgorithm::from_name(other),
                    Err(Error::Prohibited { .. })
                ),
                "{other} should be refused by the policy"
            );
            return None;
        }
    };
    assert_eq!(DigestAlgorithm::from_name(name).ok(), Some(ours));
    Some(ours)
}

fn digest_of(alg: DigestAlgorithm, msg: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; alg.output_len()];
    hash(alg, msg, &mut out).unwrap();
    out
}

/// Big-endian integer without its leading zero bytes.
fn strip(v: &[u8]) -> &[u8] {
    let i = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    &v[i..]
}

// ---------------------------------------------------------------------------
// AEAD
// ---------------------------------------------------------------------------

/// Common AEAD logic: `open` and (for valid vectors) `seal` must match.
fn aead_verdict(
    t: &Value,
    seal: impl FnOnce(&mut [u8]) -> Result<[u8; 16], Error>,
    open: impl FnOnce(&mut [u8], &[u8]) -> Result<(), Error>,
) -> Verdict {
    let (msg, ct, tag) = (t.hex("msg"), t.hex("ct"), t.hex("tag"));
    let mut buf = ct.clone();
    let opened = match open(&mut buf, &tag) {
        Ok(()) if buf == msg => Pass,
        Ok(()) => Wrong,
        Err(_) => Reject,
    };
    if opened != Pass || t.str("result") != "valid" {
        return opened;
    }
    let mut buf = msg;
    match seal(&mut buf) {
        Ok(full) if buf == ct && full.get(..tag.len()) == Some(&tag[..]) => Pass,
        Ok(_) => Wrong,
        Err(_) => Reject,
    }
}

#[test]
fn aes_gcm() {
    run("aes_gcm_test.json", |_, t| {
        let (key, iv, aad) = (t.hex("key"), t.hex("iv"), t.hex("aad"));
        let Ok(aes) = Aes::new(&key) else {
            return Reject;
        };
        let gcm = AesGcm::new(aes);
        aead_verdict(
            t,
            |b| gcm.seal_in_place(&iv, &aad, b),
            |b, tag| gcm.open_in_place(&iv, &aad, b, tag),
        )
    });
}

#[test]
fn chacha20_poly1305() {
    let skipped = run("chacha20_poly1305_test.json", |_, t| {
        let (key, iv, aad, tag) = (t.hex("key"), t.hex("iv"), t.hex("aad"), t.hex("tag"));
        let Ok(key) = <[u8; 32]>::try_from(&key[..]) else {
            return Reject;
        };
        // RFC 8439 nonces are 96 bits; the API takes `[u8; 12]`, so other
        // sizes cannot even be expressed.
        let Ok(nonce) = <[u8; 12]>::try_from(&iv[..]) else {
            return if t.str("result") == "valid" {
                Skip("nonce size other than 96 bits")
            } else {
                Reject
            };
        };
        let Ok(tag) = <[u8; 16]>::try_from(&tag[..]) else {
            return Reject;
        };
        let c = ChaCha20Poly1305::new(&key);
        aead_verdict(
            t,
            |b| c.seal_in_place(&nonce, &aad, b),
            |b, _| c.open_in_place(&nonce, &aad, b, &tag),
        )
    });
    assert_eq!(skipped, 0);
}

#[test]
fn aes_gcm_siv() {
    run("aes_gcm_siv_test.json", |_, t| {
        let (key, iv, aad, tag) = (t.hex("key"), t.hex("iv"), t.hex("aad"), t.hex("tag"));
        let Ok(siv) = AesGcmSiv::new(&key) else {
            return Reject;
        };
        let (Ok(nonce), Ok(tag)) = (
            <[u8; 12]>::try_from(&iv[..]),
            <[u8; 16]>::try_from(&tag[..]),
        ) else {
            return Reject;
        };
        aead_verdict(
            t,
            |b| siv.seal_in_place(&nonce, &aad, b),
            |b, _| siv.open_in_place(&nonce, &aad, b, &tag),
        )
    });
}

// ---------------------------------------------------------------------------
// Key wrapping
// ---------------------------------------------------------------------------

type WrapFn = fn(&Aes, &[u8], &mut [u8]) -> Result<usize, Error>;

fn keywrap_file(file: &str, wrap: WrapFn, unwrap: WrapFn) {
    run(file, |_, t| {
        let (key, msg, ct) = (t.hex("key"), t.hex("msg"), t.hex("ct"));
        let Ok(aes) = Aes::new(&key) else {
            return Reject;
        };
        let mut out = vec![0u8; ct.len() + 16];
        let unwrapped = match unwrap(&aes, &ct, &mut out) {
            Ok(n) if out[..n] == msg[..] => Pass,
            Ok(_) => Wrong,
            Err(_) => Reject,
        };
        if unwrapped != Pass || t.str("result") != "valid" {
            return unwrapped;
        }
        let mut w = vec![0u8; msg.len() + 16];
        verdict_eq(wrap(&aes, &msg, &mut w).map(|n| w[..n].to_vec()), &ct)
    });
}

#[test]
fn aes_kw() {
    keywrap_file(
        "aes_wrap_test.json",
        keywrap::aes_key_wrap,
        keywrap::aes_key_unwrap,
    );
}

#[test]
fn aes_kwp() {
    keywrap_file(
        "aes_kwp_test.json",
        keywrap::aes_key_wrap_pad,
        keywrap::aes_key_unwrap_pad,
    );
}

// ---------------------------------------------------------------------------
// HKDF, HMAC
// ---------------------------------------------------------------------------

#[test]
fn hkdf_sha2() {
    for (file, alg) in [
        ("hkdf_sha256_test.json", DigestAlgorithm::Sha256),
        ("hkdf_sha384_test.json", DigestAlgorithm::Sha384),
        ("hkdf_sha512_test.json", DigestAlgorithm::Sha512),
    ] {
        run(file, |_, t| {
            let size = usize::try_from(t.u64("size")).unwrap();
            let mut okm = vec![0u8; size];
            verdict_eq(
                hkdf(alg, &t.hex("salt"), &t.hex("ikm"), &t.hex("info"), &mut okm).map(|()| okm),
                &t.hex("okm"),
            )
        });
    }
    // HKDF-SHA-1 is refused (decisions.md §1.11).
    assert!(digest("SHA-1").is_none());
}

#[test]
fn hmac_sha2_sha3() {
    for (file, alg) in [
        ("hmac_sha256_test.json", DigestAlgorithm::Sha256),
        ("hmac_sha384_test.json", DigestAlgorithm::Sha384),
        ("hmac_sha512_test.json", DigestAlgorithm::Sha512),
        ("hmac_sha3_256_test.json", DigestAlgorithm::Sha3_256),
        ("hmac_sha3_384_test.json", DigestAlgorithm::Sha3_384),
        ("hmac_sha3_512_test.json", DigestAlgorithm::Sha3_512),
    ] {
        run(file, |_, t| {
            let tag = t.hex("tag");
            let mut m = HmacAny::new(alg, &t.hex("key")).unwrap();
            m.update(&t.hex("msg"));
            let full_len = m.output_len();
            let verify = m.duplicate();
            let mut out = [0u8; 64];
            let n = m.finalize_into(&mut out).unwrap();
            // Truncated tags compare a prefix; full tags also go through
            // the constant-time `verify`.
            let ok = !tag.is_empty() && tag.len() <= n && out[..tag.len()] == tag[..];
            if tag.len() == full_len {
                assert_eq!(verify.verify(&tag).is_ok(), ok);
            }
            if ok { Pass } else { Reject }
        });
    }
    for refused in ["HMAC-SHA1", "SHA2-224", "SHA3-224", "SHA2-512/256"] {
        assert!(matches!(
            crypto_core::policy::check_name(refused),
            Err(Error::Prohibited { .. })
        ));
    }
}

// ---------------------------------------------------------------------------
// ECDH, X25519, X448
// ---------------------------------------------------------------------------

#[test]
fn ecdh_p256_p384_points() {
    for (file, curve) in [
        ("ecdh_secp256r1_ecpoint_test.json", EcCurve::P256),
        ("ecdh_secp384r1_ecpoint_test.json", EcCurve::P384),
    ] {
        run(file, |_, t| {
            let d = t.hex("private");
            let d = strip(&d);
            let mut scalar = vec![0u8; curve.scalar_len()];
            let Some(off) = scalar.len().checked_sub(d.len()) else {
                return Reject;
            };
            scalar[off..].copy_from_slice(d);
            let sk = EcPrivateKey::from_bytes(curve, &scalar).unwrap();
            let Ok(pk) = EcPublicKey::from_sec1(curve, &t.hex("public")) else {
                return Reject;
            };
            verdict_eq(
                sk.ecdh(&pk).map(|s| s.expose_secret().to_vec()),
                &t.hex("shared"),
            )
        });
    }
}

#[test]
fn x25519() {
    run("x25519_test.json", |_, t| {
        let sk = X25519PrivateKey::from_bytes(&t.hex("private").try_into().unwrap());
        let Ok(pk) = <[u8; 32]>::try_from(&t.hex("public")[..]) else {
            return Reject;
        };
        verdict_eq(
            sk.diffie_hellman(&pk).map(|s| *s.expose_secret()),
            &t.hex("shared"),
        )
    });
}

#[test]
fn x448() {
    run("x448_test.json", |_, t| {
        let sk = X448PrivateKey::from_bytes(&t.hex("private").try_into().unwrap());
        let Ok(pk) = <[u8; 56]>::try_from(&t.hex("public")[..]) else {
            return Reject;
        };
        verdict_eq(
            sk.diffie_hellman(&pk).map(|s| *s.expose_secret()),
            &t.hex("shared"),
        )
    });
}

// ---------------------------------------------------------------------------
// EdDSA
// ---------------------------------------------------------------------------

#[test]
fn ed25519() {
    run("ed25519_test.json", |g, t| {
        let pk = g.at("publicKey").hex("pk");
        let Ok(pk) = <[u8; 32]>::try_from(&pk[..]) else {
            return Reject;
        };
        let Ok(sig) = <[u8; 64]>::try_from(&t.hex("sig")[..]) else {
            return Reject;
        };
        verdict_ok(Ed25519PublicKey::from_bytes(&pk).verify(
            &t.hex("msg"),
            &sig,
            Ed25519Variant::Pure,
        ))
    });
}

#[test]
fn ed448() {
    run("ed448_test.json", |g, t| {
        let pk = g.at("publicKey").hex("pk");
        let Ok(pk) = <[u8; 57]>::try_from(&pk[..]) else {
            return Reject;
        };
        let Ok(sig) = <[u8; 114]>::try_from(&t.hex("sig")[..]) else {
            return Reject;
        };
        verdict_ok(Ed448PublicKey::from_bytes(&pk).verify(
            &t.hex("msg"),
            &sig,
            Ed448Variant::Pure(&[]),
        ))
    });
}

// ---------------------------------------------------------------------------
// RSA
// ---------------------------------------------------------------------------

fn rsa_public(g: &Value) -> RsaPublicKey {
    let k = g.at("publicKey");
    RsaPublicKey::new(strip(&k.hex("modulus")), strip(&k.hex("publicExponent"))).unwrap()
}

#[test]
fn rsa_pkcs1v15_verify() {
    for file in [
        "rsa_signature_2048_sha256_test.json",
        "rsa_signature_3072_sha384_test.json",
    ] {
        run(file, |g, t| {
            let alg = digest(g.str("sha")).unwrap();
            let pk = rsa_public(g);
            let dg = digest_of(alg, &t.hex("msg"));
            verdict_ok(pk.verify_pkcs1v15(Some(alg), &dg, &t.hex("sig")))
        });
    }
}

#[test]
fn rsa_pss_verify() {
    for file in [
        "rsa_pss_2048_sha256_mgf1_32_test.json",
        "rsa_pss_3072_sha256_mgf1_32_test.json",
    ] {
        run(file, |g, t| {
            let alg = digest(g.str("sha")).unwrap();
            let mgf = digest(g.str("mgfSha")).unwrap();
            let slen = usize::try_from(g.u64("sLen")).unwrap();
            let dg = digest_of(alg, &t.hex("msg"));
            verdict_ok(rsa_public(g).verify_pss(
                alg,
                mgf,
                &dg,
                PssSaltLen::Len(slen),
                &t.hex("sig"),
            ))
        });
    }
    // PSS over SHA-1 (hash and MGF1) is refused (decisions.md §1.11): every
    // vector of the file is skipped with the refusal asserted.
    let doc = json::load(&data("rsa_pss_2048_sha1_mgf1_20_test.json"));
    let mut n = 0;
    for g in doc.arr("testGroups") {
        assert!(digest(g.str("sha")).is_none());
        assert!(digest(g.str("mgfSha")).is_none());
        n += g.arr("tests").len();
    }
    assert!(n > 0);
}

#[test]
fn rsa_oaep_decrypt() {
    for file in [
        "rsa_oaep_2048_sha256_mgf1sha256_test.json",
        "rsa_oaep_3072_sha512_mgf1sha512_test.json",
    ] {
        let mut keys: Vec<(String, RsaPrivateKey)> = Vec::new();
        run(file, |g, t| {
            let alg = digest(g.str("sha")).unwrap();
            let mgf = digest(g.str("mgfSha")).unwrap();
            let k = g.at("privateKey");
            let n_hex = k.str("modulus").to_owned();
            if !keys.iter().any(|(n, _)| *n == n_hex) {
                let key = RsaPrivateKey::from_factors(
                    strip(&k.hex("modulus")),
                    strip(&k.hex("publicExponent")),
                    strip(&k.hex("privateExponent")),
                    strip(&k.hex("prime1")),
                    strip(&k.hex("prime2")),
                )
                .unwrap();
                keys.push((n_hex.clone(), key));
            }
            let key = &keys.iter().find(|(n, _)| *n == n_hex).unwrap().1;
            let mut out = vec![0u8; key.public_key().size()];
            verdict_eq(
                key.decrypt_oaep(alg, mgf, &t.hex("label"), &t.hex("ct"), &mut out)
                    .map(|len| out[..len].to_vec()),
                &t.hex("msg"),
            )
        });
    }
}

// ---------------------------------------------------------------------------
// ML-KEM, ML-DSA
// ---------------------------------------------------------------------------

#[test]
fn mlkem_768() {
    run("mlkem_768_test.json", |g, t| {
        assert_eq!(g.str("parameterSet"), "ML-KEM-768");
        // The seed `d ‖ z` is 64 bytes; `from_seed` takes `[u8; 64]`, so a
        // seed of another size cannot be expressed.
        let Ok(seed) = <[u8; 64]>::try_from(&t.hex("seed")[..]) else {
            return Reject;
        };
        let dk = MlKemDecapsKey::from_seed(MlKemParams::MlKem768, &seed);
        if t.hex_opt("ek")
            .is_some_and(|ek| dk.encaps_key().as_bytes() != &ek[..])
        {
            return Wrong;
        }
        verdict_eq(
            dk.decapsulate(&t.hex("c")).map(|k| *k.expose_secret()),
            &t.hex("K"),
        )
    });
}

#[test]
fn mldsa_44_verify() {
    run("mldsa_44_verify_test.json", |g, t| {
        let Ok(pk) = MlDsaPublicKey::from_bytes(MlDsaParams::MlDsa44, &g.hex("publicKey")) else {
            return Reject;
        };
        let ctx = t.hex_opt("ctx").unwrap_or_default();
        verdict_ok(pk.verify(&t.hex("msg"), &ctx, &t.hex("sig")))
    });
}

#[test]
fn mldsa_65_sign_from_seed() {
    let skipped = run("mldsa_65_sign_seed_test.json", |g, t| {
        let Ok(seed) = <[u8; 32]>::try_from(&g.hex("privateSeed")[..]) else {
            return Reject;
        };
        if t.get("rnd").is_some() {
            // Hedged signing with a caller-chosen `rnd`: the API draws it
            // from the DRBG and does not accept one.
            return Skip("hedged signature with a fixed rnd");
        }
        let sk = MlDsaPrivateKey::from_seed(MlDsaParams::MlDsa65, &seed);
        if sk.public_key().as_bytes() != &g.hex("publicKey")[..] {
            return Wrong;
        }
        let sig = match (t.hex_opt("msg"), t.hex_opt("mu")) {
            (Some(msg), _) => sk.sign(&msg, &t.hex_opt("ctx").unwrap_or_default(), true),
            (None, Some(mu)) => sk.sign_mu(&mu.try_into().unwrap(), true),
            (None, None) => panic!("neither msg nor mu"),
        };
        if let Some(mu) = t.hex_opt("mu").filter(|_| t.get("msg").is_some()) {
            let ext = sk
                .public_key()
                .external_mu(&t.hex("msg"), &t.hex_opt("ctx").unwrap_or_default());
            if ext.as_ref().ok().map(|m| &m[..]) != Some(&mu[..]) {
                return Wrong;
            }
        }
        verdict_eq(sig, &t.hex("sig"))
    });
    assert_eq!(skipped, 1);
}

// ---------------------------------------------------------------------------
// Batch verification (decisions.md §1.38): every vector through the batch
// path, verdicts identical to single verification and to Wycheproof.
// ---------------------------------------------------------------------------

/// `(expected result, single verdict, batch verdict)` must agree: valid ⇒
/// accepted, invalid ⇒ refused, acceptable ⇒ as single verification.
fn check_batch(file: &str, expected: &[String], single: &[bool], batch: &[bool]) {
    assert_eq!(single.len(), batch.len());
    for (i, ((e, s), b)) in expected.iter().zip(single).zip(batch).enumerate() {
        assert_eq!(s, b, "{file}: item {i} ({e}): single {s}, batch {b}");
        match e.as_str() {
            "valid" => assert!(b, "{file}: item {i} valid but refused"),
            "invalid" => assert!(!b, "{file}: item {i} invalid but accepted"),
            _ => {}
        }
    }
}

#[test]
fn ed25519_batch() {
    use crypto_core::curve25519::{ed25519_verify_batch, ed25519_verify_batch_with};
    let doc = json::load(&data("ed25519_test.json"));
    let mut rows = Vec::new();
    for g in doc.arr("testGroups") {
        let Ok(pk) = <[u8; 32]>::try_from(&g.at("publicKey").hex("pk")[..]) else {
            continue;
        };
        for t in g.arr("tests") {
            let Ok(sig) = <[u8; 64]>::try_from(&t.hex("sig")[..]) else {
                continue;
            };
            rows.push((
                Ed25519PublicKey::from_bytes(&pk),
                t.hex("msg"),
                sig,
                t.str("result").to_string(),
            ));
        }
    }
    assert!(rows.len() > 100);
    // Repeated four times, so every key reaches the batch equation.
    let items: Vec<_> = (0..4)
        .flat_map(|_| rows.iter().map(|(k, m, s, _)| (k, m.as_slice(), s)))
        .collect();
    let expected: Vec<String> = (0..4)
        .flat_map(|_| rows.iter().map(|r| r.3.clone()))
        .collect();
    let single: Vec<bool> = items
        .iter()
        .map(|(k, m, s)| k.verify(m, s, Ed25519Variant::Pure).is_ok())
        .collect();
    check_batch(
        "ed25519",
        &expected,
        &single,
        &ed25519_verify_batch(&items).unwrap(),
    );
    for comb in [false, true] {
        check_batch(
            "ed25519",
            &expected,
            &single,
            &ed25519_verify_batch_with(&items, comb).unwrap(),
        );
    }
}

#[test]
fn mldsa_44_verify_batch() {
    use crypto_core::pqc::mldsa_verify_batch;
    let doc = json::load(&data("mldsa_44_verify_test.json"));
    let mut rows = Vec::new();
    for g in doc.arr("testGroups") {
        let Ok(pk) = MlDsaPublicKey::from_bytes(MlDsaParams::MlDsa44, &g.hex("publicKey")) else {
            continue;
        };
        for t in g.arr("tests") {
            // The batch API verifies with an empty context.
            if !t.hex_opt("ctx").unwrap_or_default().is_empty() {
                continue;
            }
            rows.push((
                pk.clone(),
                t.hex("msg"),
                t.hex("sig"),
                t.str("result").to_string(),
            ));
        }
    }
    assert!(rows.len() > 10);
    let items: Vec<_> = rows
        .iter()
        .map(|(k, m, s, _)| (k, m.as_slice(), s.as_slice()))
        .collect();
    let expected: Vec<String> = rows.iter().map(|r| r.3.clone()).collect();
    let single: Vec<bool> = items
        .iter()
        .map(|(k, m, s)| k.verify(m, &[], s).is_ok())
        .collect();
    check_batch(
        "mldsa44",
        &expected,
        &single,
        &mldsa_verify_batch(&items).unwrap(),
    );
}
