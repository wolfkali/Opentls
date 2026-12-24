//! Stateful hash-based signature verification (decisions.md §1.35):
//! LMS / HSS and XMSS / XMSS^MT against
//! - RFC 8554 Appendix F (HSS, two levels, SHA-256);
//! - RFC 9858 Appendix A (SHA-256/192, SHAKE256/192, SHAKE256/256);
//! - NIST ACVP-Server `LMS-sigVer-1.0` and `LMS-sigVer-SP800-208` (expected
//!   pass / fail results);
//! - XMSS reference implementation vectors (`tests/data/hbs/xmss-reference.txt`,
//!   provenance in the file);
//!
//! plus negative tests: bytes of each signature flipped (all of them up to
//! 512 bytes, a sample of 128, or 32 beyond 8 KiB), truncation, extension, wrong type codes, wrong message,
//! wrong level count, private-use codes. The RFC 9802 example certificates
//! (HSS, XMSS, XMSS^MT) are verified in `pki-x509`.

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
use crypto_core::pqc::hbs::{
    HSS_MAX_SIGNATURE_LEN, HssPublicKey, LmsPublicKey, XMSS_MAX_SIGNATURE_LEN, XmssMtPublicKey,
    XmssPublicKey,
};
use std::path::PathBuf;

/// One vector: name, public key, message, signature.
struct Vector {
    name: String,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

/// Reads a `[name]` / `pk =` / `msg =` / `sig =` file of `tests/data/hbs`.
fn vectors(file: &str) -> Vec<Vector> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/hbs")
        .join(file);
    let text = std::fs::read_to_string(path).unwrap();
    let mut out: Vec<Vector> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix('[') {
            out.push(Vector {
                name: name.trim_end_matches(']').to_string(),
                pk: Vec::new(),
                msg: Vec::new(),
                sig: Vec::new(),
            });
        } else if let Some((k, v)) = line.split_once(" = ") {
            let v = json::unhex(v.trim());
            let cur = out.last_mut().unwrap();
            match k {
                "pk" => cur.pk = v,
                "msg" => cur.msg = v,
                "sig" => cur.sig = v,
                other => panic!("unexpected key {other}"),
            }
        }
    }
    assert!(!out.is_empty());
    out
}

/// Verifier under test.
type Verify = dyn Fn(&[u8], &[u8], &[u8]) -> Result<(), Error>;

/// HSS verification with a freshly parsed key.
fn hss(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    HssPublicKey::from_bytes(pk)?.verify(msg, sig)
}

/// XMSS or XMSS^MT verification according to the vector name.
fn xmss_any(name: &str) -> Box<Verify> {
    if name.starts_with("XMSSMT") {
        Box::new(|pk, m, s| XmssMtPublicKey::from_bytes(pk)?.verify(m, s))
    } else {
        Box::new(|pk, m, s| XmssPublicKey::from_bytes(pk)?.verify(m, s))
    }
}

/// Positions to corrupt: every byte of a signature up to 512 bytes;
/// otherwise every byte of the first and last 32 (index, type codes, start
/// of the randomiser, last path node) and 64 evenly spaced in between (every field
/// is covered across the vectors; each verification costs thousands of
/// hashes); a quarter of that beyond 8 KiB (multi-layer XMSS^MT, whose
/// verification costs tens of thousands).
fn positions(len: usize) -> Vec<usize> {
    if len <= 512 {
        return (0..len).collect();
    }
    let edge = if len > 8192 { 8 } else { 32 };
    let step = (len - 2 * edge) / (2 * edge);
    (0..edge)
        .chain((0..2 * edge).map(|k| edge + k * step))
        .chain(len - edge..len)
        .collect()
}

/// Valid signature, then every negative variant derived from it.
fn check(v: &Vector, verify: &Verify) {
    let n = &v.name;
    verify(&v.pk, &v.msg, &v.sig).unwrap_or_else(|e| panic!("{n}: {e:?}"));
    // Wrong message.
    let mut msg = v.msg.clone();
    msg.push(0);
    assert_eq!(
        verify(&v.pk, &msg, &v.sig),
        Err(Error::VerificationFailed),
        "{n}"
    );
    if let Some(b) = msg.first_mut() {
        *b ^= 1;
    }
    msg.pop();
    if !msg.is_empty() {
        assert_eq!(
            verify(&v.pk, &msg, &v.sig),
            Err(Error::VerificationFailed),
            "{n}"
        );
    }
    // Truncated or extended signature.
    for len in [0, 1, 4, v.sig.len() / 2, v.sig.len() - 1] {
        assert_eq!(
            verify(&v.pk, &v.msg, &v.sig[..len]),
            Err(Error::VerificationFailed),
            "{n} len {len}"
        );
    }
    let mut long = v.sig.clone();
    long.push(0);
    assert_eq!(
        verify(&v.pk, &v.msg, &long),
        Err(Error::VerificationFailed),
        "{n}"
    );
    // Each byte flipped.
    for i in positions(v.sig.len()) {
        let mut s = v.sig.clone();
        s[i] ^= 0x01;
        assert_eq!(
            verify(&v.pk, &v.msg, &s),
            Err(Error::VerificationFailed),
            "{n} byte {i}"
        );
    }
    // Public key: bytes of the identifier / root / SEED flipped (the codes
    // are covered by the type tests).
    for i in (8..v.pk.len()).step_by(7) {
        let mut pk = v.pk.clone();
        pk[i] ^= 0x80;
        assert!(verify(&pk, &v.msg, &v.sig).is_err(), "{n} pk byte {i}");
    }
}

#[test]
fn rfc8554_appendix_f() {
    for v in vectors("rfc8554-appendix-f.txt") {
        check(&v, &hss);
    }
}

#[test]
fn rfc9858_appendix_a() {
    for v in vectors("rfc9858-appendix-a.txt") {
        check(&v, &hss);
    }
}

#[test]
fn hss_structure_is_checked() {
    let v = &vectors("rfc8554-appendix-f.txt")[0];
    // L = 2: a signature claiming Nspk = 0 or 2 fails.
    for nspk in [0u8, 2, 0xFF] {
        let mut s = v.sig.clone();
        s[3] = nspk;
        assert_eq!(hss(&v.pk, &v.msg, &s), Err(Error::VerificationFailed));
    }
    // Level count of the key changed: Nspk + 1 no longer matches.
    let mut pk = v.pk.clone();
    pk[3] = 1;
    assert_eq!(hss(&pk, &v.msg, &v.sig), Err(Error::VerificationFailed));
    // LM-OTS type of the first signature (offset 8), LMS type after it.
    for (at, code) in [(11, 3u8), (11, 0x0C), (11, 0x11), (11, 0)] {
        let mut s = v.sig.clone();
        s[at] = code;
        assert_eq!(
            hss(&v.pk, &v.msg, &s),
            Err(Error::VerificationFailed),
            "{code}"
        );
    }
    // Over-long input refused before parsing.
    let huge = vec![0u8; HSS_MAX_SIGNATURE_LEN + 1];
    assert_eq!(hss(&v.pk, &v.msg, &huge), Err(Error::VerificationFailed));
    // Private-use and unassigned codes in the key.
    let mut pk = v.pk.clone();
    pk[4..8].copy_from_slice(&0xDDDD_DDDDu32.to_be_bytes());
    assert_eq!(
        HssPublicKey::from_bytes(&pk).unwrap_err(),
        Error::Unsupported
    );
}

#[test]
fn single_lms_tree_api() {
    // RFC 9858 A.1 is HSS with L = 1: the LMS key and signature are the HSS
    // ones without their 4-byte prefix.
    let v = &vectors("rfc9858-appendix-a.txt")[0];
    let pk = LmsPublicKey::from_bytes(&v.pk[4..]).unwrap();
    assert_eq!(pk.lms_params().name(), "LMS_SHA256_M24_H5");
    assert_eq!(pk.lmots_params().name(), "LMOTS_SHA256_N24_W8");
    pk.verify(&v.msg, &v.sig[4..]).unwrap();
    assert_eq!(pk.verify(&v.msg, &v.sig), Err(Error::VerificationFailed));
}

#[test]
fn acvp_lms_sigver() {
    let mut count = 0;
    for file in ["LMS-sigVer-1.0", "LMS-sigVer-SP800-208"] {
        let doc = json::load(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/data/acvp")
                .join(format!("{file}.json")),
        );
        for g in doc.arr("testGroups") {
            let pk = LmsPublicKey::from_bytes(&g.hex("publicKey")).unwrap();
            assert_eq!(pk.lms_params().name(), g.str("lmsMode"));
            assert_eq!(pk.lmots_params().name(), g.str("lmOtsMode"));
            for t in g.arr("tests") {
                let ok = pk.verify(&t.hex("message"), &t.hex("signature")).is_ok();
                assert_eq!(
                    ok,
                    t.at("testPassed").as_bool().unwrap(),
                    "{file} tcId {} ({})",
                    t.u64("tcId"),
                    t.str("reason")
                );
                count += 1;
            }
        }
    }
    assert!(count >= 16);
}

#[test]
fn xmss_reference_vectors() {
    let all = vectors("xmss-reference.txt");
    assert_eq!(all.len(), 13);
    for v in &all {
        check(v, &*xmss_any(&v.name));
    }
}

#[test]
fn xmss_structure_is_checked() {
    let all = vectors("xmss-reference.txt");
    let x = all.iter().find(|v| v.name == "XMSS 0x00000001").unwrap();
    let pk = XmssPublicKey::from_bytes(&x.pk).unwrap();
    assert_eq!(pk.params().name(), "XMSS-SHA2_10_256");
    // Index 2^h and above refused.
    let mut s = x.sig.clone();
    s[..4].copy_from_slice(&1024u32.to_be_bytes());
    assert_eq!(pk.verify(&x.msg, &s), Err(Error::VerificationFailed));
    // Same root and seed under another SP 800-208 OID of the same size.
    for oid in [2u8, 3, 0x10] {
        let mut k = x.pk.clone();
        k[3] = oid;
        let other = XmssPublicKey::from_bytes(&k).unwrap();
        assert_eq!(other.verify(&x.msg, &x.sig), Err(Error::VerificationFailed));
    }
    // RFC 8391 sets outside SP 800-208 are refused.
    for oid in [4u8, 7, 0x0A] {
        let mut k = x.pk.clone();
        k[3] = oid;
        assert_eq!(
            XmssPublicKey::from_bytes(&k).unwrap_err(),
            Error::Unsupported
        );
    }
    // XMSS^MT: index above 2^h (20 bits in 3 bytes).
    let mt = all.iter().find(|v| v.name == "XMSSMT 0x00000001").unwrap();
    let pk = XmssMtPublicKey::from_bytes(&mt.pk).unwrap();
    assert_eq!(pk.params().name(), "XMSSMT-SHA2_20/2_256");
    let mut s = mt.sig.clone();
    s[0] |= 0x10;
    assert_eq!(pk.verify(&mt.msg, &s), Err(Error::VerificationFailed));
    let huge = vec![0u8; XMSS_MAX_SIGNATURE_LEN + 1];
    assert_eq!(pk.verify(&mt.msg, &huge), Err(Error::VerificationFailed));
    // An XMSS key does not verify XMSS^MT signatures and vice versa.
    assert!(
        XmssPublicKey::from_bytes(&mt.pk)
            .unwrap()
            .verify(&mt.msg, &mt.sig)
            .is_err()
    );
}
