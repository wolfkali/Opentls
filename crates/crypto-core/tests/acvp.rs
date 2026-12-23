//! NIST ACVP-Server sample vectors (`tests/data/acvp/`, produced by
//! `scripts/acvp-vectors.py` from `gen-val/json-files/*/internalProjection
//! .json` at a pinned commit; see `SOURCE` there): SHA-2, SHA-3 and SHAKE
//! (AFT, Monte Carlo, variable output), HMAC-SHA-2 / SHA-3, HKDF
//! (SP 800-56C rev. 2 KDA), AES-GCM and AES-GCM-SIV.
//!
//! Bit-oriented inputs (lengths not a multiple of 8) are dropped by the
//! script: the OpenTLS API is byte-oriented. GCM tags shorter than 96 bits
//! are refused by policy (`aead::GCM_MIN_TAG_LEN`) and asserted as such.
//! ML-KEM / ML-DSA / SLH-DSA are covered by differential tests and
//! Wycheproof (`tests/wycheproof.rs`).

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
use crypto_core::aead::{AesGcm, AesGcmSiv, GCM_MIN_TAG_LEN};
use crypto_core::cipher::Aes;
use crypto_core::digest::{DigestAlgorithm, Hasher};
use crypto_core::kdf::hkdf;
use crypto_core::mac::HmacAny;
use json::Value;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    json::load(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/acvp")
            .join(format!("{name}.json")),
    )
}

fn alg(name: &str) -> DigestAlgorithm {
    match name {
        "SHA2-256" => DigestAlgorithm::Sha256,
        "SHA2-384" => DigestAlgorithm::Sha384,
        "SHA2-512" => DigestAlgorithm::Sha512,
        "SHA3-256" => DigestAlgorithm::Sha3_256,
        "SHA3-384" => DigestAlgorithm::Sha3_384,
        "SHA3-512" => DigestAlgorithm::Sha3_512,
        "SHAKE-128" => DigestAlgorithm::Shake128,
        "SHAKE-256" => DigestAlgorithm::Shake256,
        other => panic!("unexpected algorithm {other}"),
    }
}

fn digest(a: DigestAlgorithm, msg: &[u8]) -> Vec<u8> {
    let mut h = Hasher::new(a);
    h.update(msg);
    let mut out = vec![0u8; a.output_len()];
    h.finalize_into(&mut out).unwrap();
    out
}

fn xof(a: DigestAlgorithm, msg: &[u8], len: usize) -> Vec<u8> {
    let mut h = Hasher::new(a);
    h.update(msg);
    let mut out = vec![0u8; len];
    h.finalize_xof_into(&mut out).unwrap();
    out
}

/// `msg` resized to `len` bytes: truncated, or padded with zeros (ACVP
/// "alternate" Monte Carlo).
fn resize(mut msg: Vec<u8>, len: usize) -> Vec<u8> {
    msg.resize(len, 0);
    msg
}

fn bytes_of_bits(g: &Value, t: &Value, key: &str) -> usize {
    let bits = t
        .get(key)
        .and_then(Value::as_u64)
        .or_else(|| g.get(key).and_then(Value::as_u64))
        .unwrap();
    assert_eq!(bits % 8, 0);
    usize::try_from(bits / 8).unwrap()
}

/// Number of vectors run, for the summary.
struct Count(usize);

impl Drop for Count {
    fn drop(&mut self) {
        eprintln!("{} vectors", self.0);
    }
}

#[test]
fn sha2_sha3_aft_and_monte_carlo() {
    let mut n = Count(0);
    for file in [
        "SHA2-256-1.0",
        "SHA2-384-1.0",
        "SHA2-512-1.0",
        "SHA3-256-2.0",
        "SHA3-384-2.0",
        "SHA3-512-2.0",
    ] {
        let doc = load(file);
        let a = alg(doc.str("algorithm"));
        let sha3 = file.starts_with("SHA3");
        for g in doc.arr("testGroups") {
            for t in g.arr("tests") {
                let msg = t.hex("msg");
                assert_eq!(msg.len() * 8, usize::try_from(t.u64("len")).unwrap());
                match g.str("testType") {
                    "AFT" => {
                        assert_eq!(
                            digest(a, &msg),
                            t.hex("md"),
                            "{file} tcId {}",
                            t.u64("tcId")
                        );
                        n.0 += 1;
                    }
                    "MCT" => {
                        let alternate = g.str("mctVersion") == "alternate";
                        let seed_len = msg.len();
                        let mut seed = msg;
                        for (j, r) in t.arr("resultsArray").iter().enumerate() {
                            seed = if sha3 {
                                // SHA-3: MD[i] = H(MD[i-1]), 1000 times.
                                let mut md = seed;
                                for _ in 0..1000 {
                                    let m = if alternate { resize(md, seed_len) } else { md };
                                    md = digest(a, &m);
                                }
                                md
                            } else {
                                // SHA-2: MD[i] = H(MD[i-3] ‖ MD[i-2] ‖ MD[i-1]).
                                let (mut x, mut y, mut z) = (seed.clone(), seed.clone(), seed);
                                for _ in 0..1000 {
                                    let mut m = [x, y.clone(), z.clone()].concat();
                                    if alternate {
                                        m = resize(m, seed_len);
                                    }
                                    let md = digest(a, &m);
                                    (x, y, z) = (y, z, md);
                                }
                                z
                            };
                            assert_eq!(seed, r.hex("md"), "{file} MCT round {j}");
                            n.0 += 1;
                        }
                    }
                    other => panic!("unexpected test type {other}"),
                }
            }
        }
    }
}

#[test]
fn shake_aft_vot_and_monte_carlo() {
    let mut n = Count(0);
    for file in ["SHAKE-128-1.0", "SHAKE-256-1.0"] {
        let doc = load(file);
        let a = alg(doc.str("algorithm"));
        for g in doc.arr("testGroups") {
            for t in g.arr("tests") {
                let msg = t.hex("msg");
                match g.str("testType") {
                    "AFT" | "VOT" => {
                        let len = bytes_of_bits(g, t, "outLen");
                        assert_eq!(
                            xof(a, &msg, len),
                            t.hex("md"),
                            "{file} tcId {}",
                            t.u64("tcId")
                        );
                        n.0 += 1;
                    }
                    "MCT" => {
                        // FIPS 202 SHAKE Monte Carlo (ACVP SHA-3 spec
                        // §6.2.3), lengths in bytes.
                        let min = bytes_of_bits(g, t, "minOutLen");
                        let max = bytes_of_bits(g, t, "maxOutLen");
                        let range = max - min + 1;
                        let mut out_len = max;
                        let mut out = msg;
                        for (j, r) in t.arr("resultsArray").iter().enumerate() {
                            for _ in 0..1000 {
                                let inner = resize(out.clone(), 16);
                                out = xof(a, &inner, out_len);
                                let right =
                                    u16::from_be_bytes([out[out.len() - 2], out[out.len() - 1]]);
                                out_len = min + usize::from(right) % range;
                            }
                            assert_eq!(out, r.hex("md"), "{file} MCT round {j}");
                            n.0 += 1;
                        }
                    }
                    other => panic!("unexpected test type {other}"),
                }
            }
        }
    }
}

#[test]
fn hmac_sha2_sha3() {
    let mut n = Count(0);
    for file in [
        "HMAC-SHA2-256-2.0",
        "HMAC-SHA2-384-2.0",
        "HMAC-SHA2-512-2.0",
        "HMAC-SHA3-256-2.0",
        "HMAC-SHA3-384-2.0",
        "HMAC-SHA3-512-2.0",
    ] {
        let doc = load(file);
        let a = alg(doc.str("algorithm").trim_start_matches("HMAC-"));
        for g in doc.arr("testGroups") {
            for t in g.arr("tests") {
                let mut m = HmacAny::new(a, &t.hex("key")).unwrap();
                m.update(&t.hex("msg"));
                let mut out = [0u8; 64];
                let len = m.finalize_into(&mut out).unwrap();
                let mac = t.hex("mac");
                assert!(mac.len() <= len);
                assert_eq!(out[..mac.len()], mac[..], "{file} tcId {}", t.u64("tcId"));
                n.0 += 1;
            }
        }
    }
}

/// HKDF as the SP 800-56C rev. 2 two-step KDA: IKM = Z ‖ T (hybrid shared
/// secret), fixed info = `uPartyInfo ‖ vPartyInfo ‖ L` (party ID ‖
/// ephemeral data, `L` in bits as a 32-bit big-endian integer).
#[test]
fn hkdf_sp800_56c() {
    let mut n = Count(0);
    let doc = load("KDA-HKDF-Sp800-56Cr2");
    for g in doc.arr("testGroups") {
        assert!(g.at("usesHybridSharedSecret").as_bool().unwrap_or(false));
        for t in g.arr("tests") {
            let p = t.at("kdfParameter");
            assert_eq!(p.str("fixedInfoPattern"), "uPartyInfo||vPartyInfo||l");
            let a = alg(p.str("hmacAlg"));
            let l_bits = p.u64("l");
            let mut info = Vec::new();
            for party in ["fixedInfoPartyU", "fixedInfoPartyV"] {
                let party = t.at(party);
                info.extend(party.hex("partyId"));
                info.extend(party.hex_opt("ephemeralData").unwrap_or_default());
            }
            info.extend(u32::try_from(l_bits).unwrap().to_be_bytes());
            let ikm = [p.hex("z"), p.hex_opt("t").unwrap_or_default()].concat();
            let mut okm = vec![0u8; usize::try_from(l_bits / 8).unwrap()];
            hkdf(a, &p.hex("salt"), &ikm, &info, &mut okm).unwrap();
            assert_eq!(okm, t.hex("dkm"), "tcId {}", t.u64("tcId"));
            n.0 += 1;
        }
    }
}

#[test]
fn aes_gcm_and_gcm_siv() {
    let mut n = Count(0);
    let mut short_tags = 0;
    for g in load("ACVP-AES-GCM-1.0").arr("testGroups") {
        let encrypt = g.str("direction") == "encrypt";
        for t in g.arr("tests") {
            let gcm = AesGcm::new(Aes::new(&t.hex("key")).unwrap());
            let (iv, aad, tag) = (t.hex("iv"), t.hex("aad"), t.hex("tag"));
            let passed = t.at("testPassed").as_bool().unwrap_or(true);
            if tag.len() < GCM_MIN_TAG_LEN {
                // Tags below 96 bits are refused by policy (SP 800-38D
                // §5.2.1.2 discourages them); the refusal is checked.
                let mut buf = t.hex_opt("ct").unwrap_or_default();
                assert_eq!(
                    gcm.open_in_place(&iv, &aad, &mut buf, &tag),
                    Err(Error::InvalidLength)
                );
                short_tags += 1;
                continue;
            }
            if encrypt {
                let mut buf = t.hex("pt");
                let full = gcm.seal_in_place(&iv, &aad, &mut buf).unwrap();
                assert_eq!(buf, t.hex("ct"));
                assert_eq!(full[..tag.len()], tag[..]);
            } else {
                let mut buf = t.hex("ct");
                let r = gcm.open_in_place(&iv, &aad, &mut buf, &tag);
                assert_eq!(r.is_ok(), passed, "GCM tcId {}", t.u64("tcId"));
                if passed {
                    assert_eq!(buf, t.hex("pt"));
                }
            }
            n.0 += 1;
        }
    }
    assert!(short_tags > 0);
    for g in load("ACVP-AES-GCM-SIV-1.0").arr("testGroups") {
        let encrypt = g.str("direction") == "encrypt";
        for t in g.arr("tests") {
            let siv = AesGcmSiv::new(&t.hex("key")).unwrap();
            let nonce: [u8; 12] = t.hex("iv").try_into().unwrap();
            let aad = t.hex("aad");
            let ct = t.hex("ct");
            let (body, tag) = ct.split_at(ct.len() - 16);
            let passed = t.at("testPassed").as_bool().unwrap_or(true);
            if encrypt {
                let mut buf = t.hex("pt");
                let full = siv.seal_in_place(&nonce, &aad, &mut buf).unwrap();
                assert_eq!([buf, full.to_vec()].concat(), ct);
            } else {
                let mut buf = body.to_vec();
                let r = siv.open_in_place(&nonce, &aad, &mut buf, tag.try_into().unwrap());
                assert_eq!(r.is_ok(), passed, "GCM-SIV tcId {}", t.u64("tcId"));
                if passed {
                    assert_eq!(buf, t.hex("pt"));
                }
            }
            n.0 += 1;
        }
    }
}
