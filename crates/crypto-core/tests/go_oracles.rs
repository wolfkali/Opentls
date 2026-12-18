//! Differential tests against an oracle independent of OpenSSL: the Go
//! standard library (`tests/go-oracle/main.go`, built on the fly; skipped
//! if `go` is missing, unless `OPENTLS_REQUIRE_ORACLES`).
//!
//! Each case is replayed on both sides; results and decisions (accept /
//! refuse) must match byte for byte. Inputs mix random cases (fixed seed or
//! `OPENTLS_FUZZ_SEED`), edge cases and Wycheproof-style hostile inputs
//! (off-curve, low-order, non-canonical points; signatures with r = 0,
//! s = 0, s ≥ n, s ≥ ℓ, "high" S; tampered tags, ciphertexts and
//! signatures; out-of-range lengths).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use common::{hex, test_bytes};
use crypto_core::aead::Gcm;
use crypto_core::cipher::Aes;
use crypto_core::curve25519::{
    Ed25519PrivateKey, Ed25519PublicKey, Ed25519Variant, X25519PrivateKey,
};
use crypto_core::digest::{DigestAlgorithm, Shake128, Shake256, hash};
use crypto_core::ec::{EcCurve, EcPrivateKey, EcPublicKey, EcdsaNonce};
use crypto_core::kdf::{hkdf, pbkdf2_hmac};
use crypto_core::mac::HmacAny;
use crypto_core::pqc::{
    MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey, MlKemDecapsKey, MlKemEncapsKey, MlKemParams,
};
use crypto_core::rsa::{PssSaltLen, RsaPrivateKey};

/// Oracle binary, built once (`None`: Go unavailable).
fn oracle() -> Option<&'static PathBuf> {
    static BIN: OnceLock<Option<PathBuf>> = OnceLock::new();
    BIN.get_or_init(|| {
        let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("go-oracle");
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/go-oracle/main.go");
        let ok = Command::new("go")
            .args(["build", "-o"])
            .arg(&out)
            .arg(src)
            .env("CGO_ENABLED", "0")
            .env("GOFLAGS", "-mod=mod")
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            assert!(
                std::env::var_os("OPENTLS_REQUIRE_ORACLES").is_none(),
                "go required but not found"
            );
            eprintln!("go not found: differential test skipped");
            return None;
        }
        Some(out)
    })
    .as_ref()
}

/// Draw seed: `OPENTLS_FUZZ_SEED` (exploration) or fixed.
fn seed(base: u64) -> u64 {
    std::env::var("OPENTLS_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(base, |s| s.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ base)
}

/// Hex, `-` for empty (oracle protocol).
fn hx(b: &[u8]) -> String {
    if b.is_empty() { "-".into() } else { hex(b) }
}

/// Case batch: request for the oracle and expected OpenTLS answer.
#[derive(Default)]
struct Batch {
    cases: Vec<(String, String, String)>,
}

impl Batch {
    /// Adds a case: `label` (diagnostic), request, OpenTLS answer.
    fn push(&mut self, label: impl Into<String>, req: String, ours: String) {
        self.cases.push((label.into(), req, ours));
    }

    /// Runs the batch and compares; returns the case count.
    fn run(self) -> usize {
        let Some(bin) = oracle() else { return 0 };
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input: String = self.cases.iter().map(|c| format!("{}\n", c.1)).collect();
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
        let out = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        assert!(out.status.success(), "Go oracle failed");
        let text = String::from_utf8(out.stdout).unwrap();
        let theirs: Vec<&str> = text.lines().collect();
        assert_eq!(theirs.len(), self.cases.len(), "missing answers");
        let mut bad = Vec::new();
        for ((label, req, ours), go) in self.cases.iter().zip(&theirs) {
            if ours != go {
                bad.push(format!(
                    "{label}
                      request: {}
                      OpenTLS: {}
                      Go     : {}",
                    trunc(req),
                    trunc(ours),
                    trunc(go)
                ));
            }
        }
        assert!(
            bad.is_empty(),
            "{} divergence(s):\n{}",
            bad.len(),
            bad.join("\n")
        );
        self.cases.len()
    }
}

fn trunc(s: &str) -> String {
    if s.len() > 160 {
        format!("{}…", &s[..160])
    } else {
        s.to_owned()
    }
}

/// Result in the oracle's format.
fn res(r: Result<String, crypto_core::Error>) -> String {
    r.unwrap_or_else(|_| "err".into())
}

/// Variants with one byte altered (start, middle, end) and truncated.
fn mutations(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    for at in [0, b.len() / 2, b.len().saturating_sub(1)] {
        if at < b.len() {
            let mut m = b.to_vec();
            m[at] ^= 0x01;
            v.push((format!("byte {at} tampered"), m));
        }
    }
    v.push(("truncated".into(), b[..b.len().saturating_sub(1)].to_vec()));
    let mut ext = b.to_vec();
    ext.push(0);
    v.push(("extended".into(), ext));
    v
}

// ---------------------------------------------------------------------------
// ML-KEM
// ---------------------------------------------------------------------------

#[test]
fn go_mlkem() {
    let mut b = Batch::default();
    for (params, tag) in [
        (MlKemParams::MlKem768, "768"),
        (MlKemParams::MlKem1024, "1024"),
    ] {
        for i in 0..8u64 {
            let s = seed(0x6b65_6d00 + i);
            let d: [u8; 64] = test_bytes(64, s).try_into().unwrap();
            let m: [u8; 32] = test_bytes(32, s ^ 1).try_into().unwrap();
            let dk = MlKemDecapsKey::from_seed(params, &d);
            let ek = dk.encaps_key();
            b.push(
                "keygen",
                format!("mlkem-keygen {tag} {}", hx(&d)),
                hx(ek.as_bytes()),
            );
            let (ct, ss) = ek.encapsulate_deterministic(&m).unwrap();
            b.push(
                "encaps",
                format!("mlkem-encaps {tag} {} {}", hx(ek.as_bytes()), hx(&m)),
                format!("{} {}", hx(&ct), hx(ss.expose_secret())),
            );
            // Decapsulation: valid, tampered (implicit rejection: the pseudo-random
            // key must be the same on both sides), random.
            let mut cts = vec![("valid".to_owned(), ct.clone())];
            cts.extend(mutations(&ct));
            cts.push(("random".into(), test_bytes(ct.len(), s ^ 2)));
            for (what, c) in cts {
                b.push(
                    format!("decaps {tag} {what}"),
                    format!("mlkem-decaps {tag} {} {}", hx(&d), hx(&c)),
                    res(dk.decapsulate(&c).map(|k| hx(k.expose_secret()))),
                );
            }
            // Non-canonical encapsulation key (coefficient ≥ q): refused
            // (FIPS 203 §7.2) on both sides.
            let mut bad = ek.as_bytes().to_vec();
            let j = 3 * ((s as usize) % 128);
            bad[j] = 0xff;
            bad[j + 1] |= 0x0f;
            b.push(
                format!("ek non canonique {tag}"),
                format!("mlkem-encaps {tag} {} {}", hx(&bad), hx(&m)),
                res(MlKemEncapsKey::from_bytes(params, &bad).map(|ek| {
                    let (ct, ss) = ek.encapsulate_deterministic(&m).unwrap();
                    format!("{} {}", hx(&ct), hx(ss.expose_secret()))
                })),
            );
        }
    }
    eprintln!("ML-KEM: {} cases", b.run());
}

// ---------------------------------------------------------------------------
// ML-DSA
// ---------------------------------------------------------------------------

#[test]
fn go_mldsa() {
    let mut b = Batch::default();
    for (params, tag) in [
        (MlDsaParams::MlDsa44, "44"),
        (MlDsaParams::MlDsa65, "65"),
        (MlDsaParams::MlDsa87, "87"),
    ] {
        for i in 0..4u64 {
            let s = seed(0x6473_6100 + i);
            let xi: [u8; 32] = test_bytes(32, s).try_into().unwrap();
            let sk = MlDsaPrivateKey::from_seed(params, &xi);
            let pk = sk.public_key().as_bytes().to_vec();
            b.push("keygen", format!("mldsa-keygen {tag} {}", hx(&xi)), hx(&pk));
            let msg = test_bytes((s % 300) as usize, s ^ 3);
            let ctx = test_bytes((i * 85) as usize, s ^ 4);
            let sig = sk.sign(&msg, &ctx, true).unwrap();
            b.push(
                "deterministic signature",
                format!("mldsa-sign {tag} {} {} {}", hx(&xi), hx(&msg), hx(&ctx)),
                hx(&sig),
            );
            let pkey = MlDsaPublicKey::from_bytes(params, &pk).unwrap();
            let mut sigs = vec![("valid".to_owned(), sig.clone())];
            sigs.extend(mutations(&sig));
            // Hint padding (end of signature): non-zero bytes after the last declared
            // position.
            let mut hint = sig.clone();
            let last = hint.len() - 1;
            hint[last - 10] ^= 0x80;
            sigs.push(("tampered hints".into(), hint));
            for (what, sg) in sigs {
                for (cw, c) in [("ctx", ctx.clone()), ("wrong ctx", vec![1u8])] {
                    b.push(
                        format!("verify {tag} {what} {cw}"),
                        format!(
                            "mldsa-verify {tag} {} {} {} {}",
                            hx(&pk),
                            hx(&msg),
                            hx(&c),
                            hx(&sg)
                        ),
                        res(pkey.verify(&msg, &c, &sg).map(|()| "ok".into())),
                    );
                }
            }
        }
    }
    eprintln!("ML-DSA: {} cases", b.run());
}

// ---------------------------------------------------------------------------
// Ed25519 and X25519
// ---------------------------------------------------------------------------

/// ℓ, order of the Ed25519 subgroup, little-endian.
const ELL: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// `a + b` over 256 little-endian bits.
fn add_le(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut c = 0u16;
    a.iter()
        .zip(b)
        .map(|(x, y)| {
            c += u16::from(*x) + u16::from(*y);
            let r = c as u8;
            c >>= 8;
            r
        })
        .collect()
}

/// Low-order and non-canonical Edwards25519 point encodings.
fn ed25519_hostile_points() -> Vec<(&'static str, [u8; 32])> {
    let mut v = Vec::new();
    let mut id = [0u8; 32];
    id[0] = 1;
    v.push(("neutre (0, 1)", id));
    let mut m1 = [0xffu8; 32];
    m1[0] = 0xec;
    m1[31] = 0x7f;
    v.push(("(0, −1), order 2", m1));
    // Order-8 points (known y) and encodings with y ≥ p.
    v.push((
        "order 8",
        common::unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
            .try_into()
            .unwrap(),
    ));
    v.push((
        "order 4",
        common::unhex("0000000000000000000000000000000000000000000000000000000000000080")
            .try_into()
            .unwrap(),
    ));
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    v.push(("y = p (non canonique)", p));
    let mut p1 = p;
    p1[0] = 0xee;
    v.push(("y = p + 1 (non canonique)", p1));
    let mut top = [0xffu8; 32];
    top[31] = 0xff;
    v.push(("y = 2²⁵⁵ − 1, negative x", top));
    v
}

#[test]
fn go_ed25519() {
    let mut b = Batch::default();
    for i in 0..12u64 {
        let s = seed(0xed25_5190 + i);
        let sd: [u8; 32] = test_bytes(32, s).try_into().unwrap();
        let sk = Ed25519PrivateKey::from_seed(&sd);
        let msg = test_bytes((s % 200) as usize, s ^ 5);
        let pk = sk.public_key().to_bytes();
        let sig = sk.sign(&msg, Ed25519Variant::Pure).unwrap();
        b.push(
            "signature",
            format!("ed25519-sign {} {}", hx(&sd), hx(&msg)),
            format!("{} {}", hx(&pk), hx(&sig)),
        );
        let verify = |pk: &[u8], m: &[u8], sg: &[u8]| -> String {
            let (Ok(pk), Ok(sg)) = (<[u8; 32]>::try_from(pk), <[u8; 64]>::try_from(sg)) else {
                return "err".into();
            };
            res(Ed25519PublicKey::from_bytes(&pk)
                .verify(m, &sg, Ed25519Variant::Pure)
                .map(|()| "ok".into()))
        };
        let mut cases: Vec<(String, Vec<u8>, Vec<u8>)> =
            vec![("valid".into(), pk.to_vec(), sig.to_vec())];
        for (w, m) in mutations(&sig) {
            cases.push((format!("signature {w}"), pk.to_vec(), m));
        }
        // S + ℓ: same point, unreduced S (must be refused, RFC 8032).
        let mut big_s = sig.to_vec();
        let s_plus = add_le(&sig[32..], &ELL);
        big_s[32..].copy_from_slice(&s_plus);
        cases.push(("S + ℓ (malleability)".into(), pk.to_vec(), big_s));
        for (w, p) in ed25519_hostile_points() {
            cases.push((format!("public key {w}"), p.to_vec(), sig.to_vec()));
            let mut r_bad = sig.to_vec();
            r_bad[..32].copy_from_slice(&p);
            cases.push((format!("R = {w}"), pk.to_vec(), r_bad));
        }
        for (w, p, sg) in cases {
            b.push(
                format!("verify {w}"),
                format!("ed25519-verify {} {} {}", hx(&p), hx(&msg), hx(&sg)),
                verify(&p, &msg, &sg),
            );
        }
    }
    eprintln!("Ed25519: {} cases", b.run());
}

#[test]
fn go_x25519() {
    let mut b = Batch::default();
    let mut peers: Vec<(String, [u8; 32])> = Vec::new();
    for i in 0..16u64 {
        peers.push((
            format!("random {i}"),
            test_bytes(32, seed(0x2551_9000 + i)).try_into().unwrap(),
        ));
    }
    // Low-order points (all-zero secret: refused) and u ≥ p, bit 255.
    for (w, u) in [
        (
            "u = 0",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "u = 1",
            "0100000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "order 8",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        ),
        (
            "order 8 bis",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        ),
        (
            "u = p − 1",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ),
        (
            "u = p",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ),
        (
            "u = p + 1",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ),
        (
            "u = 2²⁵⁶ − 1",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
    ] {
        peers.push((w.into(), common::unhex(u).try_into().unwrap()));
    }
    for (j, (w, peer)) in peers.iter().enumerate() {
        let k: [u8; 32] = test_bytes(32, seed(0x5ca1_a700 + j as u64))
            .try_into()
            .unwrap();
        let sk = X25519PrivateKey::from_bytes(&k);
        b.push(
            format!("x25519 pair {w}"),
            format!("x25519 {} {}", hx(&k), hx(peer)),
            res(sk.diffie_hellman(peer).map(|s| hx(s.expose_secret()))),
        );
    }
    eprintln!("X25519: {} cases", b.run());
}

// ---------------------------------------------------------------------------
// ECDH and ECDSA (P-256, P-384)
// ---------------------------------------------------------------------------

fn curve_info(c: EcCurve) -> (&'static str, usize, Vec<u8>) {
    match c {
        EcCurve::P256 => (
            "p256",
            32,
            common::unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
        ),
        EcCurve::P384 => (
            "p384",
            48,
            common::unhex(
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            ),
        ),
    }
}

/// Big-endian `a − b` of equal length (a ≥ b).
fn sub_be(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    let mut br = 0i16;
    for i in (0..a.len()).rev() {
        let mut d = i16::from(a[i]) - i16::from(b[i]) - br;
        br = i16::from(d < 0);
        if d < 0 {
            d += 256;
        }
        out[i] = d as u8;
    }
    out
}

#[test]
fn go_ecdh() {
    let mut b = Batch::default();
    for c in [EcCurve::P256, EcCurve::P384] {
        let (name, len, n) = curve_info(c);
        let peer_key = EcPrivateKey::from_bytes(c, &test_bytes(len, seed(0xec00))).unwrap();
        let good = peer_key.public_key().to_sec1(false);
        let mut peers = vec![("valid".to_owned(), good.clone())];
        let mut off = good.clone();
        off[len * 2] ^= 1;
        peers.push(("off curve (y tampered)".into(), off));
        let mut big_x = good.clone();
        big_x[1..=len].fill(0xff);
        peers.push(("x ≥ p".into(), big_x));
        peers.push(("point at infinity (00)".into(), vec![0]));
        peers.push(("truncated".into(), good[..good.len() - 1].to_vec()));
        for i in 0..6u64 {
            let mut d = test_bytes(len, seed(0xec10 + i));
            match i {
                0 => d = n.clone(), // d = n: refused
                1 => d.fill(0),     // d = 0: refused
                2 => {
                    d = sub_be(&n, &{
                        let mut one = vec![0u8; len];
                        one[len - 1] = 1;
                        one
                    })
                } // d = n − 1
                _ => {}
            }
            for (w, peer) in &peers {
                let ours = EcPrivateKey::from_bytes(c, &d).and_then(|sk| {
                    let pk = EcPublicKey::from_sec1(c, peer)?;
                    let ss = sk.ecdh(&pk)?;
                    Ok(format!(
                        "{} {}",
                        hx(&sk.public_key().to_sec1(false)),
                        hx(ss.expose_secret())
                    ))
                });
                b.push(
                    format!("ecdh {name} d#{i} pair {w}"),
                    format!("ecdh {name} {} {}", hx(&d), hx(peer)),
                    res(ours),
                );
            }
        }
    }
    eprintln!("ECDH: {} cases", b.run());
}

#[test]
fn go_ecdsa_verify() {
    let mut b = Batch::default();
    for c in [EcCurve::P256, EcCurve::P384] {
        let (name, len, n) = curve_info(c);
        for i in 0..8u64 {
            let s = seed(0xec5a_0000 + i);
            let sk = EcPrivateKey::from_bytes(c, &test_bytes(len, s)).unwrap();
            let pk = sk.public_key().to_sec1(false);
            // Digests of various lengths (truncation to the size of n).
            let dg = test_bytes([20, 32, 48, 64][(i % 4) as usize], s ^ 7);
            let (r, sv) = sk
                .sign(&dg, EcdsaNonce::Deterministic(DigestAlgorithm::Sha256))
                .unwrap();
            let pad = |x: &[u8]| {
                let mut v = vec![0u8; len - x.len()];
                v.extend_from_slice(x);
                v
            };
            let (r, sv) = (pad(&r), pad(&sv));
            let zero = vec![0u8; len];
            let mut cases = vec![
                ("valid".to_owned(), r.clone(), sv.clone()),
                ("S haut (n − s)".into(), r.clone(), sub_be(&n, &sv)),
                ("r = 0".into(), zero.clone(), sv.clone()),
                ("s = 0".into(), r.clone(), zero.clone()),
                ("r = n".into(), n.clone(), sv.clone()),
                ("s = n".into(), r.clone(), n.clone()),
                (
                    "r + n truncated (r ≥ n)".into(),
                    vec![0xff; len],
                    sv.clone(),
                ),
            ];
            let mut rr = r.clone();
            rr[len - 1] ^= 1;
            cases.push(("r tampered".into(), rr, sv.clone()));
            let pkey = EcPublicKey::from_sec1(c, &pk).unwrap();
            for (w, rv, svv) in cases {
                b.push(
                    format!("ecdsa {name} {w}"),
                    format!(
                        "ecdsa-verify {name} {} {} {} {}",
                        hx(&pk),
                        hx(&dg),
                        hx(&rv),
                        hx(&svv)
                    ),
                    res(pkey.verify(&dg, &rv, &svv).map(|()| "ok".into())),
                );
            }
        }
    }
    eprintln!("ECDSA: {} cases", b.run());
}

// ---------------------------------------------------------------------------
// AES-GCM, HKDF, PBKDF2, HMAC, SHA-2/SHA-3/SHAKE
// ---------------------------------------------------------------------------

#[test]
fn go_aes_gcm() {
    let mut b = Batch::default();
    for i in 0..24u64 {
        let s = seed(0x6c6d_0000 + i);
        let key = test_bytes([16, 24, 32][(i % 3) as usize], s);
        let iv = test_bytes(12, s ^ 1);
        let aad = test_bytes((s % 40) as usize, s ^ 2);
        let pt = test_bytes(common::boundary_lengths()[(i as usize) % 10], s ^ 3);
        let gcm = Gcm::new(Aes::new(&key).unwrap());
        let mut ct = pt.clone();
        let tag = gcm.seal_in_place(&iv, &aad, &mut ct).unwrap();
        ct.extend_from_slice(&tag);
        b.push(
            "seal",
            format!(
                "aes-gcm-seal {} {} {} {}",
                hx(&key),
                hx(&iv),
                hx(&pt),
                hx(&aad)
            ),
            hx(&ct),
        );
        let mut variants = vec![("valid".to_owned(), ct.clone())];
        variants.extend(mutations(&ct));
        for (w, c) in variants {
            let ours = if c.len() < 16 {
                Err(crypto_core::Error::InvalidLength)
            } else {
                let (body, t) = c.split_at(c.len() - 16);
                let mut buf = body.to_vec();
                gcm.open_in_place(&iv, &aad, &mut buf, t).map(|()| hx(&buf))
            };
            b.push(
                format!("open {w}"),
                format!(
                    "aes-gcm-open {} {} {} {}",
                    hx(&key),
                    hx(&iv),
                    hx(&c),
                    hx(&aad)
                ),
                res(ours),
            );
        }
    }
    eprintln!("AES-GCM: {} cases", b.run());
}

const HASHES: [(DigestAlgorithm, &str); 6] = [
    (DigestAlgorithm::Sha256, "sha256"),
    (DigestAlgorithm::Sha384, "sha384"),
    (DigestAlgorithm::Sha512, "sha512"),
    (DigestAlgorithm::Sha3_256, "sha3-256"),
    (DigestAlgorithm::Sha3_384, "sha3-384"),
    (DigestAlgorithm::Sha3_512, "sha3-512"),
];

#[test]
fn go_hash_mac_kdf() {
    let mut b = Batch::default();
    for (k, &(alg, name)) in HASHES.iter().enumerate() {
        let hl = alg.output_len();
        for (j, &len) in common::boundary_lengths().iter().enumerate() {
            let s = seed(0x4a54_0000 + (k * 100 + j) as u64);
            let msg = test_bytes(len, s);
            let mut out = vec![0u8; hl];
            hash(alg, &msg, &mut out).unwrap();
            b.push(
                format!("hash {name} {len}"),
                format!("hash {name} {}", hx(&msg)),
                hx(&out),
            );
            // HMAC key: shorter than, equal to, longer than the block.
            let key = test_bytes([0, 16, 64, 136, 200][j % 5], s ^ 1);
            let mut m = HmacAny::new(alg, &key).unwrap();
            m.update(&msg);
            let mut tag = vec![0u8; hl];
            m.finalize_into(&mut tag).unwrap();
            b.push(
                format!("hmac {name}"),
                format!("hmac {name} {} {}", hx(&key), hx(&msg)),
                hx(&tag),
            );
        }
        // HKDF: lengths 1, HashLen, 255 × HashLen (maximum), + 1 (refused).
        for (j, okm_len) in [1, hl, hl + 1, 255 * hl, 255 * hl + 1]
            .into_iter()
            .enumerate()
        {
            let s = seed(0x4b44_0000 + (k * 10 + j) as u64);
            let (ikm, salt, info) = (
                test_bytes(22, s),
                test_bytes(j * 7, s ^ 1),
                test_bytes(j * 5, s ^ 2),
            );
            let mut okm = vec![0u8; okm_len];
            b.push(
                format!("hkdf {name} {okm_len}"),
                format!(
                    "hkdf {name} {} {} {} {okm_len}",
                    hx(&ikm),
                    hx(&salt),
                    hx(&info)
                ),
                res(hkdf(alg, &salt, &ikm, &info, &mut okm).map(|()| hx(&okm))),
            );
        }
        for (j, (it, dk_len)) in [(1u64, 1usize), (2, hl), (1000, hl + 3), (3, 3 * hl)]
            .into_iter()
            .enumerate()
        {
            let s = seed(0x5042_0000 + (k * 10 + j) as u64);
            let (pw, salt) = (test_bytes(j * 9 + 1, s), test_bytes(16, s ^ 1));
            let mut dk = vec![0u8; dk_len];
            b.push(
                format!("pbkdf2 {name} {it}"),
                format!("pbkdf2 {name} {} {} {it} {dk_len}", hx(&pw), hx(&salt)),
                res(pbkdf2_hmac(alg, &pw, &salt, it, &mut dk).map(|()| hx(&dk))),
            );
        }
    }
    for (j, &len) in common::boundary_lengths().iter().enumerate() {
        let msg = test_bytes(len, seed(0x5348_0000 + j as u64));
        for out_len in [1usize, 32, 168, 300] {
            let mut o = vec![0u8; out_len];
            let mut h = Shake128::new();
            h.update(&msg);
            h.finalize_xof_into(&mut o);
            b.push(
                "shake128",
                format!("shake 128 {} {out_len}", hx(&msg)),
                hx(&o),
            );
            let mut h = Shake256::new();
            h.update(&msg);
            h.finalize_xof_into(&mut o);
            b.push(
                "shake256",
                format!("shake 256 {} {out_len}", hx(&msg)),
                hx(&o),
            );
        }
    }
    eprintln!("hash / MAC / KDF: {} cases", b.run());
}

// ---------------------------------------------------------------------------
// RSA (PSS, OAEP)
// ---------------------------------------------------------------------------

#[test]
fn go_rsa() {
    if oracle().is_none() {
        return;
    }
    let mut b = Batch::default();
    let key = RsaPrivateKey::generate(2048, &[1, 0, 1]).unwrap();
    let pubk = key.public_key();
    let (n, e) = (pubk.n(), pubk.e());
    let d = key.d();
    let crt = key.crt_components().unwrap();
    let k = pubk.size();
    for (i, &(alg, name)) in HASHES[..3].iter().enumerate() {
        let hl = alg.output_len();
        for salt in [PssSaltLen::Digest, PssSaltLen::Max] {
            let dg = test_bytes(hl, seed(0x5253_0000 + i as u64));
            let mut sig = vec![0u8; k];
            key.sign_pss(alg, alg, &dg, salt, &mut sig).unwrap();
            let mut sigs = vec![("valid".to_owned(), sig.clone())];
            sigs.extend(mutations(&sig));
            for (w, sg) in sigs {
                b.push(
                    format!("pss {name} {w}"),
                    format!(
                        "rsa-pss-verify {name} {} {} {} {}",
                        hx(&n),
                        hx(&e),
                        hx(&dg),
                        hx(&sg)
                    ),
                    res(pubk
                        .verify_pss(alg, alg, &dg, PssSaltLen::Auto, &sg)
                        .map(|()| "ok".into())),
                );
            }
        }
        // OAEP: encrypted by OpenTLS, decrypted by Go (extreme lengths).
        for (j, len) in [0usize, 1, k - 2 * hl - 2].into_iter().enumerate() {
            let msg = test_bytes(len, seed(0x4f41_0000 + (i * 10 + j) as u64));
            let label = test_bytes(j * 4, 3);
            let mut ct = vec![0u8; k];
            pubk.encrypt_oaep(alg, alg, &label, &msg, &mut ct).unwrap();
            b.push(
                format!("oaep {name} {len}"),
                format!(
                    "rsa-oaep-decrypt {name} {} {} {} {} {} {} {}",
                    hx(&n),
                    hx(&e),
                    hx(d.expose_secret()),
                    hx(crt[0].expose_secret()),
                    hx(crt[1].expose_secret()),
                    hx(&label),
                    hx(&ct)
                ),
                hx(&msg),
            );
        }
        // Message too long: refused by OpenTLS (nothing to compare).
        let mut ct = vec![0u8; k];
        assert!(
            pubk.encrypt_oaep(alg, alg, &[], &vec![0; k - 2 * hl - 1], &mut ct)
                .is_err()
        );
    }
    eprintln!("RSA: {} cases", b.run());
}
