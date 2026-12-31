//! Statistical constant-time audit (*dudect* method, Reparaz et al.,
//! "Dude, is my code constant time?", DATE 2017).
//!
//! For each sensitive operation, two input classes are measured in random
//! alternation: class 0 = fixed value (often the "easy" or "valid" case),
//! class 1 = random (or "invalid") values. A Welch t-test compares the
//! timing distributions after cropping outliers (several percentiles, as in
//! dudect). |t| > 4.5 flags a likely leak; |t| < 4.5 proves nothing but
//! detects none.
//!
//! Run: `cargo run --release --example ct_audit [-- <filter>]`.
//!
//! Reference results (i7-11390H, 2026-11-24, pre-generated inputs): no leak
//! detected, reproducibly, on ct::eq, AES (encryption and key setup), GHASH,
//! Poly1305, HMAC verification, valid/invalid RSA PKCS#1 v1.5 (implicit
//! rejection) and the RSA private operation (|t| < 4.5, mean differences
//! < 0.1 %). GHASH and Poly1305 are internal since 2026-11-30: they are
//! measured through AES-GCM and ChaCha20-Poly1305 (fixed vs random key).
//!
//! Added 2026-12-11 (same machine): AES-192, AES-GCM-SIV and AES-SIV
//! (sealing with fixed / random key, opening with a wrong tag at the start /
//! end), AES-KW and AES-KWP (failures indistinguishable from one another; a
//! branch on the KWP announced length was found and removed), SHA-2 and
//! SHA-3 on secret data, HMAC (key), HKDF, PBKDF2, Argon2i, X25519MLKEM768
//! (decapsulation), RSA-PSS, SLH-DSA SHAKE and SHA2 (keygen and signing): all |t| < 4.5.
//! Argon2id exceeds the threshold, as expected (data-dependent addressing by
//! design, RFC 9106 §3.4).
//!
//! RSA-OAEP (2026-12-22): the former row compared ONE fixed valid ciphertext
//! with random invalid ones and mixed several effects. Every row now uses a
//! fresh ciphertext per measurement: valid / invalid (informational: the
//! API returns success or failure anyway), valid / valid (A/A), fixed /
//! fresh valid ciphertext (public input only), fixed / random message and
//! 1-byte / 190-byte message (secret plaintext and its length). The failure
//! causes (Manger 2001: `Y ≠ 0` vs bad lHash vs missing separator vs bad
//! padding vs message too long for `out`) need chosen encoded messages and
//! are audited by `rsa::ct_probes`. Those probes found the intermittent
//! leak: LLVM compiled the masked shift of `ct_extract` into branches on
//! the 0x01 separator position, i.e. on the plaintext length; fixed with
//! `black_box` barriers on the masks.
//! Composite ML-DSA: private key encoding behind PKCS#8 (`MLDSA44-Ed25519`,
//! fixed / random key) and decoding (fixed ML-DSA seed, fixed / random
//! Ed25519 half: the seed changes the duration legitimately, see the section).
//! ML-KEM, ML-DSA and RSA-OAEP internal steps are audited by the `ct_probes` modules
//! (ignored tests); everything runs via `scripts/ct-audit.sh`, which also
//! runs the harness controls (deliberate leak detected, A/A control).

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::cast_possible_truncation
)]

use std::hint::black_box;
use std::time::Instant;

use crypto_core::aead::{AesGcm, AesGcmSiv, AesSiv, ChaCha20Poly1305, Gcm};
use crypto_core::batch::{
    OpenItem, SealItem, aes_gcm_open_many, aes_gcm_seal_many, chacha20poly1305_open_many,
    chacha20poly1305_seal_many,
};
use crypto_core::bignum::{self, Operand};
use crypto_core::cipher::{Aes, keywrap, pbes2_cbc};
use crypto_core::ct;
use crypto_core::curve448::{Ed448PrivateKey, X448PrivateKey};
use crypto_core::curve25519::{Ed25519PrivateKey, X25519PrivateKey};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::ec::{self as ec, EcCurve, EcPrivateKey, EcdsaNonce, Scalar};
use crypto_core::kdf::{
    Argon2Params, Argon2Variant, argon2, hkdf_expand, hkdf_extract, pbkdf2_hmac,
};
use crypto_core::mac::HmacAny;
use crypto_core::pqc::{
    CompositeMlDsaParams, CompositeMlDsaPrivateKey, HybridDecapsKey, HybridKemParams,
    MlKemDecapsKey, MlKemParams, SlhDsaParams, SlhDsaPrivateKey,
};
use crypto_core::rsa::{PssSaltLen, RsaPrivateKey};

/// Fast deterministic generator (xorshift64*) for inputs.
struct Rng(u64);

impl Rng {
    /// Next xorshift64 step (reproducible, not cryptographic: only builds test
    /// inputs).
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    /// Fills `b` with pseudo-random bytes.
    fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            *x = self.next() as u8;
        }
    }
}

/// Running Welch statistics (Welford's algorithm).
#[derive(Default, Clone, Copy)]
struct Stat {
    /// Sample count.
    n: f64,
    /// Running mean.
    mean: f64,
    /// Sum of squared deviations (Welford's algorithm).
    m2: f64,
}

impl Stat {
    /// Adds a sample (Welford update, numerically stable).
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }
    /// Unbiased variance.
    fn var(&self) -> f64 {
        if self.n > 1.0 {
            self.m2 / (self.n - 1.0)
        } else {
            0.0
        }
    }
}

/// Welch's t statistic between two classes (dudect test).
fn welch_t(a: &Stat, b: &Stat) -> f64 {
    let se = (a.var() / a.n + b.var() / b.n).sqrt();
    if se == 0.0 {
        0.0
    } else {
        (a.mean - b.mean) / se
    }
}

/// Measures `samples` runs; `prepare(class, rng)` builds the input (untimed),
/// `run` executes it `batch` times.
fn audit<I>(
    name: &str,
    samples: usize,
    batch: usize,
    mut prepare: impl FnMut(u8, &mut Rng) -> I,
    mut run: impl FnMut(&I),
) {
    // As in dudect: all inputs are prepared BEFORE measuring, so that building
    // them (costlier for the random class) does not disturb CPU state at
    // timing.
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let inputs: Vec<(u8, I)> = (0..samples)
        .map(|_| {
            let class = (rng.next() & 1) as u8;
            (class, prepare(class, &mut rng))
        })
        .collect();
    // Warm-up (frequency, caches).
    for (_, input) in inputs.iter().take(samples / 20) {
        run(black_box(input));
    }
    let mut meas: Vec<(u8, f64)> = Vec::with_capacity(samples);
    for (class, input) in &inputs {
        let t = Instant::now();
        for _ in 0..batch {
            run(black_box(input));
        }
        meas.push((*class, t.elapsed().as_nanos() as f64));
    }
    // Crop at several percentiles (dudect); keep the worst |t|.
    let mut sorted: Vec<f64> = meas.iter().map(|m| m.1).collect();
    sorted.sort_by(f64::total_cmp);
    let mut worst: f64 = 0.0;
    let mut delta = 0.0;
    for pct in [1.0, 0.99, 0.95, 0.9, 0.75, 0.5] {
        let idx = ((sorted.len() as f64 - 1.0) * pct) as usize;
        let cut = sorted.get(idx).copied().unwrap_or(f64::MAX);
        let mut s = [Stat::default(); 2];
        for &(c, x) in &meas {
            if x <= cut {
                s[usize::from(c)].push(x);
            }
        }
        let t = welch_t(&s[0], &s[1]);
        if t.abs() > worst.abs() {
            worst = t;
            delta = 100.0 * (s[1].mean - s[0].mean) / s[0].mean.max(1.0);
        }
    }
    let verdict = if worst.abs() > 4.5 {
        "PROBABLE LEAK"
    } else {
        "ok"
    };
    println!(
        "{name:<44} |t| = {:>6.2}  Δ = {delta:+.3} %  {verdict}",
        worst.abs()
    );
}

fn main() {
    let filter = std::env::args().nth(1).unwrap_or_default();
    let want = |n: &str| n.contains(&filter);

    if want("ct::eq") {
        // Equal (class 0) vs differing from the first byte (class 1).
        let a = [0x5au8; 64];
        audit(
            "ct::eq (64 B, equal / differs at start)",
            200_000,
            50,
            |c, _| {
                let mut b = a;
                if c == 1 {
                    b[0] ^= 1;
                }
                b
            },
            |b| {
                black_box(ct::eq(&a, b));
            },
        );
    }
    if want("aes") {
        let aes = Aes::new(&[7u8; 16]).unwrap_or_else(|_| std::process::exit(1));
        audit(
            "AES-128 encryption (fixed / random block)",
            200_000,
            20,
            |c, r| {
                let mut b = [0u8; 64];
                if c == 1 {
                    r.fill(&mut b);
                }
                b
            },
            |b| {
                let mut blocks: [[u8; 16]; 4] = [[0; 16]; 4];
                for (d, s) in blocks.as_flattened_mut().iter_mut().zip(b) {
                    *d = *s;
                }
                pbes2_cbc::encrypt(&aes, &mut [0u8; 16], &mut blocks);
                black_box(blocks);
            },
        );
        audit(
            "AES-128-CBC decryption, 33 blocks (fixed / random)",
            100_000,
            4,
            |c, r| {
                let mut b = [0u8; 528];
                if c == 1 {
                    r.fill(&mut b);
                }
                b
            },
            |b| {
                let mut blocks: [[u8; 16]; 33] = [[0; 16]; 33];
                for (d, s) in blocks.as_flattened_mut().iter_mut().zip(b) {
                    *d = *s;
                }
                pbes2_cbc::decrypt(&aes, &mut [0u8; 16], &mut blocks);
                black_box(blocks);
            },
        );
        audit(
            "AES-128 key (fixed / random)",
            100_000,
            2,
            |c, r| {
                let mut k = [0u8; 16];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k| {
                black_box(Aes::new(k).is_ok());
            },
        );
    }
    if want("ghash") {
        // GHASH is internal: its key H = AES_K(0) is secret, hence AES-GCM
        // measured with a fixed vs random key.
        audit(
            "AES-GCM / GHASH (fixed / random key)",
            100_000,
            10,
            |c, r| {
                let mut k = [0xa5u8; 16];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k| {
                if let Ok(aes) = Aes::new(k) {
                    let mut b = [0x11u8; 64];
                    black_box(Gcm::new(aes).seal_in_place(&[1u8; 12], b"", &mut b).is_ok());
                }
            },
        );
    }
    if want("gcm-cousu") {
        // 1 KiB: stitched loop (VAES + 512-bit VPCLMULQDQ) on groups 1 to 3, if
        // the CPU has it. Fixed vs random key, then fixed vs random data with a
        // fixed key.
        audit(
            "stitched AES-GCM, 1 KiB (fixed / random key)",
            100_000,
            4,
            |c, r| {
                let mut k = [0xa5u8; 16];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k| {
                if let Ok(aes) = Aes::new(k) {
                    let mut b = [0x11u8; 1024];
                    black_box(Gcm::new(aes).seal_in_place(&[1u8; 12], b"", &mut b).is_ok());
                }
            },
        );
        let g = Gcm::new(Aes::new(&[0x5au8; 32]).unwrap_or_else(|_| std::process::exit(1)));
        audit(
            "stitched AES-256-GCM, 1 KiB (fixed / random data)",
            100_000,
            4,
            |c, r| {
                let mut b = [0u8; 1024];
                if c == 1 {
                    r.fill(&mut b);
                }
                b
            },
            |b| {
                let mut m = *b;
                black_box(g.seal_in_place(&[1u8; 12], b"", &mut m).is_ok());
            },
        );
    }
    if want("poly1305") {
        // Poly1305 is internal: measured through ChaCha20-Poly1305.
        audit(
            "ChaCha20-Poly1305 / Poly1305 (fixed / random key)",
            100_000,
            10,
            |c, r| {
                let mut k = [0u8; 32];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k| {
                // 2 KiB: enough for the vector paths (ChaCha20 AVX2/AVX-512,
                // Poly1305 IFMA) plus the scalar tail.
                let mut b = [0x22u8; 2048];
                black_box(
                    ChaCha20Poly1305::new(k)
                        .seal_in_place(&[1u8; 12], b"", &mut b)
                        .is_ok(),
                );
            },
        );
    }
    if want("hmac") {
        audit(
            "HMAC-SHA256 verification (good / bad tag)",
            100_000,
            5,
            |c, _| {
                let mut tag = [0u8; 32];
                if let Ok(mut m) = HmacAny::new(DigestAlgorithm::Sha256, b"key") {
                    m.update(b"msg");
                    let _ = m.finalize_into(&mut tag);
                }
                if c == 1 {
                    tag[31] ^= 1;
                }
                tag
            },
            |tag| {
                if let Ok(mut m) = HmacAny::new(DigestAlgorithm::Sha256, b"key") {
                    m.update(b"msg");
                    black_box(m.verify(tag).is_ok());
                }
            },
        );
    }
    if want("ec") {
        // Extreme scalar d = 1 (almost all Booth windows zero) vs random scalar:
        // neither the length nor zero digits may show.
        for curve in [EcCurve::P256, EcCurve::P384] {
            let Ok(peer) = EcPrivateKey::generate(curve) else {
                return;
            };
            let peer = peer.public_key().clone();
            let mut one = vec![0u8; curve.scalar_len()];
            if let Some(b) = one.last_mut() {
                *b = 1;
            }
            let key = |c: u8, r: &mut Rng| {
                let d = if c == 0 {
                    one.clone()
                } else {
                    let mut d = vec![0u8; curve.scalar_len()];
                    r.fill(&mut d);
                    // d < 2^(8·(len − 1)) < n.
                    if let Some(b) = d.first_mut() {
                        *b = 0;
                    }
                    d
                };
                EcPrivateKey::from_bytes(curve, &d).unwrap_or_else(|_| std::process::exit(1))
            };
            audit(
                &format!("ECDH {} (d = 1 / random)", curve.name()),
                20_000,
                1,
                key,
                |k: &EcPrivateKey| {
                    black_box(k.ecdh(&peer).is_ok());
                },
            );
            let dense = vec![0x5au8; curve.scalar_len() - 1];
            audit(
                &format!("{} public key d·G (fixed / random d)", curve.name()),
                4_000,
                1,
                |c, r| {
                    let mut d = dense.clone();
                    if c == 1 {
                        r.fill(&mut d);
                    }
                    d
                },
                |d: &Vec<u8>| {
                    black_box(EcPrivateKey::from_bytes(curve, d).is_ok());
                },
            );
            audit(
                &format!("ECDSA {} signature (d = 1 / random)", curve.name()),
                4_000,
                1,
                key,
                |k: &EcPrivateKey| {
                    black_box(k.sign(&[7u8; 32], EcdsaNonce::Random).is_ok());
                },
            );
        }
    }
    if want("edwards") {
        // Fixed vs random seed / scalar.
        let peer25519 = X25519PrivateKey::from_bytes(&[9u8; 32]).public_key();
        audit(
            "X25519 (fixed / random scalar)",
            20_000,
            1,
            |c, r| {
                let mut k = [0x42u8; 32];
                if c == 1 {
                    r.fill(&mut k);
                }
                X25519PrivateKey::from_bytes(&k)
            },
            |k: &X25519PrivateKey| {
                black_box(k.diffie_hellman(&peer25519).is_ok());
            },
        );
        audit(
            "X25519 public key via the table (fixed / random scalar)",
            20_000,
            1,
            |c, r| {
                let mut k = [0x42u8; 32];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k: &[u8; 32]| {
                black_box(X25519PrivateKey::from_bytes(k).public_key());
            },
        );
        // The signature is verified before being returned, in variable time on
        // public data (S, k, A): the audit targets the secret part, `k·B` via the
        // table (key derivation).
        audit(
            "Ed25519 k·B (fixed / random seed)",
            20_000,
            1,
            |c, r| {
                let mut k = [0x42u8; 32];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k: &[u8; 32]| {
                black_box(Ed25519PrivateKey::from_seed(k).public_key());
            },
        );
        let peer448 = X448PrivateKey::from_bytes(&[9u8; 56]).public_key();
        audit(
            "X448 (fixed / random scalar)",
            8_000,
            1,
            |c, r| {
                let mut k = [0x42u8; 56];
                if c == 1 {
                    r.fill(&mut k);
                }
                X448PrivateKey::from_bytes(&k)
            },
            |k: &X448PrivateKey| {
                black_box(k.diffie_hellman(&peer448).is_ok());
            },
        );
        // The signature is verified before being returned, in variable time on
        // public data (S, k, A): the audit targets the secret part, `k·B` via the
        // table (key derivation).
        audit(
            "Ed448 k·B (fixed / random seed)",
            8_000,
            1,
            |c, r| {
                let mut k = [0x42u8; 57];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k: &[u8; 57]| {
                black_box(Ed448PrivateKey::from_seed(k).public_key());
            },
        );
    }
    if want("rsa") {
        let Ok(key) = RsaPrivateKey::generate(2048, &[1, 0, 1]) else {
            return;
        };
        let k = key.public_key().size();
        let sha256 = DigestAlgorithm::Sha256;
        // RSA-OAEP rows. Every ciphertext is FRESH (one per measurement,
        // encrypted during preparation) unless the label says "fixed": the
        // ciphertext is public, and a fixed input against random inputs
        // measures cache / predictor effects on public data, not a leak.
        // What must not leak (Manger 2001): the plaintext, its length and the
        // failure cause; the success / failure bit itself is returned by the
        // API. Failure causes on chosen encoded messages are audited by the
        // `rsa::ct_probes` module (needs the internal raw public operation).
        let oaep_ct = |msg: &[u8]| {
            let mut c = vec![0u8; k];
            let _ = key
                .public_key()
                .encrypt_oaep(sha256, sha256, &[], msg, &mut c);
            c
        };
        let fresh_valid = |r: &mut Rng, len: usize| {
            let mut m = vec![0u8; len];
            r.fill(&mut m);
            oaep_ct(&m)
        };
        let fresh_invalid = |r: &mut Rng| {
            let mut x = vec![0u8; k];
            r.fill(&mut x);
            x[0] = 0;
            x
        };
        let decrypt = |ct: &Vec<u8>| {
            let mut out = [0u8; 256];
            black_box(key.decrypt_oaep(sha256, sha256, &[], ct, &mut out).is_ok());
        };
        // Informational: success vs failure (revealed by the API anyway).
        audit(
            "RSA-2048 OAEP (valid / invalid)",
            4_000,
            1,
            |c, r| {
                if c == 0 {
                    fresh_valid(r, 32)
                } else {
                    fresh_invalid(r)
                }
            },
            decrypt,
        );
        // A/A: two classes of distinct fresh valid ciphertexts.
        audit(
            "RSA-2048 OAEP (valid / valid, A/A)",
            4_000,
            1,
            |_, r| fresh_valid(r, 32),
            decrypt,
        );
        // Diagnostic: the same ciphertext every time vs fresh ones (both
        // valid): only public input varies.
        let fixed = fresh_valid(&mut Rng(7), 32);
        audit(
            "RSA-2048 OAEP (fixed / fresh valid ct)",
            4_000,
            1,
            |c, r| {
                if c == 0 {
                    fixed.clone()
                } else {
                    fresh_valid(r, 32)
                }
            },
            decrypt,
        );
        // Secret plaintext: fixed vs random content (same length), then
        // short vs long (1 vs 190 bytes, the SHA-256 maximum for 2048 bits).
        audit(
            "RSA-2048 OAEP (fixed / random message)",
            4_000,
            1,
            |c, r| {
                if c == 0 {
                    oaep_ct(&[0x42; 32])
                } else {
                    fresh_valid(r, 32)
                }
            },
            decrypt,
        );
        audit(
            "RSA-2048 OAEP (1 B / 190 B message)",
            4_000,
            1,
            |c, r| fresh_valid(r, if c == 0 { 1 } else { k - 66 }),
            decrypt,
        );
        audit(
            "RSA-2048 PKCS#1 v1.5 signature (fixed / random digest)",
            4_000,
            1,
            |c, r| {
                let mut dg = [0u8; 32];
                if c == 1 {
                    r.fill(&mut dg);
                }
                dg
            },
            |dg| {
                let mut out = vec![0u8; k];
                black_box(key.sign_pkcs1v15(Some(sha256), dg, &mut out).is_ok());
            },
        );
    }
    if want("mlkem") {
        let dk = MlKemDecapsKey::from_seed(MlKemParams::MlKem768, &[3u8; 64]);
        let Ok((valid, _)) = dk.encaps_key().encapsulate() else {
            return;
        };
        // Valid ciphertext (class 0) / tampered, hence implicit rejection
        // (class 1): decapsulation must hide the difference.
        audit(
            "ML-KEM-768 decapsulation (valid / implicit rejection)",
            20_000,
            1,
            |c, r| {
                let mut ct = valid.clone();
                if c == 1 {
                    r.fill(&mut ct);
                }
                ct
            },
            |ct| {
                black_box(dk.decapsulate(ct).is_ok());
            },
        );
        // No fixed/random seed audit of keygen: the seed also determines ρ
        // (public, part of ek), on which the number of SHAKE128 blocks for `Â`
        // rejection sampling depends (FIPS 203 alg. 7); duration thus varies
        // legitimately (measured: |t| ≈ 170) without revealing anything about σ.
        // Computations on σ (CBD, NTT, products) have no data-dependent branch or
        // access (see `src/pqc/mlkem.rs`).
    }
    if want("aead") {
        // Wrong tag at the first byte (class 0) / at the last (class 1): tag
        // comparison must not reveal the position of the difference.
        let msg = [0x5au8; 256];
        let cc = ChaCha20Poly1305::new(&[7u8; 32]);
        let mut ct = msg;
        let Ok(tag) = cc.seal_in_place(&[1u8; 12], b"aad", &mut ct) else {
            return;
        };
        audit(
            "ChaCha20-Poly1305 open (bad tag at start / end)",
            100_000,
            4,
            |c, _| {
                let mut t = tag;
                t[if c == 0 { 0 } else { 15 }] ^= 1;
                t
            },
            |t| {
                let mut b = ct;
                black_box(cc.open_in_place(&[1u8; 12], b"aad", &mut b, t).is_ok());
            },
        );
        let Ok(aes) = Aes::new(&[7u8; 16]) else {
            return;
        };
        let gcm = Gcm::new(aes);
        let mut ct = msg;
        let Ok(tag) = gcm.seal_in_place(&[1u8; 12], b"aad", &mut ct) else {
            return;
        };
        audit(
            "AES-128-GCM open (bad tag at start / end)",
            50_000,
            2,
            |c, _| {
                let mut t = tag;
                t[if c == 0 { 0 } else { 15 }] ^= 1;
                t
            },
            |t| {
                let mut b = ct;
                black_box(gcm.open_in_place(&[1u8; 12], b"aad", &mut b, t).is_ok());
            },
        );
    }
    if want("batch") {
        // Batch API (decisions.md §1.38), 8 messages of 256 bytes. Open:
        // every tag wrong at the first byte (class 0) / at the last (class
        // 1), so the multi-lane MAC and the per-item comparison must not
        // reveal the position. Seal: fixed keys / random keys.
        let msg = [0x5au8; 256];
        let nonces: Vec<[u8; 12]> = (0..8u8).map(|i| [i; 12]).collect();
        let ccs: Vec<ChaCha20Poly1305> =
            (0..8u8).map(|i| ChaCha20Poly1305::new(&[i; 32])).collect();
        let gcms: Vec<AesGcm> = (0..8u8)
            .filter_map(|i| Aes::new(&[i; 16]).ok().map(Gcm::new))
            .collect();
        let mut cts = vec![msg; 8];
        let mut items: Vec<SealItem<'_, ChaCha20Poly1305>> = ccs
            .iter()
            .zip(&nonces)
            .zip(cts.iter_mut())
            .map(|((k, n), b)| SealItem {
                key: k,
                nonce: n,
                aad: b"aad",
                buf: b,
            })
            .collect();
        let tags: Vec<[u8; 16]> = chacha20poly1305_seal_many(&mut items)
            .into_iter()
            .map(|t| t.unwrap_or_default())
            .collect();
        drop(items);
        let mut gcts = vec![msg; 8];
        let mut gitems: Vec<SealItem<'_, AesGcm>> = gcms
            .iter()
            .zip(&nonces)
            .zip(gcts.iter_mut())
            .map(|((k, n), b)| SealItem {
                key: k,
                nonce: n,
                aad: b"aad",
                buf: b,
            })
            .collect();
        let gtags: Vec<[u8; 16]> = aes_gcm_seal_many(&mut gitems)
            .into_iter()
            .map(|t| t.unwrap_or_default())
            .collect();
        drop(gitems);
        let bad = |tags: &[[u8; 16]], c: u8| -> Vec<[u8; 16]> {
            tags.iter()
                .map(|t| {
                    let mut t = *t;
                    t[if c == 0 { 0 } else { 15 }] ^= 1;
                    t
                })
                .collect()
        };
        audit(
            "batch ChaCha20-Poly1305 open x8 (bad tag start / end)",
            50_000,
            2,
            |c, _| bad(&tags, c),
            |t| {
                let mut bufs = cts.clone();
                let mut items: Vec<OpenItem<'_, ChaCha20Poly1305>> = ccs
                    .iter()
                    .zip(&nonces)
                    .zip(bufs.iter_mut())
                    .zip(t)
                    .map(|(((k, n), b), t)| OpenItem {
                        key: k,
                        nonce: n,
                        aad: b"aad",
                        buf: b,
                        tag: t,
                    })
                    .collect();
                black_box(chacha20poly1305_open_many(&mut items));
            },
        );
        audit(
            "batch AES-128-GCM open x8 (bad tag start / end)",
            50_000,
            2,
            |c, _| bad(&gtags, c),
            |t| {
                let mut bufs = gcts.clone();
                let mut items: Vec<OpenItem<'_, AesGcm>> = gcms
                    .iter()
                    .zip(&nonces)
                    .zip(bufs.iter_mut())
                    .zip(t)
                    .map(|(((k, n), b), t)| OpenItem {
                        key: k,
                        nonce: n,
                        aad: b"aad",
                        buf: b,
                        tag: t,
                    })
                    .collect();
                black_box(aes_gcm_open_many(&mut items));
            },
        );
        audit(
            "batch ChaCha20-Poly1305 seal x8 (fixed / random keys)",
            20_000,
            2,
            |c, r| {
                (0..8u8)
                    .map(|i| {
                        let mut k = [i; 32];
                        if c == 1 {
                            r.fill(&mut k);
                        }
                        ChaCha20Poly1305::new(&k)
                    })
                    .collect::<Vec<_>>()
            },
            |keys| {
                let mut bufs = vec![msg; 8];
                let mut items: Vec<SealItem<'_, ChaCha20Poly1305>> = keys
                    .iter()
                    .zip(&nonces)
                    .zip(bufs.iter_mut())
                    .map(|((k, n), b)| SealItem {
                        key: k,
                        nonce: n,
                        aad: b"aad",
                        buf: b,
                    })
                    .collect();
                black_box(chacha20poly1305_seal_many(&mut items));
            },
        );
        audit(
            "batch AES-128-GCM seal x8 (fixed / random keys)",
            10_000,
            2,
            |c, r| {
                (0..8u8)
                    .filter_map(|i| {
                        let mut k = [i; 16];
                        if c == 1 {
                            r.fill(&mut k);
                        }
                        Aes::new(&k).ok().map(Gcm::new)
                    })
                    .collect::<Vec<AesGcm>>()
            },
            |keys| {
                let mut bufs = vec![msg; 8];
                let mut items: Vec<SealItem<'_, AesGcm>> = keys
                    .iter()
                    .zip(&nonces)
                    .zip(bufs.iter_mut())
                    .map(|((k, n), b)| SealItem {
                        key: k,
                        nonce: n,
                        aad: b"aad",
                        buf: b,
                    })
                    .collect();
                black_box(aes_gcm_seal_many(&mut items));
            },
        );
    }
    if want("aes192") {
        audit(
            "AES-192 key and encryption (fixed / random key)",
            100_000,
            4,
            |c, r| {
                let mut k = [0x3cu8; 24];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k| {
                let Ok(aes) = Aes::new(k) else { return };
                let mut b = [[0u8; 16]; 2];
                pbes2_cbc::encrypt(&aes, &mut [0u8; 16], &mut b);
                black_box(b);
            },
        );
    }
    if want("gcmsiv") {
        audit(
            "AES-256-GCM-SIV seal, 256 B (fixed / random key)",
            50_000,
            2,
            |c, r| {
                let mut k = [0x3cu8; 32];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k| {
                let Ok(g) = AesGcmSiv::new(k) else { return };
                let mut b = [0x11u8; 256];
                black_box(g.seal_in_place(&[1u8; 12], b"aad", &mut b).is_ok());
            },
        );
        let g = AesGcmSiv::new(&[7u8; 32]).unwrap_or_else(|_| std::process::exit(1));
        let mut ct = [0x5au8; 256];
        let Ok(tag) = g.seal_in_place(&[1u8; 12], b"aad", &mut ct) else {
            return;
        };
        audit(
            "AES-256-GCM-SIV open (bad tag at start / end)",
            50_000,
            2,
            |c, _| {
                let mut t = tag;
                t[if c == 0 { 0 } else { 15 }] ^= 1;
                t
            },
            |t| {
                let mut b = ct;
                black_box(g.open_in_place(&[1u8; 12], b"aad", &mut b, t).is_ok());
            },
        );
    }
    if want("aes-siv") {
        audit(
            "AES-SIV-256 seal, 256 B (fixed / random key)",
            50_000,
            2,
            |c, r| {
                let mut k = [0x3cu8; 32];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k| {
                let Ok(s) = AesSiv::new(k) else { return };
                let mut b = [0x11u8; 256];
                black_box(s.seal_in_place(&[b"aad"], &mut b).is_ok());
            },
        );
        let s = AesSiv::new(&[7u8; 32]).unwrap_or_else(|_| std::process::exit(1));
        let mut ct = [0x5au8; 256];
        let Ok(v) = s.seal_in_place(&[b"aad"], &mut ct) else {
            return;
        };
        audit(
            "AES-SIV open (bad V at start / end)",
            50_000,
            2,
            |c, _| {
                let mut t = v;
                t[if c == 0 { 0 } else { 15 }] ^= 1;
                t
            },
            |t| {
                let mut b = ct;
                black_box(s.open_in_place(&[b"aad"], &mut b, t).is_ok());
            },
        );
    }
    if want("kw") {
        // Valid vs invalid is not a constant-time question (the result is public;
        // only the key copy differs): we check that failures are indistinguishable
        // from one another.
        let aes = Aes::new(&[9u8; 16]).unwrap_or_else(|_| std::process::exit(1));
        let mut wrapped = [0u8; 40];
        let _ = keywrap::aes_key_wrap(&aes, &[0x42u8; 32], &mut wrapped);
        audit(
            "AES-KW failed unwrap (fixed / random tampering)",
            100_000,
            2,
            |c, r| {
                let mut w = wrapped;
                if c == 0 {
                    w[39] ^= 1;
                } else {
                    r.fill(&mut w);
                }
                w
            },
            |w| {
                let mut out = [0u8; 32];
                black_box(keywrap::aes_key_unwrap(&aes, w, &mut out).is_ok());
            },
        );
        // KWP, one semiblock: `C = AES(A ‖ P)`, built directly.
        // Class 0: correct prefix and length (5), non-zero padding;
        // class 1: wrong prefix. Both fail; a difference would be a padding
        // oracle.
        let block = |a: [u8; 8], p: [u8; 8]| {
            let mut b = [[0u8; 16]; 1];
            b[0][..8].copy_from_slice(&a);
            b[0][8..].copy_from_slice(&p);
            pbes2_cbc::encrypt(&aes, &mut [0u8; 16], &mut b);
            b[0]
        };
        audit(
            "AES-KWP unwrap (bad padding / bad prefix or MLI)",
            100_000,
            4,
            |c, r| {
                let mut p = [0u8; 8];
                r.fill(&mut p);
                p[7] |= 1;
                let a = if c == 0 {
                    [0xa6, 0x59, 0x59, 0xa6, 0, 0, 0, 5]
                } else {
                    // Wrong prefix or out-of-range MLI (regression: the length check compiled
                    // to a branch).
                    let mut a = [0xa6, 0x59, 0x59, 0xa6, 0, 0, 0, 0];
                    r.fill(&mut a[4..]);
                    if r.next() & 1 == 0 {
                        a[0] = 0x5a;
                    }
                    a
                };
                block(a, p)
            },
            |w| {
                let mut out = [0u8; 8];
                black_box(keywrap::aes_key_unwrap_pad(&aes, w, &mut out).is_ok());
            },
        );
    }
    if want("sha") {
        for alg in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha512,
            DigestAlgorithm::Sha3_256,
        ] {
            audit(
                &format!("{} on 1 KiB secret (fixed / random)", alg.name()),
                50_000,
                2,
                |c, r| {
                    let mut m = vec![0x5au8; 1024];
                    if c == 1 {
                        r.fill(&mut m);
                    }
                    m
                },
                |m| {
                    let mut out = [0u8; 64];
                    black_box(crypto_core::digest::hash(alg, m, &mut out).is_ok());
                },
            );
        }
    }
    if want("hmac-key") {
        audit(
            "HMAC-SHA256 computation (fixed / random key)",
            100_000,
            4,
            |c, r| {
                let mut k = [0x3cu8; 32];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |k| {
                let Ok(mut h) = HmacAny::new(DigestAlgorithm::Sha256, k) else {
                    return;
                };
                h.update(b"message public");
                let mut out = [0u8; 32];
                black_box(h.finalize_into(&mut out).is_ok());
            },
        );
    }
    if want("hkdf") {
        audit(
            "HKDF-SHA256 extract + expand (fixed / random IKM)",
            100_000,
            2,
            |c, r| {
                let mut k = [0x3cu8; 32];
                if c == 1 {
                    r.fill(&mut k);
                }
                k
            },
            |ikm| {
                let mut prk = [0u8; 32];
                let _ = hkdf_extract(DigestAlgorithm::Sha256, b"sel", ikm, &mut prk);
                let mut okm = [0u8; 64];
                black_box(hkdf_expand(DigestAlgorithm::Sha256, &prk, b"info", &mut okm).is_ok());
            },
        );
    }
    if want("pbkdf2") {
        audit(
            "PBKDF2-HMAC-SHA256, 1000 it. (fixed / random password)",
            4_000,
            1,
            |c, r| {
                let mut p = [b'a'; 16];
                if c == 1 {
                    r.fill(&mut p);
                }
                p
            },
            |pw| {
                let mut out = [0u8; 32];
                black_box(
                    pbkdf2_hmac(DigestAlgorithm::Sha256, pw, b"sel public", 1000, &mut out).is_ok(),
                );
            },
        );
    }
    if want("argon2") {
        // Argon2i: data-independent addresses, must be constant.
        // Argon2id: the second half of the first pass and later passes address
        // memory based on data (RFC 9106 §3.4, by design): a measured difference
        // is expected there and is not an implementation defect.
        for (variant, label) in [
            (
                Argon2Variant::Argon2i,
                "Argon2i, 64 KiB (fixed / random password)",
            ),
            (
                Argon2Variant::Argon2id,
                "Argon2id, 64 KiB (expected: data-dependent)",
            ),
        ] {
            audit(
                label,
                3_000,
                1,
                |c, r| {
                    let mut p = [b'a'; 16];
                    if c == 1 {
                        r.fill(&mut p);
                    }
                    p
                },
                |pw| {
                    let mut prm = Argon2Params::new(variant, pw, b"sel public 16 o.");
                    prm.memory_kib = 64;
                    prm.iterations = 2;
                    prm.lanes = 1;
                    prm.threads = 1;
                    let mut out = [0u8; 32];
                    black_box(argon2(&prm, &mut out).is_ok());
                },
            );
        }
    }
    if want("slhdsa") {
        // Seed: secret sk_seed ‖ sk_prf (fixed / random), fixed public pk_seed.
        // Deterministic signature of a fixed message. SHAKE (Keccak ×8) and
        // SHA2 (SHA-256 ×16 / SHA-NI) multi-buffer paths.
        for (p, name) in [
            (SlhDsaParams::Shake128f, "SLH-DSA-SHAKE-128f"),
            (SlhDsaParams::Sha2_128f, "SLH-DSA-SHA2-128f"),
        ] {
            let n = 16;
            let prep = |c: u8, r: &mut Rng| {
                let mut seed = vec![0x77u8; 3 * n];
                if c == 1 {
                    r.fill(&mut seed[..2 * n]);
                }
                seed
            };
            audit(
                &format!("{name} keygen (fixed / random seed)"),
                2_000,
                1,
                prep,
                |seed| {
                    black_box(SlhDsaPrivateKey::from_seed(p, seed).is_ok());
                },
            );
            audit(
                &format!("{name} signature (fixed / random key)"),
                600,
                1,
                |c, r| SlhDsaPrivateKey::from_seed(p, &prep(c, r)).ok(),
                |k| {
                    if let Some(k) = k {
                        black_box(k.sign(b"message public", b"", true).is_ok());
                    }
                },
            );
        }
    }
    if want("composite") {
        // Composite ML-DSA (RFC 10073) private key encoding, the secret path
        // behind PKCS#8 export (`formats-store`): `seed ‖ skTrad`. Ed25519
        // variant: every 64-byte string is a valid key, so the random class
        // needs no rejection.
        let p = CompositeMlDsaParams::MlDsa44Ed25519;
        let prep = |c: u8, r: &mut Rng| {
            let mut sk = [0x42u8; 64];
            if c == 1 {
                r.fill(&mut sk);
            }
            sk
        };
        audit(
            "composite MLDSA44-Ed25519 to_bytes (fixed / random key)",
            4_000,
            20,
            |c, r| CompositeMlDsaPrivateKey::from_bytes(p, &prep(c, r)).ok(),
            |k| {
                if let Some(k) = k {
                    black_box(k.to_bytes().is_ok());
                }
            },
        );
        // Decoding: only the Ed25519 half varies. The ML-DSA seed is fixed,
        // because key generation from it has a duration that legitimately
        // depends on the seed: the sampling of s₁, s₂ (FIPS 204 algorithm 31)
        // stops after a number of candidates set by the rejected nibbles,
        // which are independent of the accepted coefficients. Checked on
        // 2026-12-31 (3 fixed seeds, 3 runs): a random seed gives |t| up to 13;
        // without the early stop of that sampling alone, |t| ≤ 2.2. The step
        // itself is audited by `pqc::mldsa::ct_probes`.
        audit(
            "composite MLDSA44-Ed25519 from_bytes (fixed / random Ed25519 half)",
            4_000,
            1,
            |c, r| {
                let mut sk = [0x42u8; 64];
                if c == 1 {
                    r.fill(sk.get_mut(32..).unwrap_or(&mut []));
                }
                sk
            },
            |sk| {
                black_box(CompositeMlDsaPrivateKey::from_bytes(p, sk).is_ok());
            },
        );
    }
    if want("hybrid") {
        let Ok(dk) = HybridDecapsKey::generate(HybridKemParams::X25519MlKem768) else {
            return;
        };
        let Ok((valid, _)) = dk.encaps_key().and_then(|ek| ek.encapsulate()) else {
            return;
        };
        audit(
            "X25519MLKEM768 decapsulation (valid / tampered)",
            10_000,
            1,
            |c, r| {
                let mut ct = valid.clone();
                if c == 1 {
                    let i = (r.next() % 1088) as usize;
                    ct[i] ^= 1;
                }
                ct
            },
            |ct| {
                black_box(dk.decapsulate(ct).is_ok());
            },
        );
    }
    if want("rsa-pss") {
        let Ok(key) = RsaPrivateKey::generate(2048, &[1, 0, 1]) else {
            return;
        };
        let k = key.public_key().size();
        let sha256 = DigestAlgorithm::Sha256;
        audit(
            "RSA-2048 PSS signature (fixed / random digest)",
            4_000,
            1,
            |c, r| {
                let mut dg = [0x11u8; 32];
                if c == 1 {
                    r.fill(&mut dg);
                }
                dg
            },
            |dg| {
                let mut out = vec![0u8; k];
                black_box(
                    key.sign_pss(sha256, sha256, dg, PssSaltLen::Digest, &mut out)
                        .is_ok(),
                );
            },
        );
    }
    if want("bignum") {
        // BN_* (compat-openssl, decisions.md §1.28): fixed public widths;
        // small value (1) vs random value of the same width.
        let div = [0xC3u8; 32];
        let input = |c: u8, r: &mut Rng| {
            let mut a = vec![0u8; 64];
            if c == 0 {
                if let Some(b) = a.last_mut() {
                    *b = 1;
                }
            } else {
                r.fill(&mut a);
            }
            a
        };
        audit(
            "bignum div_rem 512/256 bits (1 / random)",
            20_000,
            1,
            input,
            |a: &Vec<u8>| {
                black_box(bignum::div_rem(operand(a), operand(&div)).is_ok());
            },
        );
        audit(
            "bignum sub 512 bits (1 / random)",
            20_000,
            4,
            input,
            |a: &Vec<u8>| {
                black_box(bignum::sub(operand(&div), operand(a)).is_ok());
            },
        );
        audit(
            "bignum shl / shr / set_bit 512 bits (1 / random)",
            20_000,
            8,
            input,
            |a: &Vec<u8>| {
                black_box(bignum::shl(operand(a), 13).is_ok());
                black_box(bignum::shr(operand(a), 13).is_ok());
                black_box(bignum::set_bit(operand(a), 200).is_ok());
            },
        );
        audit(
            "bignum cmp 512 bits (1 / random)",
            20_000,
            16,
            input,
            |a: &Vec<u8>| {
                black_box(bignum::cmp(operand(&div), operand(a)));
            },
        );
    }
    if want("ec-lowlevel") {
        // EC_POINT_mul (compat-openssl): k·G and k·Q with k = 1 vs random k
        // of the same width.
        for curve in [EcCurve::P256, EcCurve::P384] {
            let Ok(q) = ec::mul_add(
                curve,
                Some(Scalar {
                    magnitude: &[7],
                    negative: false,
                }),
                None,
            ) else {
                return;
            };
            let input = |c: u8, r: &mut Rng| {
                let mut k = vec![0u8; curve.scalar_len()];
                if c == 0 {
                    if let Some(b) = k.last_mut() {
                        *b = 1;
                    }
                } else {
                    r.fill(&mut k);
                }
                k
            };
            audit(
                &format!("EC_POINT_mul {} k·G (k = 1 / random)", curve.name()),
                4_000,
                1,
                input,
                |k: &Vec<u8>| {
                    black_box(ec::mul_add(curve, Some(scalar(k)), None).is_ok());
                },
            );
            audit(
                &format!("EC_POINT_mul {} k·Q (k = 1 / random)", curve.name()),
                4_000,
                1,
                input,
                |k: &Vec<u8>| {
                    black_box(ec::mul_add(curve, None, Some((&q, scalar(k)))).is_ok());
                },
            );
        }
    }
}

/// Non-negative big-number operand.
fn operand(m: &[u8]) -> Operand<'_> {
    Operand {
        magnitude: m,
        negative: false,
    }
}

/// Non-negative EC scalar.
fn scalar(k: &[u8]) -> Scalar<'_> {
    Scalar {
        magnitude: k,
        negative: false,
    }
}
