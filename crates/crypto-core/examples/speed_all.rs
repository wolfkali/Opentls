//! Benchmark of all algorithms (single thread unless stated), in a format comparable to
//! `openssl speed`: MB/s on 16 KiB buffers for symmetric ciphers and
//! hashing, operations per second for asymmetric.
//!
//! Output: one `category;algorithm;operation;value;unit` line per
//! measurement (read by `scripts/bench_vs_openssl.sh`). Optional filter:
//! first argument (name substring).

use std::hint::black_box;
use std::time::{Duration, Instant};

use crypto_core::Error;
use crypto_core::aead::{AesGcmSiv, AesSiv, ChaCha20Poly1305, Gcm};
use crypto_core::cipher::{Aes, keywrap, pbes2_cbc};
use crypto_core::curve448::{Ed448PrivateKey, Ed448Variant, X448PrivateKey};
use crypto_core::curve25519::{Ed25519PrivateKey, Ed25519Variant, X25519PrivateKey};
use crypto_core::digest::{DigestAlgorithm, Shake128, Shake256, hash};
use crypto_core::ec::{EcCurve, EcPrivateKey, EcdsaNonce};
use crypto_core::kdf::{Argon2Params, Argon2Variant, argon2, hkdf, pbkdf2_hmac};
use crypto_core::mac::HmacAny;
use crypto_core::pqc::{
    HybridDecapsKey, HybridKemParams, MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey, MlKemDecapsKey,
    MlKemParams, SlhDsaParams, SlhDsaPrivateKey, slhdsa,
};
use crypto_core::rsa::RsaPrivateKey;

/// Duration of each measurement.
const TIME: Duration = Duration::from_millis(600);
/// Symmetric buffer size (as `openssl speed -bytes 16384`).
const BUF: usize = 16384;

/// Runs `f` for [`TIME`] and returns calls per second.
fn rate(mut f: impl FnMut()) -> f64 {
    f();
    let start = Instant::now();
    let mut n = 0u64;
    while start.elapsed() < TIME {
        f();
        n += 1;
    }
    n as f64 / start.elapsed().as_secs_f64()
}

/// Prints one measurement.
fn out(cat: &str, alg: &str, op: &str, value: f64, unit: &str) {
    println!("{cat};{alg};{op};{value:.1};{unit}");
}

/// Throughput in MB/s (10⁶ bytes, like OpenSSL ×1000 B/s).
fn mbs(cat: &str, alg: &str, op: &str, f: impl FnMut()) {
    out(cat, alg, op, rate(f) * BUF as f64 / 1e6, "MB/s");
}

/// Operations per second.
fn ops(cat: &str, alg: &str, op: &str, f: impl FnMut()) {
    out(cat, alg, op, rate(f), "op/s");
}

/// Symmetric encryption, AEAD, hashing and HMAC (MB/s).
fn symmetric(want: &dyn Fn(&str) -> bool) -> Result<(), Error> {
    let mut buf = vec![0u8; BUF];
    let iv = [7u8; 12];
    for (name, klen) in [
        ("aes-128-gcm", 16usize),
        ("aes-192-gcm", 24),
        ("aes-256-gcm", 32),
    ] {
        if want(name) {
            let g = Gcm::new(Aes::new(&vec![1u8; klen])?);
            mbs("sym", name, "enc", || {
                black_box(g.seal_in_place(&iv, &[], &mut buf).ok());
            });
        }
    }
    for (name, klen) in [("aes-128-gcm-siv", 16usize), ("aes-256-gcm-siv", 32)] {
        if want(name) {
            let g = AesGcmSiv::new(&vec![1u8; klen])?;
            mbs("sym", name, "enc", || {
                black_box(g.seal_in_place(&iv, &[], &mut buf).ok());
            });
        }
    }
    // OpenSSL naming: AES-128-SIV = double key of 2 × 128 bits.
    for (name, klen) in [("aes-128-siv", 32usize), ("aes-256-siv", 64)] {
        if want(name) {
            let s = AesSiv::new(&vec![1u8; klen])?;
            mbs("sym", name, "enc", || {
                black_box(s.seal_in_place(&[&iv], &mut buf).ok());
            });
        }
    }
    if want("chacha20-poly1305") {
        let c = ChaCha20Poly1305::new(&[1u8; 32]);
        mbs("sym", "chacha20-poly1305", "enc", || {
            black_box(c.seal_in_place(&iv, &[], &mut buf).ok());
        });
    }
    let mut blocks = vec![[0u8; 16]; BUF / 16];
    macro_rules! cbc {
        ($name:expr, $c:expr) => {
            if want($name) {
                let c = $c;
                mbs("sym", $name, "enc", || {
                    pbes2_cbc::encrypt(&c, &mut [0u8; 16], &mut blocks)
                });
                mbs("sym", $name, "dec", || {
                    pbes2_cbc::decrypt(&c, &mut [0u8; 16], &mut blocks)
                });
            }
        };
    }
    cbc!("aes-128-cbc", Aes::new(&[1u8; 16])?);
    cbc!("aes-256-cbc", Aes::new(&[1u8; 32])?);
    let mut dg = [0u8; 64];
    for (name, alg) in [
        ("sha256", DigestAlgorithm::Sha256),
        ("sha512", DigestAlgorithm::Sha512),
        ("sha384", DigestAlgorithm::Sha384),
        ("sha3-256", DigestAlgorithm::Sha3_256),
        ("sha3-384", DigestAlgorithm::Sha3_384),
        ("sha3-512", DigestAlgorithm::Sha3_512),
    ] {
        if want(name) {
            mbs("hash", name, "hash", || {
                black_box(hash(alg, &buf, &mut dg).ok());
            });
        }
    }
    for name in ["shake128", "shake256"] {
        if want(name) {
            let mut o = [0u8; 64];
            mbs("hash", name, "hash", || {
                if name == "shake128" {
                    Shake128::digest_xof(&buf, &mut o);
                } else {
                    Shake256::digest_xof(&buf, &mut o);
                }
                black_box(&o);
            });
        }
    }
    if want("hmac-sha256") {
        mbs("hash", "hmac-sha256", "mac", || {
            if let Ok(mut h) = HmacAny::new(DigestAlgorithm::Sha256, b"key") {
                h.update(&buf);
                black_box(h.finalize_into(&mut dg).ok());
            }
        });
    }
    if want("hkdf-sha256") {
        let mut okm = [0u8; 64];
        ops("kdf", "hkdf-sha256", "derive-64", || {
            black_box(
                hkdf(
                    DigestAlgorithm::Sha256,
                    b"salt",
                    &[7u8; 32],
                    b"info",
                    &mut okm,
                )
                .ok(),
            );
        });
    }
    for (name, klen) in [("aes-128-kw", 16usize), ("aes-256-kw", 32)] {
        if want(name) {
            let kek = Aes::new(&vec![2u8; klen])?;
            let mut w = [0u8; 40];
            ops("kw", name, "wrap-32", || {
                black_box(keywrap::aes_key_wrap(&kek, &[3u8; 32], &mut w).ok());
            });
            let mut u = [0u8; 32];
            ops("kw", name, "unwrap-32", || {
                black_box(keywrap::aes_key_unwrap(&kek, &w, &mut u).ok());
            });
        }
    }
    Ok(())
}

/// RSA, ECDSA/ECDH, EdDSA, X25519/X448 (op/s).
fn asymmetric(want: &dyn Fn(&str) -> bool) -> Result<(), Error> {
    let dg32 = [9u8; 32];
    for bits in [2048usize, 3072, 4096] {
        let name = format!("rsa{bits}");
        if want(&name) {
            let k = RsaPrivateKey::generate(bits, &[1, 0, 1])?;
            let mut sig = vec![0u8; k.public_key().size()];
            let sha = Some(DigestAlgorithm::Sha256);
            ops("rsa", &name, "sign", || {
                black_box(k.sign_pkcs1v15(sha, &dg32, &mut sig).ok());
            });
            let pk = k.public_key();
            ops("rsa", &name, "verify", || {
                black_box(pk.verify_pkcs1v15(sha, &dg32, &sig).ok());
            });
        }
    }
    for (name, curve) in [("p256", EcCurve::P256), ("p384", EcCurve::P384)] {
        if want(name) {
            let k = EcPrivateKey::generate(curve)?;
            let peer = EcPrivateKey::generate(curve)?;
            let mut sig = (Vec::new(), Vec::new());
            ops("ecc", name, "ecdsa-sign", || {
                if let Ok(s) = k.sign(&dg32, EcdsaNonce::Random) {
                    sig = s;
                }
            });
            let pk = k.public_key();
            ops("ecc", name, "ecdsa-verify", || {
                black_box(pk.verify(&dg32, &sig.0, &sig.1).ok());
            });
            ops("ecc", name, "ecdh", || {
                black_box(k.ecdh(peer.public_key()).ok());
            });
        }
    }
    let msg = [5u8; 64];
    if want("ed25519") {
        let k = Ed25519PrivateKey::generate()?;
        let sig = k.sign(&msg, Ed25519Variant::Pure)?;
        let pk = k.public_key();
        ops("ecc", "ed25519", "sign", || {
            black_box(k.sign(&msg, Ed25519Variant::Pure).ok());
        });
        ops("ecc", "ed25519", "verify", || {
            black_box(pk.verify(&msg, &sig, Ed25519Variant::Pure).ok());
        });
    }
    if want("ed448") {
        let k = Ed448PrivateKey::generate()?;
        let sig = k.sign(&msg, Ed448Variant::Pure(&[]))?;
        let pk = k.public_key();
        ops("ecc", "ed448", "sign", || {
            black_box(k.sign(&msg, Ed448Variant::Pure(&[])).ok());
        });
        ops("ecc", "ed448", "verify", || {
            black_box(pk.verify(&msg, &sig, Ed448Variant::Pure(&[])).ok());
        });
    }
    if want("x25519") {
        let k = X25519PrivateKey::generate()?;
        let p = X25519PrivateKey::generate()?.public_key();
        ops("ecc", "x25519", "derive", || {
            black_box(k.diffie_hellman(&p).ok());
        });
        ops("ecc", "x25519", "keygen", || {
            black_box(X25519PrivateKey::generate().ok());
        });
    }
    if want("x448") {
        let k = X448PrivateKey::generate()?;
        let p = X448PrivateKey::generate()?.public_key();
        ops("ecc", "x448", "derive", || {
            black_box(k.diffie_hellman(&p).ok());
        });
    }
    Ok(())
}

/// ML-KEM, hybrids, ML-DSA, SLH-DSA (op/s).
fn post_quantum(want: &dyn Fn(&str) -> bool) -> Result<(), Error> {
    for (name, p) in [
        ("ml-kem-512", MlKemParams::MlKem512),
        ("ml-kem-768", MlKemParams::MlKem768),
        ("ml-kem-1024", MlKemParams::MlKem1024),
    ] {
        if want(name) {
            ops("pqc", name, "keygen", || {
                black_box(MlKemDecapsKey::generate(p).ok());
            });
            let dk = MlKemDecapsKey::generate(p)?;
            let ek = dk.encaps_key();
            let (ct, _) = ek.encapsulate()?;
            ops("pqc", name, "encaps", || {
                black_box(ek.encapsulate().ok());
            });
            ops("pqc", name, "decaps", || {
                black_box(dk.decapsulate(&ct).ok());
            });
        }
    }
    for &p in HybridKemParams::ALL {
        let name = p.name().to_ascii_lowercase();
        if want(&name) {
            let dk = HybridDecapsKey::generate(p)?;
            let ek = dk.encaps_key()?;
            let (ct, _) = ek.encapsulate()?;
            ops("pqc", &name, "encaps", || {
                black_box(ek.encapsulate().ok());
            });
            ops("pqc", &name, "decaps", || {
                black_box(dk.decapsulate(&ct).ok());
            });
        }
    }
    let msg = [3u8; 64];
    for (name, p) in [
        ("ml-dsa-44", MlDsaParams::MlDsa44),
        ("ml-dsa-65", MlDsaParams::MlDsa65),
        ("ml-dsa-87", MlDsaParams::MlDsa87),
    ] {
        if want(name) {
            ops("pqc", name, "keygen", || {
                black_box(MlDsaPrivateKey::generate(p).ok());
            });
            let k = MlDsaPrivateKey::generate(p)?;
            let sig = k.sign(&msg, &[], false)?;
            ops("pqc", name, "sign", || {
                black_box(k.sign(&msg, &[], false).ok());
            });
            let pk = k.public_key();
            ops("pqc", name, "verify", || {
                black_box(pk.verify(&msg, &[], &sig).ok());
            });
            // Cache-free verification: the public key is decoded for each
            // call, so `Â` (ExpandA) and `t₁·2^d` are recomputed every time.
            let pk_bytes = pk.as_bytes().to_vec();
            ops("pqc", name, "verify-coldkey", || {
                if let Ok(cold) = MlDsaPublicKey::from_bytes(p, &pk_bytes) {
                    black_box(cold.verify(&msg, &[], &sig).ok());
                }
            });
        }
    }
    for (name, p) in [
        ("slh-dsa-sha2-128f", SlhDsaParams::Sha2_128f),
        ("slh-dsa-shake-128f", SlhDsaParams::Shake128f),
    ] {
        if want(name) {
            let k = SlhDsaPrivateKey::generate(p)?;
            let sig = k.sign(&msg, &[], false)?;
            // `sign`: single-threaded, comparable with `openssl speed`;
            // `sign-mt`: default setting (up to 8 signing threads).
            slhdsa::set_signing_threads(1);
            ops("pqc", name, "sign", || {
                black_box(k.sign(&msg, &[], false).ok());
            });
            slhdsa::set_signing_threads(0);
            ops("pqc", name, "sign-mt", || {
                black_box(k.sign(&msg, &[], false).ok());
            });
            let pk = k.public_key();
            ops("pqc", name, "verify", || {
                black_box(pk.verify(&msg, &[], &sig).ok());
            });
        }
    }
    Ok(())
}

/// Password-based derivation (op/s): Argon2id (m = 64 MiB, t = 3, p = 1)
/// and PBKDF2-HMAC-SHA256 (600,000 iterations, decisions.md §1.10).
fn password_kdf(want: &dyn Fn(&str) -> bool) -> Result<(), Error> {
    let mut out = [0u8; 32];
    if want("argon2id") {
        let mut p = Argon2Params::new(Argon2Variant::Argon2id, b"password", b"somesalt0123456");
        p.memory_kib = 65536;
        p.iterations = 3;
        p.lanes = 1;
        p.threads = 1;
        ops("kdf", "argon2id", "derive", || {
            black_box(argon2(&p, &mut out).ok());
        });
    }
    if want("pbkdf2-sha256") {
        ops("kdf", "pbkdf2-sha256", "derive", || {
            black_box(
                pbkdf2_hmac(
                    DigestAlgorithm::Sha256,
                    b"password",
                    b"somesalt0123456",
                    600_000,
                    &mut out,
                )
                .ok(),
            );
        });
    }
    Ok(())
}

fn main() -> Result<(), Error> {
    let filter = std::env::args().nth(1).unwrap_or_default();
    let want = |n: &str| n.contains(filter.as_str());
    symmetric(&want)?;
    asymmetric(&want)?;
    post_quantum(&want)?;
    password_kdf(&want)?;
    Ok(())
}
