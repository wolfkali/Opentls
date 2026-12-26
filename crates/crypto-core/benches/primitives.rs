//! Micro-benchmarks of the hot primitives (`cargo bench -p crypto-core`),
//! std-only timing, no dependency (decisions.md §1.3).
//!
//! Each case runs a **fixed** number of iterations (after one warm-up
//! call) and prints `name  ns/op  ops/s`: the work is deterministic, so the
//! binary can also be compared by instruction count (`perf stat -e
//! instructions`) between two builds, which is far less sensitive to load
//! than wall-clock time. Keys are fixed (seeds), signatures deterministic
//! where the API allows it.
//!
//! Usage: `cargo bench -p crypto-core --bench primitives -- [FILTER]
//! [SCALE]`: `FILTER` keeps the cases whose name contains it; `SCALE`
//! (default 1) multiplies the iteration counts.

#![allow(clippy::unwrap_used, clippy::cast_precision_loss)]

use std::hint::black_box;
use std::time::Instant;

use crypto_core::aead::{AesGcm, ChaCha20Poly1305};
use crypto_core::cipher::Aes;
use crypto_core::curve25519::{
    Ed25519PrivateKey, Ed25519Variant, X25519PrivateKey, ed25519_verify_batch,
};
use crypto_core::digest::{DigestAlgorithm, hash};
use crypto_core::ec::{EcCurve, EcPrivateKey, EcdsaNonce};
use crypto_core::pqc::{
    MlDsaParams, MlDsaPrivateKey, MlKemDecapsKey, MlKemParams, mldsa_verify_batch,
};

/// Benchmark context: filter and iteration scale.
struct Bench {
    /// Substring a case name must contain.
    filter: String,
    /// Multiplier of the iteration counts.
    scale: u64,
}

impl Bench {
    /// Runs `f` `iters × scale` times if `name` passes the filter.
    fn run(&self, name: &str, iters: u64, mut f: impl FnMut()) {
        if !name.contains(self.filter.as_str()) {
            return;
        }
        let n = iters * self.scale;
        f();
        let t = Instant::now();
        for _ in 0..n {
            f();
        }
        let ns = t.elapsed().as_nanos() as f64 / n as f64;
        println!("{name:<32} {ns:>12.1} ns/op {:>12.0} op/s", 1e9 / ns);
    }
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();
    let b = Bench {
        filter: args.first().cloned().unwrap_or_default(),
        scale: args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1),
    };

    // Symmetric: 16 KiB buffers.
    let mut buf = vec![0x5au8; 16384];
    let gcm = AesGcm::new(Aes::new(&[1u8; 16]).unwrap());
    b.run("aes-128-gcm seal 16KiB", 2000, || {
        black_box(gcm.seal_in_place(&[7; 12], b"", &mut buf).unwrap());
    });
    let gcm = AesGcm::new(Aes::new(&[1u8; 32]).unwrap());
    b.run("aes-256-gcm seal 16KiB", 2000, || {
        black_box(gcm.seal_in_place(&[7; 12], b"", &mut buf).unwrap());
    });
    let cp = ChaCha20Poly1305::new(&[1u8; 32]);
    b.run("chacha20-poly1305 seal 16KiB", 2000, || {
        black_box(cp.seal_in_place(&[7; 12], b"", &mut buf).unwrap());
    });
    let mut dg = [0u8; 64];
    for (name, alg, iters) in [
        ("sha256 16KiB", DigestAlgorithm::Sha256, 2000),
        ("sha512 16KiB", DigestAlgorithm::Sha512, 2000),
        ("sha3-256 16KiB", DigestAlgorithm::Sha3_256, 1000),
        ("sha3-512 16KiB", DigestAlgorithm::Sha3_512, 500),
    ] {
        b.run(name, iters, || {
            black_box(hash(alg, &buf, &mut dg).unwrap());
        });
    }

    // Classical asymmetric.
    let x = X25519PrivateKey::from_bytes(&[9u8; 32]);
    let peer = X25519PrivateKey::from_bytes(&[3u8; 32]).public_key();
    b.run("x25519 derive", 2000, || {
        black_box(x.diffie_hellman(&peer).unwrap());
    });
    let ed = Ed25519PrivateKey::from_seed(&[4u8; 32]);
    let msg = [5u8; 64];
    let sig = ed.sign(&msg, Ed25519Variant::Pure).unwrap();
    let edpk = ed.public_key();
    b.run("ed25519 sign", 2000, || {
        black_box(ed.sign(&msg, Ed25519Variant::Pure).unwrap());
    });
    b.run("ed25519 verify", 1000, || {
        edpk.verify(black_box(&msg), &sig, Ed25519Variant::Pure)
            .unwrap();
    });
    // Batch verification (one key, 64 items): ns per batch / 64 = per
    // signature.
    let msgs: Vec<Vec<u8>> = (0..64u8).map(|i| vec![i; 64]).collect();
    let sigs: Vec<[u8; 64]> = msgs
        .iter()
        .map(|m| ed.sign(m, Ed25519Variant::Pure).unwrap())
        .collect();
    let items: Vec<_> = msgs
        .iter()
        .zip(&sigs)
        .map(|(m, s)| (&edpk, m.as_slice(), s))
        .collect();
    b.run("ed25519 verify batch64", 20, || {
        black_box(ed25519_verify_batch(&items).unwrap());
    });
    for (name, curve, iters) in [("p256", EcCurve::P256, 1000), ("p384", EcCurve::P384, 300)] {
        let k = EcPrivateKey::from_bytes(curve, &[0x11; 32]).unwrap();
        let peer = EcPrivateKey::from_bytes(curve, &[0x22; 32]).unwrap();
        let det = EcdsaNonce::Deterministic(DigestAlgorithm::Sha256);
        let (r, s) = k.sign(&[9u8; 32], det).unwrap();
        b.run(&format!("{name} ecdsa sign"), iters, || {
            black_box(k.sign(&[9u8; 32], det).unwrap());
        });
        b.run(&format!("{name} ecdsa verify"), iters / 2, || {
            k.public_key()
                .verify(black_box(&[9u8; 32]), &r, &s)
                .unwrap();
        });
        b.run(&format!("{name} ecdh"), iters, || {
            black_box(k.ecdh(peer.public_key()).unwrap());
        });
    }

    // Post-quantum.
    for (name, p) in [
        ("ml-kem-512", MlKemParams::MlKem512),
        ("ml-kem-768", MlKemParams::MlKem768),
    ] {
        let dk = MlKemDecapsKey::from_seed(p, &[6u8; 64]);
        let ek = dk.encaps_key();
        let (ct, _) = ek.encapsulate().unwrap();
        b.run(&format!("{name} keygen"), 2000, || {
            black_box(MlKemDecapsKey::from_seed(p, &[6u8; 64]));
        });
        b.run(&format!("{name} encaps"), 2000, || {
            black_box(ek.encapsulate_deterministic(&[8u8; 32]).unwrap());
        });
        b.run(&format!("{name} decaps"), 2000, || {
            black_box(dk.decapsulate(&ct).unwrap());
        });
    }
    for (name, p) in [
        ("ml-dsa-44", MlDsaParams::MlDsa44),
        ("ml-dsa-65", MlDsaParams::MlDsa65),
    ] {
        let k = MlDsaPrivateKey::from_seed(p, &[2u8; 32]);
        let sig = k.sign(&msg, &[], true).unwrap();
        let pk = k.public_key();
        b.run(&format!("{name} keygen"), 500, || {
            black_box(MlDsaPrivateKey::from_seed(p, &[2u8; 32]));
        });
        b.run(&format!("{name} sign"), 300, || {
            black_box(k.sign(&msg, &[], true).unwrap());
        });
        b.run(&format!("{name} verify"), 1000, || {
            pk.verify(black_box(&msg), &[], &sig).unwrap();
        });
        let sigs: Vec<Vec<u8>> = (0..64u8)
            .map(|i| k.sign(&[i; 64], &[], true).unwrap())
            .collect();
        let msgs: Vec<[u8; 64]> = (0..64u8).map(|i| [i; 64]).collect();
        let items: Vec<_> = msgs
            .iter()
            .zip(&sigs)
            .map(|(m, s)| (pk, &m[..], s.as_slice()))
            .collect();
        b.run(&format!("{name} verify batch64"), 20, || {
            black_box(mldsa_verify_batch(&items).unwrap());
        });
    }
}
