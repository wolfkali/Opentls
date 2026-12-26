//! Batch signature verification versus one-by-one verification
//! (`docs/performance-x86_64.md`, "Batch signature verification"): cost
//! per signature in µs for batches of 8, 64 and 256 items, signed by one
//! key or by a distinct key per item.
//!
//! `cargo run --release -p crypto-core --example batch_verify_speed [ed25519|mldsa]`

#![allow(clippy::indexing_slicing)]

use std::time::Instant;

use crypto_core::curve25519::{
    Ed25519PrivateKey, Ed25519Variant, ed25519_verify_batch, ed25519_verify_batch_with,
};
use crypto_core::pqc::{MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey, mldsa_verify_batch};

/// On-CPU time of this thread in ns (`/proc/thread-self/schedstat`, first
/// field), else wall-clock time: robust to a loaded machine.
fn cpu_ns(start: &Instant) -> f64 {
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .unwrap_or_else(|| start.elapsed().as_secs_f64() * 1e9)
}

/// Best on-CPU time per call of `f` in µs (7 rounds of `reps` calls).
fn best(reps: u32, f: &mut dyn FnMut()) -> f64 {
    let origin = Instant::now();
    let mut b = f64::MAX;
    for _ in 0..7 {
        let t = cpu_ns(&origin);
        for _ in 0..reps {
            f();
        }
        b = b.min((cpu_ns(&origin) - t) / 1e3 / f64::from(reps));
    }
    b
}

/// Ed25519 rows.
fn ed25519() -> Result<(), crypto_core::Error> {
    println!("Ed25519: µs per signature (single / batch, gain)");
    for &same in &[true, false] {
        for &n in &[8usize, 64, 256] {
            let keys: Vec<Ed25519PrivateKey> = (0..if same { 1 } else { n })
                .map(|i| {
                    let mut seed = [0u8; 32];
                    seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
                    Ed25519PrivateKey::from_seed(&seed)
                })
                .collect();
            let pks: Vec<_> = keys.iter().map(Ed25519PrivateKey::public_key).collect();
            let msgs: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; 64]).collect();
            let mut sigs = Vec::with_capacity(n);
            for (i, m) in msgs.iter().enumerate() {
                sigs.push(keys[i % keys.len()].sign(m, Ed25519Variant::Pure)?);
            }
            let items: Vec<_> = (0..n)
                .map(|i| (&pks[i % pks.len()], msgs[i].as_slice(), &sigs[i]))
                .collect();
            let reps = (2048 / n as u32).max(4);
            let single = best(reps, &mut || {
                for (pk, m, s) in &items {
                    let _ = pk.verify(m, s, Ed25519Variant::Pure);
                }
            }) / n as f64;
            let batch = best(reps, &mut || {
                let _ = ed25519_verify_batch(&items);
            }) / n as f64;
            let shared = best(reps, &mut || {
                let _ = ed25519_verify_batch_with(&items, false);
            }) / n as f64;
            let comb = best(reps, &mut || {
                let _ = ed25519_verify_batch_with(&items, true);
            }) / n as f64;
            println!(
                "  {:<9} n = {n:>3}: single {single:6.2}  batch {batch:6.2} ({:+.0} %)  [shared {shared:6.2}, combination {comb:6.2}]",
                if same { "same key" } else { "distinct" },
                (single / batch - 1.0) * 100.0
            );
        }
    }
    Ok(())
}

/// ML-DSA rows.
fn mldsa() -> Result<(), crypto_core::Error> {
    println!("ML-DSA: µs per signature (single / batch, gain); cold = key decoded per item");
    for params in [
        MlDsaParams::MlDsa44,
        MlDsaParams::MlDsa65,
        MlDsaParams::MlDsa87,
    ] {
        for &same in &[true, false] {
            for &n in &[8usize, 64, 256] {
                let keys: Vec<MlDsaPrivateKey> = (0..if same { 1 } else { n.min(16) })
                    .map(|i| MlDsaPrivateKey::from_seed(params, &[i as u8; 32]))
                    .collect();
                let msgs: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; 64]).collect();
                let mut sigs = Vec::with_capacity(n);
                for (i, m) in msgs.iter().enumerate() {
                    sigs.push(keys[i % keys.len()].sign(m, &[], true)?);
                }
                let pks: Vec<MlDsaPublicKey> =
                    keys.iter().map(|k| k.public_key().clone()).collect();
                let items: Vec<_> = (0..n)
                    .map(|i| (&pks[i % pks.len()], msgs[i].as_slice(), sigs[i].as_slice()))
                    .collect();
                // Warm the expanded keys (the batch reuses them as well).
                for (pk, m, s) in &items {
                    let _ = pk.verify(m, &[], s);
                }
                let reps = (512 / n as u32).max(2);
                let single = best(reps, &mut || {
                    for (pk, m, s) in &items {
                        let _ = pk.verify(m, &[], s);
                    }
                }) / n as f64;
                let batch = best(reps, &mut || {
                    let _ = mldsa_verify_batch(&items);
                }) / n as f64;
                println!(
                    "  {} {:<9} n = {n:>3}: {single:6.2} / {batch:6.2}  ({:+.0} %)",
                    params.name(),
                    if same { "same key" } else { "16 keys" },
                    (single / batch - 1.0) * 100.0
                );
            }
        }
    }
    Ok(())
}

/// ML-DSA with cold keys: every item carries its own key object, decoded
/// from bytes (as when keys arrive with the data); 64 items, one key.
fn mldsa_cold() -> Result<(), crypto_core::Error> {
    println!("ML-DSA, cold keys (key object built from bytes per item), n = 64");
    for params in [
        MlDsaParams::MlDsa44,
        MlDsaParams::MlDsa65,
        MlDsaParams::MlDsa87,
    ] {
        let k = MlDsaPrivateKey::from_seed(params, &[5; 32]);
        let bytes = k.public_key().as_bytes().to_vec();
        let msgs: Vec<Vec<u8>> = (0..64u8).map(|i| vec![i; 64]).collect();
        let sigs = msgs
            .iter()
            .map(|m| k.sign(m, &[], true))
            .collect::<Result<Vec<_>, _>>()?;
        let single = best(4, &mut || {
            for (m, s) in msgs.iter().zip(&sigs) {
                if let Ok(pk) = MlDsaPublicKey::from_bytes(params, &bytes) {
                    let _ = pk.verify(m, &[], s);
                }
            }
        }) / 64.0;
        let batch = best(4, &mut || {
            let pks: Vec<MlDsaPublicKey> = (0..64)
                .filter_map(|_| MlDsaPublicKey::from_bytes(params, &bytes).ok())
                .collect();
            let items: Vec<_> = pks
                .iter()
                .zip(msgs.iter().zip(&sigs))
                .map(|(pk, (m, s))| (pk, m.as_slice(), s.as_slice()))
                .collect();
            let _ = mldsa_verify_batch(&items);
        }) / 64.0;
        println!(
            "  {}: {single:6.2} / {batch:6.2}  (x{:.1})",
            params.name(),
            single / batch
        );
    }
    Ok(())
}

fn main() -> Result<(), crypto_core::Error> {
    let which = std::env::args().nth(1).unwrap_or_default();
    if which.is_empty() || which == "ed25519" {
        ed25519()?;
    }
    if which.is_empty() || which == "mldsa" {
        mldsa()?;
        mldsa_cold()?;
    }
    Ok(())
}
