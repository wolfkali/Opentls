//! Dump of internal constant tables for the independent Python reference
//! (`tools/mathref/`, `docs/specs/mathref.md`), which recomputes each table
//! from its mathematical definition and compares.
//!
//! Ignored by default; run by `scripts/verify-mathref.sh`:
//! `cargo test --release -p crypto-core --lib mathref_dump -- --ignored
//! --nocapture`. Output lines: `MATHREF <name> <v,v,…>` (decimal for
//! signed values, hex otherwise).

#![allow(clippy::indexing_slicing)]

use std::fmt::Display;

/// Prints one table, decimal values.
fn dec<T: Display>(name: &str, values: impl IntoIterator<Item = T>) {
    let v: Vec<String> = values.into_iter().map(|x| x.to_string()).collect();
    println!("MATHREF {name} {}", v.join(","));
}

/// Prints one table, hex values.
fn hexs<T: std::fmt::LowerHex>(name: &str, values: impl IntoIterator<Item = T>) {
    let v: Vec<String> = values.into_iter().map(|x| format!("{x:x}")).collect();
    println!("MATHREF {name} {}", v.join(","));
}

/// Deterministic test state for the Keccak permutation.
fn keccak_input(seed: u64) -> [u64; 25] {
    let mut s = [0u64; 25];
    let mut x = seed;
    for w in &mut s {
        // SplitMix64 (public test data).
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        *w = z ^ (z >> 31);
    }
    s
}

#[test]
#[ignore = "run by scripts/verify-mathref.sh"]
fn mathref_dump() {
    use crate::digest::sha2::{IV_256, IV_384, IV_512, sha256, sha512};
    use crate::pqc::{mldsa, mlkem};

    hexs("sha256.K", sha256::K);
    hexs("sha256.IV", IV_256);
    hexs("sha512.K", sha512::K);
    hexs("sha384.IV", IV_384);
    hexs("sha512.IV", IV_512);

    // Keccak-f[1600]: dispatched single permutation and the 8-way batch.
    for seed in 0..4u64 {
        let mut s = if seed == 0 {
            [0u64; 25]
        } else {
            keccak_input(seed)
        };
        hexs(&format!("keccak.in.{seed}"), s);
        crate::arch::keccak_f1600(&mut s);
        hexs(&format!("keccak.out.{seed}"), s);
    }
    let inputs: Vec<[u64; 25]> = (100..108).map(keccak_input).collect();
    let mut batch = [[0u64; 8]; 25];
    for (j, row) in batch.iter_mut().enumerate() {
        for (w, input) in row.iter_mut().zip(&inputs) {
            *w = input[j];
        }
    }
    crate::arch::keccak_f1600_x8(&mut batch);
    for i in 0..8 {
        hexs(
            &format!("keccak8.out.{}", 100 + i),
            batch.iter().map(|w| w[i]),
        );
    }

    // AES S-box and inverse (portable bitsliced circuit).
    let mut all: Vec<u8> = (0..=255).collect();
    for chunk in all.chunks_mut(64) {
        crate::cipher::aes::portable::sub_bytes_ct(chunk, false);
    }
    hexs("aes.sbox", all.iter().copied());
    let mut inv: Vec<u8> = (0..=255).collect();
    for chunk in inv.chunks_mut(64) {
        crate::cipher::aes::portable::sub_bytes_ct(chunk, true);
    }
    hexs("aes.inv_sbox", inv.iter().copied());

    // ML-KEM.
    dec("mlkem.zetas", mlkem::ZETAS);
    dec("mlkem.gammas", mlkem::GAMMAS);
    dec("mlkem.qinv", [mlkem::QINV]);

    // ML-DSA.
    dec("mldsa.zetas", mldsa::ZETAS);
    dec("mldsa.zetas_shoup", mldsa::ZETAS_SHOUP);
    dec("mldsa.neg_z", mldsa::NEG_Z);
    dec("mldsa.neg_zs", mldsa::NEG_ZS);

    // Group orders of the Edwards curves (little-endian 64-bit words).
    hexs("ed25519.L", crate::curve25519::scalar_order());
    hexs("ed448.L", crate::curve448::scalar_order());
}
