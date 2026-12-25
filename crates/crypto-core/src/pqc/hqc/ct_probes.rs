//! Constant-time audit (dudect) of HQC secret paths: the sparse product
//! (secret support), fixed-weight sampling from a secret seed, decoding of
//! the concatenated code (secret message and noise), and full
//! decapsulation with a fixed key on a valid ciphertext against random
//! (implicitly rejected) ciphertexts, and with a fixed against random keys.
//! Ignored by default: `scripts/ct-audit.sh` (release).

#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use super::*;
use crate::testkit::{Rng, assert_constant_time};
use std::hint::black_box;

/// Random bytes from the test generator.
fn bytes<const N: usize>(r: &mut Rng) -> [u8; N] {
    core::array::from_fn(|_| r.next() as u8)
}

#[test]
#[ignore = "dudect: scripts/ct-audit.sh"]
fn ct_hqc_secret_paths() {
    let p = HqcParams::Hqc1;

    // Sparse product h · r2: fixed against random support (θ seed).
    let mut h = vec![0u64; p.n_words()];
    vect::sample_vect(p, &mut xof(&[b"h"]), &mut h);
    assert_constant_time(
        "HQC-1 sparse product (secret support)",
        3_000,
        1,
        |c, r| {
            let seed = if c == 0 { [7u8; 32] } else { bytes::<32>(r) };
            vect::support2(p, &mut xof(&[&seed]), p.omega_r())
        },
        |s| {
            let mut acc = vec![0u64; p.n_words()];
            vect::mul_sparse_acc(p, &h, s, &mut acc);
            black_box(acc);
        },
    );

    // Fixed-weight sampling (SampleSupport2 + dense form) from θ.
    assert_constant_time(
        "HQC-1 SampleFixedWeightVect (secret seed)",
        10_000,
        1,
        |c, r| if c == 0 { [9u8; 32] } else { bytes::<32>(r) },
        |seed| {
            let s = vect::support2(p, &mut xof(&[seed]), p.omega_r());
            let mut d = vec![0u64; p.n_words()];
            vect::from_support(&s, &mut d);
            black_box(d);
        },
    );

    // Decoding of C: fixed message and noise against random ones (noise of
    // the decryption's order of magnitude, ~10 % of the bits).
    let noisy = |m: &[u8], r: &mut Rng| {
        let mut v = vec![0u64; p.n1n2() / 64];
        code::encode(p, m, &mut v);
        for w in &mut v {
            *w ^= r.next() & r.next() & r.next();
        }
        v
    };
    let mut fixed_rng = Rng(0xf1_0ed);
    let fixed = noisy(&[0x5a; 16], &mut fixed_rng);
    assert_constant_time(
        "HQC-1 RM / RS decoding (secret word)",
        5_000,
        1,
        |c, r| {
            if c == 0 {
                fixed.clone()
            } else {
                let m = bytes::<16>(r);
                noisy(&m, r)
            }
        },
        |v| {
            let mut m = [0u8; 16];
            code::decode(p, v, &mut m);
            black_box(m);
        },
    );

    // Decapsulation, fixed key: valid ciphertext against random ciphertexts
    // (implicit rejection path).
    let dk = HqcDecapsKey::from_seed(p, &[1u8; 32]);
    let (valid, _) = dk.ek.encaps_internal(&[2u8; 16], &[3u8; 16]);
    assert_constant_time(
        "HQC-1 decapsulation (valid vs rejected ciphertext)",
        2_000,
        1,
        |c, r| {
            if c == 0 {
                valid.clone()
            } else {
                (0..p.ct_len()).map(|_| r.next() as u8).collect::<Vec<u8>>()
            }
        },
        |ct| {
            black_box(dk.decaps_internal(ct).unwrap());
        },
    );

    // Decapsulation of its own valid ciphertext: fixed key against a pool
    // of random keys.
    let mut seeds = Rng(0x5eed);
    let pool: Vec<(HqcDecapsKey, Vec<u8>)> = (0..8)
        .map(|_| {
            let k = HqcDecapsKey::from_seed(p, &bytes::<32>(&mut seeds));
            let (c, _) = k.ek.encaps_internal(&bytes::<16>(&mut seeds), &[0u8; 16]);
            (k, c)
        })
        .collect();
    assert_constant_time(
        "HQC-1 decapsulation (fixed vs random key)",
        2_000,
        1,
        |c, r| {
            if c == 0 {
                8usize
            } else {
                (r.next() % 8) as usize
            }
        },
        |&i| {
            let (k, ct) = pool.get(i).map_or((&dk, &valid), |(k, c)| (k, c));
            black_box(k.decaps_internal(ct).unwrap());
        },
    );
}
