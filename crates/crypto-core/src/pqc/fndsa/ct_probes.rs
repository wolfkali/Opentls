//! Constant-time audit (dudect) of FN-DSA secret paths: the discrete
//! Gaussian sampler (centre and standard deviation are secret-derived),
//! FFT-domain arithmetic on secret polynomials, one signing attempt
//! (Gram matrix, ffSampling, `s₁, s₂`) with a fixed key and fixed or
//! random target, and full signing with a fixed or random key and
//! message. Ignored by default: `scripts/ct-audit.sh` (release).
//!
//! The sampler's rejection loop and the signing restart loop draw fresh
//! randomness in both classes: their iteration counts follow the same
//! distribution whatever the secret, which is what the probes check.

#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use super::fft::{
    fft, ifft, poly_ldl_fft, poly_merge_fft, poly_mul_fft, poly_muladj_fft, poly_mulselfadj_fft,
    poly_split_fft,
};
use super::fpr::{self, Fpr};
use super::prng::Prng;
use super::sign::{Sampler, do_sign_dyn};
use super::*;
use crate::testkit::{Rng, assert_constant_time};
use std::hint::black_box;

/// Random bytes from the test generator.
fn bytes<const N: usize>(r: &mut Rng) -> [u8; N] {
    core::array::from_fn(|_| r.next() as u8)
}

/// Small polynomial (coefficients in `[−15, 15]`): fixed or random.
fn small(c: u8, r: &mut Rng, n: usize) -> Vec<i8> {
    (0..n)
        .map(|i| {
            if c == 0 {
                ((i * 7 + 3) % 31) as i8 - 15
            } else {
                (r.next() % 31) as i8 - 15
            }
        })
        .collect()
}

#[test]
#[ignore = "dudect: scripts/ct-audit.sh"]
fn ct_fndsa_secret_paths() {
    // Sampler: centre in [−64, 64), σ in [1.28, 1.82] (the range of the
    // ffSampling leaves, between σ_min and σ₀ = 1.8205; above σ₀ the
    // rejection rate would change, outside Falcon's domain); 16 samples per
    // fresh PRNG.
    assert_constant_time(
        "FN-DSA Gaussian sampler (centre, σ)",
        20_000,
        1,
        |c, r| {
            let (mu, isigma): (Fpr, Fpr) = if c == 0 {
                (
                    fpr::div(fpr::of(-12_345), fpr::of(1000)),
                    fpr::div(fpr::of(1000), fpr::of(1500)),
                )
            } else {
                (
                    fpr::div(fpr::of((r.next() % 128_000) as i64 - 64_000), fpr::of(1000)),
                    fpr::div(fpr::of(1000), fpr::of(1280 + (r.next() % 540) as i64)),
                )
            };
            (mu, isigma, bytes::<48>(r))
        },
        |(mu, isigma, seed)| {
            let mut sp = Sampler {
                p: Prng::new(&mut shake_stream(seed)),
                sigma_min: fpr::SIGMA_MIN[9],
            };
            for _ in 0..16 {
                black_box(sp.sample(*mu, *isigma));
            }
        },
    );

    // FFT-domain arithmetic on secret polynomials (degree 512): FFT,
    // products, LDL, split / merge, inverse FFT, rounding.
    let n = 512;
    assert_constant_time(
        "FN-DSA FFT arithmetic (secret polynomials)",
        5_000,
        1,
        |c, r| (small(c, r, n), small(c, r, n)),
        |(f, g)| {
            let mut t = vec![0u64; 6 * n];
            for u in 0..n {
                t[u] = fpr::of(i64::from(f[u]));
                t[n + u] = fpr::of(i64::from(g[u]));
            }
            fft(&mut t, 0, 9);
            fft(&mut t, n, 9);
            t.copy_within(0..n, 2 * n);
            poly_mulselfadj_fft(&mut t, 2 * n, 9);
            t.copy_within(0..n, 3 * n);
            poly_muladj_fft(&mut t, 3 * n, n, 9);
            t.copy_within(n..2 * n, 4 * n);
            poly_mulselfadj_fft(&mut t, 4 * n, 9);
            poly_ldl_fft(&mut t, 2 * n, 3 * n, 4 * n, 9);
            poly_split_fft(&mut t, 5 * n, 5 * n + n / 2, 3 * n, 9);
            poly_merge_fft(&mut t, 3 * n, 5 * n, 5 * n + n / 2, 9);
            poly_mul_fft(&mut t, 3 * n, 4 * n, 9);
            ifft(&mut t, 3 * n, 9);
            black_box((0..n).map(|u| fpr::rint(t[3 * n + u])).sum::<i64>());
        },
    );

    // One signing attempt (Gram matrix, ffSampling, s₁, s₂) with a fixed
    // FN-DSA-512 key: fixed or random hashed message.
    let key = FnDsaPrivateKey::from_seed(FnDsaParams::FnDsa512, &[7u8; 48]);
    let b = &key.basis;
    assert_constant_time(
        "FN-DSA-512 ffSampling (fixed key, target)",
        2_000,
        1,
        |c, r| {
            let hm: Vec<u16> = (0..n)
                .map(|i| {
                    if c == 0 {
                        ((i * 7919) % 12289) as u16
                    } else {
                        (r.next() % 12289) as u16
                    }
                })
                .collect();
            (hm, bytes::<48>(r))
        },
        |(hm, seed)| {
            let mut sp = Sampler {
                p: Prng::new(&mut shake_stream(seed)),
                sigma_min: fpr::SIGMA_MIN[9],
            };
            let mut t = vec![0u64; 9 * n];
            black_box(do_sign_dyn(
                &mut sp, &b.f, &b.g, &b.ff, &b.gg, hm, 9, &mut t,
            ));
        },
    );

    // Full signing (hash, restart loop, sampling): fixed key and message
    // against a pool of random keys and random messages.
    let mut seeds = Rng(0x5eed);
    let pool: Vec<FnDsaPrivateKey> = (0..8)
        .map(|_| FnDsaPrivateKey::from_seed(FnDsaParams::FnDsa512, &bytes::<48>(&mut seeds)))
        .collect();
    assert_constant_time(
        "FN-DSA-512 signing (fixed vs random key, message)",
        2_000,
        1,
        |c, r| {
            if c == 0 {
                (8usize, [0x42u8; 32], bytes::<40>(r), bytes::<48>(r))
            } else {
                (
                    (r.next() % 8) as usize,
                    bytes::<32>(r),
                    bytes::<40>(r),
                    bytes::<48>(r),
                )
            }
        },
        |(k, msg, nonce, seed)| {
            let key = pool.get(*k).unwrap_or(&key);
            black_box(key.sign_s2(msg, nonce, seed));
        },
    );
}
