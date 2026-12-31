//! Multi-buffer SHA-256 in **NEON**: 4 independent messages per pass (one per
//! 32-bit lane), 16 in four passes, for CPUs **without** the SHA-2
//! instructions (Cortex-A72 of the Raspberry Pi 4, for instance).
//!
//! FIPS 180-4 §6.2.2 word by word on vectors: rotations by `SHL` + `SRI`, `Ch`
//! and `Maj` by `BSL`, 16-word sliding schedule. CPUs with the SHA-2
//! instructions use `sha256_ce::compress_x2` instead.
//!
//! Rejected (static estimates in `docs/performance-aarch64.md`): a 2-lane NEON
//! SHA-512 for CPUs without `SHA512H`, no faster than the scalar code.
//!
//! Constant time: no branch or access depends on the data. Validation:
//! `arch::tests::sha256_multibuffer_matches_portable`,
//! `lane_state_kernels_match_portable`.

use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vbslq_u32, vdupq_n_u32, veorq_u32, vshlq_n_u32, vshrq_n_u32, vsriq_n_u32,
};

use super::{load_u32, store_u32};
use crate::digest::sha2::sha256::K;

/// Right rotation of each word by `$n` bits.
macro_rules! rotr {
    ($x:expr, $n:literal) => {
        vsriq_n_u32::<$n>(vshlq_n_u32::<{ 32 - $n }>($x), $x)
    };
}

/// One block for each of 16 messages; layout of `arch::sha256_x16`
/// (`state[i][l]`, `w[j][l]`: lane `l`).
#[target_feature(enable = "neon")]
pub(crate) fn compress_x16(state: &mut [[u32; 16]; 8], w: &[[u32; 16]; 16]) {
    let zero = vdupq_n_u32(0);
    let quarter =
        |row: &[u32; 16], q: usize| row.as_chunks::<4>().0.get(q).map_or(zero, |x| load_u32(x));
    for q in 0..4 {
        let init: [uint32x4_t; 8] = state.each_ref().map(|r| quarter(r, q));
        let mut x: [uint32x4_t; 16] = w.each_ref().map(|r| quarter(r, q));
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = init;
        for (i, ks) in K.as_chunks::<16>().0.iter().enumerate() {
            for (j, &k) in ks.iter().enumerate() {
                let at = |n: usize| x.get((j + n) % 16).copied().unwrap_or(zero);
                let mut wt = at(0);
                if i > 0 {
                    let (w1, w9, w14) = (at(1), at(9), at(14));
                    let s0 =
                        veorq_u32(veorq_u32(rotr!(w1, 7), rotr!(w1, 18)), vshrq_n_u32::<3>(w1));
                    let s1 = veorq_u32(
                        veorq_u32(rotr!(w14, 17), rotr!(w14, 19)),
                        vshrq_n_u32::<10>(w14),
                    );
                    wt = vaddq_u32(vaddq_u32(wt, s0), vaddq_u32(w9, s1));
                    if let Some(s) = x.get_mut(j) {
                        *s = wt;
                    }
                }
                let s1 = veorq_u32(veorq_u32(rotr!(e, 6), rotr!(e, 11)), rotr!(e, 25));
                let t1 = vaddq_u32(
                    vaddq_u32(vaddq_u32(h, vdupq_n_u32(k)), wt),
                    vaddq_u32(s1, vbslq_u32(e, f, g)),
                );
                let s0 = veorq_u32(veorq_u32(rotr!(a, 2), rotr!(a, 13)), rotr!(a, 22));
                let maj = vbslq_u32(veorq_u32(a, b), c, b);
                (h, g, f, e) = (g, f, e, vaddq_u32(d, t1));
                (d, c, b, a) = (c, b, a, vaddq_u32(t1, vaddq_u32(s0, maj)));
            }
        }
        for ((row, i), v) in state.iter_mut().zip(init).zip([a, b, c, d, e, f, g, h]) {
            if let Some(o) = row.as_chunks_mut::<4>().0.get_mut(q) {
                store_u32(o, vaddq_u32(i, v));
            }
        }
    }
}
