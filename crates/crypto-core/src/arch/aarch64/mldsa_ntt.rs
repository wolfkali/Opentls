//! ML-DSA NTT, inverse NTT and NTT-domain products (FIPS 204, algorithms 41
//! and 42) in NEON: 4 coefficients per register, same result bit for bit as
//! the portable version (`pqc::mldsa`).
//!
//! # Method and sources (decisions.md §1.7)
//!
//! - **Products by the roots**: Barrett multiplication by a constant on
//!   signed words (Becker, Hwang, Kannwischer, Yang, Yang, "Neon NTT", TCHES
//!   2022(1), ePrint 2021/986): `a·ζ − round(a·ζ'/2³¹)·q` with
//!   `ζ' = round(ζ·2³¹/q)`, three instructions (`MUL`, `SQRDMULH`, `MLS`).
//!   Every output is the canonical remainder in `[0, q)`, hence identical to
//!   the portable one although the intermediate representatives (signed here,
//!   unsigned Shoup / Harvey there) differ.
//! - **Merged levels**: `len = 128 … 16` on 16 registers, then `8 … 1` on 4
//!   registers (16 coefficients); the last two (first two of the inverse) work
//!   on the 4 × 4 transpose, whose way back (or in) is `ST4` (`LD4`). Each
//!   coefficient is loaded and stored twice.
//! - **Inverse NTT without any intermediate reduction** (bounds below); the
//!   factor `256⁻¹` is folded into the root of the last level for the upper
//!   half.
//! - **Products**: 64-bit sums (`UMLAL`), one Barrett reduction per
//!   coefficient on 32-bit lanes.
//!
//! Rejected: the Shoup products of the x86-64 kernels (NEON has no unsigned
//! high-half product: `UMULL`, `UMULL2`, `UZP2` against one `SQRDMULH`);
//! signed Montgomery products (one more instruction); the three 64-bit folds
//! of the x86-64 products (18 operations per two coefficients); hand-scheduled
//! assembly (no hardware to measure a gain against).
//!
//! # Bounds (`|x|`, `q = 8 380 417`, limit `2³¹ − 1`)
//!
//! - Barrett product: `ζ' = ζ·2³¹/q + ε`, `|ε| ≤ 1/2`, and the rounding adds
//!   at most 1/2, so the quotient is within `1/2 + |a|/2³²` of `a·ζ/q` and
//!   `|r| ≤ q/2 + q·|a|/2³² ≤ q` for every `|a| ≤ 2³¹` (exact although `MUL`
//!   and `MLS` wrap). `|ζ'| ≤ 2³⁰`: `SQRDMULH` never saturates.
//! - Forward NTT: `Bᵢ₊₁ = Bᵢ + q/2 + q·Bᵢ/2³²` from `B₀ = q − 1` gives
//!   `B₈ < 5.05·q < 2²⁶`. Final reduction: `t = round(x/2²³)`, `|t| ≤ 5`,
//!   `|x − t·q| ≤ 2²² + 5·(2¹³ − 1) < q`, then `+ q` if negative.
//! - Inverse NTT: input `< 2q`. The first level computes `a + b − 2q` and
//!   `a − b`, both `≤ 2q`; by induction, after `k` levels `|x| ≤ 2ᵏ·q` (sums
//!   double, products are `≤ q`). After 8 levels
//!   `256·q = 2 145 386 752 < 2³¹`. The last products (by `256⁻¹` or
//!   `ζ·256⁻¹`) are `≤ q/2 + q·256q/2³² < 0.9996·q`, then `+ q` if
//!   negative: canonical.
//! - Products: `S ≤ 8(q − 1)² < 2⁴⁹`; `h = round(S/2²¹) < 2²⁸`; the quotient
//!   `t = round(h·M/2³¹)`, `M = round(2⁵²/q) < 2³⁰·1.01`, is within
//!   `1/2 + 2²⁰/q + 2²⁷·|ε|/2³⁰ < 0.68` of `S/q` (`|ε| < 0.38`):
//!   `|S − t·q| < 0.68·q`, computed modulo 2³², then `+ q` if negative.
//!
//! No branch or address depends on a coefficient: constant time.
//!
//! Validation: `pqc::mldsa::tests::{ntt_hw_matches_portable, ntt_hw_extremes,
//! products_hw_match_portable}`; this module's tests (products and bounds
//! above).

use core::arch::aarch64::{
    int32x4_t, uint32x4_t, uint32x4x4_t, uint64x2_t, vaddq_s32, vandq_s32, vdupq_n_s32,
    vdupq_n_u64, vget_low_u32, vld1q_s32, vld4q_u32, vmlal_high_u32, vmlal_u32, vmlsq_laneq_s32,
    vmlsq_s32, vmulq_laneq_s32, vmulq_s32, vqrdmulhq_laneq_s32, vqrdmulhq_n_s32, vqrdmulhq_s32,
    vreinterpretq_s32_s64, vreinterpretq_s32_u32, vreinterpretq_s64_s32, vreinterpretq_u32_s32,
    vreinterpretq_u32_u64, vrshrn_high_n_u64, vrshrn_n_u64, vrshrq_n_s32, vshrq_n_s32, vst4q_u32,
    vsubq_s32, vtrn1q_s32, vtrn1q_s64, vtrn2q_s32, vtrn2q_s64, vuzp1q_u32,
};

use super::{load_u32, store_u32};
use crate::pqc::mldsa::ZETAS;

/// `q = 2²³ − 2¹³ + 1`.
const Q: i32 = 8_380_417;
/// `256⁻¹ mod q`.
const F: i64 = 8_347_681;
/// `round(2⁵²/q)` (reduction of the products).
const M: i32 = (((1i64 << 53) + Q as i64) / (2 * Q as i64)) as i32;

/// `(z, z')` for the Barrett product by `x mod q`: `z = x mod± q`,
/// `z' = round(z·2³¹/q)`.
const fn barrett_const(x: i64) -> [i32; 2] {
    let q = Q as i64;
    let mut z = x.rem_euclid(q);
    if z > q / 2 {
        z -= q;
    }
    [z as i32, ((z << 32) + q).div_euclid(2 * q) as i32]
}

/// Root `ZETAS[i]`, negated for the inverse NTT.
#[allow(clippy::indexing_slicing)]
const fn root(i: usize, inverse: bool) -> [i32; 2] {
    let z = ZETAS[i] as i64;
    barrett_const(if inverse { -z } else { z })
}

/// Roots 1 to 15 (levels `len ≥ 16`), lane pair `m mod 2` of register `m / 2`
/// for root `m`; pair 0 holds `q` (lane 0).
#[allow(clippy::indexing_slicing)]
const fn top(inverse: bool) -> [[i32; 4]; 8] {
    let mut t = [[0i32; 4]; 8];
    t[0][0] = Q;
    let mut m = 1;
    while m < 16 {
        let [z, w] = root(m, inverse);
        t[m / 2][2 * (m % 2)] = z;
        t[m / 2][2 * (m % 2) + 1] = w;
        m += 1;
    }
    t
}

/// Roots of the levels `len ≤ 8` for one packet of 16 coefficients.
struct Low {
    /// Lanes: `q`, unused, then the pair of `len = 8`.
    l8: [i32; 4],
    /// Pairs of `len = 4` (first, second block).
    l4: [i32; 4],
    /// `len = 2`: roots per lane, then their companions.
    l2: [[i32; 4]; 2],
    /// `len = 1`, first butterfly of each lane.
    l1a: [[i32; 4]; 2],
    /// `len = 1`, second butterfly of each lane.
    l1b: [[i32; 4]; 2],
}

/// Tables of the 16 packets. Forward roots: `ZETAS[128/len + block]`;
/// inverse: `−ZETAS[256/len − 1 − block]`.
#[allow(clippy::indexing_slicing)]
const fn low(inverse: bool) -> [Low; 16] {
    const EMPTY: Low = Low {
        l8: [Q, 0, 0, 0],
        l4: [0; 4],
        l2: [[0; 4]; 2],
        l1a: [[0; 4]; 2],
        l1b: [[0; 4]; 2],
    };
    /// Root of block `blk` of level `len`.
    const fn at(inverse: bool, len: usize, blk: usize) -> [i32; 2] {
        let i = if inverse {
            256 / len - 1 - blk
        } else {
            128 / len + blk
        };
        root(i, inverse)
    }
    let mut t = [EMPTY; 16];
    let mut b = 0;
    while b < 16 {
        let mut c = 0;
        while c < 2 {
            t[b].l8[2 + c] = at(inverse, 8, b)[c];
            t[b].l4[c] = at(inverse, 4, 2 * b)[c];
            t[b].l4[2 + c] = at(inverse, 4, 2 * b + 1)[c];
            let mut k = 0;
            while k < 4 {
                t[b].l2[c][k] = at(inverse, 2, 4 * b + k)[c];
                t[b].l1a[c][k] = at(inverse, 1, 8 * b + 2 * k)[c];
                t[b].l1b[c][k] = at(inverse, 1, 8 * b + 2 * k + 1)[c];
                k += 1;
            }
            c += 1;
        }
        b += 1;
    }
    t
}

/// Forward roots of the levels merged on whole columns.
static FWD_TOP: [[i32; 4]; 8] = top(false);
/// Forward roots of the levels done packet by packet.
static FWD_LOW: [Low; 16] = low(false);
/// Inverse roots of the levels merged on whole columns.
static INV_TOP: [[i32; 4]; 8] = top(true);
/// Inverse roots of the levels done packet by packet.
static INV_LOW: [Low; 16] = low(true);
/// Pairs of `256⁻¹` and `−ζ₁·256⁻¹` (last level of the inverse NTT).
#[allow(clippy::indexing_slicing)]
static INV_LAST: [i32; 4] = {
    let [f, fp] = barrett_const(F);
    let [z, zp] = barrett_const(-(ZETAS[1] as i64) * F);
    [f, fp, z, zp]
};

/// Loads 4 constants.
#[inline]
#[target_feature(enable = "neon")]
fn load(w: &[i32; 4]) -> int32x4_t {
    // SAFETY: (a) reference to `[i32; 4]`: non-null, aligned for 32-bit
    // elements; (b) 16 readable bytes; (c) shared borrow for the call.
    unsafe { vld1q_s32(w.as_ptr()) }
}

/// Loads 16 coefficients transposed: register `i` holds those of rank
/// `i mod 4`.
#[inline]
#[target_feature(enable = "neon")]
fn load4(w: &[u32; 16]) -> uint32x4x4_t {
    // SAFETY: (a) reference to `[u32; 16]`: non-null, aligned for 32-bit
    // elements; (b) 64 readable bytes; (c) shared borrow for the call.
    unsafe { vld4q_u32(w.as_ptr()) }
}

/// Stores 16 coefficients from their transpose (inverse of [`load4`]).
#[inline]
#[target_feature(enable = "neon")]
fn store4(w: &mut [u32; 16], v: [int32x4_t; 4]) {
    let [a, b, c, d] = v.map(|x| vreinterpretq_u32_s32(x));
    // SAFETY: (a) reference, non-null, aligned for 32-bit elements; (b) 64
    // writable bytes; (c) exclusive borrow.
    unsafe { vst4q_u32(w.as_mut_ptr(), uint32x4x4_t(a, b, c, d)) }
}

/// Loads register `i < 64` of the polynomial (zeros out of bounds).
#[inline]
#[target_feature(enable = "neon")]
fn get(f: &[u32; 256], i: usize) -> int32x4_t {
    match f.as_chunks::<4>().0.get(i) {
        Some(w) => vreinterpretq_s32_u32(load_u32(w)),
        None => vdupq_n_s32(0),
    }
}

/// Stores register `i < 64` of the polynomial (no-op out of bounds).
#[inline]
#[target_feature(enable = "neon")]
fn put(f: &mut [u32; 256], i: usize, v: int32x4_t) {
    if let Some(w) = f.as_chunks_mut::<4>().0.get_mut(i) {
        store_u32(w, vreinterpretq_u32_s32(v));
    }
}

/// Barrett product `a·z mod q`, `|r| ≤ q/2 + q·|a|/2³²`; `q` in lane 0 of
/// `k`.
#[inline]
#[target_feature(enable = "neon")]
fn bmul(a: int32x4_t, z: int32x4_t, zp: int32x4_t, k: int32x4_t) -> int32x4_t {
    vmlsq_laneq_s32::<0>(vmulq_s32(a, z), vqrdmulhq_s32(a, zp), k)
}

/// [`bmul`] by the root in lanes `L` (`z`) and `N` (`z'`) of `t`.
#[inline]
#[target_feature(enable = "neon")]
fn bmul_lane<const L: i32, const N: i32>(a: int32x4_t, t: int32x4_t, k: int32x4_t) -> int32x4_t {
    vmlsq_laneq_s32::<0>(
        vmulq_laneq_s32::<L>(a, t),
        vqrdmulhq_laneq_s32::<N>(a, t),
        k,
    )
}

/// `x + q` if `x < 0` (sign mask): canonical for `−q ≤ x < q`.
#[inline]
#[target_feature(enable = "neon")]
fn caddq(x: int32x4_t, q: int32x4_t) -> int32x4_t {
    vaddq_s32(x, vandq_s32(vshrq_n_s32::<31>(x), q))
}

/// 4 × 4 transposition.
#[inline]
#[target_feature(enable = "neon")]
fn transpose(v: [int32x4_t; 4]) -> [int32x4_t; 4] {
    let [a, b, c, d] = v;
    let (ab0, ab1) = (vtrn1q_s32(a, b), vtrn2q_s32(a, b));
    let (cd0, cd1) = (vtrn1q_s32(c, d), vtrn2q_s32(c, d));
    let [ab0, ab1, cd0, cd1] = [ab0, ab1, cd0, cd1].map(|x| vreinterpretq_s64_s32(x));
    [
        vtrn1q_s64(ab0, cd0),
        vtrn1q_s64(ab1, cd1),
        vtrn2q_s64(ab0, cd0),
        vtrn2q_s64(ab1, cd1),
    ]
    .map(|x| vreinterpretq_s32_s64(x))
}

/// Forward butterfly on `v[i], v[j]`: `(a + ζb, a − ζb)`.
macro_rules! ct {
    ($v:ident, $i:literal, $j:literal, $prod:expr) => {
        let t = $prod;
        ($v[$i], $v[$j]) = (vaddq_s32($v[$i], t), vsubq_s32($v[$i], t));
    };
}

/// Inverse butterfly on `v[i], v[j]`: `(a + b, −ζ·(a − b))`; `$prod` maps
/// `$d = a − b` to its product by the negated root.
macro_rules! gs {
    ($v:ident, $i:literal, $j:literal, |$d:ident| $prod:expr) => {
        let $d = vsubq_s32($v[$i], $v[$j]);
        $v[$i] = vaddq_s32($v[$i], $v[$j]);
        $v[$j] = $prod;
    };
}

/// The 16 registers of column `j < 4` (stride 16 coefficients).
macro_rules! column {
    ($f:ident, $j:ident) => {
        [
            get($f, $j),
            get($f, $j + 4),
            get($f, $j + 8),
            get($f, $j + 12),
            get($f, $j + 16),
            get($f, $j + 20),
            get($f, $j + 24),
            get($f, $j + 28),
            get($f, $j + 32),
            get($f, $j + 36),
            get($f, $j + 40),
            get($f, $j + 44),
            get($f, $j + 48),
            get($f, $j + 52),
            get($f, $j + 56),
            get($f, $j + 60),
        ]
    };
}

/// Forward NTT (coefficients `< q`), result in `[0, q)`.
#[target_feature(enable = "neon")]
pub(crate) fn ntt(f: &mut [u32; 256]) {
    // Levels len = 128 … 16: 4 columns of 16 registers; root m in register
    // m / 2.
    let [t0, t1, t2, t3, t4, t5, t6, t7] = FWD_TOP.each_ref().map(|t| load(t));
    for j in 0..4 {
        let mut v = column!(f, j);
        ct!(v, 0, 8, bmul_lane::<2, 3>(v[8], t0, t0));
        ct!(v, 1, 9, bmul_lane::<2, 3>(v[9], t0, t0));
        ct!(v, 2, 10, bmul_lane::<2, 3>(v[10], t0, t0));
        ct!(v, 3, 11, bmul_lane::<2, 3>(v[11], t0, t0));
        ct!(v, 4, 12, bmul_lane::<2, 3>(v[12], t0, t0));
        ct!(v, 5, 13, bmul_lane::<2, 3>(v[13], t0, t0));
        ct!(v, 6, 14, bmul_lane::<2, 3>(v[14], t0, t0));
        ct!(v, 7, 15, bmul_lane::<2, 3>(v[15], t0, t0));

        ct!(v, 0, 4, bmul_lane::<0, 1>(v[4], t1, t0));
        ct!(v, 1, 5, bmul_lane::<0, 1>(v[5], t1, t0));
        ct!(v, 2, 6, bmul_lane::<0, 1>(v[6], t1, t0));
        ct!(v, 3, 7, bmul_lane::<0, 1>(v[7], t1, t0));
        ct!(v, 8, 12, bmul_lane::<2, 3>(v[12], t1, t0));
        ct!(v, 9, 13, bmul_lane::<2, 3>(v[13], t1, t0));
        ct!(v, 10, 14, bmul_lane::<2, 3>(v[14], t1, t0));
        ct!(v, 11, 15, bmul_lane::<2, 3>(v[15], t1, t0));

        ct!(v, 0, 2, bmul_lane::<0, 1>(v[2], t2, t0));
        ct!(v, 1, 3, bmul_lane::<0, 1>(v[3], t2, t0));
        ct!(v, 4, 6, bmul_lane::<2, 3>(v[6], t2, t0));
        ct!(v, 5, 7, bmul_lane::<2, 3>(v[7], t2, t0));
        ct!(v, 8, 10, bmul_lane::<0, 1>(v[10], t3, t0));
        ct!(v, 9, 11, bmul_lane::<0, 1>(v[11], t3, t0));
        ct!(v, 12, 14, bmul_lane::<2, 3>(v[14], t3, t0));
        ct!(v, 13, 15, bmul_lane::<2, 3>(v[15], t3, t0));

        ct!(v, 0, 1, bmul_lane::<0, 1>(v[1], t4, t0));
        ct!(v, 2, 3, bmul_lane::<2, 3>(v[3], t4, t0));
        ct!(v, 4, 5, bmul_lane::<0, 1>(v[5], t5, t0));
        ct!(v, 6, 7, bmul_lane::<2, 3>(v[7], t5, t0));
        ct!(v, 8, 9, bmul_lane::<0, 1>(v[9], t6, t0));
        ct!(v, 10, 11, bmul_lane::<2, 3>(v[11], t6, t0));
        ct!(v, 12, 13, bmul_lane::<0, 1>(v[13], t7, t0));
        ct!(v, 14, 15, bmul_lane::<2, 3>(v[15], t7, t0));
        for (k, x) in v.into_iter().enumerate() {
            put(f, j + 4 * k, x);
        }
    }
    // Levels len = 8, 4 then, transposed, 2 and 1: 16 packets of 4 registers.
    let q = vdupq_n_s32(Q);
    for (blk, z) in f.as_chunks_mut::<16>().0.iter_mut().zip(&FWD_LOW) {
        let [r0, r1, r2, r3] = blk.as_chunks::<4>().0 else {
            continue;
        };
        let mut v = [r0, r1, r2, r3].map(|r| vreinterpretq_s32_u32(load_u32(r)));
        let (l8, l4) = (load(&z.l8), load(&z.l4));
        ct!(v, 0, 2, bmul_lane::<2, 3>(v[2], l8, l8));
        ct!(v, 1, 3, bmul_lane::<2, 3>(v[3], l8, l8));
        ct!(v, 0, 1, bmul_lane::<0, 1>(v[1], l4, l8));
        ct!(v, 2, 3, bmul_lane::<2, 3>(v[3], l4, l8));
        v = transpose(v);
        let (zz, zp) = (load(&z.l2[0]), load(&z.l2[1]));
        ct!(v, 0, 2, bmul(v[2], zz, zp, l8));
        ct!(v, 1, 3, bmul(v[3], zz, zp, l8));
        ct!(v, 0, 1, bmul(v[1], load(&z.l1a[0]), load(&z.l1a[1]), l8));
        ct!(v, 2, 3, bmul(v[3], load(&z.l1b[0]), load(&z.l1b[1]), l8));
        // Final reduction: q = 2²³ − (2¹³ − 1), quotient round(x/2²³).
        store4(
            blk,
            v.map(|x| caddq(vmlsq_s32(x, vrshrq_n_s32::<23>(x), q), q)),
        );
    }
}

/// Inverse NTT (coefficients `< 2q`), factor `256⁻¹` included, result in
/// `[0, q)`.
#[target_feature(enable = "neon")]
pub(crate) fn inv_ntt(f: &mut [u32; 256]) {
    let two_q = vdupq_n_s32(2 * Q);
    // Transposed levels len = 1, 2, then 4 and 8: 16 packets of 4 registers.
    for (blk, z) in f.as_chunks_mut::<16>().0.iter_mut().zip(&INV_LOW) {
        let uint32x4x4_t(a, b, c, d) = load4(blk);
        let mut v = [a, b, c, d].map(|x| vreinterpretq_s32_u32(x));
        let (l8, l4) = (load(&z.l8), load(&z.l4));
        gs!(v, 0, 1, |d| bmul(d, load(&z.l1a[0]), load(&z.l1a[1]), l8));
        gs!(v, 2, 3, |d| bmul(d, load(&z.l1b[0]), load(&z.l1b[1]), l8));
        // Sums in [0, 4q − 2] centred: |x| ≤ 2q.
        v[0] = vsubq_s32(v[0], two_q);
        v[2] = vsubq_s32(v[2], two_q);
        let (zz, zp) = (load(&z.l2[0]), load(&z.l2[1]));
        gs!(v, 0, 2, |d| bmul(d, zz, zp, l8));
        gs!(v, 1, 3, |d| bmul(d, zz, zp, l8));
        v = transpose(v);
        gs!(v, 0, 1, |d| bmul_lane::<0, 1>(d, l4, l8));
        gs!(v, 2, 3, |d| bmul_lane::<2, 3>(d, l4, l8));
        gs!(v, 0, 2, |d| bmul_lane::<2, 3>(d, l8, l8));
        gs!(v, 1, 3, |d| bmul_lane::<2, 3>(d, l8, l8));
        for (r, x) in blk.as_chunks_mut::<4>().0.iter_mut().zip(v) {
            store_u32(r, vreinterpretq_u32_s32(x));
        }
    }
    // Levels len = 16 … 128: roots 15 … 8, 7 … 4, 3 … 2, 1.
    let [t0, t1, t2, t3, t4, t5, t6, t7] = INV_TOP.each_ref().map(|t| load(t));
    let (last, q) = (load(&INV_LAST), vdupq_n_s32(Q));
    for j in 0..4 {
        let mut v = column!(f, j);
        gs!(v, 0, 1, |d| bmul_lane::<2, 3>(d, t7, t0));
        gs!(v, 2, 3, |d| bmul_lane::<0, 1>(d, t7, t0));
        gs!(v, 4, 5, |d| bmul_lane::<2, 3>(d, t6, t0));
        gs!(v, 6, 7, |d| bmul_lane::<0, 1>(d, t6, t0));
        gs!(v, 8, 9, |d| bmul_lane::<2, 3>(d, t5, t0));
        gs!(v, 10, 11, |d| bmul_lane::<0, 1>(d, t5, t0));
        gs!(v, 12, 13, |d| bmul_lane::<2, 3>(d, t4, t0));
        gs!(v, 14, 15, |d| bmul_lane::<0, 1>(d, t4, t0));

        gs!(v, 0, 2, |d| bmul_lane::<2, 3>(d, t3, t0));
        gs!(v, 1, 3, |d| bmul_lane::<2, 3>(d, t3, t0));
        gs!(v, 4, 6, |d| bmul_lane::<0, 1>(d, t3, t0));
        gs!(v, 5, 7, |d| bmul_lane::<0, 1>(d, t3, t0));
        gs!(v, 8, 10, |d| bmul_lane::<2, 3>(d, t2, t0));
        gs!(v, 9, 11, |d| bmul_lane::<2, 3>(d, t2, t0));
        gs!(v, 12, 14, |d| bmul_lane::<0, 1>(d, t2, t0));
        gs!(v, 13, 15, |d| bmul_lane::<0, 1>(d, t2, t0));

        gs!(v, 0, 4, |d| bmul_lane::<2, 3>(d, t1, t0));
        gs!(v, 1, 5, |d| bmul_lane::<2, 3>(d, t1, t0));
        gs!(v, 2, 6, |d| bmul_lane::<2, 3>(d, t1, t0));
        gs!(v, 3, 7, |d| bmul_lane::<2, 3>(d, t1, t0));
        gs!(v, 8, 12, |d| bmul_lane::<0, 1>(d, t1, t0));
        gs!(v, 9, 13, |d| bmul_lane::<0, 1>(d, t1, t0));
        gs!(v, 10, 14, |d| bmul_lane::<0, 1>(d, t1, t0));
        gs!(v, 11, 15, |d| bmul_lane::<0, 1>(d, t1, t0));

        // Last level: root 1 and 256⁻¹ in one product.
        gs!(v, 0, 8, |d| bmul_lane::<2, 3>(d, last, t0));
        gs!(v, 1, 9, |d| bmul_lane::<2, 3>(d, last, t0));
        gs!(v, 2, 10, |d| bmul_lane::<2, 3>(d, last, t0));
        gs!(v, 3, 11, |d| bmul_lane::<2, 3>(d, last, t0));
        gs!(v, 4, 12, |d| bmul_lane::<2, 3>(d, last, t0));
        gs!(v, 5, 13, |d| bmul_lane::<2, 3>(d, last, t0));
        gs!(v, 6, 14, |d| bmul_lane::<2, 3>(d, last, t0));
        gs!(v, 7, 15, |d| bmul_lane::<2, 3>(d, last, t0));
        for (k, x) in v.into_iter().enumerate() {
            let x = if k < 8 {
                bmul_lane::<0, 1>(x, last, t0)
            } else {
                x
            };
            put(f, j + 4 * k, caddq(x, q));
        }
    }
}

/// `S mod q` in `[0, q)` for four 64-bit sums `S ≤ 8(q − 1)²`.
#[inline]
#[target_feature(enable = "neon")]
fn reduce64(lo: uint64x2_t, hi: uint64x2_t, q: int32x4_t) -> uint32x4_t {
    let h = vrshrn_high_n_u64::<21>(vrshrn_n_u64::<21>(lo), hi);
    let t = vqrdmulhq_n_s32(vreinterpretq_s32_u32(h), M);
    let low = vuzp1q_u32(vreinterpretq_u32_u64(lo), vreinterpretq_u32_u64(hi));
    let r = vmlsq_s32(vreinterpretq_s32_u32(low), t, q);
    vreinterpretq_u32_s32(caddq(r, q))
}

/// `Σⱼ a[j] ∘ b[j] mod q` (at most 8 terms, coefficients `< q`), canonical
/// remainder; `None` for more than 8 terms.
#[target_feature(enable = "neon")]
pub(crate) fn products(a: &[[u32; 256]], b: &[[u32; 256]]) -> Option<[u32; 256]> {
    if a.len().min(b.len()) > 8 {
        return None;
    }
    let q = vdupq_n_s32(Q);
    let mut out = [0u32; 256];
    for (c, d) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (mut lo, mut hi) = (vdupq_n_u64(0), vdupq_n_u64(0));
        for (x, y) in a.iter().zip(b) {
            let (Some(x), Some(y)) = (x.as_chunks::<4>().0.get(c), y.as_chunks::<4>().0.get(c))
            else {
                continue;
            };
            let (x, y) = (load_u32(x), load_u32(y));
            lo = vmlal_u32(lo, vget_low_u32(x), vget_low_u32(y));
            hi = vmlal_high_u32(hi, x, y);
        }
        store_u32(d, reduce64(lo, hi, q));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::load_u64;
    use super::*;

    /// xorshift64.
    fn rng(mut x: u64) -> impl FnMut() -> u64 {
        move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        }
    }

    /// [`bmul`] on arrays.
    #[target_feature(enable = "neon")]
    fn bmul_words(a: &[i32; 4], z: i32, zp: i32) -> [u32; 4] {
        let v = bmul(load(a), vdupq_n_s32(z), vdupq_n_s32(zp), vdupq_n_s32(Q));
        let mut r = [0u32; 4];
        store_u32(&mut r, vreinterpretq_u32_s32(v));
        r
    }

    /// [`reduce64`] on arrays.
    #[target_feature(enable = "neon")]
    fn reduce64_words(lo: &[u64; 2], hi: &[u64; 2]) -> [u32; 4] {
        let mut r = [0u32; 4];
        store_u32(&mut r, reduce64(load_u64(lo), load_u64(hi), vdupq_n_s32(Q)));
        r
    }

    /// Barrett product, for every root (both signs) and `256⁻¹` factors:
    /// congruent and within the documented bound, on the extremes of `i32`
    /// and random operands.
    #[test]
    fn barrett_product_bound() {
        let q = i64::from(Q);
        let mut rnd = rng(0x1234_5678_9abc_def1);
        let consts = (1..256)
            .flat_map(|i| [root(i, false), root(i, true)])
            .chain([[INV_LAST[0], INV_LAST[1]], [INV_LAST[2], INV_LAST[3]]]);
        for [z, zp] in consts {
            assert!(zp.unsigned_abs() <= 1 << 30 && i64::from(z).abs() <= q / 2);
            let mut ops = vec![[i32::MIN, i32::MAX, 256 * Q, -256 * Q], [0, 1, -1, Q]];
            ops.extend((0..64).map(|_| core::array::from_fn(|_| rnd() as i32)));
            for a in ops {
                // SAFETY: NEON is a baseline feature of aarch64 Linux targets.
                let r = unsafe { bmul_words(&a, z, zp) };
                for (x, r) in a.into_iter().zip(r) {
                    let (x, r) = (i128::from(x), i128::from(r as i32));
                    let q = i128::from(q);
                    assert_eq!((x * i128::from(z) - r) % q, 0);
                    assert!((r.abs() << 32) <= (q << 31) + q * x.abs(), "{x}·{z} → {r}");
                }
            }
        }
    }

    /// Reduction of the sums: multiples of `q` and their neighbours, extremes
    /// and random values of `[0, 8(q − 1)²]`.
    #[test]
    fn reduce64_is_canonical() {
        let q = Q as u64;
        let max = 8 * (q - 1) * (q - 1);
        let mut rnd = rng(0xfeed_f00d_dead_beef);
        let mut s = vec![0, 1, q - 1, q, q + 1, max, max - 1, max - q, 1 << 48];
        for _ in 0..50_000 {
            let k = rnd() % (max / q);
            s.extend([k * q, k * q + 1, k * q + q - 1, rnd() % (max + 1)]);
        }
        s.resize(s.len().next_multiple_of(4), max);
        for w in s.as_chunks::<4>().0 {
            let (lo, hi) = ([w[0], w[1]], [w[2], w[3]]);
            // SAFETY: NEON is a baseline feature of aarch64 Linux targets.
            let r = unsafe { reduce64_words(&lo, &hi) };
            assert_eq!(r.map(u64::from), w.map(|x| x % q), "{w:?}");
        }
    }

    /// Bounds of the module documentation (integer upper bounds).
    #[test]
    fn bounds() {
        let q = i128::from(Q);
        let prod = |b: i128| ((q << 31) + q * b + (1 << 32) - 1) >> 32;
        // Forward NTT and its final reduction.
        let mut b = q - 1;
        for _ in 0..8 {
            b += prod(b);
        }
        assert!(100 * b < 505 * q && b < 1 << 26);
        let t = (b + (1 << 22)) >> 23;
        assert!(t <= 5 && (1 << 22) + t * 8191 < q);
        // Inverse NTT: |x| ≤ 2ᵏ·q, products ≤ q, last products < q.
        let mut b = q;
        for _ in 0..8 {
            assert!(prod(b * 2) <= q);
            b *= 2;
            assert!(b <= i128::from(i32::MAX));
        }
        assert!(prod(b) < q && 10_000 * prod(b) < 9_996 * q);
        // Sums of products: quotient error (scaled by 2⁵³·q) below 0.68.
        let s = 8 * (q - 1) * (q - 1);
        let h = (s + (1 << 20)) >> 21;
        assert!(s < 1 << 49 && h < 1 << 28);
        let e = (i128::from(M) * q - (1i128 << 52)).abs(); // |ε|·q
        // 1/2 + (1/2)·M/2³¹ + h·|ε|/2³¹, times 2³²·q.
        let err = (q << 31) + i128::from(M) * q + 2 * h * e;
        assert!(100 * err < 68 * (q << 32));
    }
}
