//! ML-KEM NTT, inverse NTT and NTT-domain inner product (FIPS 203,
//! algorithms 9 to 12) in NEON: 8 signed 16-bit coefficients per register,
//! same result bit for bit as the portable version (`pqc::mlkem`).
//!
//! # Method and sources (decisions.md §1.7)
//!
//! - **Forward butterflies**: Barrett multiplication by a constant (Becker,
//!   Hwang, Kannwischer, Yang, Yang, "Neon NTT", TCHES 2022(1), ePrint
//!   2021/986): `a·ζ − round(a·ζ'/2¹⁵)·q` with `ζ' = round(ζ·2¹⁵/q)`, three
//!   instructions (`MUL`, `SQRDMULH`, `MLS`). The representatives differ from
//!   those of the portable Montgomery product, but the final Barrett reduction
//!   returns the unique centred representative: identical output.
//! - **Inverse butterflies**: the portable output is only reduced to
//!   `|x| < q`, so its representative depends on every intermediate value.
//!   The kernel therefore computes the *same* integers: Seiler's Montgomery
//!   product (ePrint 2018/039) as `SQDMULH`, `SQDMULH`, `SHSUB` (below), and
//!   the same Barrett reduction of each sum.
//! - **Inner product**: the `k ≤ 4` products are accumulated on 32 bits
//!   (`SMLAL`) and reduced once per coefficient instead of once per product.
//! - **Merged levels**: `len = 128, 64, 32` on 8 registers, then `16, 8, 4, 2`
//!   on 4 registers (32 coefficients), with a 4 × 4 transposition of pairs
//!   for the last two: each coefficient is loaded and stored twice.
//!
//! Rejected: lazy Barrett butterflies in the inverse NTT (fewer
//! instructions, congruent but not bit-identical to the portable twin, §1.4);
//! Montgomery butterflies in the forward NTT (one more instruction each);
//! `SQRDMLSH` (FEAT_RDM, absent from Armv8.0 cores such as the Cortex-A53);
//! hand-scheduled assembly (no hardware to measure a gain against).
//!
//! # Bounds (`|x|`, `q = 3329`, limit `2¹⁵ − 1 = 32 767`)
//!
//! - Barrett product: `ζ' = ζ·2¹⁵/q + ε`, `|ε| ≤ 1/2`, and the rounding adds
//!   at most 1/2, so the quotient is within `1/2 + |a|/2¹⁶` of `a·ζ/q` and
//!   `|r| ≤ q/2 + q·|a|/2¹⁶` for every `|a| ≤ 2¹⁵` (exact although `MUL` and
//!   `MLS` wrap, since `|r| ≤ q < 2¹⁵`). `|ζ'| ≤ 2¹⁴`: `SQRDMULH` never
//!   saturates.
//! - Forward NTT: `Bᵢ₊₁ = Bᵢ + q/2 + q·Bᵢ/2¹⁶` from `B₀ = q` gives, after
//!   each of the 7 levels: 5163, 7090, 9115, 11 243, 13 479, 15 828, 18 297.
//!   No reduction before the final one.
//! - Montgomery product: `2ab` and `2tq` (`t = ab·q⁻¹ mod± 2¹⁶`) agree
//!   modulo `2¹⁷`, so `SQDMULH(a, b) − SQDMULH(t, q)` is exactly
//!   `2·(ab − tq)/2¹⁶`, even, and `SHSUB` (17-bit subtraction, then half)
//!   returns the exact result of the portable `fqmul`, for every `a`
//!   (constants `≠ −2¹⁵`: no saturation).
//! - Inverse NTT: input `≤ (q − 1)/2`; each level, sums are Barrett-reduced
//!   (`≤ 1664`) and products are `< q`, so sums and differences are
//!   `≤ 2(q − 1) = 6656`.
//! - Inner product: operands `≤ q − 1`; 32-bit sums `≤ 4·3328² < 2²⁶` for
//!   `f₀g₀` and `f₁g₁`, `< 2²⁷` for `f₀g₁ + f₁g₀`; Montgomery reduction from
//!   32 bits: `|r| ≤ |S|/2¹⁶ + q/2 + 1 < 3022`; `f₀g₀ + γ·r` stays `< 2²⁶`.
//!
//! No branch or address depends on a coefficient: constant time.
//!
//! Validation: `pqc::mlkem::tests::{ntt_hw_matches_portable,
//! ntt_hw_extremes, inner_hw_matches_portable}`; this module's tests (whole
//! 16-bit domain of both products, bounds above).

use core::arch::aarch64::{
    int16x8_t, int16x8x2_t, int32x4_t, vaddq_s16, vdupq_n_s16, vdupq_n_s32, vget_low_s16,
    vhsubq_s16, vld1q_s16, vld2q_s16, vmlal_high_s16, vmlal_s16, vmlsl_high_s16, vmlsl_s16,
    vmlsq_s16, vmulq_laneq_s16, vmulq_s16, vqdmulhq_laneq_s16, vqdmulhq_s16, vqrdmulhq_laneq_s16,
    vqrdmulhq_s16, vreinterpretq_s16_s32, vreinterpretq_s16_s64, vreinterpretq_s32_s16,
    vreinterpretq_s64_s32, vrshrq_n_s16, vst1q_s16, vst2q_s16, vsubq_s16, vtrn1q_s32, vtrn1q_s64,
    vtrn2q_s32, vtrn2q_s64, vuzp1q_s16, vuzp2q_s16,
};

use crate::pqc::mlkem::{GAMMAS, QINV, ZETAS};

/// `q`.
const Q: i16 = 3329;
/// `⌊(2²⁶ + q/2)/q⌋` (Barrett reduction, as in the portable code).
const V: i16 = (((1 << 26) + Q as i32 / 2) / Q as i32) as i16;
/// `2³²/128 mod q` (final factor of the inverse NTT).
const F: i16 = 1441;

/// `(ζ, ζ')` of root `i` for the Barrett product: `ζ = ZETAS[i]·2⁻¹⁶ mod± q`
/// (plain form), `ζ' = round(ζ·2¹⁵/q)`.
#[allow(clippy::indexing_slicing)]
const fn barrett_root(i: usize) -> [i16; 2] {
    let q = Q as i32;
    // 2⁻¹⁶ mod q = 169.
    let mut z = (ZETAS[i] as i32 * 169).rem_euclid(q);
    if z > q / 2 {
        z -= q;
    }
    [z as i16, ((z << 16) + q).div_euclid(2 * q) as i16]
}

/// `(ζ, ζ·q⁻¹ mod 2¹⁶)` for the Montgomery product (`ζ` in Montgomery form).
const fn mont(z: i16) -> [i16; 2] {
    [z, z.wrapping_mul(QINV)]
}

/// Montgomery constants of root `i`.
#[allow(clippy::indexing_slicing)]
const fn mont_root(i: usize) -> [i16; 2] {
    mont(ZETAS[i])
}

/// Roots 1 to 7 (levels `len ≥ 32`), lane pair `m mod 4` of register `m / 4`
/// for root `m`; pair 0 is unused.
#[allow(clippy::indexing_slicing)]
const fn top(inverse: bool) -> [[i16; 8]; 2] {
    let mut t = [[0i16; 8]; 2];
    let mut m = 1;
    while m < 8 {
        let [z, w] = if inverse {
            mont_root(m)
        } else {
            barrett_root(m)
        };
        t[m / 4][2 * (m % 4)] = z;
        t[m / 4][2 * (m % 4) + 1] = w;
        m += 1;
    }
    t
}

/// Roots of the levels `len ≤ 16` for one packet of 32 coefficients.
struct Low {
    /// Lane pairs: `len = 16`, `len = 8` (first, second block), unused.
    wide: [i16; 8],
    /// `len = 4`: roots per lane, then their companions.
    l4: [[i16; 8]; 2],
    /// `len = 2`, first block of each lane pair.
    l2a: [[i16; 8]; 2],
    /// `len = 2`, second block of each lane pair.
    l2b: [[i16; 8]; 2],
}

/// Tables of the 8 packets. Forward roots: `ZETAS[128/len + block]`; inverse:
/// `ZETAS[256/len − 1 − block]`.
#[allow(clippy::indexing_slicing)]
const fn low(inverse: bool) -> [Low; 8] {
    const EMPTY: Low = Low {
        wide: [0; 8],
        l4: [[0; 8]; 2],
        l2a: [[0; 8]; 2],
        l2b: [[0; 8]; 2],
    };
    /// Root of block `blk` of level `len`.
    const fn root(inverse: bool, len: usize, blk: usize) -> [i16; 2] {
        if inverse {
            mont_root(256 / len - 1 - blk)
        } else {
            barrett_root(128 / len + blk)
        }
    }
    let mut t = [EMPTY; 8];
    let mut b = 0;
    while b < 8 {
        let mut c = 0;
        while c < 2 {
            t[b].wide[c] = root(inverse, 16, b)[c];
            t[b].wide[2 + c] = root(inverse, 8, 2 * b)[c];
            t[b].wide[4 + c] = root(inverse, 8, 2 * b + 1)[c];
            let mut k = 0;
            while k < 8 {
                let r = k / 2;
                t[b].l4[c][k] = root(inverse, 4, 4 * b + r)[c];
                t[b].l2a[c][k] = root(inverse, 2, 8 * b + 2 * r)[c];
                t[b].l2b[c][k] = root(inverse, 2, 8 * b + 2 * r + 1)[c];
                k += 1;
            }
            c += 1;
        }
        b += 1;
    }
    t
}

/// Forward roots of the levels merged on whole columns.
static FWD_TOP: [[i16; 8]; 2] = top(false);
/// Forward roots of the levels done packet by packet.
static FWD_LOW: [Low; 8] = low(false);
/// Inverse roots of the levels merged on whole columns.
static INV_TOP: [[i16; 8]; 2] = top(true);
/// Inverse roots of the levels done packet by packet.
static INV_LOW: [Low; 8] = low(true);
/// `ζ^(2·BitRev7(i) + 1)` in Montgomery form (one copy in memory).
static GAMMA: [i16; 128] = GAMMAS;

/// Loads 8 coefficients.
#[inline]
#[target_feature(enable = "neon")]
fn load(w: &[i16; 8]) -> int16x8_t {
    // SAFETY: (a) reference to `[i16; 8]`: non-null, aligned for 16-bit
    // elements; (b) 16 readable bytes; (c) shared borrow for the call.
    unsafe { vld1q_s16(w.as_ptr()) }
}

/// Stores 8 coefficients.
#[inline]
#[target_feature(enable = "neon")]
fn store(w: &mut [i16; 8], v: int16x8_t) {
    // SAFETY: (a) reference, non-null, aligned for 16-bit elements; (b) 16
    // writable bytes; (c) exclusive borrow.
    unsafe { vst1q_s16(w.as_mut_ptr(), v) }
}

/// Loads 16 coefficients: even ones, odd ones.
#[inline]
#[target_feature(enable = "neon")]
fn load2(w: &[i16; 16]) -> int16x8x2_t {
    // SAFETY: (a) reference to `[i16; 16]`: non-null, aligned for 16-bit
    // elements; (b) 32 readable bytes; (c) shared borrow for the call.
    unsafe { vld2q_s16(w.as_ptr()) }
}

/// Stores 16 coefficients, `even` and `odd` interleaved.
#[inline]
#[target_feature(enable = "neon")]
fn store2(w: &mut [i16; 16], even: int16x8_t, odd: int16x8_t) {
    // SAFETY: (a) reference, non-null, aligned for 16-bit elements; (b) 32
    // writable bytes; (c) exclusive borrow.
    unsafe { vst2q_s16(w.as_mut_ptr(), int16x8x2_t(even, odd)) }
}

/// Loads register `i < 32` of the polynomial (zeros out of bounds).
#[inline]
#[target_feature(enable = "neon")]
fn get(f: &[i16; 256], i: usize) -> int16x8_t {
    match f.as_chunks::<8>().0.get(i) {
        Some(w) => load(w),
        None => vdupq_n_s16(0),
    }
}

/// Stores register `i < 32` of the polynomial (no-op out of bounds).
#[inline]
#[target_feature(enable = "neon")]
fn put(f: &mut [i16; 256], i: usize, v: int16x8_t) {
    if let Some(w) = f.as_chunks_mut::<8>().0.get_mut(i) {
        store(w, v);
    }
}

/// Barrett product `a·ζ mod q`, `|r| ≤ q/2 + q·|a|/2¹⁶`.
#[inline]
#[target_feature(enable = "neon")]
fn bmul(a: int16x8_t, z: int16x8_t, zp: int16x8_t, q: int16x8_t) -> int16x8_t {
    vmlsq_s16(vmulq_s16(a, z), vqrdmulhq_s16(a, zp), q)
}

/// [`bmul`] by the root in lanes `L` (`ζ`) and `M` (`ζ'`) of `t`.
#[inline]
#[target_feature(enable = "neon")]
fn bmul_lane<const L: i32, const M: i32>(a: int16x8_t, t: int16x8_t, q: int16x8_t) -> int16x8_t {
    vmlsq_s16(
        vmulq_laneq_s16::<L>(a, t),
        vqrdmulhq_laneq_s16::<M>(a, t),
        q,
    )
}

/// Montgomery product, exactly `fqmul(a, ζ)` (`zq = ζ·q⁻¹ mod 2¹⁶`).
#[inline]
#[target_feature(enable = "neon")]
fn fqmul(a: int16x8_t, z: int16x8_t, zq: int16x8_t, q: int16x8_t) -> int16x8_t {
    let t = vmulq_s16(a, zq);
    vhsubq_s16(vqdmulhq_s16(a, z), vqdmulhq_s16(t, q))
}

/// [`fqmul`] by the root in lanes `L` (`ζ`) and `M` (`ζ·q⁻¹`) of `t`.
#[inline]
#[target_feature(enable = "neon")]
fn fqmul_lane<const L: i32, const M: i32>(a: int16x8_t, t: int16x8_t, q: int16x8_t) -> int16x8_t {
    let m = vmulq_laneq_s16::<M>(a, t);
    vhsubq_s16(vqdmulhq_laneq_s16::<L>(a, t), vqdmulhq_s16(m, q))
}

/// Barrett reduction to the centred representative, exactly the portable
/// `barrett`: `⌊⌊2av/2¹⁶⌋/2¹¹ + 1/2⌋ = ⌊(av + 2²⁵)/2²⁶⌋`.
#[inline]
#[target_feature(enable = "neon")]
fn barrett(a: int16x8_t, v: int16x8_t, q: int16x8_t) -> int16x8_t {
    vmlsq_s16(a, vrshrq_n_s16::<11>(vqdmulhq_s16(a, v)), q)
}

/// 4 × 4 transposition of pairs of coefficients (its own inverse).
#[inline]
#[target_feature(enable = "neon")]
fn transpose(v: [int16x8_t; 4]) -> [int16x8_t; 4] {
    let [a, b, c, d] = v.map(|x| vreinterpretq_s32_s16(x));
    let (ab0, ab1) = (vtrn1q_s32(a, b), vtrn2q_s32(a, b));
    let (cd0, cd1) = (vtrn1q_s32(c, d), vtrn2q_s32(c, d));
    let [ab0, ab1, cd0, cd1] = [ab0, ab1, cd0, cd1].map(|x| vreinterpretq_s64_s32(x));
    [
        vtrn1q_s64(ab0, cd0),
        vtrn1q_s64(ab1, cd1),
        vtrn2q_s64(ab0, cd0),
        vtrn2q_s64(ab1, cd1),
    ]
    .map(|x| vreinterpretq_s16_s64(x))
}

/// Forward butterfly on `v[i], v[j]`: `(a + ζb, a − ζb)`.
macro_rules! ct {
    ($v:ident, $i:literal, $j:literal, $prod:expr) => {
        let t = $prod;
        ($v[$i], $v[$j]) = (vaddq_s16($v[$i], t), vsubq_s16($v[$i], t));
    };
}

/// Forward NTT (`|x| ≤ q`), output reduced to `[−(q−1)/2, (q−1)/2]`.
#[target_feature(enable = "neon")]
pub(crate) fn ntt(f: &mut [i16; 256]) {
    let (q, bv) = (vdupq_n_s16(Q), vdupq_n_s16(V));
    // Levels len = 128, 64, 32: 4 columns of 8 registers.
    let [t0, t1] = &FWD_TOP;
    let (t0, t1) = (load(t0), load(t1));
    for j in 0..4 {
        let mut v = [
            get(f, j),
            get(f, j + 4),
            get(f, j + 8),
            get(f, j + 12),
            get(f, j + 16),
            get(f, j + 20),
            get(f, j + 24),
            get(f, j + 28),
        ];
        ct!(v, 0, 4, bmul_lane::<2, 3>(v[4], t0, q));
        ct!(v, 1, 5, bmul_lane::<2, 3>(v[5], t0, q));
        ct!(v, 2, 6, bmul_lane::<2, 3>(v[6], t0, q));
        ct!(v, 3, 7, bmul_lane::<2, 3>(v[7], t0, q));
        ct!(v, 0, 2, bmul_lane::<4, 5>(v[2], t0, q));
        ct!(v, 1, 3, bmul_lane::<4, 5>(v[3], t0, q));
        ct!(v, 4, 6, bmul_lane::<6, 7>(v[6], t0, q));
        ct!(v, 5, 7, bmul_lane::<6, 7>(v[7], t0, q));
        ct!(v, 0, 1, bmul_lane::<0, 1>(v[1], t1, q));
        ct!(v, 2, 3, bmul_lane::<2, 3>(v[3], t1, q));
        ct!(v, 4, 5, bmul_lane::<4, 5>(v[5], t1, q));
        ct!(v, 6, 7, bmul_lane::<6, 7>(v[7], t1, q));
        for (k, x) in v.into_iter().enumerate() {
            put(f, j + 4 * k, x);
        }
    }
    // Levels len = 16, 8, 4, 2: 8 packets of 4 registers.
    for (blk, z) in f.as_chunks_mut::<32>().0.iter_mut().zip(&FWD_LOW) {
        let [r0, r1, r2, r3] = blk.as_chunks_mut::<8>().0 else {
            continue;
        };
        let mut v = [load(r0), load(r1), load(r2), load(r3)];
        let w = load(&z.wide);
        ct!(v, 0, 2, bmul_lane::<0, 1>(v[2], w, q));
        ct!(v, 1, 3, bmul_lane::<0, 1>(v[3], w, q));
        ct!(v, 0, 1, bmul_lane::<2, 3>(v[1], w, q));
        ct!(v, 2, 3, bmul_lane::<4, 5>(v[3], w, q));
        v = transpose(v);
        let (zz, zp) = (load(&z.l4[0]), load(&z.l4[1]));
        ct!(v, 0, 2, bmul(v[2], zz, zp, q));
        ct!(v, 1, 3, bmul(v[3], zz, zp, q));
        ct!(v, 0, 1, bmul(v[1], load(&z.l2a[0]), load(&z.l2a[1]), q));
        ct!(v, 2, 3, bmul(v[3], load(&z.l2b[0]), load(&z.l2b[1]), q));
        let v = transpose(v.map(|x| barrett(x, bv, q)));
        for (r, x) in [r0, r1, r2, r3].into_iter().zip(v) {
            store(r, x);
        }
    }
}

/// Inverse butterfly on `v[i], v[j]`: `(barrett(a + b), ζ·(b − a))`;
/// `$prod` maps `$d = b − a` to its product by the root.
macro_rules! gs {
    ($v:ident, $i:literal, $j:literal, $bv:ident, $q:ident, |$d:ident| $prod:expr) => {
        let $d = vsubq_s16($v[$j], $v[$i]);
        $v[$i] = barrett(vaddq_s16($v[$i], $v[$j]), $bv, $q);
        $v[$j] = $prod;
    };
}

/// Inverse NTT (`|x| ≤ (q−1)/2`), `2¹⁶` factor included, output `|x| < q`:
/// same integers as `pqc::mlkem::inv_ntt_portable`.
#[target_feature(enable = "neon")]
pub(crate) fn inv_ntt(f: &mut [i16; 256]) {
    let (q, bv) = (vdupq_n_s16(Q), vdupq_n_s16(V));
    // Levels len = 2, 4, 8, 16: 8 packets of 4 registers.
    for (blk, z) in f.as_chunks_mut::<32>().0.iter_mut().zip(&INV_LOW) {
        let [r0, r1, r2, r3] = blk.as_chunks_mut::<8>().0 else {
            continue;
        };
        let mut v = transpose([load(r0), load(r1), load(r2), load(r3)]);
        gs!(v, 0, 1, bv, q, |d| fqmul(
            d,
            load(&z.l2a[0]),
            load(&z.l2a[1]),
            q
        ));
        gs!(v, 2, 3, bv, q, |d| fqmul(
            d,
            load(&z.l2b[0]),
            load(&z.l2b[1]),
            q
        ));
        let (zz, zq) = (load(&z.l4[0]), load(&z.l4[1]));
        gs!(v, 0, 2, bv, q, |d| fqmul(d, zz, zq, q));
        gs!(v, 1, 3, bv, q, |d| fqmul(d, zz, zq, q));
        v = transpose(v);
        let w = load(&z.wide);
        gs!(v, 0, 1, bv, q, |d| fqmul_lane::<2, 3>(d, w, q));
        gs!(v, 2, 3, bv, q, |d| fqmul_lane::<4, 5>(d, w, q));
        gs!(v, 0, 2, bv, q, |d| fqmul_lane::<0, 1>(d, w, q));
        gs!(v, 1, 3, bv, q, |d| fqmul_lane::<0, 1>(d, w, q));
        for (r, x) in [r0, r1, r2, r3].into_iter().zip(v) {
            store(r, x);
        }
    }
    // Levels len = 32, 64, 128 (roots 7 … 4, 3 … 2, 1), then the factor F.
    let [t0, t1] = &INV_TOP;
    let (t0, t1) = (load(t0), load(t1));
    let [fz, fq] = mont(F).map(|x| vdupq_n_s16(x));
    for j in 0..4 {
        let mut v = [
            get(f, j),
            get(f, j + 4),
            get(f, j + 8),
            get(f, j + 12),
            get(f, j + 16),
            get(f, j + 20),
            get(f, j + 24),
            get(f, j + 28),
        ];
        gs!(v, 0, 1, bv, q, |d| fqmul_lane::<6, 7>(d, t1, q));
        gs!(v, 2, 3, bv, q, |d| fqmul_lane::<4, 5>(d, t1, q));
        gs!(v, 4, 5, bv, q, |d| fqmul_lane::<2, 3>(d, t1, q));
        gs!(v, 6, 7, bv, q, |d| fqmul_lane::<0, 1>(d, t1, q));
        gs!(v, 0, 2, bv, q, |d| fqmul_lane::<6, 7>(d, t0, q));
        gs!(v, 1, 3, bv, q, |d| fqmul_lane::<6, 7>(d, t0, q));
        gs!(v, 4, 6, bv, q, |d| fqmul_lane::<4, 5>(d, t0, q));
        gs!(v, 5, 7, bv, q, |d| fqmul_lane::<4, 5>(d, t0, q));
        gs!(v, 0, 4, bv, q, |d| fqmul_lane::<2, 3>(d, t0, q));
        gs!(v, 1, 5, bv, q, |d| fqmul_lane::<2, 3>(d, t0, q));
        gs!(v, 2, 6, bv, q, |d| fqmul_lane::<2, 3>(d, t0, q));
        gs!(v, 3, 7, bv, q, |d| fqmul_lane::<2, 3>(d, t0, q));
        for (k, x) in v.into_iter().enumerate() {
            put(f, j + 4 * k, fqmul(x, fz, fq, q));
        }
    }
}

/// Montgomery reduction `S·2⁻¹⁶ mod q` of 8 sums on 32 bits,
/// `|r| ≤ |S|/2¹⁶ + q/2 + 1`.
#[inline]
#[target_feature(enable = "neon")]
fn redc(lo: int32x4_t, hi: int32x4_t, q: int16x8_t) -> int16x8_t {
    let low16 = vuzp1q_s16(vreinterpretq_s16_s32(lo), vreinterpretq_s16_s32(hi));
    let t = vmulq_s16(low16, vdupq_n_s16(QINV));
    // S − t·q ≡ 0 mod 2¹⁶: its high halves are the exact quotient.
    let lo = vmlsl_s16(lo, vget_low_s16(t), vget_low_s16(q));
    let hi = vmlsl_high_s16(hi, t, q);
    vuzp2q_s16(vreinterpretq_s16_s32(lo), vreinterpretq_s16_s32(hi))
}

/// `s += a·b` on 8 lanes (32-bit sums: low half, high half).
#[inline]
#[target_feature(enable = "neon")]
fn mla(s: &mut (int32x4_t, int32x4_t), a: int16x8_t, b: int16x8_t) {
    s.0 = vmlal_s16(s.0, vget_low_s16(a), vget_low_s16(b));
    s.1 = vmlal_high_s16(s.1, a, b);
}

/// `Σⱼ f[j] ∘ g[j] · 2⁻¹⁶` (NTT domain, operands `|x| < q`), centred
/// representative as `pqc::mlkem::inner_product_portable`; `None` for more
/// than 4 terms.
#[target_feature(enable = "neon")]
pub(crate) fn inner(f: &[[i16; 256]], g: &[[i16; 256]]) -> Option<[i16; 256]> {
    if f.len().min(g.len()) > 4 {
        return None;
    }
    let (q, bv) = (vdupq_n_s16(Q), vdupq_n_s16(V));
    let zero = (vdupq_n_s32(0), vdupq_n_s32(0));
    let mut out = [0i16; 256];
    let gammas = GAMMA.as_chunks::<8>().0;
    for (c, (d, gamma)) in out
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(gammas)
        .enumerate()
    {
        let (mut s00, mut s11, mut s01) = (zero, zero, zero);
        for (x, y) in f.iter().zip(g) {
            let (Some(x), Some(y)) = (x.as_chunks::<16>().0.get(c), y.as_chunks::<16>().0.get(c))
            else {
                continue;
            };
            let (int16x8x2_t(x0, x1), int16x8x2_t(y0, y1)) = (load2(x), load2(y));
            mla(&mut s00, x0, y0);
            mla(&mut s11, x1, y1);
            mla(&mut s01, x0, y1);
            mla(&mut s01, x1, y0);
        }
        mla(&mut s00, redc(s11.0, s11.1, q), load(gamma));
        let c0 = barrett(redc(s00.0, s00.1, q), bv, q);
        let c1 = barrett(redc(s01.0, s01.1, q), bv, q);
        store2(d, c0, c1);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 65 536 values of `i16`, 8 at a time.
    fn all_i16() -> impl Iterator<Item = [i16; 8]> {
        (0..8192i32).map(|k| core::array::from_fn(|l| (8 * k + l as i32 - 32_768) as i16))
    }

    /// [`bmul`] or [`fqmul`] by the constant pair `c`, on arrays.
    #[target_feature(enable = "neon")]
    fn product(a: &[i16; 8], c: [i16; 2], barrett: bool) -> [i16; 8] {
        let ([z, w], a, q) = (c.map(|x| vdupq_n_s16(x)), load(a), vdupq_n_s16(Q));
        let v = if barrett {
            bmul(a, z, w, q)
        } else {
            fqmul(a, z, w, q)
        };
        let mut r = [0i16; 8];
        store(&mut r, v);
        r
    }

    /// Both products on the whole 16-bit domain, for every root: Barrett
    /// congruent and within the documented bound, Montgomery equal to the
    /// exact quotient (hence to the portable `fqmul`).
    #[test]
    fn products_on_whole_domain() {
        let q = i64::from(Q);
        let run = |a: [i16; 8], c: [i16; 2], barrett: bool| {
            // SAFETY: NEON is a baseline feature of aarch64 Linux targets.
            unsafe { product(&a, c, barrett) }
        };
        for (i, &mont_z) in ZETAS.iter().enumerate().skip(1) {
            let b = barrett_root(i);
            let z = i64::from(b[0]);
            assert_eq!((z * 65_536 - i64::from(mont_z)).rem_euclid(q), 0);
            assert!(b[1].unsigned_abs() <= 1 << 14);
            // Whole domain for a few roots, one value in 64 for the others.
            let step = if i % 32 == 1 { 1 } else { 61 };
            for a in all_i16().step_by(step) {
                for (x, r) in a.into_iter().zip(run(a, b, true)) {
                    let (x, r) = (i64::from(x), i64::from(r));
                    assert_eq!((x * z - r) % q, 0);
                    assert!(
                        r.abs() * 65_536 <= q * 32_768 + q * x.abs(),
                        "{x}·{z} → {r}"
                    );
                }
            }
        }
        for z in ZETAS.into_iter().step_by(17).chain([F, 1664, -1664]) {
            for a in all_i16() {
                for (x, r) in a.into_iter().zip(run(a, mont(z), false)) {
                    let p = i32::from(x) * i32::from(z);
                    let t = (p as i16).wrapping_mul(QINV);
                    let exact = (p - i32::from(t) * i32::from(Q)) / 65_536;
                    assert_eq!(i32::from(r), exact, "{x}·{z}");
                }
            }
        }
    }

    /// Bounds of the module documentation (integer upper bounds).
    #[test]
    fn bounds() {
        let q = i64::from(Q);
        let mut b = q;
        let mut levels = Vec::new();
        for _ in 0..7 {
            // Exact values are integers: keep the ceiling at each level.
            b += (q * 32_768 + q * b + 65_535) / 65_536;
            levels.push(b);
        }
        assert!(levels.iter().all(|&x| x <= 18_300), "{levels:?}");
        let s = 4 * (q - 1) * (q - 1);
        assert!(s < 1 << 26 && 2 * s < 1 << 27);
        let r = 2 * s / 65_536 + q / 2 + 1;
        assert!(r < 3022 && s + 1664 * r < 1 << 26);
    }
}
