//! X25519 Montgomery ladder (RFC 7748 §5) in **4-lane AVX-512 IFMA**
//! (`VPMADD52LUQ` / `VPMADD52HUQ` on `ymm`): at each step, the independent
//! products are computed together, one operation per lane.
//!
//! - Layer 1: `[a², b², d·a, c·b]` (`a = x₂ + z₂`, `b = x₂ − z₂`,
//!   `c = x₃ + z₃`, `d = x₃ − z₃`);
//! - layer 2: `[(da + cb)², (da − cb)², aa·bb, e·(bb + 121666·e)]`,
//!   `e = aa − bb`;
//! - layer 3: `x₁·(da − cb)²` (one useful lane).
//!
//! State `[x₂, z₂, x₃, z₃]` in the 4 lanes; conditional swap by mask (no
//! branch); 255 fixed steps. Same formulas as the portable ladder: the result
//! (`x₂`, `z₂`, then `x₂/z₂` outside this module) is identical.
//!
//! # Representation and bounds
//!
//! Element of `GF(2²⁵⁵ − 19)` in **5 51-bit limbs** (`l₀ … l₄`, one register
//! per limb). Since `VPMADD52*` only uses the low 52 bits of each operand,
//! **every product input has limbs `< 2⁵²`**; operations return limbs
//! `< 2⁵¹ + 2¹⁸`, i.e. one bit of headroom, which allows a **single carry
//! pass, in parallel** over the five limbs ([`carry`]) instead of a
//! sequential chain:
//!
//! - product: `lo₅₂(aᵢbⱼ)` (weight `2^(51(i+j))`) and `hi₅₂(aᵢbⱼ)` (weight
//!   `2^(51(i+j+1))·2`) accumulated in two register sets (`Lₖ`,
//!   `Hₖ < 5·2⁵²`), columns `zₖ = Lₖ + 2Hₖ₋₁ < 2⁵⁷`, fold
//!   `2²⁵⁵ ≡ 19` of columns 5 to 9 (`< 2⁶³`), then [`carry`];
//! - [`carry`]: `cₖ = zₖ >> 51` (< 2¹² for `zₖ < 2⁶³`), `zₖ & (2⁵¹ − 1)
//!   + cₖ₋₁`, `z₀ += 19·c₄`: limbs `< 2⁵¹ + 2¹⁷`;
//! - addition: `a + b` (< 2⁵³) then [`carry`]; subtraction: `a + 4p − b`
//!   (limbs of `4p`: `2⁵³ − 76`, `2⁵³ − 4`, which dominate any `b < 2⁵²`)
//!   then [`carry`];
//! - `bb + 121666·e`: `lo₅₂`/`hi₅₂` products by the constant, same columns,
//!   then [`carry`].
//!
//! Constant time: branch-free vector arithmetic with no data-dependent
//! access; the scalar bit is only used to build a mask.
//!
//! Validation: `curve25519::tests::ladder_ifma_matches_portable`.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi64, _mm256_and_si256, _mm256_blend_epi32, _mm256_madd52hi_epu64,
    _mm256_madd52lo_epu64, _mm256_permute4x64_epi64, _mm256_set1_epi64x, _mm256_setr_epi64x,
    _mm256_setzero_si256, _mm256_slli_epi64, _mm256_srli_epi64, _mm256_storeu_si256,
    _mm256_sub_epi64, _mm256_xor_si256,
};

/// 51-bit mask.
pub(super) const M51: u64 = (1 << 51) - 1;

/// 4-lane element: limb `i` of each of the 4 values.
pub(super) type Fe4 = [__m256i; 5];

/// Diffusion.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn bc(x: u64) -> __m256i {
    _mm256_set1_epi64x(x as i64)
}

/// `19·x` (`x < 2⁵⁸`): `16x + 2x + x`.
#[inline]
#[target_feature(enable = "avx2")]
fn mul19(x: __m256i) -> __m256i {
    _mm256_add_epi64(
        _mm256_add_epi64(_mm256_slli_epi64::<4>(x), _mm256_slli_epi64::<1>(x)),
        x,
    )
}

/// One carry pass **in parallel**: limbs `< 2⁶³` → `< 2⁵¹ + 2¹⁷`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn carry(z: Fe4) -> Fe4 {
    let m = bc(M51);
    let [z0, z1, z2, z3, z4] = z;
    let [c0, c1, c2, c3, c4] = z.map(|x| _mm256_srli_epi64::<51>(x));
    [
        _mm256_add_epi64(_mm256_and_si256(z0, m), mul19(c4)),
        _mm256_add_epi64(_mm256_and_si256(z1, m), c0),
        _mm256_add_epi64(_mm256_and_si256(z2, m), c1),
        _mm256_add_epi64(_mm256_and_si256(z3, m), c2),
        _mm256_add_epi64(_mm256_and_si256(z4, m), c3),
    ]
}

/// Columns `zₖ = Lₖ + 2Hₖ₋₁` (k = 0 … 9) folded by `2²⁵⁵ ≡ 19`, then one
/// carry pass.
#[inline]
#[target_feature(enable = "avx2")]
fn fold(l: &[__m256i; 10], h: &[__m256i; 10]) -> Fe4 {
    let zero = _mm256_setzero_si256();
    let col = |k: usize| -> __m256i {
        let lk = l.get(k).copied().unwrap_or(zero);
        let hk = k
            .checked_sub(1)
            .and_then(|j| h.get(j))
            .copied()
            .unwrap_or(zero);
        _mm256_add_epi64(lk, _mm256_add_epi64(hk, hk))
    };
    carry(core::array::from_fn(|k| {
        _mm256_add_epi64(col(k), mul19(col(k + 5)))
    }))
}

/// Lane-wise product (input limbs `< 2⁵²`).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
pub(super) fn mul(a: &Fe4, b: &Fe4) -> Fe4 {
    let zero = _mm256_setzero_si256();
    let (mut l, mut h) = ([zero; 10], [zero; 10]);
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            if let Some(c) = l.get_mut(i + j) {
                *c = _mm256_madd52lo_epu64(*c, *x, *y);
            }
            if let Some(c) = h.get_mut(i + j) {
                *c = _mm256_madd52hi_epu64(*c, *x, *y);
            }
        }
    }
    fold(&l, &h)
}

/// `a + b`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn add(a: &Fe4, b: &Fe4) -> Fe4 {
    let mut z = *a;
    for (x, y) in z.iter_mut().zip(b) {
        *x = _mm256_add_epi64(*x, *y);
    }
    carry(z)
}

/// `a − b` computed as `a + 4p − b`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn sub(a: &Fe4, b: &Fe4) -> Fe4 {
    const P4: [u64; 5] = [
        (1 << 53) - 76,
        (1 << 53) - 4,
        (1 << 53) - 4,
        (1 << 53) - 4,
        (1 << 53) - 4,
    ];
    let mut z = *a;
    for ((x, y), p4) in z.iter_mut().zip(b).zip(P4) {
        *x = _mm256_sub_epi64(_mm256_add_epi64(*x, bc(p4)), *y);
    }
    carry(z)
}

/// `b + 121666·e`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn add_mul121666(b: &Fe4, e: &Fe4) -> Fe4 {
    let k = bc(121_666);
    let zero = _mm256_setzero_si256();
    let (mut l, mut h) = ([zero; 10], [zero; 10]);
    for ((lk, bk), (hk, ek)) in l.iter_mut().zip(b).zip(h.iter_mut().zip(e)) {
        *lk = _mm256_madd52lo_epu64(*bk, *ek, k);
        *hk = _mm256_madd52hi_epu64(zero, *ek, k);
    }
    fold(&l, &h)
}

/// Lane permutation (`IMM` in `VPERMQ` format).
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn perm<const IMM: i32>(a: &Fe4) -> Fe4 {
    a.map(|x| _mm256_permute4x64_epi64::<IMM>(x))
}

/// Lanes of `a`, except those in `MASK` (2 bits per lane in `VPBLENDD`
/// format) taken from `b`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn blend<const MASK: i32>(a: &Fe4, b: &Fe4) -> Fe4 {
    let mut z = *a;
    for (x, y) in z.iter_mut().zip(b) {
        *x = _mm256_blend_epi32::<MASK>(*x, *y);
    }
    z
}

/// Conditional swap of lanes (0, 1) ↔ (2, 3) according to mask `m`
/// (all ones or all zeros).
#[inline]
#[target_feature(enable = "avx2")]
fn cswap(st: &Fe4, m: __m256i) -> Fe4 {
    let sw = perm::<0b01_00_11_10>(st);
    let mut z = *st;
    for (x, y) in z.iter_mut().zip(sw) {
        *x = _mm256_xor_si256(*x, _mm256_and_si256(_mm256_xor_si256(*x, y), m));
    }
    z
}

/// 51-bit limbs of a 32-byte little-endian integer, bit 255 ignored
/// (RFC 7748 §5).
pub(super) fn limbs(u: &[u8; 32]) -> [u64; 5] {
    let mut w = [0u64; 4];
    for (o, c) in w.iter_mut().zip(u.as_chunks::<8>().0) {
        *o = u64::from_le_bytes(*c);
    }
    let [w0, w1, w2, w3] = w;
    [
        w0 & M51,
        ((w0 >> 51) | (w1 << 13)) & M51,
        ((w1 >> 38) | (w2 << 26)) & M51,
        ((w2 >> 25) | (w3 << 39)) & M51,
        (w3 >> 12) & M51,
    ]
}

/// Limbs (`< 2⁵²`) → 32 bytes of a congruent value `< 2²⁵⁵` (sequential
/// carries and fold of `2²⁵⁵ ≡ 19`, twice).
pub(super) fn bytes(l: [u64; 5]) -> [u8; 32] {
    let [mut l0, mut l1, mut l2, mut l3, mut l4] = l;
    for _ in 0..2 {
        l1 += l0 >> 51;
        l0 &= M51;
        l2 += l1 >> 51;
        l1 &= M51;
        l3 += l2 >> 51;
        l2 &= M51;
        l4 += l3 >> 51;
        l3 &= M51;
        l0 += 19 * (l4 >> 51);
        l4 &= M51;
    }
    let w = [
        l0 | (l1 << 51),
        (l1 >> 13) | (l2 << 38),
        (l2 >> 26) | (l3 << 25),
        (l3 >> 39) | (l4 << 12),
    ];
    let mut out = [0u8; 32];
    for (c, x) in out.as_chunks_mut::<8>().0.iter_mut().zip(w) {
        *c = x.to_le_bytes();
    }
    out
}

/// X25519 ladder for the **already clamped** scalar `k` and coordinate `u`:
/// returns `(x₂, z₂)` (32 bytes each, values `< 2²⁵⁵`), the result being
/// `x₂/z₂`. Intermediates wiped.
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
pub(crate) fn ladder(k: &[u8; 32], u: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let x1 = limbs(u);
    // State [x₂, z₂, x₃, z₃] = [1, 0, u, 1]; x₁ broadcast to the 4 lanes.
    let mut st: Fe4 = [_mm256_setzero_si256(); 5];
    for (i, (v, x)) in st.iter_mut().zip(x1).enumerate() {
        let one = i64::from(i == 0);
        *v = _mm256_setr_epi64x(one, 0, x as i64, one);
    }
    let x1v: Fe4 = x1.map(|x| bc(x));
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let bit = u64::from((k.get(t / 8).copied().unwrap_or(0) >> (t % 8)) & 1);
        swap ^= bit;
        // Conditional swap (x₂, z₂) ↔ (x₃, z₃): lanes (0, 1) ↔ (2, 3).
        st = cswap(&st, bc(core::hint::black_box(0u64.wrapping_sub(swap))));
        swap = bit;
        // [z₂, x₂, z₃, x₃]; S = [a, ·, c, ·], D = [b, ·, d, ·].
        let p = perm::<0b10_11_00_01>(&st);
        let s = add(&st, &p);
        let d = sub(&st, &p);
        // U = [a, b, c, d]; L₁ = [a, b, d, c], R₁ = [a, b, a, b].
        let u4 = blend::<0b1100_1100>(&s, &perm::<0b10_10_00_00>(&d));
        let l1 = perm::<0b10_11_01_00>(&u4);
        let r1 = perm::<0b01_00_01_00>(&u4);
        // M₁ = [aa, bb, da, cb].
        let m1 = mul(&l1, &r1);
        // Q = [da, cb, aa, bb]; Q' = [cb, da, bb, aa].
        let q = perm::<0b01_00_11_10>(&m1);
        let qs = perm::<0b10_11_00_01>(&q);
        let s2 = add(&q, &qs); // [da + cb, ·, ·, ·]
        let d2 = sub(&q, &qs); // [da − cb, ·, e = aa − bb, ·]
        let e = perm::<0b10_10_10_10>(&d2);
        let bb = perm::<0b11_11_11_11>(&q);
        let w = add_mul121666(&bb, &e);
        // L₂ = [da + cb, da − cb, aa, e]; R₂ = [da + cb, da − cb, bb, w].
        let sd = blend::<0b0000_1100>(&perm::<0b00_00_00_00>(&s2), &perm::<0b00_00_00_00>(&d2));
        let l2 = blend::<0b1111_0000>(&sd, &blend::<0b1100_0000>(&q, &e));
        // Q' = [cb, da, bb, aa]: lane 2 = bb.
        let r2 = blend::<0b1111_0000>(&sd, &blend::<0b1100_0000>(&qs, &w));
        // M₂: lane 0 (da + cb)² = x₃', lane 1 (da − cb)², lane 2 aa·bb
        // = x₂', lane 3 e·w = z₂'.
        let m2 = mul(&l2, &r2);
        // z₃' = x₁·(da − cb)² (lane 1 used).
        let z3 = mul(&perm::<0b01_01_01_01>(&m2), &x1v);
        // New state [x₂', z₂', x₃', z₃'] = [m₂[2], m₂[3], m₂[0], z₃].
        let xz2 = perm::<0b00_00_11_10>(&m2); // [m₂[2], m₂[3], m₂[0], ·]
        st = blend::<0b1100_0000>(&xz2, &z3);
    }
    st = cswap(&st, bc(core::hint::black_box(0u64.wrapping_sub(swap))));
    // Lanes 0 (x₂) and 1 (z₂).
    let mut lanes = [[0u64; 4]; 5];
    for (o, v) in lanes.iter_mut().zip(st) {
        let mut a = [0u64; 4];
        // SAFETY: `a` points to 32 writable bytes; `storeu` needs no
        // alignment.
        unsafe { _mm256_storeu_si256(a.as_mut_ptr().cast(), v) };
        *o = a;
    }
    let x2 = bytes(lanes.map(|l| l[0]));
    let z2 = bytes(lanes.map(|l| l[1]));
    crate::sys::zeroize(lanes.as_flattened_mut());
    (x2, z2)
}
