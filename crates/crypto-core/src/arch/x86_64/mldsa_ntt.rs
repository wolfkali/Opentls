//! ML-DSA NTT and inverse NTT (FIPS 204, algorithms 41 and 42) in AVX-512:
//! 16 coefficients per register, **same formulas** as the portable version
//! (`pqc::mldsa::ntt`, `inv_ntt`) — lazy Shoup multiplication
//! (`a·ζ − ⌊a·ζₛ/2³²⌋·q`, remainder in `[0, 2q)`), Harvey butterflies with
//! deferred reductions, identical final reduction — hence a bit-identical
//! result.
//!
//! - Levels with `len ≥ 16`: the low and high halves of a block are whole
//!   registers, one root broadcast per block.
//! - Levels `len ∈ {8, 4, 2, 1}`: in packets of 32 coefficients (two
//!   registers), the low and high elements of the 16 butterflies are gathered
//!   by `VPERMT2D`, the packet's 16/len roots loaded at once then distributed
//!   by `VPERMD`, and the result put back in place by two `VPERMT2D`.
//! - `⌊x·ζₛ/2³²⌋` on 16 lanes: two `VPMULUDQ` (even and odd lanes) and a
//!   masked blend; `x·ζ` and `q̂·q` mod 2³² via `VPMULLD`.
//!
//! Branch-free integer arithmetic with no data-dependent access: constant
//! time.
//!
//! - Products in the NTT domain (`Σⱼ aⱼ∘bⱼ mod q`, at most 8 terms):
//!   32 × 32 → 64-bit products (`VPMULUDQ`, even then odd lanes), 64-bit sum
//!   (`< 8q² < 2⁴⁹`), then **exact** reduction via `2²³ ≡ 2¹³ − 1 (mod q)`
//!   applied three times and a masked subtraction: canonical remainder,
//!   identical to the portable `% q`.
//!
//! Validation: `pqc::mldsa::tests::ntt_hw_matches_portable`,
//! `pqc::mldsa::tests::products_hw_match_portable`.

use core::arch::x86_64::{
    __m512i, _mm512_add_epi32, _mm512_add_epi64, _mm512_and_si512, _mm512_loadu_si512,
    _mm512_mask_blend_epi32, _mm512_mul_epu32, _mm512_mullo_epi32, _mm512_or_si512,
    _mm512_permutex2var_epi32, _mm512_permutexvar_epi32, _mm512_set1_epi32, _mm512_set1_epi64,
    _mm512_slli_epi64, _mm512_srai_epi32, _mm512_srai_epi64, _mm512_srli_epi32, _mm512_srli_epi64,
    _mm512_storeu_si512, _mm512_sub_epi32, _mm512_sub_epi64,
};

use crate::pqc::mldsa::{NEG_Z, NEG_ZS, ZETAS, ZETAS_SHOUP};

/// Module `q = 2²³ − 2¹³ + 1`.
const Q: u32 = 8_380_417;
/// `256⁻¹ mod q`.
const F: u32 = 8_347_681;
/// `⌊F·2³²/q⌋`.
const FS: u32 = (((F as u64) << 32) / Q as u64) as u32;

/// Loads 16 words.
#[inline]
#[target_feature(enable = "avx512f")]
fn load(w: &[u32; 16]) -> __m512i {
    // SAFETY: `w` points to 64 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm512_loadu_si512(w.as_ptr().cast()) }
}

/// Stores 16 words.
#[inline]
#[target_feature(enable = "avx512f")]
fn store(w: &mut [u32; 16], v: __m512i) {
    // SAFETY: `w` points to 64 writable bytes, exclusive access;
    // `storeu` needs no alignment.
    unsafe { _mm512_storeu_si512(w.as_mut_ptr().cast(), v) }
}

/// 16 consecutive words of `t` starting at `at` (`at ≤ 240`; zeros otherwise).
#[inline]
#[target_feature(enable = "avx512f")]
fn load_at(t: &[u32; 256], at: usize) -> __m512i {
    match t
        .get(at..at + 16)
        .and_then(|s| <&[u32; 16]>::try_from(s).ok())
    {
        Some(w) => load(w),
        None => bc(0),
    }
}

/// Diffusion.
#[inline]
#[target_feature(enable = "avx512f")]
fn bc(x: u32) -> __m512i {
    _mm512_set1_epi32(x as i32)
}

/// `⌊x·zs/2³²⌋` lane by lane.
#[inline]
#[target_feature(enable = "avx512f")]
fn mulhi(x: __m512i, zs: __m512i) -> __m512i {
    let even = _mm512_srli_epi64::<32>(_mm512_mul_epu32(x, zs));
    let odd = _mm512_mul_epu32(_mm512_srli_epi64::<32>(x), _mm512_srli_epi64::<32>(zs));
    _mm512_mask_blend_epi32(0xAAAA, even, odd)
}

/// Lazy Shoup: `x·z − ⌊x·zs/2³²⌋·q` mod 2³² (in `[0, 2q)`).
#[inline]
#[target_feature(enable = "avx512f")]
fn shoup_lazy(x: __m512i, z: __m512i, zs: __m512i) -> __m512i {
    let qhat = mulhi(x, zs);
    _mm512_sub_epi32(_mm512_mullo_epi32(x, z), _mm512_mullo_epi32(qhat, bc(Q)))
}

/// `x − m` if `x ≥ m` (`x < 2m`), via a sign mask.
#[inline]
#[target_feature(enable = "avx512f")]
fn csub(x: __m512i, m: u32) -> __m512i {
    let d = _mm512_sub_epi32(x, bc(m));
    _mm512_add_epi32(d, _mm512_and_si512(_mm512_srai_epi32::<31>(d), bc(m)))
}

/// Forward butterfly: `(a + t, a + 2q − t)`, lazy `t = b·ζ`.
#[inline]
#[target_feature(enable = "avx512f")]
fn fwd(a: __m512i, b: __m512i, z: __m512i, zs: __m512i) -> (__m512i, __m512i) {
    let t = shoup_lazy(b, z, zs);
    (
        _mm512_add_epi32(a, t),
        _mm512_sub_epi32(_mm512_add_epi32(a, bc(2 * Q)), t),
    )
}

/// Inverse butterfly: `(csub2q(a + b), lazy (a + 2q − b)·ζ)`.
#[inline]
#[target_feature(enable = "avx512f")]
fn inv(a: __m512i, b: __m512i, z: __m512i, zs: __m512i) -> (__m512i, __m512i) {
    let s = csub(_mm512_add_epi32(a, b), 2 * Q);
    let d = _mm512_sub_epi32(_mm512_add_epi32(a, bc(2 * Q)), b);
    (s, shoup_lazy(d, z, zs))
}

/// Gather tables for length `L < 16` (computed at compile time): lane `k` of
/// the low elements ← coefficient `2L·⌊k/L⌋ + k mod L` of the 32-packet
/// (0–15: first register, 16–31: second), high elements ← the same `+ L`;
/// put-back: coefficient `j` (block `j / 2L`, rank `r = j mod 2L`) ← lane
/// `L·block + r` of the lows if `r < L`, else lane `16 + L·block + r − L` (of
/// the highs); root of lane `k`: `⌊k/L⌋` (forward), `15 − ⌊k/L⌋` (inverse).
struct Idx<const L: usize>;

impl<const L: usize> Idx<L> {
    /// `[lows, highs, put-back x, put-back y, forward root, inverse root]`
    /// (evaluated at compile time: an out-of-bounds index is a compile error,
    /// not a panic).
    #[allow(clippy::indexing_slicing)]
    const T: [[u32; 16]; 6] = {
        let mut t = [[0u32; 16]; 6];
        let mut k = 0;
        while k < 16 {
            t[0][k] = (2 * L * (k / L) + k % L) as u32;
            t[1][k] = (2 * L * (k / L) + k % L + L) as u32;
            t[4][k] = (k / L) as u32;
            t[5][k] = (15 - k / L) as u32;
            let mut h = 0;
            while h < 2 {
                let j = 16 * h + k;
                let (blk, r) = (j / (2 * L), j % (2 * L));
                t[2 + h][k] = if r < L {
                    (L * blk + r) as u32
                } else {
                    (16 + L * blk + r - L) as u32
                };
                h += 1;
            }
            k += 1;
        }
        t
    };
}

/// One level `L < 16` of the forward (`fwd`) or inverse NTT.
#[inline]
#[target_feature(enable = "avx512f")]
fn small_level<const L: usize>(regs: &mut [[u32; 16]], inverse: bool) {
    let [lo, hi, bx, by, zf, zinv] = Idx::<L>::T;
    let (lo, hi, bx, by) = (load(&lo), load(&hi), load(&bx), load(&by));
    let zi = load(if inverse { &zinv } else { &zf });
    let (pairs, _) = regs.as_chunks_mut::<2>();
    for (c, pair) in pairs.iter_mut().enumerate() {
        let [rx, ry] = pair;
        let (x, y) = (load(rx), load(ry));
        let (z, zs) = if inverse {
            // Roots NEG[base − 15 …= base], base = 256/L − 1 − 16c/L.
            let at = 256 / L - 16 - 16 * c / L;
            (load_at(&NEG_Z, at), load_at(&NEG_ZS, at))
        } else {
            let at = 128 / L + 16 * c / L;
            (load_at(&ZETAS, at), load_at(&ZETAS_SHOUP, at))
        };
        let (z, zs) = (
            _mm512_permutexvar_epi32(zi, z),
            _mm512_permutexvar_epi32(zi, zs),
        );
        let a = _mm512_permutex2var_epi32(x, lo, y);
        let b = _mm512_permutex2var_epi32(x, hi, y);
        let (a2, b2) = if inverse {
            inv(a, b, z, zs)
        } else {
            fwd(a, b, z, zs)
        };
        store(rx, _mm512_permutex2var_epi32(a2, bx, b2));
        store(ry, _mm512_permutex2var_epi32(a2, by, b2));
    }
}

/// Forward NTT (`w`: coefficients `< q`), result in `[0, q)`.
#[target_feature(enable = "avx512f")]
pub(crate) fn ntt(w: &mut [u32; 256]) {
    let (regs, _) = w.as_chunks_mut::<16>();
    // Levels len = 128 … 16: m = 128/len + block.
    let mut len = 128;
    while len >= 16 {
        let per = len / 16;
        for blk in 0..128 / len {
            let m = 128 / len + blk;
            let z = bc(ZETAS.get(m).copied().unwrap_or(0));
            let zs = bc(ZETAS_SHOUP.get(m).copied().unwrap_or(0));
            for j in 0..per {
                let (ia, ib) = (2 * per * blk + j, 2 * per * blk + per + j);
                let (Some(a), Some(b)) = (regs.get(ia).copied(), regs.get(ib).copied()) else {
                    continue;
                };
                let (a2, b2) = fwd(load(&a), load(&b), z, zs);
                if let Some(r) = regs.get_mut(ia) {
                    store(r, a2);
                }
                if let Some(r) = regs.get_mut(ib) {
                    store(r, b2);
                }
            }
        }
        len /= 2;
    }
    // Levels len = 8 … 1 in packets of 32 coefficients.
    small_level::<8>(regs, false);
    small_level::<4>(regs, false);
    small_level::<2>(regs, false);
    small_level::<1>(regs, false);
    // Final reduction `x mod q` (x < 2²⁸): q̂ = ⌊x/2²³⌋ ≤ ⌊x/q⌋ ≤ q̂ + 1.
    for r in regs.iter_mut() {
        let x = load(r);
        let t = _mm512_sub_epi32(x, _mm512_mullo_epi32(_mm512_srli_epi32::<23>(x), bc(Q)));
        store(r, csub(t, Q));
    }
}

/// Inverse NTT (`w`: coefficients `< 2q`), `256⁻¹` factor included,
/// result in `[0, q)`.
#[target_feature(enable = "avx512f")]
pub(crate) fn inv_ntt(w: &mut [u32; 256]) {
    let (regs, _) = w.as_chunks_mut::<16>();
    // Levels len = 1 … 8: m = 256/len − 1 − block.
    small_level::<1>(regs, true);
    small_level::<2>(regs, true);
    small_level::<4>(regs, true);
    small_level::<8>(regs, true);
    // Levels len = 16 … 128.
    let mut len = 16;
    while len < 256 {
        let per = len / 16;
        for blk in 0..128 / len {
            let m = 256 / len - 1 - blk;
            let z = bc(NEG_Z.get(m).copied().unwrap_or(0));
            let zs = bc(NEG_ZS.get(m).copied().unwrap_or(0));
            for j in 0..per {
                let (ia, ib) = (2 * per * blk + j, 2 * per * blk + per + j);
                let (Some(a), Some(b)) = (regs.get(ia).copied(), regs.get(ib).copied()) else {
                    continue;
                };
                let (a2, b2) = inv(load(&a), load(&b), z, zs);
                if let Some(r) = regs.get_mut(ia) {
                    store(r, a2);
                }
                if let Some(r) = regs.get_mut(ib) {
                    store(r, b2);
                }
            }
        }
        len *= 2;
    }
    // × 256⁻¹ (full Shoup).
    let (f, fs) = (bc(F), bc(FS));
    for r in regs.iter_mut() {
        store(r, csub(shoup_lazy(load(r), f, fs), Q));
    }
}

/// Exact `x mod q` for `x < 2⁴⁹` (64-bit lanes): three folds
/// `x ← (⌊x/2²³⌋·2¹³ − ⌊x/2²³⌋) + (x mod 2²³)` (since `2²³ ≡ 2¹³ − 1`),
/// giving `< 2³⁹ + 2²³`, `< 2²⁹ + 2²³`, `< 2²³ + 2¹⁹ < 2q`, then a masked
/// `− q`.
#[inline]
#[target_feature(enable = "avx512f")]
fn reduce64(mut x: __m512i) -> __m512i {
    let m23 = _mm512_set1_epi64((1 << 23) - 1);
    for _ in 0..3 {
        let t = _mm512_srli_epi64::<23>(x);
        let lo = _mm512_and_si512(x, m23);
        x = _mm512_add_epi64(_mm512_sub_epi64(_mm512_slli_epi64::<13>(t), t), lo);
    }
    let q = _mm512_set1_epi64(i64::from(Q));
    let d = _mm512_sub_epi64(x, q);
    _mm512_add_epi64(d, _mm512_and_si512(_mm512_srai_epi64::<63>(d), q))
}

/// `Σⱼ a[j] ∘ b[j] mod q` (at most 8 terms, coefficients `< q`), canonical
/// remainder; `None` for more than 8 terms.
#[target_feature(enable = "avx512f")]
pub(crate) fn products(a: &[[u32; 256]], b: &[[u32; 256]]) -> Option<[u32; 256]> {
    if a.len() > 8 {
        return None;
    }
    let mut out = [0u32; 256];
    let (dst, _) = out.as_chunks_mut::<16>();
    for (c, d) in dst.iter_mut().enumerate() {
        let mut even = _mm512_set1_epi64(0);
        let mut odd = _mm512_set1_epi64(0);
        for (x, y) in a.iter().zip(b) {
            let (Some(x), Some(y)) = (x.as_chunks::<16>().0.get(c), y.as_chunks::<16>().0.get(c))
            else {
                continue;
            };
            let (x, y) = (load(x), load(y));
            even = _mm512_add_epi64(even, _mm512_mul_epu32(x, y));
            odd = _mm512_add_epi64(
                odd,
                _mm512_mul_epu32(_mm512_srli_epi64::<32>(x), _mm512_srli_epi64::<32>(y)),
            );
        }
        let (e, o) = (reduce64(even), reduce64(odd));
        store(d, _mm512_or_si512(e, _mm512_slli_epi64::<32>(o)));
    }
    Some(out)
}
