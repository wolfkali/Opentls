//! ML-DSA NTT, inverse NTT and NTT-domain products (FIPS 204, algorithms 41
//! and 42) in **AVX2**, for CPUs without AVX-512: 8 coefficients per
//! register, **same formulas** as the portable version (`pqc::mldsa::ntt`,
//! `inv_ntt`) and the AVX-512 version (`arch::x86_64::mldsa_ntt`) — lazy
//! Shoup multiplication, Harvey butterflies, identical final reduction —
//! hence a bit-identical result.
//!
//! Differences from the AVX-512 version:
//! - levels with `len ≥ 8` on whole registers; levels `len ∈ {4, 2, 1}` in
//!   packets of 16 coefficients (two registers);
//! - AVX2 has no two-source permutation (`VPERMT2D`): each gather is two
//!   `VPERMD` (one per source register) and a masked blend, with tables
//!   computed at compile time;
//! - no 64-bit arithmetic shift (`VPSRAQ`): the final conditional subtraction
//!   of the products uses `VPCMPGTQ`.
//!
//! Branch-free integer arithmetic with no data-dependent access: constant
//! time.
//!
//! Validation: `arch::x86_64::mldsa_ntt_avx2::tests` (against the portable
//! path, random and extreme inputs).

use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256, _mm256_andnot_si256,
    _mm256_blend_epi32, _mm256_blendv_epi8, _mm256_cmpgt_epi64, _mm256_loadu_si256,
    _mm256_mul_epu32, _mm256_mullo_epi32, _mm256_or_si256, _mm256_permutevar8x32_epi32,
    _mm256_set1_epi32, _mm256_set1_epi64x, _mm256_slli_epi64, _mm256_srai_epi32, _mm256_srli_epi32,
    _mm256_srli_epi64, _mm256_storeu_si256, _mm256_sub_epi32, _mm256_sub_epi64,
};

use crate::pqc::mldsa::{NEG_Z, NEG_ZS, ZETAS, ZETAS_SHOUP};

/// Module `q = 2²³ − 2¹³ + 1`.
const Q: u32 = 8_380_417;
/// `256⁻¹ mod q`.
const F: u32 = 8_347_681;
/// `⌊F·2³²/q⌋`.
const FS: u32 = (((F as u64) << 32) / Q as u64) as u32;

/// Loads 8 words.
#[inline]
#[target_feature(enable = "avx2")]
fn load(w: &[u32; 8]) -> __m256i {
    // SAFETY: `w` points to 32 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm256_loadu_si256(w.as_ptr().cast()) }
}

/// Stores 8 words.
#[inline]
#[target_feature(enable = "avx2")]
fn store(w: &mut [u32; 8], v: __m256i) {
    // SAFETY: `w` points to 32 writable bytes, exclusive access;
    // `storeu` needs no alignment.
    unsafe { _mm256_storeu_si256(w.as_mut_ptr().cast(), v) }
}

/// 8 consecutive words of `t` starting at `at` (zeros out of bounds).
#[inline]
#[target_feature(enable = "avx2")]
fn load_at(t: &[u32; 256], at: usize) -> __m256i {
    match t
        .get(at..at + 8)
        .and_then(|s| <&[u32; 8]>::try_from(s).ok())
    {
        Some(w) => load(w),
        None => bc(0),
    }
}

/// Diffusion.
#[inline]
#[target_feature(enable = "avx2")]
fn bc(x: u32) -> __m256i {
    _mm256_set1_epi32(x as i32)
}

/// `⌊x·zs/2³²⌋` lane by lane.
#[inline]
#[target_feature(enable = "avx2")]
fn mulhi(x: __m256i, zs: __m256i) -> __m256i {
    let even = _mm256_srli_epi64::<32>(_mm256_mul_epu32(x, zs));
    let odd = _mm256_mul_epu32(_mm256_srli_epi64::<32>(x), _mm256_srli_epi64::<32>(zs));
    _mm256_blend_epi32::<0b1010_1010>(even, odd)
}

/// Lazy Shoup: `x·z − ⌊x·zs/2³²⌋·q` mod 2³² (in `[0, 2q)`).
#[inline]
#[target_feature(enable = "avx2")]
fn shoup_lazy(x: __m256i, z: __m256i, zs: __m256i) -> __m256i {
    let qhat = mulhi(x, zs);
    _mm256_sub_epi32(_mm256_mullo_epi32(x, z), _mm256_mullo_epi32(qhat, bc(Q)))
}

/// `x − m` if `x ≥ m` (`x < 2m`), via a sign mask.
#[inline]
#[target_feature(enable = "avx2")]
fn csub(x: __m256i, m: u32) -> __m256i {
    let d = _mm256_sub_epi32(x, bc(m));
    _mm256_add_epi32(d, _mm256_and_si256(_mm256_srai_epi32::<31>(d), bc(m)))
}

/// Forward butterfly: `(a + t, a + 2q − t)`, lazy `t = b·ζ`.
#[inline]
#[target_feature(enable = "avx2")]
fn fwd(a: __m256i, b: __m256i, z: __m256i, zs: __m256i) -> (__m256i, __m256i) {
    let t = shoup_lazy(b, z, zs);
    (
        _mm256_add_epi32(a, t),
        _mm256_sub_epi32(_mm256_add_epi32(a, bc(2 * Q)), t),
    )
}

/// Inverse butterfly: `(csub2q(a + b), lazy (a + 2q − b)·ζ)`.
#[inline]
#[target_feature(enable = "avx2")]
fn inv(a: __m256i, b: __m256i, z: __m256i, zs: __m256i) -> (__m256i, __m256i) {
    let s = csub(_mm256_add_epi32(a, b), 2 * Q);
    let d = _mm256_sub_epi32(_mm256_add_epi32(a, bc(2 * Q)), b);
    (s, shoup_lazy(d, z, zs))
}

/// Emulated two-source permutation `[x, y][idx]` (`idx` from 0 to 15):
/// `VPERMD` of each source by `idx mod 8`, then blend on `idx ≥ 8`.
#[inline]
#[target_feature(enable = "avx2")]
fn perm2(x: __m256i, y: __m256i, low: __m256i, sel: __m256i) -> __m256i {
    _mm256_blendv_epi8(
        _mm256_permutevar8x32_epi32(x, low),
        _mm256_permutevar8x32_epi32(y, low),
        sel,
    )
}

/// Gather tables for length `L < 8` (computed at compile time), same rules as
/// the AVX-512 version on 16-packets: lane `k` of the low elements ←
/// coefficient `2L·⌊k/L⌋ + k mod L`, highs ← the same `+ L`; put-back:
/// coefficient `j` (block `j / 2L`, rank `r`) ← lane `L·block + r` of the
/// lows if `r < L`, else lane `8 + L·block + r − L` (of the highs); root of
/// lane `k`: `⌊k/L⌋` (forward), `7 − ⌊k/L⌋` (inverse). Each permutation is
/// stored as `(index mod 8, mask idx ≥ 8)`.
struct Idx<const L: usize>;

impl<const L: usize> Idx<L> {
    /// `[lows, highs, put-back x, put-back y]` as `(indices, masks)`, then
    /// forward and inverse roots.
    #[allow(clippy::indexing_slicing)]
    const T: ([[[u32; 8]; 2]; 4], [[u32; 8]; 2]) = {
        let mut p = [[[0u32; 8]; 2]; 4];
        let mut z = [[0u32; 8]; 2];
        let mut k = 0;
        while k < 8 {
            let lo = 2 * L * (k / L) + k % L;
            let idx = [lo, lo + L, 0, 0];
            let mut h = 0;
            let mut rem = [0usize; 2];
            while h < 2 {
                let j = 8 * h + k;
                let (blk, r) = (j / (2 * L), j % (2 * L));
                rem[h] = if r < L {
                    L * blk + r
                } else {
                    8 + L * blk + r - L
                };
                h += 1;
            }
            let all = [idx[0], idx[1], rem[0], rem[1]];
            let mut t = 0;
            while t < 4 {
                p[t][0][k] = (all[t] % 8) as u32;
                p[t][1][k] = if all[t] >= 8 { u32::MAX } else { 0 };
                t += 1;
            }
            z[0][k] = (k / L) as u32;
            z[1][k] = (7 - k / L) as u32;
            k += 1;
        }
        (p, z)
    };
}

/// One level `L < 8` of the forward (`fwd`) or inverse NTT.
#[inline]
#[target_feature(enable = "avx2")]
fn small_level<const L: usize>(regs: &mut [[u32; 8]], inverse: bool) {
    let ([lo, hi, bx, by], [zf, zinv]) = Idx::<L>::T;
    let pair = |t: &[[u32; 8]; 2]| (load(&t[0]), load(&t[1]));
    let (lo, hi, bx, by) = (pair(&lo), pair(&hi), pair(&bx), pair(&by));
    let zi = load(if inverse { &zinv } else { &zf });
    let (pairs, _) = regs.as_chunks_mut::<2>();
    for (c, pr) in pairs.iter_mut().enumerate() {
        let [rx, ry] = pr;
        let (x, y) = (load(rx), load(ry));
        let (z, zs) = if inverse {
            // Roots NEG[base − 7 …= base], base = 256/L − 1 − 8c/L.
            let at = 256 / L - 8 - 8 * c / L;
            (load_at(&NEG_Z, at), load_at(&NEG_ZS, at))
        } else {
            let at = 128 / L + 8 * c / L;
            (load_at(&ZETAS, at), load_at(&ZETAS_SHOUP, at))
        };
        let (z, zs) = (
            _mm256_permutevar8x32_epi32(z, zi),
            _mm256_permutevar8x32_epi32(zs, zi),
        );
        let a = perm2(x, y, lo.0, lo.1);
        let b = perm2(x, y, hi.0, hi.1);
        let (a2, b2) = if inverse {
            inv(a, b, z, zs)
        } else {
            fwd(a, b, z, zs)
        };
        store(rx, perm2(a2, b2, bx.0, bx.1));
        store(ry, perm2(a2, b2, by.0, by.1));
    }
}

/// Whole-register levels (`len ≥ 8`): `m(len, block)` gives the root index,
/// `f` the butterfly.
#[inline]
#[target_feature(enable = "avx2")]
fn big_level(
    regs: &mut [[u32; 8]],
    len: usize,
    z: (&[u32; 256], &[u32; 256]),
    m: impl Fn(usize) -> usize,
    f: impl Fn(__m256i, __m256i, __m256i, __m256i) -> (__m256i, __m256i),
) {
    let per = len / 8;
    for blk in 0..128 / len {
        let mi = m(blk);
        let zz = bc(z.0.get(mi).copied().unwrap_or(0));
        let zs = bc(z.1.get(mi).copied().unwrap_or(0));
        for j in 0..per {
            let (ia, ib) = (2 * per * blk + j, 2 * per * blk + per + j);
            let (Some(a), Some(b)) = (regs.get(ia).copied(), regs.get(ib).copied()) else {
                continue;
            };
            let (a2, b2) = f(load(&a), load(&b), zz, zs);
            if let Some(r) = regs.get_mut(ia) {
                store(r, a2);
            }
            if let Some(r) = regs.get_mut(ib) {
                store(r, b2);
            }
        }
    }
}

/// Forward NTT (`w`: coefficients `< q`), result in `[0, q)`.
#[target_feature(enable = "avx2")]
pub(crate) fn ntt(w: &mut [u32; 256]) {
    let (regs, _) = w.as_chunks_mut::<8>();
    let mut len = 128;
    while len >= 8 {
        big_level(
            regs,
            len,
            (&ZETAS, &ZETAS_SHOUP),
            |blk| 128 / len + blk,
            |a, b, z, zs| fwd(a, b, z, zs),
        );
        len /= 2;
    }
    small_level::<4>(regs, false);
    small_level::<2>(regs, false);
    small_level::<1>(regs, false);
    // Final reduction `x mod q` (x < 2²⁸): q̂ = ⌊x/2²³⌋ ≤ ⌊x/q⌋ ≤ q̂ + 1.
    for r in regs.iter_mut() {
        let x = load(r);
        let t = _mm256_sub_epi32(x, _mm256_mullo_epi32(_mm256_srli_epi32::<23>(x), bc(Q)));
        store(r, csub(t, Q));
    }
}

/// Inverse NTT (`w`: coefficients `< 2q`), `256⁻¹` factor included,
/// result in `[0, q)`.
#[target_feature(enable = "avx2")]
pub(crate) fn inv_ntt(w: &mut [u32; 256]) {
    let (regs, _) = w.as_chunks_mut::<8>();
    small_level::<1>(regs, true);
    small_level::<2>(regs, true);
    small_level::<4>(regs, true);
    let mut len = 8;
    while len < 256 {
        big_level(
            regs,
            len,
            (&NEG_Z, &NEG_ZS),
            |blk| 256 / len - 1 - blk,
            |a, b, z, zs| inv(a, b, z, zs),
        );
        len *= 2;
    }
    let (f, fs) = (bc(F), bc(FS));
    for r in regs.iter_mut() {
        store(r, csub(shoup_lazy(load(r), f, fs), Q));
    }
}

/// Exact `x mod q` for `x < 2⁴⁹` (64-bit lanes): three folds via
/// `2²³ ≡ 2¹³ − 1`, then `− q` if `x ≥ q` (64-bit comparison).
#[inline]
#[target_feature(enable = "avx2")]
fn reduce64(mut x: __m256i) -> __m256i {
    let m23 = _mm256_set1_epi64x((1 << 23) - 1);
    for _ in 0..3 {
        let t = _mm256_srli_epi64::<23>(x);
        let lo = _mm256_and_si256(x, m23);
        x = _mm256_add_epi64(_mm256_sub_epi64(_mm256_slli_epi64::<13>(t), t), lo);
    }
    let q = _mm256_set1_epi64x(i64::from(Q));
    // x < q (positive values < 2⁶³): keep x; otherwise x − q.
    let below = _mm256_cmpgt_epi64(q, x);
    _mm256_sub_epi64(x, _mm256_andnot_si256(below, q))
}

/// `Σⱼ a[j] ∘ b[j] mod q` (at most 8 terms, coefficients `< q`), canonical
/// remainder; `None` for more than 8 terms.
#[target_feature(enable = "avx2")]
pub(crate) fn products(a: &[[u32; 256]], b: &[[u32; 256]]) -> Option<[u32; 256]> {
    if a.len() > 8 {
        return None;
    }
    let mut out = [0u32; 256];
    let (dst, _) = out.as_chunks_mut::<8>();
    for (c, d) in dst.iter_mut().enumerate() {
        let mut even = _mm256_set1_epi64x(0);
        let mut odd = _mm256_set1_epi64x(0);
        for (x, y) in a.iter().zip(b) {
            let (Some(x), Some(y)) = (x.as_chunks::<8>().0.get(c), y.as_chunks::<8>().0.get(c))
            else {
                continue;
            };
            let (x, y) = (load(x), load(y));
            even = _mm256_add_epi64(even, _mm256_mul_epu32(x, y));
            odd = _mm256_add_epi64(
                odd,
                _mm256_mul_epu32(_mm256_srli_epi64::<32>(x), _mm256_srli_epi64::<32>(y)),
            );
        }
        let (e, o) = (reduce64(even), reduce64(odd));
        store(d, _mm256_or_si256(e, _mm256_slli_epi64::<32>(o)));
    }
    Some(out)
}
