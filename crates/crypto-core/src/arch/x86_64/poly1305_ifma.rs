//! Poly1305 (RFC 8439 §2.5) vectorized with **AVX-512 IFMA**
//! (`VPMADD52LUQ` / `VPMADD52HUQ`: 52 × 52-bit products), 8 blocks per
//! iteration.
//!
//! Same representation as the portable version (44/44/42-bit limbs), which
//! fits IFMA's 52-bit inputs. Each of the 8 lanes runs an independent Horner
//! scheme in `r⁸`: lane `i` accumulates blocks `8g + i`; at the end, lane `i`
//! is multiplied by `r⁸⁻ⁱ` and the lanes are summed, which gives exactly
//! `(h + m₀)·rⁿ + m₁·rⁿ⁻¹ + … + mₙ₋₁·r` mod `2¹³⁰ − 5` (same scheme as
//! OpenSSL's IFMA Poly1305 and the AVX2 version by Goll and Gueron,
//! "Vectorization of Poly1305 Message Authentication Code").
//!
//! Each limb product (< 2⁹⁵) comes back as two 52-bit halves, accumulated
//! separately; carry propagation rebuilds the partial reduction of the
//! portable version (bounds: input limbs < 2⁴⁶, multipliers `20·rᵢ` < 2⁴⁹,
//! sums of halves < 2⁵⁴). The result is congruent mod `2¹³⁰ − 5` to the
//! portable one; the canonical final reduction (`mac::poly1305::finalize`)
//! therefore gives an identical tag. No data-dependent branch or memory
//! access.
//!
//! Two independent chains (r¹⁶) for messages of at least 4 groups.
//!
//! Validation: `mac::poly1305::tests::ifma_matches_portable_bit_for_bit`;
//! differential tests `tests/chacha_poly.rs`.

use core::arch::x86_64::{
    __m512i, _mm512_add_epi64, _mm512_and_si512, _mm512_loadu_si512, _mm512_madd52hi_epu64,
    _mm512_madd52lo_epu64, _mm512_mask_blend_epi64, _mm512_or_si512, _mm512_permutex2var_epi64,
    _mm512_reduce_add_epi64, _mm512_storeu_si512,
    _mm512_set1_epi64, _mm512_setr_epi64, _mm512_setzero_si512, _mm512_slli_epi64,
    _mm512_srli_epi64,
};

/// 44-bit mask.
const M44: u64 = 0xfff_ffff_ffff;
/// 42-bit mask.
const M42: u64 = 0x3ff_ffff_ffff;

/// Loads 64 bytes (4 blocks).
#[inline]
#[target_feature(enable = "avx512f")]
fn load4(b: &[u8; 64]) -> __m512i {
    // SAFETY: `b` points to 64 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm512_loadu_si512(b.as_ptr().cast()) }
}

/// Broadcast of a 64-bit word.
#[inline]
#[target_feature(enable = "avx512f")]
fn bc(x: u64) -> __m512i {
    _mm512_set1_epi64(x as i64)
}

/// Limbs of a power of `r`: `[r₀, r₁, r₂, 20·r₁, 20·r₂]`, in registers (one
/// shared value or one value per lane).
type Mul = [__m512i; 5];

/// `h·r` on the 8 lanes, with partial reduction (44/44/42 bits).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn mul(h: [__m512i; 3], p: &Mul) -> [__m512i; 3] {
    let [h0, h1, h2] = h;
    let [r0, r1, r2, s1, s2] = *p;
    let z = _mm512_setzero_si512();
    let lo = |a: __m512i, b: __m512i, c: __m512i, x: __m512i, y: __m512i, w: __m512i| {
        _mm512_madd52lo_epu64(
            _mm512_madd52lo_epu64(_mm512_madd52lo_epu64(z, a, x), b, y),
            c,
            w,
        )
    };
    let hi = |a: __m512i, b: __m512i, c: __m512i, x: __m512i, y: __m512i, w: __m512i| {
        _mm512_madd52hi_epu64(
            _mm512_madd52hi_epu64(_mm512_madd52hi_epu64(z, a, x), b, y),
            c,
            w,
        )
    };
    // d₀ = h₀r₀ + h₁·20r₂ + h₂·20r₁; d₁ = h₀r₁ + h₁r₀ + h₂·20r₂;
    // d₂ = h₀r₂ + h₁r₁ + h₂r₀; dᵢ = loᵢ + hiᵢ·2⁵².
    let lo0 = lo(h0, h1, h2, r0, s2, s1);
    let hi0 = hi(h0, h1, h2, r0, s2, s1);
    let lo1 = lo(h0, h1, h2, r1, r0, s2);
    let hi1 = hi(h0, h1, h2, r1, r0, s2);
    let lo2 = lo(h0, h1, h2, r2, r1, r0);
    let hi2 = hi(h0, h1, h2, r2, r1, r0);
    let m44 = bc(M44);
    let m42 = bc(M42);
    // Carries: ⌊dᵢ / 2⁴⁴⌋ = ⌊loᵢ / 2⁴⁴⌋ + hiᵢ·2⁸ (2⁴² and 2¹⁰ for d₂).
    let c = _mm512_add_epi64(_mm512_srli_epi64::<44>(lo0), _mm512_slli_epi64::<8>(hi0));
    let n0 = _mm512_and_si512(lo0, m44);
    let x1 = _mm512_add_epi64(lo1, c);
    let c = _mm512_add_epi64(_mm512_srli_epi64::<44>(x1), _mm512_slli_epi64::<8>(hi1));
    let n1 = _mm512_and_si512(x1, m44);
    let x2 = _mm512_add_epi64(lo2, c);
    let c = _mm512_add_epi64(_mm512_srli_epi64::<42>(x2), _mm512_slli_epi64::<10>(hi2));
    let n2 = _mm512_and_si512(x2, m42);
    // 2¹³⁰ ≡ 5: h₀ += 5c.
    let n0 = _mm512_add_epi64(n0, _mm512_add_epi64(c, _mm512_slli_epi64::<2>(c)));
    let c = _mm512_srli_epi64::<44>(n0);
    [_mm512_and_si512(n0, m44), _mm512_add_epi64(n1, c), n2]
}

/// Limbs of the 8 blocks of `g` (bit 128 added): `[m₀, m₁, m₂]`, one lane per
/// block.
#[inline]
#[target_feature(enable = "avx512f")]
fn limbs(g: &[[u8; 16]; 8]) -> [__m512i; 3] {
    let (q, _) = g.as_flattened().as_chunks::<64>();
    let (a, b) = match q {
        [a, b] => (load4(a), load4(b)),
        _ => (_mm512_setzero_si512(), _mm512_setzero_si512()),
    };
    let t0 = _mm512_permutex2var_epi64(a, _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14), b);
    let t1 = _mm512_permutex2var_epi64(a, _mm512_setr_epi64(1, 3, 5, 7, 9, 11, 13, 15), b);
    let m44 = bc(M44);
    [
        _mm512_and_si512(t0, m44),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64::<44>(t0), _mm512_slli_epi64::<20>(t1)),
            m44,
        ),
        _mm512_or_si512(_mm512_srli_epi64::<24>(t1), bc(1 << 40)),
    ]
}

/// Multipliers of the last step: lane `i` ← `r⁸⁻ⁱ`.
#[inline]
#[target_feature(enable = "avx512f")]
fn lanes(pow: &[[u64; 5]; 9]) -> Mul {
    let [p1, p2, p3, p4, p5, p6, p7, p8, _] = *pow;
    core::array::from_fn(|k| {
        let g = |p: &[u64; 5]| p.get(k).copied().unwrap_or(0) as i64;
        _mm512_setr_epi64(
            g(&p8),
            g(&p7),
            g(&p6),
            g(&p5),
            g(&p4),
            g(&p3),
            g(&p2),
            g(&p1),
        )
    })
}

/// Lane-wise sum of two limb triplets.
#[inline]
#[target_feature(enable = "avx512f")]
fn add(a: [__m512i; 3], b: [__m512i; 3]) -> [__m512i; 3] {
    let [a0, a1, a2] = a;
    let [b0, b1, b2] = b;
    [
        _mm512_add_epi64(a0, b0),
        _mm512_add_epi64(a1, b1),
        _mm512_add_epi64(a2, b2),
    ]
}

/// Absorbs groups of 8 full blocks. `pow[i]` = `rⁱ⁺¹` for `i < 8`,
/// `pow[8]` = `r¹⁶` (limbs and multiples `20·rᵢ`). Returns the **unreduced**
/// limbs of `h` (sum of the lanes, each < 2⁴⁹, to be fed to the portable
/// version's carry propagation) and the number of blocks absorbed; `(h, 0)`
/// if fewer than 8 blocks.
///
/// Two independent Horner chains in `r¹⁶` (even and odd groups) hide the
/// latency of `VPMADD52*` and of the carries; they are merged by `A·r⁸ + B`
/// (group `2j` precedes `2j + 1` by 8 blocks), then any remaining group goes
/// through the single `r⁸` chain. Bounds: `A·r⁸` and `B` have limbs < 2⁴⁵,
/// their sum stays < 2⁴⁶ like an ordinary input.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn blocks(h: [u64; 3], pow: &[[u64; 5]; 9], data: &[[u8; 16]]) -> ([u64; 3], usize) {
    let (groups, _) = data.as_chunks::<8>();
    let Some((first, mut rest)) = groups.split_first() else {
        return (h, 0);
    };
    let p16 = pow[8];
    let r8: Mul = pow[7].map(|x| bc(x));
    let lanes = lanes(pow);
    // First group: h is added to the block of lane 0.
    let mut acc = limbs(first);
    for (a, hk) in acc.iter_mut().zip(h) {
        *a = _mm512_add_epi64(*a, _mm512_setr_epi64(hk as i64, 0, 0, 0, 0, 0, 0, 0));
    }
    if let Some((second, tail)) = rest.split_first()
        && tail.len() >= 2
    {
        let r16: Mul = p16.map(|x| bc(x));
        let mut acc_b = limbs(second);
        let (pairs, odd) = tail.as_chunks::<2>();
        for [ga, gb] in pairs {
            acc = add(mul(acc, &r16), limbs(ga));
            acc_b = add(mul(acc_b, &r16), limbs(gb));
        }
        acc = add(mul(acc, &r8), acc_b);
        rest = odd;
    }
    for g in rest {
        acc = add(mul(acc, &r8), limbs(g));
    }
    let f = mul(acc, &lanes);
    let out = f.map(|v| _mm512_reduce_add_epi64(v) as u64);
    (out, 8 * groups.len())
}

/// Batch API (decisions.md §1.38): one Horner step per lane on 8
/// **independent** messages, `steps` times. Lane `l` has its own key
/// (`r[k][l]` = limb `k` of `[r₀, r₁, r₂, 20·r₁, 20·r₂]`) and accumulator
/// (`h[k][l]`, limbs as left by [`mul`]); at step `j`, `lo[j][l]` /
/// `hi[j][l]` are the two little-endian words of the full block of lane `l`
/// (bit 128 added here), and lane `l` takes `h ← (h + m)·r` only if bit `l`
/// of `active[j]` is set (otherwise it keeps its accumulator). Same limb
/// arithmetic and bounds as [`blocks`]: the canonical final reduction gives
/// the portable tag.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn multi_steps(
    h: &mut [[u64; 8]; 3],
    r: &[[u64; 8]; 5],
    lo: &[[u64; 8]],
    hi: &[[u64; 8]],
    active: &[u8],
) {
    let ld = |x: &[u64; 8]| {
        // SAFETY: `x` points to 64 readable bytes; `loadu` needs no
        // alignment.
        unsafe { _mm512_loadu_si512(x.as_ptr().cast()) }
    };
    let p: Mul = r.each_ref().map(ld);
    let mut acc: [__m512i; 3] = h.each_ref().map(ld);
    let m44 = bc(M44);
    let top = bc(1 << 40);
    for ((t0, t1), &mask) in lo.iter().zip(hi).zip(active) {
        let t0 = ld(t0);
        let t1 = ld(t1);
        let m = [
            _mm512_and_si512(t0, m44),
            _mm512_and_si512(
                _mm512_or_si512(_mm512_srli_epi64::<44>(t0), _mm512_slli_epi64::<20>(t1)),
                m44,
            ),
            _mm512_or_si512(_mm512_srli_epi64::<24>(t1), top),
        ];
        let next = mul(add(acc, m), &p);
        for (a, n) in acc.iter_mut().zip(next) {
            *a = _mm512_mask_blend_epi64(mask, *a, n);
        }
    }
    for (o, a) in h.iter_mut().zip(acc) {
        // SAFETY: `o` points to 64 writable bytes, exclusive access;
        // `storeu` needs no alignment.
        unsafe { _mm512_storeu_si512(o.as_mut_ptr().cast(), a) }
    }
}
