//! POLYVAL (and hence GHASH) with the carry-less multiplications `PCLMULQDQ`
//! (128 bits) and `VPCLMULQDQ` (AVX-512, 4 blocks per register).
//!
//! **Aggregation**: with the powers `Hᵢ` (`H₁ = H`, `Hᵢ = dot(Hᵢ₋₁, H)`), `n`
//! blocks are processed as
//! `S' = dot(S ⊕ X₁, Hₙ) ⊕ dot(X₂, Hₙ₋₁) ⊕ … ⊕ dot(Xₙ, H₁)`. Since product
//! and reduction are linear, the 256-bit products are summed **without
//! reduction** and reduced once per group (Gueron–Kounavis, "Intel Carry-Less
//! Multiplication Instruction and its Usage for Computing the GCM Mode").
//! Groups of 16 blocks with VPCLMULQDQ, 8 with PCLMULQDQ, then block by block.
//!
//! Each 128 × 128-bit product uses 4 `PCLMULQDQ` (schoolbook: low, high and
//! two cross terms). Montgomery reduction
//! (`T · x⁻¹²⁸ mod x¹²⁸ + x¹²⁷ + x¹²⁶ + x¹²¹ + 1`) takes **two `PCLMULQDQ` by
//! the constant `0xC2…01`** (Gueron, "AES-GCM-SIV: Specification and
//! Analysis", Intel implementation), without leaving the vector registers:
//! the accumulator stays in a register from group to group. The result is
//! unique and bit-identical to the portable version (`mac::polyval`). All
//! operations are constant time (no data-dependent branch or memory access).
//!
//! Validation: test `mac::polyval::tests::hardware_matches_portable_bit_for_bit`;
//! RFC 8452 vectors and AES-GCM / AES-GCM-SIV differential tests.

use core::arch::x86_64::{
    __m128i, __m512i, _mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_extract_epi64, _mm_loadu_si128,
    _mm_set_epi8, _mm_set_epi64x, _mm_setzero_si128, _mm_shuffle_epi8, _mm_shuffle_epi32,
    _mm_slli_si128, _mm_srli_si128, _mm_xor_si128, _mm256_castsi256_si128,
    _mm256_extracti128_si256, _mm512_castsi512_si256, _mm512_clmulepi64_epi128,
    _mm512_extracti64x4_epi64, _mm512_loadu_si512, _mm512_setzero_si512, _mm512_shuffle_epi8,
    _mm512_xor_si512, _mm512_zextsi128_si512,
};

/// Key powers, **descending order**: `pow[i] = H₁₆₋ᵢ`, as (low, high) words
/// in the POLYVAL convention.
pub(crate) type Powers = [[u64; 2]; 16];

/// Loads 16 bytes (memory order).
#[inline]
#[target_feature(enable = "sse2")]
fn load(b: &[u8; 16]) -> __m128i {
    // SAFETY: `b` points to 16 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm_loadu_si128(b.as_ptr().cast()) }
}

/// Loads 64 bytes (4 blocks).
#[inline]
#[target_feature(enable = "avx512f")]
fn load4(b: &[u8; 64]) -> __m512i {
    // SAFETY: `b` points to 64 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm512_loadu_si512(b.as_ptr().cast()) }
}

/// Loads 4 consecutive powers (64 bytes).
#[inline]
#[target_feature(enable = "avx512f")]
fn load_pow4(p: &[[u64; 2]; 4]) -> __m512i {
    // SAFETY: `p` points to 64 readable bytes (4 × 2 64-bit words);
    // `loadu` needs no alignment.
    unsafe { _mm512_loadu_si512(p.as_ptr().cast()) }
}

/// Power in a register.
#[inline]
#[target_feature(enable = "sse2")]
fn pow128(p: [u64; 2]) -> __m128i {
    _mm_set_epi64x(p[1] as i64, p[0] as i64)
}

/// Mask reversing the 16 bytes (GHASH: big-endian blocks).
#[inline]
#[target_feature(enable = "sse2")]
fn bswap_mask() -> __m128i {
    _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
}

/// Block in POLYVAL convention: bytes as is (POLYVAL) or reversed
/// (GHASH, `u128::from_be_bytes`).
#[inline]
#[target_feature(enable = "sse2,ssse3")]
fn block(b: &[u8; 16], be: bool) -> __m128i {
    let v = load(b);
    if be {
        _mm_shuffle_epi8(v, bswap_mask())
    } else {
        v
    }
}

/// Unreduced partial products of `x · h` accumulated into `acc`
/// (low, high, cross terms).
#[inline]
#[target_feature(enable = "sse2,pclmulqdq")]
fn mul_acc(acc: &mut [__m128i; 3], x: __m128i, h: __m128i) {
    acc[0] = _mm_xor_si128(acc[0], _mm_clmulepi64_si128::<0x00>(x, h));
    acc[1] = _mm_xor_si128(acc[1], _mm_clmulepi64_si128::<0x11>(x, h));
    acc[2] = _mm_xor_si128(acc[2], _mm_clmulepi64_si128::<0x01>(x, h));
    acc[2] = _mm_xor_si128(acc[2], _mm_clmulepi64_si128::<0x10>(x, h));
}

/// (low, high) words of a register.
#[inline]
#[target_feature(enable = "sse2,sse4.1")]
fn words(v: __m128i) -> (u64, u64) {
    (
        _mm_cvtsi128_si64(v) as u64,
        _mm_extract_epi64::<1>(v) as u64,
    )
}

/// Montgomery reduction of the 256-bit product `(low, high, cross)`:
/// `T · x⁻¹²⁸ mod P(x)`, in registers (two `PCLMULQDQ` by the polynomial
/// constant).
#[inline]
#[target_feature(enable = "sse2,pclmulqdq")]
fn reduce(acc: &[__m128i; 3]) -> __m128i {
    let lo = _mm_xor_si128(acc[0], _mm_slli_si128::<8>(acc[2]));
    let hi = _mm_xor_si128(acc[1], _mm_srli_si128::<8>(acc[2]));
    let poly = _mm_set_epi64x(0xC200_0000_0000_0000_u64 as i64, 1);
    let t = _mm_clmulepi64_si128::<0x10>(lo, poly);
    let lo = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo), t);
    let t = _mm_clmulepi64_si128::<0x10>(lo, poly);
    let lo = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo), t);
    _mm_xor_si128(lo, hi)
}

/// Absorbs groups of 8 blocks then the remainder; the accumulator stays in a
/// register.
#[inline]
#[target_feature(enable = "sse2,ssse3,sse4.1,pclmulqdq")]
fn blocks_reg(pow: &Powers, mut acc_s: __m128i, data: &[[u8; 16]], be: bool) -> __m128i {
    let (groups, rest) = data.as_chunks::<8>();
    for g in groups {
        let mut acc = [_mm_setzero_si128(); 3];
        for (i, (b, p)) in g.iter().zip(pow.iter().skip(8)).enumerate() {
            let mut x = block(b, be);
            if i == 0 {
                x = _mm_xor_si128(x, acc_s);
            }
            mul_acc(&mut acc, x, pow128(*p));
        }
        acc_s = reduce(&acc);
    }
    let h1 = pow128(pow[15]);
    for b in rest {
        let mut acc = [_mm_setzero_si128(); 3];
        mul_acc(&mut acc, _mm_xor_si128(block(b, be), acc_s), h1);
        acc_s = reduce(&acc);
    }
    acc_s
}

/// Key powers `H₁₆ … H₁` (`Hᵢ = dot(Hᵢ₋₁, H)`, same product and reduction as
/// absorption, hence the same values as `mac::polyval`).
#[target_feature(enable = "sse2,sse4.1,pclmulqdq")]
pub(crate) fn powers(h: (u64, u64)) -> Powers {
    let hv = pow128([h.0, h.1]);
    let mut p = hv;
    let mut out = [[0u64; 2]; 16];
    for slot in out.iter_mut().rev() {
        let (lo, hi) = words(p);
        *slot = [lo, hi];
        let mut acc = [_mm_setzero_si128(); 3];
        mul_acc(&mut acc, p, hv);
        p = reduce(&acc);
    }
    out
}

/// Absorbs groups of 8 blocks then the remainder (PCLMULQDQ); `s` is the
/// (low, high) accumulator.
#[target_feature(enable = "sse2,ssse3,sse4.1,pclmulqdq")]
pub(crate) fn blocks(pow: &Powers, s: &mut (u64, u64), data: &[[u8; 16]], be: bool) {
    *s = words(blocks_reg(pow, pow128([s.0, s.1]), data, be));
}

/// Sum of the 4 128-bit lanes of a 512-bit register.
#[inline]
#[target_feature(enable = "avx512f,avx2,sse2")]
fn fold4(v: __m512i) -> __m128i {
    let lo = _mm512_castsi512_si256(v);
    let hi = _mm512_extracti64x4_epi64::<1>(v);
    let a = _mm_xor_si128(
        _mm256_castsi256_si128(lo),
        _mm256_extracti128_si256::<1>(lo),
    );
    let b = _mm_xor_si128(
        _mm256_castsi256_si128(hi),
        _mm256_extracti128_si256::<1>(hi),
    );
    _mm_xor_si128(a, b)
}

/// Absorbs groups of 16 blocks (VPCLMULQDQ, 4 blocks per register), then the
/// remainder via [`blocks`].
#[target_feature(enable = "sse2,ssse3,sse4.1,pclmulqdq,avx2,avx512f,avx512bw,vpclmulqdq")]
pub(crate) fn blocks_vpclmul(pow: &Powers, s: &mut (u64, u64), data: &[[u8; 16]], be: bool) {
    let (pq, _) = pow.as_chunks::<4>();
    let hp: [__m512i; 4] = core::array::from_fn(|i| {
        pq.get(i)
            .map_or_else(|| _mm512_setzero_si512(), |p| load_pow4(p))
    });
    let swap = {
        let m: [u8; 64] = core::array::from_fn(|i| (15 - i % 16) as u8);
        let (q, _) = m.as_chunks::<64>();
        q.first()
            .map_or_else(|| _mm512_setzero_si512(), |b| load4(b))
    };
    let mut acc_s = pow128([s.0, s.1]);
    let (groups, rest) = data.as_chunks::<16>();
    for g in groups {
        let (quads, _) = g.as_flattened().as_chunks::<64>();
        let mut lo = _mm512_setzero_si512();
        let mut hi = _mm512_setzero_si512();
        let mut mid = _mm512_setzero_si512();
        for (i, (q, h)) in quads.iter().zip(hp).enumerate() {
            let mut x = load4(q);
            if be {
                x = _mm512_shuffle_epi8(x, swap);
            }
            if i == 0 {
                // The accumulator is added to the first block (lane 0).
                x = _mm512_xor_si512(x, _mm512_zextsi128_si512(acc_s));
            }
            lo = _mm512_xor_si512(lo, _mm512_clmulepi64_epi128::<0x00>(x, h));
            hi = _mm512_xor_si512(hi, _mm512_clmulepi64_epi128::<0x11>(x, h));
            mid = _mm512_xor_si512(mid, _mm512_clmulepi64_epi128::<0x01>(x, h));
            mid = _mm512_xor_si512(mid, _mm512_clmulepi64_epi128::<0x10>(x, h));
        }
        acc_s = reduce(&[fold4(lo), fold4(hi), fold4(mid)]);
    }
    *s = words(blocks_reg(pow, acc_s, rest, be));
}
