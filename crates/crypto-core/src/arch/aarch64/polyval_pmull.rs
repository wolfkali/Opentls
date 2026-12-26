//! POLYVAL (and hence GHASH) with the 64 × 64-bit carry-less multiplication
//! `PMULL` / `PMULL2` (Armv8 Cryptography Extensions).
//!
//! Same algorithm and conventions as the x86-64 PCLMULQDQ path
//! (`x86_64::polyval_clmul`): 128-bit values as (low, high) 64-bit lanes in
//! the POLYVAL convention, schoolbook products (four `PMULL`), **aggregation
//! of 8 blocks** with the powers `H₈ … H₁` (`S' = dot(S ⊕ X₁, H₈) ⊕ … ⊕
//! dot(X₈, H₁)`, products summed without reduction), then block by block;
//! Montgomery reduction by **two `PMULL` by the constant `0xC2…00`**
//! (Gueron, "AES-GCM-SIV: Specification and Analysis"). The result is the
//! unique reduced value, bit-identical to `mac::polyval`. GHASH blocks
//! (big-endian) are byte-reversed on load (`REV64` + `EXT`).
//!
//! Constant time: no data-dependent branch or memory access.
//!
//! Validation: test `mac::polyval::tests::hardware_matches_portable_bit_for_bit`
//! (run on aarch64 only); RFC 8452 vectors and AES-GCM / AES-GCM-SIV tests
//! through the dispatcher.

use core::arch::aarch64::{
    uint64x2_t, vcombine_u64, vcreate_u64, vdupq_n_u64, veorq_u64, vextq_u64, vgetq_lane_u64,
    vmull_p64, vreinterpretq_u8_u64, vreinterpretq_u64_p128, vreinterpretq_u64_u8, vrev64q_u8,
};

use super::load;

/// Key powers, **descending order**: `pow[i] = H₁₆₋ᵢ`, as (low, high) words.
pub(crate) type Powers = [[u64; 2]; 16];

/// Reduction constant (`x¹²⁸ + x¹²⁷ + x¹²⁶ + x¹²¹ + 1`, high word).
const POLY: u64 = 0xC200_0000_0000_0000;

/// (low, high) words in a register.
#[inline]
#[target_feature(enable = "neon")]
fn reg(p: [u64; 2]) -> uint64x2_t {
    vcombine_u64(vcreate_u64(p[0]), vcreate_u64(p[1]))
}

/// (low, high) words of a register.
#[inline]
#[target_feature(enable = "neon")]
fn words(v: uint64x2_t) -> (u64, u64) {
    (vgetq_lane_u64::<0>(v), vgetq_lane_u64::<1>(v))
}

/// Block in POLYVAL convention: bytes as is (POLYVAL) or reversed (GHASH).
#[inline]
#[target_feature(enable = "neon")]
fn block(b: &[u8; 16], be: bool) -> uint64x2_t {
    let v = vreinterpretq_u64_u8(load(b));
    if be {
        let r = vreinterpretq_u64_u8(vrev64q_u8(vreinterpretq_u8_u64(v)));
        vextq_u64::<1>(r, r)
    } else {
        v
    }
}

/// 64 × 64 → 128-bit carry-less product as a register.
#[inline]
#[target_feature(enable = "aes")]
fn clmul(a: u64, b: u64) -> uint64x2_t {
    vreinterpretq_u64_p128(vmull_p64(a, b))
}

/// Unreduced partial products of `x · h` accumulated into `acc`
/// (low, high, cross terms).
#[inline]
#[target_feature(enable = "aes")]
fn mul_acc(acc: &mut [uint64x2_t; 3], x: uint64x2_t, h: uint64x2_t) {
    let (x0, x1) = words(x);
    let (h0, h1) = words(h);
    acc[0] = veorq_u64(acc[0], clmul(x0, h0));
    acc[1] = veorq_u64(acc[1], clmul(x1, h1));
    acc[2] = veorq_u64(acc[2], veorq_u64(clmul(x0, h1), clmul(x1, h0)));
}

/// Montgomery reduction of the 256-bit product `(low, high, cross)`:
/// `T · x⁻¹²⁸ mod P(x)` (two `PMULL` by the polynomial constant).
#[inline]
#[target_feature(enable = "aes")]
fn reduce(acc: &[uint64x2_t; 3]) -> uint64x2_t {
    let zero = vdupq_n_u64(0);
    // lo ⊕ (mid ≪ 64), hi ⊕ (mid ≫ 64).
    let lo = veorq_u64(acc[0], vextq_u64::<1>(zero, acc[2]));
    let hi = veorq_u64(acc[1], vextq_u64::<1>(acc[2], zero));
    let t = clmul(vgetq_lane_u64::<0>(lo), POLY);
    let lo = veorq_u64(vextq_u64::<1>(lo, lo), t);
    let t = clmul(vgetq_lane_u64::<0>(lo), POLY);
    let lo = veorq_u64(vextq_u64::<1>(lo, lo), t);
    veorq_u64(lo, hi)
}

/// Key powers `H₁₆ … H₁` (`Hᵢ = dot(Hᵢ₋₁, H)`, same product and reduction as
/// absorption, hence the same values as `mac::polyval`).
#[target_feature(enable = "aes")]
pub(crate) fn powers(h: (u64, u64)) -> Powers {
    let hv = reg([h.0, h.1]);
    let mut p = hv;
    let mut out = [[0u64; 2]; 16];
    for slot in out.iter_mut().rev() {
        let (lo, hi) = words(p);
        *slot = [lo, hi];
        let mut acc = [vdupq_n_u64(0); 3];
        mul_acc(&mut acc, p, hv);
        p = reduce(&acc);
    }
    out
}

/// Absorbs groups of 8 blocks then the remainder; `s` is the (low, high)
/// accumulator.
#[target_feature(enable = "aes")]
pub(crate) fn blocks(pow: &Powers, s: &mut (u64, u64), data: &[[u8; 16]], be: bool) {
    let mut acc_s = reg([s.0, s.1]);
    let (groups, rest) = data.as_chunks::<8>();
    for g in groups {
        let mut acc = [vdupq_n_u64(0); 3];
        for (i, (b, p)) in g.iter().zip(pow.iter().skip(8)).enumerate() {
            let mut x = block(b, be);
            if i == 0 {
                x = veorq_u64(x, acc_s);
            }
            mul_acc(&mut acc, x, reg(*p));
        }
        acc_s = reduce(&acc);
    }
    let h1 = reg(pow[15]);
    for b in rest {
        let mut acc = [vdupq_n_u64(0); 3];
        mul_acc(&mut acc, veorq_u64(block(b, be), acc_s), h1);
        acc_s = reduce(&acc);
    }
    *s = words(acc_s);
}
