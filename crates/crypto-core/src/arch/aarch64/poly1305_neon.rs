//! Poly1305 (RFC 8439 §2.5) with **NEON** `UMULL` / `UMLAL` (32 × 32 → 64-bit
//! products), 8 blocks per iteration and a single reduction.
//!
//! Implementation choice (§1.7): the accumulator is held in five 26-bit limbs,
//! two 64-bit lanes per limb. Lane 0 runs the Horner scheme of the even
//! blocks and lane 1 the one of the odd blocks, both in `r²` (Bernstein and
//! Schwabe, "NEON crypto"; Goll and Gueron, "Vectorization of Poly1305
//! Message Authentication Code"; same lane layout as OpenSSL's
//! `poly1305-armv8.pl`). Reductions are delayed over 8 blocks:
//! `h ← (h + m₀₁)·r⁸ + m₂₃·r⁶ + m₄₅·r⁴ + m₆₇·r²`, where `mᵢⱼ` holds block `i`
//! in lane 0 and block `j` in lane 1. The **last** group uses the powers
//! `(r⁸, r⁷)`, `(r⁶, r⁵)`, `(r⁴, r³)`, `(r², r)` lane by lane instead: the sum
//! of the two lanes is then exactly
//! `(h + m₀)·rⁿ + m₁·rⁿ⁻¹ + … + mₙ₋₁·r` mod `2¹³⁰ − 5`, with no extra
//! multiplication to merge the lanes.
//!
//! Rejected alternatives: 4 blocks per iteration (OpenSSL: two reductions
//! where this kernel does one, for the same products); 44/44/42 limbs as in
//! the portable and IFMA versions (NEON has no 64 × 64-bit product); SVE2
//! (few cores, no hardware to validate it). The scalar code stays faster on
//! some cores: the table at the top of `poly1305-armv8.pl` gives NEON ahead
//! on Cortex-A53 / A57 and Apple A7, behind on X-Gene and ThunderX2. The
//! kernel is selected everywhere, as in OpenSSL, for messages of at least
//! `mac::poly1305::HW_MIN_BLOCKS` blocks; neither choice has been measured
//! here (`docs/performance-aarch64.md`).
//!
//! Bounds. Limbs of `r` and `h` after [`reduce`]: < 2²⁶ + 2¹¹; `5·rᵢ` < 2²⁹;
//! `h + m` < 2²⁷ + 2¹¹ (32-bit lanes). Each column sums 5 products weighted
//! 1 or 5 (at most 21 units): 21·2⁵³ for the first pair and 3·21·2⁵² for the
//! others, hence < 2⁵⁹ in 64-bit lanes.
//!
//! Constant time: no data-dependent branch or address, no variable-time
//! instruction (the number of blocks is public). The 26-bit powers of `r` are
//! wiped before returning.
//!
//! Validation: `mac::poly1305::tests::ifma_matches_portable_bit_for_bit`,
//! `vector_kernel_every_block_count` and `vector_final_carry_edge_cases`;
//! `aead::chacha20poly1305::tests::long_message_known_answers`; RFC 8439 and
//! Wycheproof vectors through the dispatcher.

use core::arch::aarch64::{
    uint32x2_t, uint32x4_t, uint64x2_t, vaddq_u32, vaddq_u64, vaddvq_u64, vandq_u32, vandq_u64,
    vcombine_u32, vcombine_u64, vcreate_u64, vdup_n_u32, vdupq_n_u32, vdupq_n_u64, vget_low_u32,
    vmlal_high_laneq_u32, vmlal_high_u32, vmlal_laneq_u32, vmlal_u32, vmovn_u64, vorrq_u32,
    vreinterpretq_u32_u8, vreinterpretq_u32_u64, vreinterpretq_u64_u32, vshlq_n_u64, vshrq_n_u32,
    vshrq_n_u64, vsliq_n_u32, vtrn1q_u32, vtrn1q_u64, vtrn2q_u32, vtrn2q_u64,
};

use super::{load, load_u32};

/// 26-bit mask.
const M26: u64 = 0x3ff_ffff;

/// Blocks per iteration.
const GROUP: usize = 8;

/// `[l₀, l₁, l₂, l₃, l₄]` (26-bit limbs, two lanes each).
type Acc = [uint64x2_t; 5];

/// 26-bit limbs of a value held in 44/44/42-bit limbs as left by the portable
/// carry propagation (`x₀ < 2⁴⁴`, `x₁ < 2⁴⁴ + 2¹⁴`, `x₂ < 2⁴²`). Limb 3 may
/// exceed 26 bits by the excess of `x₁` (at most `2²⁶`): within the bounds of
/// the module.
#[inline]
fn split26(x: [u64; 3]) -> [u32; 5] {
    let [x0, x1, x2] = x;
    [
        (x0 & M26) as u32,
        ((x0 >> 26) + ((x1 & 0xff) << 18)) as u32,
        ((x1 >> 8) & M26) as u32,
        ((x1 >> 34) + ((x2 & 0xffff) << 10)) as u32,
        (x2 >> 16) as u32,
    ]
}

/// 26-bit powers of `r`, in the exact layout of the registers of [`absorb`]
/// (secret, wiped by [`blocks`]).
struct Powers {
    /// Loop: `[l₀, l₁, l₂, l₃]` of `r⁸, r⁶, r⁴, r²`.
    lo: [[u32; 4]; 4],
    /// Loop: `[l₄, 5·l₁, 5·l₂, 5·l₃]` of the same powers.
    hi: [[u32; 4]; 4],
    /// Loop: `5·l₄` of the same powers.
    s4: [u32; 4],
    /// Last group: for `(r⁸, r⁷)`, `(r⁶, r⁵)`, `(r⁴, r³)`, `(r², r)`, the
    /// multipliers `[l₀ … l₄, 5·l₁ … 5·l₄]`, each as `[even, odd, even, odd]`.
    lanes: [[[u32; 4]; 9]; 4],
}

impl Powers {
    /// All-zero table.
    const ZERO: Self = Self {
        lo: [[0; 4]; 4],
        hi: [[0; 4]; 4],
        s4: [0; 4],
        lanes: [[[0; 4]; 9]; 4],
    };

    /// Converts `pow[k]` = `rᵏ⁺¹` (44/44/42 bits), in place.
    fn fill(&mut self, pow: &[[u64; 5]; 9]) {
        let mut lane = [[0u32; 9]; 2];
        for i in 0..4 {
            // Exponents 8 − 2i (lane 0) and 7 − 2i (lane 1).
            for (l, k) in lane.iter_mut().zip([7 - 2 * i, 6 - 2 * i]) {
                let [x0, x1, x2, ..] = pow.get(k).copied().unwrap_or([0; 5]);
                let [l0, l1, l2, l3, l4] = split26([x0, x1, x2]);
                *l = [l0, l1, l2, l3, l4, 5 * l1, 5 * l2, 5 * l3, 5 * l4];
            }
            let [even, odd] = &lane;
            let [l0, l1, l2, l3, l4, s1, s2, s3, s4] = *even;
            if let Some(x) = self.lo.get_mut(i) {
                *x = [l0, l1, l2, l3];
            }
            if let Some(x) = self.hi.get_mut(i) {
                *x = [l4, s1, s2, s3];
            }
            if let Some(x) = self.s4.get_mut(i) {
                *x = s4;
            }
            if let Some(rows) = self.lanes.get_mut(i) {
                for ((x, a), b) in rows.iter_mut().zip(even).zip(odd) {
                    *x = [*a, *b, *a, *b];
                }
            }
        }
        crate::sys::zeroize(lane.as_flattened_mut());
    }

    /// Wipes the powers.
    fn wipe(&mut self) {
        crate::sys::zeroize(self.lo.as_flattened_mut());
        crate::sys::zeroize(self.hi.as_flattened_mut());
        crate::sys::zeroize(&mut self.s4);
        crate::sys::zeroize(self.lanes.as_flattened_mut().as_flattened_mut());
    }
}

/// 26-bit limbs (bit 128 added) of 4 consecutive blocks: limb `i` of block
/// `j` in 32-bit lane `j`.
#[inline]
#[target_feature(enable = "neon")]
fn limbs4(b: &[[u8; 16]; 4]) -> [uint32x4_t; 5] {
    let [b0, b1, b2, b3] = b;
    let q = |b| vreinterpretq_u32_u8(load(b));
    let (b0, b1, b2, b3) = (q(b0), q(b1), q(b2), q(b3));
    // 4 × 4 transposition: `w[i]` = 32-bit word `i` of each block.
    let t0 = vreinterpretq_u64_u32(vtrn1q_u32(b0, b1));
    let t1 = vreinterpretq_u64_u32(vtrn2q_u32(b0, b1));
    let t2 = vreinterpretq_u64_u32(vtrn1q_u32(b2, b3));
    let t3 = vreinterpretq_u64_u32(vtrn2q_u32(b2, b3));
    let w0 = vreinterpretq_u32_u64(vtrn1q_u64(t0, t2));
    let w1 = vreinterpretq_u32_u64(vtrn1q_u64(t1, t3));
    let w2 = vreinterpretq_u32_u64(vtrn2q_u64(t0, t2));
    let w3 = vreinterpretq_u32_u64(vtrn2q_u64(t1, t3));
    let m = vdupq_n_u32(M26 as u32);
    [
        vandq_u32(w0, m),
        vandq_u32(vsliq_n_u32::<6>(vshrq_n_u32::<26>(w0), w1), m),
        vandq_u32(vsliq_n_u32::<12>(vshrq_n_u32::<20>(w1), w2), m),
        vandq_u32(vsliq_n_u32::<18>(vshrq_n_u32::<14>(w2), w3), m),
        vorrq_u32(vshrq_n_u32::<8>(w3), vdupq_n_u32(1 << 24)),
    ]
}

/// Adds the reduced accumulator to the first two blocks (lanes 0 and 1) of
/// `m`.
#[inline]
#[target_feature(enable = "neon")]
fn add_acc(m: &mut [uint32x4_t; 5], h: &Acc) {
    for (x, a) in m.iter_mut().zip(h) {
        *x = vaddq_u32(*x, vcombine_u32(vmovn_u64(*a), vdup_n_u32(0)));
    }
}

/// Carry propagation of the five columns (each < 2⁵⁹) back to 26-bit limbs
/// (< 2²⁶ + 2¹¹): two interleaved chains, 2¹³⁰ ≡ 5.
#[inline]
#[target_feature(enable = "neon")]
fn reduce(d: Acc) -> Acc {
    let [d0, d1, d2, d3, d4] = d;
    let m = vdupq_n_u64(M26);
    /// `(low 26 bits, carry)`.
    macro_rules! cut {
        ($x:expr) => {
            (vandq_u64($x, m), vshrq_n_u64::<26>($x))
        };
    }
    let (d3, c) = cut!(d3);
    let d4 = vaddq_u64(d4, c);
    let (d0, c) = cut!(d0);
    let d1 = vaddq_u64(d1, c);
    let (d4, c) = cut!(d4);
    let d0 = vaddq_u64(d0, vaddq_u64(c, vshlq_n_u64::<2>(c)));
    let (d1, c) = cut!(d1);
    let d2 = vaddq_u64(d2, c);
    let (d2, c) = cut!(d2);
    let d3 = vaddq_u64(d3, c);
    let (d0, c) = cut!(d0);
    let d1 = vaddq_u64(d1, c);
    let (d3, c) = cut!(d3);
    let d4 = vaddq_u64(d4, c);
    [d0, d1, d2, d3, d4]
}

/// `d += m[lanes] · r^k`, the same power on both lanes: `$mla` selects the low
/// (`vmlal_laneq_u32`) or high (`vmlal_high_laneq_u32`) pair of blocks, `$lo`
/// / `$hi` / `$s4` (lane `$k`) hold the limbs of the power (layout of
/// [`Powers`]).
macro_rules! mla_pow {
    ($d:ident, $mla:ident, $m:expr, $lo:expr, $hi:expr, $s4:expr, $k:literal) => {{
        let [m0, m1, m2, m3, m4] = $m;
        let (lo, hi, s4) = ($lo, $hi, $s4);
        // d₀ = m₀r₀ + 5(m₁r₄ + m₂r₃ + m₃r₂ + m₄r₁)
        $d[0] = $mla::<0>($d[0], m0, lo);
        $d[1] = $mla::<1>($d[1], m0, lo);
        $d[2] = $mla::<2>($d[2], m0, lo);
        $d[3] = $mla::<3>($d[3], m0, lo);
        $d[4] = $mla::<0>($d[4], m0, hi);
        $d[0] = $mla::<$k>($d[0], m1, s4);
        $d[1] = $mla::<0>($d[1], m1, lo);
        $d[2] = $mla::<1>($d[2], m1, lo);
        $d[3] = $mla::<2>($d[3], m1, lo);
        $d[4] = $mla::<3>($d[4], m1, lo);
        $d[0] = $mla::<3>($d[0], m2, hi);
        $d[1] = $mla::<$k>($d[1], m2, s4);
        $d[2] = $mla::<0>($d[2], m2, lo);
        $d[3] = $mla::<1>($d[3], m2, lo);
        $d[4] = $mla::<2>($d[4], m2, lo);
        $d[0] = $mla::<2>($d[0], m3, hi);
        $d[1] = $mla::<3>($d[1], m3, hi);
        $d[2] = $mla::<$k>($d[2], m3, s4);
        $d[3] = $mla::<0>($d[3], m3, lo);
        $d[4] = $mla::<1>($d[4], m3, lo);
        $d[0] = $mla::<1>($d[0], m4, hi);
        $d[1] = $mla::<2>($d[1], m4, hi);
        $d[2] = $mla::<3>($d[2], m4, hi);
        $d[3] = $mla::<$k>($d[3], m4, s4);
        $d[4] = $mla::<0>($d[4], m4, lo);
    }};
}

/// `d += m·r` on the pairs of blocks selected by `f` (`f(acc, m, r)`), `r`
/// being one row of [`Powers::lanes`].
#[inline]
#[target_feature(enable = "neon")]
fn mla_lanes(
    d: &mut Acc,
    m: &[uint32x4_t; 5],
    r: &[[u32; 4]; 9],
    f: impl Fn(uint64x2_t, uint32x4_t, uint32x4_t) -> uint64x2_t,
) {
    let [m0, m1, m2, m3, m4] = *m;
    let [r0, r1, r2, r3, r4, s1, s2, s3, s4] = r.each_ref().map(|x| load_u32(x));
    let col = |a, x: [uint32x4_t; 5]| {
        let [x0, x1, x2, x3, x4] = x;
        f(f(f(f(f(a, m0, x0), m1, x1), m2, x2), m3, x3), m4, x4)
    };
    d[0] = col(d[0], [r0, s4, s3, s2, s1]);
    d[1] = col(d[1], [r1, r0, s4, s3, s2]);
    d[2] = col(d[2], [r2, r1, r0, s4, s3]);
    d[3] = col(d[3], [r3, r2, r1, r0, s4]);
    d[4] = col(d[4], [r4, r3, r2, r1, r0]);
}

/// The two halves of a group.
#[inline]
fn halves(g: &[[u8; 16]; GROUP]) -> (&[[u8; 16]; 4], &[[u8; 16]; 4]) {
    const ZERO: [[u8; 16]; 4] = [[0; 16]; 4];
    let (h, _) = g.as_chunks::<4>();
    match h {
        [a, b] => (a, b),
        // Unreachable: a group holds exactly two halves.
        _ => (&ZERO, &ZERO),
    }
}

/// Absorbs `body` then `last` into `h`; returns the reduced sum of the lanes
/// (limbs < 2²⁷ + 2¹²).
///
/// Never inlined: the powers are only read from `p`, which the caller wipes,
/// so that the compiler does not carry them in registers from their
/// computation and spill copies to stack slots.
#[inline(never)]
#[target_feature(enable = "neon")]
fn absorb(
    h: [u32; 5],
    p: &Powers,
    body: &[[[u8; 16]; GROUP]],
    last: &[[u8; 16]; GROUP],
) -> [u64; 5] {
    // h enters lane 0 (block 0).
    let mut acc: Acc = h.map(|x| vcombine_u64(vcreate_u64(u64::from(x)), vcreate_u64(0)));

    let [l8, l6, l4, l2] = p.lo.each_ref().map(|x| load_u32(x));
    let [h8, h6, h4, h2] = p.hi.each_ref().map(|x| load_u32(x));
    let s4 = load_u32(&p.s4);
    let low = |m: [uint32x4_t; 5]| -> [uint32x2_t; 5] { m.map(|x| vget_low_u32(x)) };
    for g in body {
        let (a, b) = halves(g);
        let mut d: Acc = [vdupq_n_u64(0); 5];
        let m = limbs4(b);
        mla_pow!(d, vmlal_laneq_u32, low(m), l4, h4, s4, 2);
        mla_pow!(d, vmlal_high_laneq_u32, m, l2, h2, s4, 3);
        // The only products that depend on the previous group come last: 5
        // accumulations instead of 20 on the critical path.
        let mut m = limbs4(a);
        add_acc(&mut m, &acc);
        mla_pow!(d, vmlal_high_laneq_u32, m, l6, h6, s4, 1);
        mla_pow!(d, vmlal_laneq_u32, low(m), l8, h8, s4, 0);
        acc = reduce(d);
    }

    // Last group: one power per lane, so that the lanes can be summed.
    let (a, b) = halves(last);
    let [r87, r65, r43, r21] = &p.lanes;
    let lo = |a, m, r| vmlal_u32(a, vget_low_u32(m), vget_low_u32(r));
    let hi = |a, m, r| vmlal_high_u32(a, m, r);
    let mut m = limbs4(a);
    add_acc(&mut m, &acc);
    let mut d: Acc = [vdupq_n_u64(0); 5];
    mla_lanes(&mut d, &m, r87, lo);
    mla_lanes(&mut d, &m, r65, hi);
    let m = limbs4(b);
    mla_lanes(&mut d, &m, r43, lo);
    mla_lanes(&mut d, &m, r21, hi);
    reduce(d).map(|v| vaddvq_u64(v))
}

/// Absorbs groups of 8 full blocks (`pow[i]` = `rⁱ⁺¹` for `i < 8`, 44/44/42
/// bits; `h` as left by the portable carry propagation). Returns the
/// **unreduced** 44/44/42 limbs of `h`, to be fed to the portable carry
/// propagation, and the number of blocks absorbed; `(h, 0)` below 8 blocks.
#[target_feature(enable = "neon")]
pub(crate) fn blocks(h: [u64; 3], pow: &[[u64; 5]; 9], data: &[[u8; 16]]) -> ([u64; 3], usize) {
    let (groups, _) = data.as_chunks::<GROUP>();
    let Some((last, body)) = groups.split_last() else {
        return (h, 0);
    };
    let mut p = Powers::ZERO;
    p.fill(pow);
    let [x0, x1, x2, x3, x4] = absorb(split26(h), &p, body, last);
    p.wipe();
    // Regrouped in 44/44/42 bits without carry.
    let out = [
        x0 + ((x1 & 0x3_ffff) << 26),
        (x1 >> 18) + (x2 << 8) + ((x3 & 0x3ff) << 34),
        (x3 >> 10) + (x4 << 16),
    ];
    (out, GROUP * groups.len())
}
