//! Constant-time modular inversion for an odd modulus `m < 2²⁵⁶`
//! (4-word fields: `p` and `n` of P-256), by the Bernstein–Yang *safegcd*
//! algorithm ("Fast constant-time gcd computation and modular inversion",
//! TCHES 2019) in the "half-delta" variant and 62-bit signed-limb
//! organisation of libsecp256k1 (`modinv64`, P. Wuille).
//!
//! - values in 5 signed limbs of 62 bits (`[i64; 5]`, the top limb carries
//!   the sign);
//! - 10 batches of 60 *divsteps* (600 in total, above the bound of 590
//!   proven for 256-bit inputs with `ζ = −(δ + ½)` starting at `−1`): each
//!   batch runs on the 64 low bits of `f` and `g` only and yields a 2×2
//!   transition matrix scaled by `2⁶²`. A batch is three runs of 20 divsteps
//!   on **packed rows** (value and both coefficients of a row in one 64-bit
//!   word, [`divsteps_20`], after Bernstein–Yang §11 and the packed update
//!   factors of Pornin's optimised binary GCD), selections by `CMOV` in
//!   assembly on x86_64 (`arch::divsteps_20_packed`), by masks elsewhere;
//!   the three 20-step matrices are multiplied together (entries below
//!   `2⁶⁰`). Compared with the former one-register-per-entry loop (59
//!   steps, about 38 instructions per step), a step is 18 instructions:
//!   −36 % instructions and −30 % to −35 % cycles per inversion
//!   (`docs/performance-x86_64.md`, wave 4);
//! - the matrix is then applied **once** to the big integers `f, g`
//!   (exact division by `2⁶²`) and to the Bézout coefficients `d, e`
//!   (modulo `m`, with a 62-bit Montgomery-like correction that makes the
//!   division by `2⁶²` exact);
//! - the last batch updates `d` only and reads the sign of the final
//!   `f = ±1` from its value modulo 4 (64 low bits), without the `f`, `g`
//!   update;
//! - final normalisation into `[0, m)` by masks.
//!
//! The number of iterations depends only on the (public) size, never on the
//! values; no branch or memory access depends on the values. `0 ↦ 0`.
//! Faster than both Fermat (`a^(m−2)`, latency-bound chain of 255 squarings:
//! measured 2.1 times slower for `p` with the MULX/ADX squaring, 4 times
//! for `n` with the generic Montgomery kernel) and the generic binary GCD of
//! `bigint::safegcd` for these sizes (`docs/performance-x86_64.md`, waves 1
//! and 4).
//!
//! Validation: `tests::packed_divsteps_match_reference` (packed batches,
//! assembly and mask versions, and their composition against a per-step
//! reference, 200 000 random inputs and extreme words),
//! `tests::inverse_random_and_edges` (200 000 random values per modulus,
//! `0`, `1`, `2`, `m − 1`, `m − 2`), `tests::matches_fermat` (random and
//! extreme values, `p` and `n` of P-256, random 256-bit odd moduli),
//! `field::proofs` (Python oracle);
//! constant time: `examples/ct_audit` (section `ec`).

use crate::bigint::inv_mod_2_64;

/// Mask of the 62 low bits.
const M62: u64 = u64::MAX >> 2;

/// Integer in 5 signed limbs of 62 bits (`Σ vᵢ·2⁶²ⁱ`).
type Signed62 = [i64; 5];

/// Transition matrix `[[u, v], [q, r]]` of 59 divsteps, scaled by `2⁶²`.
#[derive(Clone, Copy, Default)]
struct Trans {
    /// `u`.
    u: i64,
    /// `v`.
    v: i64,
    /// `q`.
    q: i64,
    /// `r`.
    r: i64,
}

/// `a·b` on 128 bits (cannot overflow).
#[inline(always)]
fn mul(a: i64, b: i64) -> i128 {
    i128::from(a) * i128::from(b)
}

/// 4 words → 5 limbs of 62 bits (non-negative value `< 2²⁵⁶`).
#[inline(always)]
fn to_s62(a: &[u64; 4]) -> Signed62 {
    let [a0, a1, a2, a3] = *a;
    [
        (a0 & M62) as i64,
        ((a0 >> 62 | a1 << 2) & M62) as i64,
        ((a1 >> 60 | a2 << 4) & M62) as i64,
        ((a2 >> 58 | a3 << 6) & M62) as i64,
        (a3 >> 56) as i64,
    ]
}

/// 5 normalised limbs (each in `[0, 2⁶²)`, value `< 2²⁵⁶`) → 4 words.
#[inline(always)]
fn from_s62(a: &Signed62) -> [u64; 4] {
    let [l0, l1, l2, l3, l4] = a.map(|x| x as u64);
    [
        l0 | l1 << 62,
        l1 >> 2 | l2 << 60,
        l2 >> 4 | l3 << 58,
        l3 >> 6 | l4 << 56,
    ]
}

/// Divsteps per packed batch ([`divsteps_20`]).
const N: u32 = 20;

/// Sign extension of the `bits` low bits of `x`.
#[inline(always)]
fn sext(x: i64, bits: u32) -> i64 {
    (x << (64 - bits)) >> (64 - bits)
}

/// Splits a packed row `x + a·2²⁰ + b·2⁴¹` into `(a, b)`, knowing that
/// `x ∈ [−2¹⁹, 2¹⁹)`, `a ∈ (−2²⁰, 2²⁰]` and `b ∈ (−2²⁰, 2²⁰]`
/// ([`divsteps_20`]). Arithmetic only, no branch.
#[inline(always)]
fn unpack(w: i64) -> (i64, i64) {
    let x = sext(w, N);
    let rest = w.wrapping_sub(x) >> N;
    // Representative of `rest mod 2²¹` in (−2²⁰, 2²⁰].
    let a = sext(rest.wrapping_sub(1), N + 1).wrapping_add(1);
    let b = rest.wrapping_sub(a) >> (N + 1);
    (a, b)
}

/// 20 divsteps on the low bits of `f` (odd) and `g`, starting from `ζ`;
/// returns the new `ζ` and `[[u, v], [q, r]]` scaled by `2²⁰`
/// (`2²⁰·f₂₀ = u·f + v·g`, `2²⁰·g₂₀ = q·f + r·g`).
///
/// Each row (value, coefficient, coefficient) lives in **one** 64-bit word,
/// `x + a·2²⁰ + b·2⁴¹` (Bernstein–Yang, TCHES 2019, §11 packs the same way),
/// so one divstep is a handful of word operations. The packing is exact
/// because the step is written in its "halving" form: the `g` row becomes
/// `(g ± f)/2` or `g/2` as a whole, the `f` row is only ever replaced by a
/// former `g` row, and the coefficients start at `2²⁰` so that the 20
/// halvings are exact. Every divstep matrix has rows of ℓ₁ norm at most 1,
/// hence:
/// - the value fields, started from the sign-extended 20 low bits of `f`
///   and `g`, stay in `[−2¹⁹, 2¹⁹)` (they agree with `f` and `g` modulo
///   `2^(20−i)` after `i` steps, which is what the parity tests read);
/// - the coefficients stay in `(−2²⁰, 2²⁰]` (`2²⁰` only for the untouched
///   initial `u` and for `v` after a swap at step 0; any halved coefficient
///   is strictly smaller);
/// - the whole word stays below `2⁶²` in magnitude, so the arithmetic shift
///   is an exact division of every field.
///
/// Selections by `CMOV` on x86_64 (`arch::divsteps_20_packed`), by masks
/// made opaque to the optimiser elsewhere: no branch or memory access
/// depends on `f`, `g` or `ζ`.
#[inline(always)]
fn divsteps_20(zeta: i64, f: u64, g: u64) -> (i64, [i64; 4]) {
    let fp = sext(f as i64, N).wrapping_add(1 << (2 * N));
    let gp = sext(g as i64, N).wrapping_add(1 << (3 * N + 1));
    #[cfg(target_arch = "x86_64")]
    let (zeta, fp, gp) = crate::arch::divsteps_20_packed(zeta, fp, gp);
    #[cfg(not(target_arch = "x86_64"))]
    let (zeta, fp, gp) = divsteps_20_masks(zeta, fp, gp);
    let (u, v) = unpack(fp);
    let (q, r) = unpack(gp);
    (zeta, [u, v, q, r])
}

/// The 20 packed steps of [`divsteps_20`] with masks (portable; on x86_64,
/// the test reference of `arch::divsteps_20_packed`).
#[cfg(any(test, not(target_arch = "x86_64")))]
#[inline(always)]
fn divsteps_20_masks(mut zeta: i64, mut fp: i64, mut gp: i64) -> (i64, i64, i64) {
    for _ in 0..N {
        // c1 = (ζ < 0), c2 = (g odd), as all-ones masks.
        let c1 = crate::arch::opaque_u64((zeta >> 63) as u64) as i64;
        let c2 = crate::arch::opaque_u64((gp & 1).wrapping_neg() as u64) as i64;
        // g row += ±f row (negated if ζ < 0) when g is odd.
        let x = (fp ^ c1).wrapping_sub(c1);
        gp = gp.wrapping_add(x & c2);
        // ζ < 0 and g odd: swap (f row ← former g row, ζ ← −ζ − 2);
        // otherwise ζ ← ζ − 1.
        let c3 = c1 & c2;
        zeta = (zeta ^ c3).wrapping_sub(1);
        fp = fp.wrapping_add(gp & c3);
        gp >>= 1;
    }
    (zeta, fp, gp)
}

/// 60 divsteps (three packed batches of [`divsteps_20`]) on the 64 low bits
/// of `f` (odd) and `g`; returns the new `ζ` and the transition matrix
/// scaled by `2⁶²` (entries of magnitude at most `2⁶²`, rows of ℓ₁ norm at
/// most `2⁶²`, as [`update_de`] and [`update_fg`] require).
///
/// Between batches, the low bits of the intermediate `f`, `g` come from the
/// matrix so far applied to the 64 low bits: `(u·f + v·g) / 2^k` modulo
/// `2⁶⁴` is exact on its `64 − k ≥ 24` low bits.
#[inline(always)]
fn divsteps_60(zeta: i64, f0: u64, g0: u64) -> (i64, Trans) {
    let mul = |a: i64, b: u64| (a as u64).wrapping_mul(b);
    let (zeta, [u1, v1, q1, r1]) = divsteps_20(zeta, f0, g0);
    let f20 = mul(u1, f0).wrapping_add(mul(v1, g0)) >> N;
    let g20 = mul(q1, f0).wrapping_add(mul(r1, g0)) >> N;
    let (zeta, [u2, v2, q2, r2]) = divsteps_20(zeta, f20, g20);
    // Product of the first two (scaled by 2⁴⁰, cannot overflow).
    let u21 = u2.wrapping_mul(u1).wrapping_add(v2.wrapping_mul(q1));
    let v21 = u2.wrapping_mul(v1).wrapping_add(v2.wrapping_mul(r1));
    let q21 = q2.wrapping_mul(u1).wrapping_add(r2.wrapping_mul(q1));
    let r21 = q2.wrapping_mul(v1).wrapping_add(r2.wrapping_mul(r1));
    let f40 = mul(u21, f0).wrapping_add(mul(v21, g0)) >> (2 * N);
    let g40 = mul(q21, f0).wrapping_add(mul(r21, g0)) >> (2 * N);
    let (zeta, [u3, v3, q3, r3]) = divsteps_20(zeta, f40, g40);
    // Scaled by 2⁶⁰, then by 2⁶² (entries ≤ 2⁶⁰ in magnitude).
    let u = u3.wrapping_mul(u21).wrapping_add(v3.wrapping_mul(q21));
    let v = u3.wrapping_mul(v21).wrapping_add(v3.wrapping_mul(r21));
    let q = q3.wrapping_mul(u21).wrapping_add(r3.wrapping_mul(q21));
    let r = q3.wrapping_mul(v21).wrapping_add(r3.wrapping_mul(r21));
    (
        zeta,
        Trans {
            u: u << 2,
            v: v << 2,
            q: q << 2,
            r: r << 2,
        },
    )
}

/// 64 low bits of a normalised value (limbs below the top in `[0, 2⁶²)`).
#[inline(always)]
fn low64(a: &Signed62) -> u64 {
    let l0 = a.first().copied().unwrap_or(0) as u64;
    let l1 = a.get(1).copied().unwrap_or(0) as u64;
    l0 | l1 << 62
}

/// `[d, e] ← t·[d, e] / 2⁶² mod m` (inputs and outputs in `(−2m, m)`):
/// a multiple of `m` chosen from the 62 low bits makes the division exact.
/// `E = false` (last batch): `e` is left unchanged and its update is not
/// computed (only `d` is needed then).
#[inline(always)]
fn update_de<const E: bool>(
    d: &mut Signed62,
    e: &mut Signed62,
    t: &Trans,
    m: &Signed62,
    minv: u64,
) {
    let [d0, d1, d2, d3, d4] = *d;
    let [e0, e1, e2, e3, e4] = *e;
    let [m0, m1, m2, m3, m4] = *m;
    let Trans { u, v, q, r } = *t;
    // md, me: start at [u, q] if d < 0, plus [v, r] if e < 0.
    let sd = crate::arch::opaque_u64((d4 >> 63) as u64) as i64;
    let se = crate::arch::opaque_u64((e4 >> 63) as u64) as i64;
    let mut md = (u & sd).wrapping_add(v & se);
    let mut me = (q & sd).wrapping_add(r & se);
    let mut cd = mul(u, d0).wrapping_add(mul(v, e0));
    let mut ce = mul(q, d0).wrapping_add(mul(r, e0));
    // Correction so that the 62 low bits of t·[d, e] + m·[md, me] are zero.
    md = md.wrapping_sub((minv.wrapping_mul(cd as u64).wrapping_add(md as u64) & M62) as i64);
    me = me.wrapping_sub((minv.wrapping_mul(ce as u64).wrapping_add(me as u64) & M62) as i64);
    cd = cd.wrapping_add(mul(m0, md)) >> 62;
    ce = ce.wrapping_add(mul(m0, me)) >> 62;
    let limb = |cd: &mut i128, ce: &mut i128, di: i64, ei: i64, mi: i64| {
        *cd = cd
            .wrapping_add(mul(u, di))
            .wrapping_add(mul(v, ei))
            .wrapping_add(mul(mi, md));
        *ce = ce
            .wrapping_add(mul(q, di))
            .wrapping_add(mul(r, ei))
            .wrapping_add(mul(mi, me));
        let od = (*cd as u64 & M62) as i64;
        let oe = (*ce as u64 & M62) as i64;
        *cd >>= 62;
        *ce >>= 62;
        (od, oe)
    };
    let (n0d, n0e) = limb(&mut cd, &mut ce, d1, e1, m1);
    let (n1d, n1e) = limb(&mut cd, &mut ce, d2, e2, m2);
    let (n2d, n2e) = limb(&mut cd, &mut ce, d3, e3, m3);
    let (n3d, n3e) = limb(&mut cd, &mut ce, d4, e4, m4);
    *d = [n0d, n1d, n2d, n3d, cd as i64];
    if E {
        *e = [n0e, n1e, n2e, n3e, ce as i64];
    }
}

/// `[f, g] ← t·[f, g] / 2⁶²` (exact division).
#[inline(always)]
fn update_fg(f: &mut Signed62, g: &mut Signed62, t: &Trans) {
    let [f0, f1, f2, f3, f4] = *f;
    let [g0, g1, g2, g3, g4] = *g;
    let Trans { u, v, q, r } = *t;
    let mut cf = mul(u, f0).wrapping_add(mul(v, g0)) >> 62;
    let mut cg = mul(q, f0).wrapping_add(mul(r, g0)) >> 62;
    let mut limb = |fi: i64, gi: i64| {
        cf = cf.wrapping_add(mul(u, fi)).wrapping_add(mul(v, gi));
        cg = cg.wrapping_add(mul(q, fi)).wrapping_add(mul(r, gi));
        let of = (cf as u64 & M62) as i64;
        let og = (cg as u64 & M62) as i64;
        cf >>= 62;
        cg >>= 62;
        (of, og)
    };
    let (n0f, n0g) = limb(f1, g1);
    let (n1f, n1g) = limb(f2, g2);
    let (n2f, n2g) = limb(f3, g3);
    let (n3f, n3g) = limb(f4, g4);
    *f = [n0f, n1f, n2f, n3f, cf as i64];
    *g = [n0g, n1g, n2g, n3g, cg as i64];
}

/// Brings `r ∈ (−2m, m)` to `[0, m)`, negated first if `sign < 0`.
#[inline(always)]
fn normalize(r: &mut Signed62, sign: i64, m: &Signed62) {
    let carry = |r: &mut Signed62| {
        let [mut r0, mut r1, mut r2, mut r3, mut r4] = *r;
        r1 = r1.wrapping_add(r0 >> 62);
        r0 &= M62 as i64;
        r2 = r2.wrapping_add(r1 >> 62);
        r1 &= M62 as i64;
        r3 = r3.wrapping_add(r2 >> 62);
        r2 &= M62 as i64;
        r4 = r4.wrapping_add(r3 >> 62);
        r3 &= M62 as i64;
        *r = [r0, r1, r2, r3, r4];
    };
    let add_m_if_negative = |r: &mut Signed62| {
        let mask = crate::arch::opaque_u64((r.get(4).copied().unwrap_or(0) >> 63) as u64) as i64;
        for (x, &mi) in r.iter_mut().zip(m) {
            *x = x.wrapping_add(mi & mask);
        }
    };
    // (−2m, m) → (−m, m), then optional negation.
    add_m_if_negative(r);
    let neg = crate::arch::opaque_u64((sign >> 63) as u64) as i64;
    for x in r.iter_mut() {
        *x = (*x ^ neg).wrapping_sub(neg);
    }
    carry(r);
    // (−m, m) → [0, m).
    add_m_if_negative(r);
    carry(r);
}

/// `a⁻¹ mod m` in constant time for an odd modulus `m < 2²⁵⁶` and `a < m`
/// (`0 ↦ 0`). `m` is public; `a` may be secret. The temporaries are wiped.
pub(crate) fn inv256(a: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let ms = to_s62(m);
    let minv = inv_mod_2_64(m.first().copied().unwrap_or(1)) & M62;
    let mut d: Signed62 = [0; 5];
    let mut e: Signed62 = [1, 0, 0, 0, 0];
    let mut f = ms;
    let mut g = to_s62(a);
    // ζ = −(δ + ½), δ = ½ at the start.
    let mut zeta = -1i64;
    let mut t: Trans;
    for _ in 0..9 {
        (zeta, t) = divsteps_60(zeta, low64(&f), low64(&g));
        update_de::<true>(&mut d, &mut e, &t, &ms, minv);
        update_fg(&mut f, &mut g, &t);
    }
    // Last batch: only `d` and the sign of the final `f` are needed.
    let (f0, g0) = (low64(&f), low64(&g));
    (_, t) = divsteps_60(zeta, f0, g0);
    update_de::<false>(&mut d, &mut e, &t, &ms, minv);
    // Final f = ±1 (or ±m if a = 0, then d = 0): d·sign(f) is the inverse.
    // `f mod 4` (1 or 3) comes from the 64 low bits: (u·f + v·g) / 2⁶²
    // is exact, so its 2 low bits are bits 62 and 63 of u·f₀ + v·g₀.
    let f_mod4 = (t.u as u64)
        .wrapping_mul(f0)
        .wrapping_add((t.v as u64).wrapping_mul(g0))
        >> 62;
    let sign = ((f_mod4 >> 1) & 1).wrapping_neg() as i64;
    normalize(&mut d, sign, &ms);
    let out = from_s62(&d);
    for x in [&mut d, &mut e, &mut f, &mut g] {
        crate::sys::zeroize(x);
    }
    crate::sys::zeroize(core::slice::from_mut(&mut t));
    zeta = 0;
    core::hint::black_box(zeta);
    out
}

/// `a⁻¹ mod m` in **variable time** (public `a` only: ECDSA verification),
/// same contract as [`inv256`]: the batches stop as soon as `g = 0` (once
/// `g = 0`, further divsteps leave `f` and `d` unchanged, so the result is
/// the same). Not wiped.
pub(crate) fn inv256_vartime(a: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let ms = to_s62(m);
    let minv = inv_mod_2_64(m.first().copied().unwrap_or(1)) & M62;
    let mut d: Signed62 = [0; 5];
    let mut e: Signed62 = [1, 0, 0, 0, 0];
    let mut f = ms;
    let mut g = to_s62(a);
    let mut zeta = -1i64;
    for _ in 0..10 {
        if g == [0; 5] {
            break;
        }
        let t;
        (zeta, t) = divsteps_60(zeta, low64(&f), low64(&g));
        update_de::<true>(&mut d, &mut e, &t, &ms, minv);
        update_fg(&mut f, &mut g, &t);
    }
    let sign = f.get(4).copied().unwrap_or(0);
    normalize(&mut d, sign, &ms);
    from_s62(&d)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::super::curves;
    use super::super::field::Field;
    use super::*;

    fn xorshift(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    /// Plain per-step reference: `n` divsteps on the 64 low bits (the
    /// former `divsteps_59` loop of this module), matrix scaled by `2ⁿ`
    /// (`u`, `v` doubled at each step, `g` halved).
    fn divsteps_ref(mut zeta: i64, mut f: u64, mut g: u64, n: u32) -> (i64, [i64; 4]) {
        let (mut u, mut v, mut q, mut r) = (1u64, 0u64, 0u64, 1u64);
        for _ in 0..n {
            if zeta < 0 && g & 1 == 1 {
                // Swap: (f, g) ← (g, (g − f)/2).
                (f, g) = (g, g.wrapping_sub(f));
                (u, v, q, r) = (q, r, q.wrapping_sub(u), r.wrapping_sub(v));
                zeta = -zeta - 2;
            } else {
                if g & 1 == 1 {
                    g = g.wrapping_add(f);
                    q = q.wrapping_add(u);
                    r = r.wrapping_add(v);
                }
                zeta -= 1;
            }
            g >>= 1;
            u <<= 1;
            v <<= 1;
        }
        (zeta, [u as i64, v as i64, q as i64, r as i64])
    }

    /// The packed batches ([`divsteps_20`], `CMOV` assembly on x86_64, and
    /// the mask version) and their composition ([`divsteps_60`]) against the
    /// per-step reference, on 200 000 random inputs (`f` odd, `ζ` drawn
    /// in `[−700, 700]`) plus extreme low words (`0`, `1`, all ones, sign
    /// bit only). Covers the field ranges of the packing (swap at step 0,
    /// untouched `u`, `g = 0`).
    #[test]
    fn packed_divsteps_match_reference() {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let extremes = [
            0u64,
            1,
            u64::MAX,
            1 << 63,
            (1 << 63) | 1,
            0x000f_ffff,
            0x0008_0000,
        ];
        for i in 0..200_000usize {
            let (mut f, g) = if let Some(&e) = extremes.get(i % 64) {
                (
                    e,
                    extremes
                        .get((i / 64) % extremes.len())
                        .copied()
                        .unwrap_or(0),
                )
            } else {
                (xorshift(&mut s), xorshift(&mut s))
            };
            f |= 1;
            let zeta = (xorshift(&mut s) % 1401) as i64 - 700;
            let zeta = if i % 3 == 0 { -1 } else { zeta };
            // One packed batch of 20 (both implementations).
            let (z20, m20) = divsteps_20(zeta, f, g);
            assert_eq!(
                (z20, m20),
                divsteps_ref(zeta, f, g, 20),
                "f={f:x} g={g:x} z={zeta}"
            );
            let fp = sext(f as i64, N).wrapping_add(1 << (2 * N));
            let gp = sext(g as i64, N).wrapping_add(1 << (3 * N + 1));
            assert_eq!(divsteps_20_masks(zeta, fp, gp), {
                #[cfg(target_arch = "x86_64")]
                {
                    crate::arch::divsteps_20_packed(zeta, fp, gp)
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    divsteps_20_masks(zeta, fp, gp)
                }
            });
            // Composition of three batches, scaled by 2⁶².
            let (z60, t) = divsteps_60(zeta, f, g);
            let (zr, [u, v, q, r]) = divsteps_ref(zeta, f, g, 60);
            assert_eq!(z60, zr);
            assert_eq!([t.u, t.v, t.q, t.r], [u << 2, v << 2, q << 2, r << 2]);
        }
    }

    /// `a·inv256(a) ≡ 1` for `p` and `n` of P-256 on 200 000 random
    /// values per modulus and the edge values `0` (↦ 0), `1`, `2`, `m − 1`,
    /// `m − 2`.
    #[test]
    fn inverse_random_and_edges() {
        let mut s = 0x2545_f491_4f6c_dd1du64;
        for m in [curves::P256.p, curves::P256.n] {
            let f = Field::new(m);
            assert_eq!(inv256(&[0; 4], &m), [0; 4]);
            assert_eq!(inv256_vartime(&[0; 4], &m), [0; 4]);
            let mut mm1 = m;
            mm1[0] -= 1;
            let mut mm2 = m;
            mm2[0] -= 2;
            let mut vals = vec![[1, 0, 0, 0], [2, 0, 0, 0], mm1, mm2];
            for _ in 0..200_000 {
                let mut v = [0u64; 4];
                for w in &mut v {
                    *w = xorshift(&mut s);
                }
                // Uniform below 2²⁵⁶, reduced once (m > 2²⁵⁵).
                if crate::bigint::lt_mask(&v, &m) == 0 {
                    crate::bigint::sub_assign(&mut v, &m);
                }
                if v != [0; 4] {
                    vals.push(v);
                }
            }
            for a in vals {
                let got = inv256(&a, &m);
                assert_eq!(inv256_vartime(&a, &m), got);
                assert_ne!(crate::bigint::lt_mask(&got, &m), 0);
                let prod = f.leave(&f.mul(&f.enter(&a), &f.enter(&got)));
                assert_eq!(prod, [1, 0, 0, 0], "m = {m:x?}, a = {a:x?}");
            }
        }
    }

    /// `a·inv256(a) ≡ 1 (mod m)` and equality with Fermat (`a^(m−2)`), for
    /// `p` and `n` of P-256 and random odd 256-bit moduli; extreme values
    /// (`0`, `1`, `2`, `m − 1`, `m − 2`, saturated words) and random ones.
    #[test]
    fn matches_fermat() {
        let mut s = 0x0123_4567_89ab_cdefu64;
        let mut moduli = vec![curves::P256.p, curves::P256.n];
        for _ in 0..6 {
            let mut m = [0u64; 4];
            for w in &mut m {
                *w = xorshift(&mut s);
            }
            m[0] |= 1;
            m[3] |= 1 << 63;
            moduli.push(m);
        }
        // Small top word (the inversion only requires m < 2²⁵⁶).
        moduli.push([0xffff_ffff_ffff_fff1, 0x1234, 0, 1]);
        for m in moduli {
            let f = Field::new(m);
            let mut vals = vec![[0u64; 4], [1, 0, 0, 0], [2, 0, 0, 0]];
            let mut mm1 = m;
            mm1[0] -= 1;
            let mut mm2 = m;
            mm2[0] -= 2;
            vals.push(mm1);
            vals.push(mm2);
            vals.push([u64::MAX, u64::MAX, 0, 0]);
            vals.push([0, 0, u64::MAX, m[3] >> 1]);
            for _ in 0..300 {
                let mut v = [0u64; 4];
                for w in &mut v {
                    *w = xorshift(&mut s);
                }
                v[3] %= m[3];
                vals.push(v);
            }
            let prime = m == curves::P256.p || m == curves::P256.n;
            for a in vals {
                let got = inv256(&a, &m);
                assert_ne!(crate::bigint::lt_mask(&got, &m), 0);
                let mut g = [0u64; 4];
                crate::bigint::gcd_odd(&a, &m, &mut g);
                if g == [1, 0, 0, 0] {
                    let prod = f.leave(&f.mul(&f.enter(&a), &f.enter(&got)));
                    assert_eq!(prod, [1, 0, 0, 0], "m = {m:x?}, a = {a:x?}");
                } else if a == [0; 4] {
                    assert_eq!(got, [0; 4]);
                }
                if prime {
                    // Fermat in Montgomery form: (aR)^(m−2) = a^(m−2)·R.
                    let want = f.leave(&f.inv_fermat(&f.enter(&a)));
                    assert_eq!(got, want, "m = {m:x?}, a = {a:x?}");
                }
            }
        }
    }
}

/// Constant-time probes (dudect) of the inversion: `a = 1` (shortest
/// Euclidean path) and `a = 2` versus random `a`, for `p` and `n` of P-256.
#[cfg(test)]
mod ct_probes {
    use super::super::curves;
    use super::*;
    use crate::testkit::assert_constant_time;
    use std::hint::black_box;

    #[test]
    #[ignore = "dudect: scripts/ct-audit.sh"]
    fn ct_inv256() {
        for (name, m) in [("p", curves::P256.p), ("n", curves::P256.n)] {
            for small in [1u64, 2] {
                assert_constant_time(
                    &format!("P-256 inverse mod {name} (a = {small} / random)"),
                    100_000,
                    4,
                    |c, r| {
                        if c == 0 {
                            [small, 0, 0, 0]
                        } else {
                            // < 2²⁵⁵ < m.
                            [r.next(), r.next(), r.next(), r.next() >> 1]
                        }
                    },
                    |a| {
                        black_box(inv256(a, &m));
                    },
                );
            }
        }
    }
}
