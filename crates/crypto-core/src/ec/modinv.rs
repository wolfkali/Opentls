//! Constant-time modular inversion for an odd modulus `m < 2²⁵⁶`
//! (4-word fields: `p` and `n` of P-256), by the Bernstein–Yang *safegcd*
//! algorithm ("Fast constant-time gcd computation and modular inversion",
//! TCHES 2019) in the "half-delta" variant and 62-bit signed-limb
//! organisation of libsecp256k1 (`modinv64`, P. Wuille).
//!
//! - values in 5 signed limbs of 62 bits (`[i64; 5]`, the top limb carries
//!   the sign);
//! - 10 batches of 59 *divsteps* (590 in total, the bound proven for
//!   256-bit inputs with `ζ = −(δ + ½)` starting at `−1`): each batch runs
//!   on the 64 low bits of `f` and `g` only, with masks and no branch, and
//!   yields a 2×2 transition matrix scaled by `2⁶²`;
//! - the matrix is then applied **once** to the big integers `f, g`
//!   (exact division by `2⁶²`) and to the Bézout coefficients `d, e`
//!   (modulo `m`, with a 62-bit Montgomery-like correction that makes the
//!   division by `2⁶²` exact);
//! - final normalisation into `[0, m)` by masks.
//!
//! The number of iterations depends only on the (public) size, never on the
//! values; no branch or memory access depends on the values. `0 ↦ 0`.
//! Faster than both Fermat (`a^(m−2)`, latency-bound chain of 255 squarings)
//! and the generic binary GCD of `bigint::safegcd` for these sizes
//! (`docs/performance-x86_64.md`, wave 1).
//!
//! Validation: `tests::matches_fermat` (random and extreme values, `p` and
//! `n` of P-256, random 256-bit odd moduli), `field::proofs` (Python oracle);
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

/// 59 divsteps on the low bits of `f` (odd) and `g`, starting from `ζ`;
/// returns the new `ζ` and the transition matrix (scaled by `2⁶²`).
/// Masks only: no branch depends on `f`, `g` or `ζ`.
#[inline(always)]
fn divsteps_59(mut zeta: i64, f0: u64, g0: u64) -> (i64, Trans) {
    // Identity times 8 (= 2³): after 59 steps, scaled by 2⁶².
    let (mut u, mut v, mut q, mut r) = (8u64, 0u64, 0u64, 8u64);
    let (mut f, mut g) = (f0, g0);
    for _ in 3..62 {
        // c1 = (ζ < 0), c2 = (g odd), as all-ones masks.
        let c1 = crate::arch::opaque_u64((zeta >> 63) as u64);
        let c2 = crate::arch::opaque_u64((g & 1).wrapping_neg());
        // Conditionally negated copies of f, u, v (if ζ < 0).
        let x = (f ^ c1).wrapping_sub(c1);
        let y = (u ^ c1).wrapping_sub(c1);
        let z = (v ^ c1).wrapping_sub(c1);
        // If g is odd: g, q, r += x, y, z.
        g = g.wrapping_add(x & c2);
        q = q.wrapping_add(y & c2);
        r = r.wrapping_add(z & c2);
        // If ζ < 0 and g odd: swap (f ← f + g', ζ ← −ζ − 2), else ζ ← ζ − 1.
        let c3 = c1 & c2;
        zeta = (zeta ^ c3 as i64).wrapping_sub(1);
        f = f.wrapping_add(g & c3);
        u = u.wrapping_add(q & c3);
        v = v.wrapping_add(r & c3);
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    (
        zeta,
        Trans {
            u: u as i64,
            v: v as i64,
            q: q as i64,
            r: r as i64,
        },
    )
}

/// `[d, e] ← t·[d, e] / 2⁶² mod m` (inputs and outputs in `(−2m, m)`):
/// a multiple of `m` chosen from the 62 low bits makes the division exact.
#[inline(always)]
fn update_de(d: &mut Signed62, e: &mut Signed62, t: &Trans, m: &Signed62, minv: u64) {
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
    *e = [n0e, n1e, n2e, n3e, ce as i64];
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
    let mut t = Trans::default();
    for _ in 0..10 {
        let f0 = f.first().copied().unwrap_or(1) as u64;
        let g0 = g.first().copied().unwrap_or(0) as u64;
        (zeta, t) = divsteps_59(zeta, f0, g0);
        update_de(&mut d, &mut e, &t, &ms, minv);
        update_fg(&mut f, &mut g, &t);
    }
    // f = ±1 (or ±m if a = 0, then d = 0): d·sign(f) is the inverse.
    let sign = f.get(4).copied().unwrap_or(0);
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
