//! Field `GF(2²⁵⁵ − 19)` in 5 limbs of 51 bits (A. Moon's "donna-64"
//! scheme, used by libsodium, BoringSSL and the verified version of
//! HACL*). Constant time: no value-dependent branch or access.
//!
//! Validation: test `dedicated_square_matches_product`; module `proofs`
//! (bounds and closure of the operations via upper bounds, correctness
//! against Python's exact integers); vectors in `tests/curve25519.rs`.

/// Element: 5 limbs of 51 bits (not necessarily reduced).
#[derive(Clone, Copy, Default)]
pub(crate) struct Fe(pub(crate) [u64; 5]);

/// Mask of a 51-bit limb.
const MASK: u64 = (1 << 51) - 1;

impl Fe {
    /// Zero.
    pub(crate) const ZERO: Self = Self([0; 5]);
    /// One.
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Reads 32 little-endian bytes; bit 255 is ignored (RFC 7748 §5,
    /// RFC 8032 §5.1.3).
    pub(crate) fn from_bytes(b: &[u8; 32]) -> Self {
        let w = |i: usize| -> u64 {
            let mut x = [0u8; 8];
            for (d, s) in x.iter_mut().zip(b.iter().skip(i)) {
                *d = *s;
            }
            u64::from_le_bytes(x)
        };
        Self([
            w(0) & MASK,
            (w(6) >> 3) & MASK,
            (w(12) >> 6) & MASK,
            (w(19) >> 1) & MASK,
            (w(24) >> 12) & MASK,
        ])
    }

    /// Carry propagation (weak reduction, limbs < 2⁵¹ + ε).
    #[inline(always)]
    fn carry(mut h: [u64; 5]) -> [u64; 5] {
        let c = h[0] >> 51;
        h[0] &= MASK;
        h[1] += c;
        let c = h[1] >> 51;
        h[1] &= MASK;
        h[2] += c;
        let c = h[2] >> 51;
        h[2] &= MASK;
        h[3] += c;
        let c = h[3] >> 51;
        h[3] &= MASK;
        h[4] += c;
        let c = h[4] >> 51;
        h[4] &= MASK;
        h[0] += c * 19;
        let c = h[0] >> 51;
        h[0] &= MASK;
        h[1] += c;
        h
    }

    /// Canonical encoding (reduced modulo p) to 32 bytes.
    pub(crate) fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::carry(Self::carry(self.0));
        // h < 2p; subtract p if h ≥ p: q = 1 iff h + 19 ≥ 2²⁵⁵.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        let c = h[0] >> 51;
        h[0] &= MASK;
        h[1] += c;
        let c = h[1] >> 51;
        h[1] &= MASK;
        h[2] += c;
        let c = h[2] >> 51;
        h[2] &= MASK;
        h[3] += c;
        let c = h[3] >> 51;
        h[3] &= MASK;
        h[4] += c;
        h[4] &= MASK;
        let mut out = [0u8; 32];
        let words = [
            h[0] | (h[1] << 51),
            (h[1] >> 13) | (h[2] << 38),
            (h[2] >> 26) | (h[3] << 25),
            (h[3] >> 39) | (h[4] << 12),
        ];
        for (chunk, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *chunk = w.to_le_bytes();
        }
        out
    }

    /// Sum, with weak reduction (limbs < 2⁵¹ + ε).
    #[inline(always)]
    pub(crate) fn add(&self, b: &Self) -> Self {
        let a = &self.0;
        let b = &b.0;
        Self(Self::carry([
            a[0] + b[0],
            a[1] + b[1],
            a[2] + b[2],
            a[3] + b[3],
            a[4] + b[4],
        ]))
    }

    /// `a − b`, computed as `a + 4p − b`: limbs of `b` ≤ 4·(2⁵¹ − 19) for limb
    /// 0 and ≤ 4·(2⁵¹ − 1) otherwise (outputs of `mul`, `sqr`, `add`, `sub`:
    /// ≤ 2⁵¹ + 2¹⁵, `proofs::proof_bounds_and_closure`).
    #[inline(always)]
    pub(crate) fn sub(&self, b: &Self) -> Self {
        const P4_0: u64 = 0x1f_ffff_ffff_ffb4; // 4·(2⁵¹ − 19)
        const P4_I: u64 = 0x1f_ffff_ffff_fffc; // 4·(2⁵¹ − 1)
        let a = &self.0;
        let b = &b.0;
        Self(Self::carry([
            a[0] + P4_0 - b[0],
            a[1] + P4_I - b[1],
            a[2] + P4_I - b[2],
            a[3] + P4_I - b[3],
            a[4] + P4_I - b[4],
        ]))
    }

    /// Sum **without** carry propagation (deferred carry): input limbs < 2⁵²
    /// ⇒ output < 2⁵³, accepted by [`Fe::mul`], [`Fe::sqr`] and
    /// [`Fe::sub_lazy`] (like donna-64's `fe51_add`).
    #[inline(always)]
    pub(crate) fn add_lazy(&self, b: &Self) -> Self {
        let a = &self.0;
        let b = &b.0;
        Self([
            a[0] + b[0],
            a[1] + b[1],
            a[2] + b[2],
            a[3] + b[3],
            a[4] + b[4],
        ])
    }

    /// `a + 2p − b` **without** carry propagation: limbs of `a` < 2⁵³, limbs of
    /// `b` ≤ 2⁵¹ + 2¹⁵ (output of a multiplication or square) ⇒ output < 2⁵⁴,
    /// accepted by [`Fe::mul`] and [`Fe::sqr`].
    #[inline(always)]
    pub(crate) fn sub_lazy(&self, b: &Self) -> Self {
        const P2_0: u64 = 0xf_ffff_ffff_ffda; // 2·(2⁵¹ − 19)
        const P2_I: u64 = 0xf_ffff_ffff_fffe; // 2·(2⁵¹ − 1)
        let a = &self.0;
        let b = &b.0;
        Self([
            a[0] + P2_0 - b[0],
            a[1] + P2_I - b[1],
            a[2] + P2_I - b[2],
            a[3] + P2_I - b[3],
            a[4] + P2_I - b[4],
        ])
    }

    /// `a + k·b` with a single carry propagation (limbs < 2⁵⁴, `k` < 2³²):
    /// fuses the Montgomery ladder's product by `(A − 2)/4 = 121665` with the
    /// addition that follows it.
    #[inline(always)]
    pub(crate) fn add_mul_small(&self, b: &Self, k: u32) -> Self {
        let k = u128::from(k);
        let a = &self.0;
        let b = &b.0;
        Self::reduce_wide([
            u128::from(a[0]) + u128::from(b[0]) * k,
            u128::from(a[1]) + u128::from(b[1]) * k,
            u128::from(a[2]) + u128::from(b[2]) * k,
            u128::from(a[3]) + u128::from(b[3]) * k,
            u128::from(a[4]) + u128::from(b[4]) * k,
        ])
    }

    /// Negation (`0 − a`).
    #[inline(always)]
    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// Product (input limbs < 2⁵⁴; 128-bit partial products).
    #[inline(always)]
    pub(crate) fn mul(&self, b: &Self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0.map(u128::from);
        let [b0, b1, b2, b3, b4] = b.0.map(u128::from);
        let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);
        let r0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let r1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
        Self::reduce_wide([r0, r1, r2, r3, r4])
    }

    /// Carries of a result with 128 bits per limb; the outgoing carry is folded
    /// via `2²⁵⁵ ≡ 19`. Output: limbs < 2⁵¹ + ε.
    #[inline(always)]
    fn reduce_wide(r: [u128; 5]) -> Self {
        let m = u128::from(MASK);
        let [mut r0, mut r1, mut r2, mut r3, mut r4] = r;
        r1 += r0 >> 51;
        r0 &= m;
        r2 += r1 >> 51;
        r1 &= m;
        r3 += r2 >> 51;
        r2 &= m;
        r4 += r3 >> 51;
        r3 &= m;
        r0 += (r4 >> 51) * 19;
        r4 &= m;
        r1 += r0 >> 51;
        r0 &= m;
        Self([r0 as u64, r1 as u64, r2 as u64, r3 as u64, r4 as u64])
    }

    /// Dedicated square (15 products instead of 25, donna-64 scheme).
    #[inline(always)]
    pub(crate) fn sqr(&self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0.map(u128::from);
        let (d0, d1) = (a0 * 2, a1 * 2);
        let d2 = a2 * 38;
        let a4_19 = a4 * 19;
        let d4 = a4_19 * 2;
        let r0 = a0 * a0 + d4 * a1 + d2 * a3;
        let r1 = d0 * a1 + d4 * a2 + a3 * (a3 * 19);
        let r2 = d0 * a2 + a1 * a1 + d4 * a3;
        let r3 = d0 * a3 + d1 * a2 + a4 * a4_19;
        let r4 = d0 * a4 + d1 * a3 + a2 * a2;
        Self::reduce_wide([r0, r1, r2, r3, r4])
    }

    /// `a²ⁿ`.
    pub(crate) fn sqr_n(&self, n: usize) -> Self {
        let mut t = *self;
        for _ in 0..n {
            t = t.sqr();
        }
        t
    }

    /// Product by a small constant.
    pub(crate) fn mul_small(&self, k: u32) -> Self {
        let k = u128::from(k);
        Self::reduce_wide(self.0.map(|x| u128::from(x) * k))
    }

    /// `(z^(2²⁵⁰ − 1), z¹¹)`: common trunk of ref10's addition chains.
    fn chain_250(&self) -> (Self, Self) {
        let z = self;
        let z2 = z.sqr();
        let z9 = z2.sqr_n(2).mul(z);
        let z11 = z9.mul(&z2);
        let z2_5_0 = z11.sqr().mul(&z9);
        let z2_10_0 = z2_5_0.sqr_n(5).mul(&z2_5_0);
        let z2_20_0 = z2_10_0.sqr_n(10).mul(&z2_10_0);
        let z2_40_0 = z2_20_0.sqr_n(20).mul(&z2_20_0);
        let z2_50_0 = z2_40_0.sqr_n(10).mul(&z2_10_0);
        let z2_100_0 = z2_50_0.sqr_n(50).mul(&z2_50_0);
        let z2_200_0 = z2_100_0.sqr_n(100).mul(&z2_100_0);
        let z2_250_0 = z2_200_0.sqr_n(50).mul(&z2_50_0);
        (z2_250_0, z11)
    }

    /// Inverse `z^(p − 2)` (0 ↦ 0).
    pub(crate) fn invert(&self) -> Self {
        let (t, z11) = self.chain_250();
        t.sqr_n(5).mul(&z11)
    }

    /// `z^((p − 5)/8) = z^(2²⁵² − 3)` (square roots).
    pub(crate) fn pow22523(&self) -> Self {
        let (t, _) = self.chain_250();
        t.sqr_n(2).mul(self)
    }

    /// "Reduced value is zero" mask.
    pub(crate) fn is_zero(&self) -> u64 {
        let b = self.to_bytes();
        let acc = b.iter().fold(0u64, |a, &x| a | u64::from(x));
        crate::bigint::mask_nonzero(acc) ^ u64::MAX
    }

    /// "Sign" bit (parity of the reduced value).
    pub(crate) fn is_negative(&self) -> u8 {
        self.to_bytes()[0] & 1
    }

    /// Conditional swap.
    #[inline(always)]
    pub(crate) fn cswap(a: &mut Self, b: &mut Self, mask: u64) {
        for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
            let t = (*x ^ *y) & mask;
            *x ^= t;
            *y ^= t;
        }
    }

    /// Select (`mask ? b : a`).
    #[inline(always)]
    pub(crate) fn select(a: &Self, b: &Self, mask: u64) -> Self {
        let mut r = *a;
        for (x, y) in r.0.iter_mut().zip(b.0) {
            *x ^= (*x ^ y) & mask;
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedicated_square_matches_product() {
        let mut st = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for i in 0..5000 {
            let mut a = Fe([0; 5]);
            for w in a.0.iter_mut() {
                *w = next() & ((1 << 54) - 1);
            }
            if i % 5 == 0 {
                a = Fe([(1 << 54) - 1; 5]);
            }
            assert_eq!(a.sqr().to_bytes(), a.mul(&a).to_bytes());
        }
    }
}

/// Verification of `GF(2²⁵⁵ − 19)` arithmetic.
///
/// 1. **Bounds** (no overflow): each operation is replayed on upper bounds
///    of its limbs (`u128`, checked operations), which establishes its
///    contract "bounded inputs ⇒ no u64/u128 overflow, bounded output".
///    From this follows **closure**: the set `S` of elements with limbs
///    `≤ OUT` (output of `mul`) is stable under all operations, and the lazy
///    forms (`add_lazy`, `sub_lazy`) applied to `S` stay within the domain
///    of `mul` / `sqr`. Any composition of these forms (Montgomery ladder,
///    Edwards formulas) is therefore overflow-free.
/// 2. **Correctness**: results compared against Python's exact integers on
///    limbs at the bounds, non-canonical representations (`p`,
///    `2²⁵⁵ − 1`...) and random values.
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod proofs {
    use super::*;
    use crate::testkit::{Rng, le_hex, limbs, norm_hex, python};

    /// Upper bounds of the 5 limbs.
    type B = [u128; 5];
    const M51: u128 = (1 << 51) - 1;
    const U64: u128 = u64::MAX as u128;

    fn add64(a: u128, b: u128) -> u128 {
        let s = a.checked_add(b).unwrap();
        assert!(s <= U64, "u64 overflow");
        s
    }

    /// `carry` on upper bounds (`x & MASK ≤ min(x, MASK)`).
    fn carry_b(mut h: B) -> B {
        for i in 0..4 {
            let c = h[i] >> 51;
            h[i] = h[i].min(M51);
            h[i + 1] = add64(h[i + 1], c);
        }
        let c = h[4] >> 51;
        h[4] = h[4].min(M51);
        h[0] = add64(h[0], c * 19);
        let c = h[0] >> 51;
        h[0] = h[0].min(M51);
        h[1] = add64(h[1], c);
        h
    }

    /// `reduce_wide` on upper bounds (checked `u128`, final limbs ≤ u64).
    fn reduce_wide_b(mut r: B) -> B {
        let add = |a: u128, b: u128| a.checked_add(b).unwrap();
        for i in 0..4 {
            let c = r[i] >> 51;
            r[i] = r[i].min(M51);
            r[i + 1] = add(r[i + 1], c);
        }
        let c = r[4] >> 51;
        r[4] = r[4].min(M51);
        r[0] = add(r[0], c.checked_mul(19).unwrap());
        let c = r[0] >> 51;
        r[0] = r[0].min(M51);
        r[1] = add(r[1], c);
        assert!(r.iter().all(|&x| x <= U64), "troncature u128 → u64");
        r
    }

    fn mm(a: u128, b: u128) -> u128 {
        a.checked_mul(b).unwrap()
    }

    fn sum(v: &[u128]) -> u128 {
        v.iter().fold(0u128, |s, &x| s.checked_add(x).unwrap())
    }

    /// `mul` on upper bounds (same partial products as the code).
    fn mul_b(a: B, b: B) -> B {
        assert!(a.iter().chain(&b).all(|&x| x <= U64));
        let b19 = |i: usize| mm(b[i], 19);
        reduce_wide_b([
            sum(&[
                mm(a[0], b[0]),
                mm(a[1], b19(4)),
                mm(a[2], b19(3)),
                mm(a[3], b19(2)),
                mm(a[4], b19(1)),
            ]),
            sum(&[
                mm(a[0], b[1]),
                mm(a[1], b[0]),
                mm(a[2], b19(4)),
                mm(a[3], b19(3)),
                mm(a[4], b19(2)),
            ]),
            sum(&[
                mm(a[0], b[2]),
                mm(a[1], b[1]),
                mm(a[2], b[0]),
                mm(a[3], b19(4)),
                mm(a[4], b19(3)),
            ]),
            sum(&[
                mm(a[0], b[3]),
                mm(a[1], b[2]),
                mm(a[2], b[1]),
                mm(a[3], b[0]),
                mm(a[4], b19(4)),
            ]),
            sum(&[
                mm(a[0], b[4]),
                mm(a[1], b[3]),
                mm(a[2], b[2]),
                mm(a[3], b[1]),
                mm(a[4], b[0]),
            ]),
        ])
    }

    /// `sqr` on upper bounds (same expressions as the code).
    fn sqr_b(a: B) -> B {
        let (d0, d1, d2) = (mm(a[0], 2), mm(a[1], 2), mm(a[2], 38));
        let a4_19 = mm(a[4], 19);
        let d4 = mm(a4_19, 2);
        reduce_wide_b([
            sum(&[mm(a[0], a[0]), mm(d4, a[1]), mm(d2, a[3])]),
            sum(&[mm(d0, a[1]), mm(d4, a[2]), mm(a[3], mm(a[3], 19))]),
            sum(&[mm(d0, a[2]), mm(a[1], a[1]), mm(d4, a[3])]),
            sum(&[mm(d0, a[3]), mm(d1, a[2]), mm(a[4], a4_19)]),
            sum(&[mm(d0, a[4]), mm(d1, a[3]), mm(a[2], a[2])]),
        ])
    }

    const P4: [u128; 5] = [
        0x1f_ffff_ffff_ffb4,
        0x1f_ffff_ffff_fffc,
        0x1f_ffff_ffff_fffc,
        0x1f_ffff_ffff_fffc,
        0x1f_ffff_ffff_fffc,
    ];
    const P2: [u128; 5] = [
        0xf_ffff_ffff_ffda,
        0xf_ffff_ffff_fffe,
        0xf_ffff_ffff_fffe,
        0xf_ffff_ffff_fffe,
        0xf_ffff_ffff_fffe,
    ];

    /// `sub`: requires `b ≤ 4p` limb-wise (no underflow).
    fn sub_b(a: B, b: B) -> B {
        for i in 0..5 {
            assert!(b[i] <= P4[i], "sub: word {i} of b = {:#x} > 4p", b[i]);
        }
        carry_b(core::array::from_fn(|i| add64(a[i], P4[i])))
    }

    /// `sub_lazy`: requires `b ≤ 2p` limb-wise.
    fn sub_lazy_b(a: B, b: B) -> B {
        for i in 0..5 {
            assert!(b[i] <= P2[i], "sub_lazy: word {i} of b = {:#x} > 2p", b[i]);
        }
        core::array::from_fn(|i| add64(a[i], P2[i]))
    }

    fn add_lazy_b(a: B, b: B) -> B {
        core::array::from_fn(|i| add64(a[i], b[i]))
    }

    fn le(a: B, b: B) -> bool {
        a.iter().zip(&b).all(|(x, y)| x <= y)
    }

    /// Contracts and closure (see the module header).
    #[test]
    fn proof_bounds_and_closure() {
        let in_max = [(1u128 << 54) - 1; 5]; // domain of mul / sqr
        let out = mul_b(in_max, in_max);
        let out_s = sqr_b(in_max);
        // Stated contract (sub_lazy): output of a product ≤ 2⁵¹ + 2¹⁵.
        let claim = [(1u128 << 51) + (1 << 15); 5];
        assert!(le(out, claim) && le(out_s, claim), "OUT = {out:x?}");
        let s = claim; // set S
        // Stability of S.
        assert!(le(mul_b(s, s), s) && le(sqr_b(s), s));
        assert!(le(carry_b(add_lazy_b(s, s)), s)); // add
        assert!(le(sub_b(s, s), s)); // sub, neg (0 − s)
        assert!(le(
            reduce_wide_b(core::array::from_fn(|i| s[i] * 121_666)),
            s
        )); // mul_small
        let ams = reduce_wide_b(core::array::from_fn(|i| in_max[i] + in_max[i] * 121_665));
        assert!(le(ams, s)); // add_mul_small on the domain of mul
        // Lazy forms: add_lazy(S, S) < 2⁵³, sub_lazy(< 2⁵³, S) < 2⁵⁴, all within
        // the domain of mul / sqr.
        let al = add_lazy_b(s, s);
        assert!(al.iter().all(|&x| x < 1 << 53));
        let sl = sub_lazy_b(al, s);
        assert!(le(sl, in_max));
        assert!(le(sub_lazy_b(s, s), in_max));
        // Encoding: two carry passes on the domain of mul.
        let c2 = carry_b(carry_b(in_max));
        assert!(c2[0] <= M51 && c2[2..].iter().all(|&x| x <= M51) && c2[1] <= M51 + 1);
        // `sub` needs limb 0 of `b` ≤ 4·(2⁵¹ − 19) (tighter than 2⁵³); S
        // satisfies it.
        assert!(s[0] <= P4[0]);
    }

    /// Oracle: `expr` evaluated by Python on `a`, `b`, `c` (51-bit limbs),
    /// modulo `p`.
    const SCRIPT: &str = r"
import sys
p = 2**255 - 19
v = lambda s: sum(int(x) << (51 * i) for i, x in enumerate(s.split(',')))
for line in sys.stdin:
    e, a, b, c = line.split(';')
    a, b, c = v(a), v(b), v(c)
    print(hex(eval(e) % p))
";

    #[test]
    fn proof_against_exact_integers() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let m54 = (1u64 << 54) - 1;
        let s = (1u64 << 51) + (1 << 15);
        let mut pool: Vec<Fe> = vec![
            Fe([m54; 5]),
            Fe([s; 5]),
            Fe([0; 5]),
            Fe::ONE,
            Fe([MASK - 18, MASK, MASK, MASK, MASK]), // unreduced p
            Fe([MASK; 5]),                           // 2²⁵⁵ − 1
            Fe([s, 0, s, 0, s]),
        ];
        for _ in 0..40 {
            pool.push(Fe(core::array::from_fn(|_| rng.next() & m54)));
            pool.push(Fe(core::array::from_fn(|_| rng.next() & MASK)));
        }
        let small = |f: &Fe| Fe(f.0.map(|x| x.min(s))); // elements of S
        let mut input = String::new();
        let mut got = Vec::new();
        let mut case = |e: &str, a: &Fe, b: &Fe, c: &Fe, r: Fe| {
            input.push_str(&format!(
                "{e};{};{};{}\n",
                limbs(&a.0),
                limbs(&b.0),
                limbs(&c.0)
            ));
            got.push((e.to_owned(), norm_hex(&le_hex(&r.to_bytes()))));
        };
        for (i, a) in pool.iter().enumerate() {
            let b = &pool[(i * 7 + 3) % pool.len()];
            let c = &pool[(i * 13 + 5) % pool.len()];
            let (sa, sb) = (small(a), small(b));
            case("a*b", a, b, c, a.mul(b));
            case("a*a", a, b, c, a.sqr());
            case("a+b", &sa, &sb, c, sa.add(&sb));
            case("a-b", &sa, &sb, c, sa.sub(&sb));
            case("-a", &sa, b, c, sa.neg());
            case("(a+b)*c", &sa, &sb, c, sa.add_lazy(&sb).mul(c));
            case(
                "(a+b-c)*(a+b-c)",
                &sa,
                &sb,
                &small(c),
                sa.add_lazy(&sb).sub_lazy(&small(c)).sqr(),
            );
            case("a+121665*b", a, b, c, a.add_mul_small(b, 121_665));
            case("121666*a", &sa, b, c, sa.mul_small(121_666));
            case("a", a, b, c, *a);
            if i % 4 == 0 {
                case("pow(a,p-2,p)", &sa, b, c, sa.invert());
                case("pow(a,(p-5)//8,p)", &sa, b, c, sa.pow22523());
            }
        }
        let want = python(SCRIPT, &input);
        assert_eq!(want.len(), got.len());
        for ((e, g), w) in got.iter().zip(&want) {
            assert_eq!(g, &norm_hex(w), "{e}");
        }
    }

    /// Decoding, canonical encoding, zero and sign on the non-canonical values
    /// of `[p, 2²⁵⁵)` and the ignored bit 255.
    #[test]
    fn proof_encoding_edges() {
        let p_bytes = {
            let mut b = [0xffu8; 32];
            b[0] = 0xed;
            b[31] = 0x7f;
            b
        };
        let from = |v: [u8; 32]| Fe::from_bytes(&v);
        let plus = |mut b: [u8; 32], k: u8| {
            let (s, c) = b[0].overflowing_add(k);
            b[0] = s;
            if c {
                b[1] = b[1].wrapping_add(1);
            }
            b
        };
        // p ≡ 0, p + 1 ≡ 1, 2²⁵⁵ − 1 ≡ 18, bit 255 ignored.
        assert_eq!(from(p_bytes).is_zero(), u64::MAX);
        assert_eq!(from(p_bytes).to_bytes(), [0u8; 32]);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(from(plus(p_bytes, 1)).to_bytes(), one);
        let mut top = [0xffu8; 32];
        top[31] = 0x7f;
        let mut eighteen = [0u8; 32];
        eighteen[0] = 18;
        assert_eq!(from(top).to_bytes(), eighteen);
        let mut hi = one;
        hi[31] = 0x80;
        assert_eq!(from(hi).to_bytes(), one);
        // p − 1: canonical, "negative" (odd).
        let mut pm1 = p_bytes;
        pm1[0] = 0xec;
        assert_eq!(from(pm1).to_bytes(), pm1);
        assert_eq!(from(pm1).is_negative(), 0);
        assert_eq!(from(one).is_negative(), 1);
        assert_eq!(Fe([0; 5]).is_zero(), u64::MAX);
        assert_eq!(Fe::ONE.is_zero(), 0);
        // Select and swap.
        let (mut a, mut b) = (Fe::ONE, Fe([5; 5]));
        assert_eq!(Fe::select(&a, &b, u64::MAX).0, b.0);
        assert_eq!(Fe::select(&a, &b, 0).0, a.0);
        Fe::cswap(&mut a, &mut b, u64::MAX);
        assert_eq!((a.0, b.0), ([5; 5], Fe::ONE.0));
    }
}
