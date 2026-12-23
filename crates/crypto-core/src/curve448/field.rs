//! "Goldilocks" field `GF(2⁴⁴⁸ − 2²²⁴ − 1)` in 8 limbs of 56 bits
//! (M. Hamburg's representation, used by OpenSSL and libdecaf). Reduction
//! uses `2⁴⁴⁸ ≡ 2²²⁴ + 1`. Constant time.
//!
//! Product via Hamburg's **"golden" Karatsuba multiplication** (OpenSSL
//! `arch_64/f_impl.c`, libdecaf): with `φ = 2²²⁴`, `φ² ≡ φ + 1`, hence
//! `(A₀ + φA₁)(B₀ + φB₁) ≡ (A₀B₀ + A₁B₁) + φ((A₀ + A₁)(B₀ + B₁) − A₀B₀)`:
//! three 4×4 products (48 multiplications instead of 64), 30 for a square.
//! A single carry pass after addition, subtraction and product (limbs
//! ≤ 2⁵⁶ + 2⁴, bounds checked in tests); full reduction only happens on
//! encoding.
//!
//! Inversion and inverse square root by fixed addition chains (451 – 453
//! squares, 12 – 13 products, input-independent sequence).
//!
//! Validation: test `golden_karatsuba_matches_schoolbook` (schoolbook
//! reference, limbs at the bounds),
//! `addition_chains_match_square_and_multiply`; vectors in
//! `tests/curve448.rs`.

/// Element: 8 limbs of 56 bits (not necessarily reduced).
#[derive(Clone, Copy, Default)]
pub(crate) struct Fe(pub(crate) [u64; 8]);

/// Mask of a 56-bit limb.
const MASK: u64 = (1 << 56) - 1;

/// Product of 4-coefficient polynomials (7 coefficients, 16 products).
#[inline(always)]
fn prod4(a: [u128; 4], b: [u128; 4]) -> [u128; 7] {
    let [a0, a1, a2, a3] = a;
    let [b0, b1, b2, b3] = b;
    [
        a0 * b0,
        a0 * b1 + a1 * b0,
        a0 * b2 + a1 * b1 + a2 * b0,
        a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0,
        a1 * b3 + a2 * b2 + a3 * b1,
        a2 * b3 + a3 * b2,
        a3 * b3,
    ]
}

/// Square of a 4-coefficient polynomial (10 products).
#[inline(always)]
fn sqr4(a: [u128; 4]) -> [u128; 7] {
    let [a0, a1, a2, a3] = a;
    let (d0, d1, d2) = (a0 + a0, a1 + a1, a2 + a2);
    [
        a0 * a0,
        d0 * a1,
        d0 * a2 + a1 * a1,
        d0 * a3 + d1 * a2,
        d1 * a3 + a2 * a2,
        d2 * a3,
        a3 * a3,
    ]
}

impl Fe {
    /// Zero.
    pub(crate) const ZERO: Self = Self([0; 8]);
    /// One.
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);

    /// Reads 56 little-endian bytes (unreduced value allowed).
    pub(crate) fn from_bytes(b: &[u8; 56]) -> Self {
        let mut h = [0u64; 8];
        for (w, chunk) in h.iter_mut().zip(b.as_chunks::<7>().0) {
            let mut x = [0u8; 8];
            for (d, s) in x.iter_mut().zip(chunk) {
                *d = *s;
            }
            *w = u64::from_le_bytes(x);
        }
        Self(h)
    }

    /// One carry pass (weak reduction): limbs < 2⁵⁶ except 0 and 4, which
    /// receive the outgoing carry (weight 2⁴⁴⁸ ≡ 2²²⁴ + 1).
    #[inline(always)]
    fn weak(mut h: [u64; 8]) -> [u64; 8] {
        let mut c = 0u64;
        for w in h.iter_mut() {
            *w += c;
            c = *w >> 56;
            *w &= MASK;
        }
        h[0] += c;
        h[4] += c;
        h
    }

    /// Two carry passes (before canonical encoding).
    #[inline(always)]
    fn carry(mut h: [u64; 8]) -> [u64; 8] {
        for _ in 0..2 {
            let mut c = 0u64;
            for w in h.iter_mut() {
                *w += c;
                c = *w >> 56;
                *w &= MASK;
            }
            h[0] += c;
            h[4] += c;
        }
        h
    }

    /// Canonical encoding (reduced modulo p) to 56 bytes.
    pub(crate) fn to_bytes(self) -> [u8; 56] {
        let h = Self::carry(self.0);
        // h < 2p: conditional subtraction of p.
        const P: [u64; 8] = [MASK, MASK, MASK, MASK, MASK - 1, MASK, MASK, MASK];
        let mut d = [0u64; 8];
        let mut borrow = 0u64;
        for ((o, &x), &y) in d.iter_mut().zip(&h).zip(&P) {
            let v = x.wrapping_sub(y).wrapping_sub(borrow);
            borrow = v >> 63;
            *o = v & MASK;
        }
        let keep = 0u64.wrapping_sub(borrow); // borrow ⇒ h < p ⇒ keep h
        let mut out = [0u8; 56];
        for ((chunk, &a), &b) in out.as_chunks_mut::<7>().0.iter_mut().zip(&h).zip(&d) {
            let v = (a & keep) | (b & !keep);
            let bytes = v.to_le_bytes();
            for (o, s) in chunk.iter_mut().zip(bytes) {
                *o = s;
            }
        }
        out
    }

    /// Sum, with one carry pass.
    #[inline(always)]
    pub(crate) fn add(&self, b: &Self) -> Self {
        let mut r = [0u64; 8];
        for ((o, &x), &y) in r.iter_mut().zip(&self.0).zip(&b.0) {
            *o = x + y;
        }
        Self(Self::weak(r))
    }

    /// `a − b`, computed as `a + 2p − b` (limbs of `b` ≤ 2⁵⁷ − 4).
    #[inline(always)]
    pub(crate) fn sub(&self, b: &Self) -> Self {
        const P2: [u64; 8] = [
            2 * MASK,
            2 * MASK,
            2 * MASK,
            2 * MASK,
            2 * MASK - 2,
            2 * MASK,
            2 * MASK,
            2 * MASK,
        ];
        let mut r = [0u64; 8];
        for (((o, &x), &y), &p2) in r.iter_mut().zip(&self.0).zip(&b.0).zip(&P2) {
            *o = x + p2 - y;
        }
        Self(Self::weak(r))
    }

    /// Negation (`0 − a`).
    #[inline(always)]
    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// Product (golden Karatsuba, 48 64×64 multiplications).
    #[inline(always)]
    pub(crate) fn mul(&self, b: &Self) -> Self {
        let [a0, a1, a2, a3, a4, a5, a6, a7] = self.0.map(u128::from);
        let [b0, b1, b2, b3, b4, b5, b6, b7] = b.0.map(u128::from);
        let p = prod4([a0, a1, a2, a3], [b0, b1, b2, b3]);
        let q = prod4([a4, a5, a6, a7], [b4, b5, b6, b7]);
        let s = prod4(
            [a0 + a4, a1 + a5, a2 + a6, a3 + a7],
            [b0 + b4, b1 + b5, b2 + b6, b3 + b7],
        );
        Self::combine(&p, &q, &s)
    }

    /// Square (30 multiplications).
    #[inline(always)]
    pub(crate) fn sqr(&self) -> Self {
        let [a0, a1, a2, a3, a4, a5, a6, a7] = self.0.map(u128::from);
        let p = sqr4([a0, a1, a2, a3]);
        let q = sqr4([a4, a5, a6, a7]);
        let s = sqr4([a0 + a4, a1 + a5, a2 + a6, a3 + a7]);
        Self::combine(&p, &q, &s)
    }

    /// `(P + Q) + t⁴(S − P)` (coefficients in `t = 2⁵⁶`), folding of degrees
    /// 8 to 10 (`t⁸ ≡ t⁴ + 1`), carries.
    #[inline(always)]
    fn combine(p: &[u128; 7], q: &[u128; 7], s: &[u128; 7]) -> Self {
        let [p0, p1, p2, p3, p4, p5, p6] = *p;
        let [q0, q1, q2, q3, q4, q5, q6] = *q;
        let [s0, s1, s2, s3, s4, s5, s6] = *s;
        // S − P ≥ 0 coefficient-wise (= A₀B₁ + A₁B₀ + A₁B₁).
        let h = [
            s0 - p0,
            s1 - p1,
            s2 - p2,
            s3 - p3,
            s4 - p4,
            s5 - p5,
            s6 - p6,
        ];
        let [h0, h1, h2, h3, h4, h5, h6] = h;
        let c = [
            p0 + q0 + h4,
            p1 + q1 + h5,
            p2 + q2 + h6,
            p3 + q3,
            p4 + q4 + h0 + h4,
            p5 + q5 + h1 + h5,
            p6 + q6 + h2 + h6,
            h3,
        ];
        let m = u128::from(MASK);
        let mut r = [0u64; 8];
        let mut carry = 0u128;
        for (o, x) in r.iter_mut().zip(c) {
            let v = x + carry;
            *o = (v & m) as u64;
            carry = v >> 56;
        }
        // carry < 2⁶⁴ (coefficients < 2¹²⁰).
        let c = carry as u64;
        r[0] += c;
        r[4] += c;
        Self(Self::weak(r))
    }

    /// Product by a small constant (`d = −39081`, `a24`).
    pub(crate) fn mul_small(&self, k: u32) -> Self {
        let mut r = [0u64; 8];
        let mut carry = 0u128;
        for (o, &x) in r.iter_mut().zip(&self.0) {
            let v = u128::from(x) * u128::from(k) + carry;
            *o = (v as u64) & MASK;
            carry = v >> 56;
        }
        let c = carry as u64;
        r[0] += c;
        r[4] += c;
        Self(Self::carry(r))
    }

    /// `a^(2^n)` (`n` squarings).
    #[inline(always)]
    fn sqr_n(&self, n: u32) -> Self {
        let mut r = *self;
        for _ in 0..n {
            r = r.sqr();
        }
        r
    }

    /// `a^((p − 3)/4) = a^(2⁴⁴⁶ − 2²²² − 1)` by a fixed addition chain
    /// (451 squares, 12 products, the same sequence for every input; OpenSSL
    /// `gf_isr` uses a chain of the same shape). With `xₖ = a^(2ᵏ − 1)`:
    /// `x₂₂₃ = x₂₂₂²·a`, then `x₂₂₃^(2²²³)·x₂₂₂ = a^((2²²³ − 1)·2²²³ + 2²²² − 1)`.
    fn pow_p34_chain(&self) -> Self {
        let x1 = *self;
        let x2 = x1.sqr().mul(&x1);
        let x3 = x2.sqr().mul(&x1);
        let x6 = x3.sqr_n(3).mul(&x3);
        let x12 = x6.sqr_n(6).mul(&x6);
        let x24 = x12.sqr_n(12).mul(&x12);
        let x30 = x24.sqr_n(6).mul(&x6);
        let x48 = x24.sqr_n(24).mul(&x24);
        let x96 = x48.sqr_n(48).mul(&x48);
        let x192 = x96.sqr_n(96).mul(&x96);
        let x222 = x192.sqr_n(30).mul(&x30);
        let x223 = x222.sqr().mul(&x1);
        x223.sqr_n(223).mul(&x222)
    }

    /// Inverse `a^(p − 2)` (0 ↦ 0): `p − 2 = 4·(p − 3)/4 + 1`, so
    /// `a^(p − 2) = (a^((p − 3)/4))⁴·a` (453 squares, 13 products).
    pub(crate) fn invert(&self) -> Self {
        self.pow_p34_chain().sqr_n(2).mul(self)
    }

    /// `a^((p − 3)/4)` (inverse square root, RFC 8032 §5.2.3).
    pub(crate) fn pow_p34(&self) -> Self {
        self.pow_p34_chain()
    }

    /// "Reduced value is zero" mask (constant time).
    pub(crate) fn is_zero(&self) -> u64 {
        let b = self.to_bytes();
        let acc = b.iter().fold(0u64, |a, &x| a | u64::from(x));
        !crate::bigint::mask_nonzero(acc)
    }

    /// Mask "`a == b`" modulo p (constant time).
    pub(crate) fn eq(&self, b: &Self) -> u64 {
        self.sub(b).is_zero()
    }

    /// Sign bit (parity of the reduced value, RFC 8032 §5.2.2).
    pub(crate) fn is_negative(&self) -> u8 {
        self.to_bytes()[0] & 1
    }

    /// Conditional swap by mask (Montgomery ladder).
    #[inline(always)]
    pub(crate) fn cswap(a: &mut Self, b: &mut Self, mask: u64) {
        for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
            let t = (*x ^ *y) & mask;
            *x ^= t;
            *y ^= t;
        }
    }

    /// Select by mask (`mask ? b : a`).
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

    /// Reference: 8×8 schoolbook product with folding, on exact integers.
    fn reference(a: &Fe, b: &Fe) -> [u8; 56] {
        let mut c = [0u128; 15];
        for (i, &x) in a.0.iter().enumerate() {
            for (j, &y) in b.0.iter().enumerate() {
                c[i + j] += u128::from(x) * u128::from(y);
            }
        }
        for k in (8..15).rev() {
            let v = c[k];
            c[k - 4] += v;
            c[k - 8] += v;
        }
        let mut out = [0u64; 8];
        let mut carry = 0u128;
        for (o, x) in out.iter_mut().zip(c) {
            let v = x + carry;
            *o = (v as u64) & MASK;
            carry = v >> 56;
        }
        out[0] += carry as u64;
        out[4] += carry as u64;
        Fe(Fe::carry(out)).to_bytes()
    }

    /// Karatsuba and square ≡ reference, including at the limb bounds (outputs
    /// of add/sub/mul: limbs ≤ 2⁵⁶ + 2⁴); inverse correct.
    #[test]
    fn golden_karatsuba_matches_schoolbook() {
        let mut st = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        let extreme = Fe([MASK + 16; 8]);
        for i in 0..5000 {
            let mut a = Fe([0; 8]);
            let mut b = Fe([0; 8]);
            for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
                *x = next() & MASK;
                *y = next() & MASK;
            }
            if i % 7 == 0 {
                a = extreme;
            }
            // Limbs produced by the operations (actual bounds).
            let s = a.add(&b);
            let d = a.sub(&b);
            for (x, y) in [(&a, &b), (&s, &d), (&d, &d), (&s, &s), (&extreme, &extreme)] {
                assert_eq!(x.mul(y).to_bytes(), reference(x, y));
                assert_eq!(x.sqr().to_bytes(), reference(x, x));
                assert!(x.mul(y).0.iter().all(|&w| w <= MASK + 16));
                assert!(x.add(y).0.iter().all(|&w| w <= MASK + 16));
                assert!(x.sub(y).0.iter().all(|&w| w <= MASK + 16));
            }
        }
        let a = Fe([123_456_789, 7, 0, 0, 5, 0, 0, 9]);
        assert_eq!(a.mul(&a.invert()).to_bytes(), Fe::ONE.to_bytes());
    }

    /// Square-and-multiply reference `a^e` (public exponent, little-endian
    /// words).
    fn pow_reference(a: &Fe, e: &[u64; 7]) -> Fe {
        let mut acc = Fe::ONE;
        for i in (0..448).rev() {
            acc = acc.sqr();
            if (e[i / 64] >> (i % 64)) & 1 == 1 {
                acc = acc.mul(a);
            }
        }
        acc
    }

    /// The addition chains of `invert` and `pow_p34` agree with
    /// square-and-multiply on the exponents `p − 2` and `(p − 3)/4`
    /// (zero, one, `p − 1`, unreduced limbs, random values).
    #[test]
    fn addition_chains_match_square_and_multiply() {
        const P_MINUS_2: [u64; 7] = [
            0xffff_ffff_ffff_fffd,
            u64::MAX,
            u64::MAX,
            0xffff_fffe_ffff_ffff,
            u64::MAX,
            u64::MAX,
            u64::MAX,
        ];
        const P34: [u64; 7] = [
            u64::MAX,
            u64::MAX,
            u64::MAX,
            0xffff_ffff_bfff_ffff,
            u64::MAX,
            u64::MAX,
            0x3fff_ffff_ffff_ffff,
        ];
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        let mut inputs = vec![Fe::ZERO, Fe::ONE, Fe::ONE.neg(), Fe([MASK + 16; 8])];
        for _ in 0..40 {
            inputs.push(Fe(core::array::from_fn(|_| next() & MASK)));
        }
        for a in &inputs {
            assert_eq!(
                a.invert().to_bytes(),
                pow_reference(a, &P_MINUS_2).to_bytes()
            );
            assert_eq!(a.pow_p34().to_bytes(), pow_reference(a, &P34).to_bytes());
        }
    }
}

/// Verification of `GF(2⁴⁴⁸ − 2²²⁴ − 1)` arithmetic: same method as for
/// Curve25519 (`curve25519::field::proofs`) — operation contracts on upper
/// bounds (no u64/u128 overflow), closure of the set `S` of elements with
/// limbs `≤ 2⁵⁶ + 2⁴` (stated bounds), and correctness against Python's
/// exact integers, including inputs built to stress the canonical-encoding
/// carries (limbs 0 and 4, which receive the outgoing carry).
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod proofs {
    use super::*;
    use crate::testkit::{Rng, le_hex, limbs, norm_hex, python};

    type B = [u128; 8];
    const M56: u128 = (1 << 56) - 1;
    const U64: u128 = u64::MAX as u128;

    fn add64(a: u128, b: u128) -> u128 {
        let s = a.checked_add(b).unwrap();
        assert!(s <= U64, "u64 overflow");
        s
    }

    /// `weak` on upper bounds.
    fn weak_b(mut h: B) -> B {
        let mut c = 0u128;
        for w in &mut h {
            *w = add64(*w, c);
            c = *w >> 56;
            *w = (*w).min(M56);
        }
        h[0] = add64(h[0], c);
        h[4] = add64(h[4], c);
        h
    }

    fn carry_b(h: B) -> B {
        weak_b(weak_b(h))
    }

    fn mm(a: u128, b: u128) -> u128 {
        a.checked_mul(b).unwrap()
    }

    fn sm(v: &[u128]) -> u128 {
        v.iter().fold(0u128, |s, &x| s.checked_add(x).unwrap())
    }

    fn prod4_b(a: [u128; 4], b: [u128; 4]) -> [u128; 7] {
        core::array::from_fn(|k| {
            sm(&(0..4)
                .filter(|&i| k >= i && k - i < 4)
                .map(|i| mm(a[i], b[k - i]))
                .collect::<Vec<_>>())
        })
    }

    /// `combine` on upper bounds (`S − P ≤ S`).
    fn combine_b(p: [u128; 7], q: [u128; 7], s: [u128; 7]) -> B {
        let h = s;
        let c = [
            sm(&[p[0], q[0], h[4]]),
            sm(&[p[1], q[1], h[5]]),
            sm(&[p[2], q[2], h[6]]),
            sm(&[p[3], q[3]]),
            sm(&[p[4], q[4], h[0], h[4]]),
            sm(&[p[5], q[5], h[1], h[5]]),
            sm(&[p[6], q[6], h[2], h[6]]),
            h[3],
        ];
        let mut r = [0u128; 8];
        let mut carry = 0u128;
        for (o, x) in r.iter_mut().zip(c) {
            let v = x.checked_add(carry).unwrap();
            *o = v.min(M56);
            carry = v >> 56;
        }
        assert!(carry <= U64, "retenue finale > 2⁶⁴");
        r[0] = add64(r[0], carry);
        r[4] = add64(r[4], carry);
        weak_b(r)
    }

    fn mul_b(a: B, b: B) -> B {
        let lo = |x: B| [x[0], x[1], x[2], x[3]];
        let hi = |x: B| [x[4], x[5], x[6], x[7]];
        let sum = |x: B| core::array::from_fn(|i| x[i].checked_add(x[i + 4]).unwrap());
        combine_b(
            prod4_b(lo(a), lo(b)),
            prod4_b(hi(a), hi(b)),
            prod4_b(sum(a), sum(b)),
        )
    }

    const P2: [u128; 8] = {
        let mut p = [2 * M56; 8];
        p[4] = 2 * M56 - 2;
        p
    };

    fn sub_b(a: B, b: B) -> B {
        for i in 0..8 {
            assert!(b[i] <= P2[i], "sub: word {i} of b > 2p");
        }
        weak_b(core::array::from_fn(|i| add64(a[i], P2[i])))
    }

    fn le(a: B, b: B) -> bool {
        a.iter().zip(&b).all(|(x, y)| x <= y)
    }

    #[test]
    fn proof_bounds_and_closure() {
        let s = [M56 + 17; 8]; // words ≤ 2⁵⁶ + 2⁴ (MASK + 17)
        assert!(le(mul_b(s, s), s), "mul: {:x?}", mul_b(s, s));
        assert!(le(weak_b(core::array::from_fn(|i| s[i] + s[i])), s)); // add
        assert!(le(sub_b(s, s), s)); // sub, neg
        // mul_small (k < 2¹⁶: d = 39081, a24 = 39082), two passes.
        let ms = {
            let mut r = [0u128; 8];
            let mut carry = 0u128;
            for (o, x) in r.iter_mut().zip(s) {
                let v = mm(x, 39_082) + carry;
                *o = v.min(M56);
                carry = v >> 56;
            }
            r[0] += carry;
            r[4] += carry;
            carry_b(r)
        };
        assert!(le(ms, s));
        // Stated sub contract: limbs of b ≤ 2⁵⁷ − 4 ⊇ S.
        assert!(s.iter().all(|&x| x <= (1 << 57) - 4));
        // Encoding: two passes bring all limbs to ≤ 2⁵⁶ − 1, except 0 and 4
        // (≤ 2⁵⁶ − 1 + carry), value < 2p (checked below against Python on the
        // extreme inputs).
        let c = carry_b(s);
        assert!((1..8).filter(|&i| i != 4).all(|i| c[i] <= M56));
    }

    const SCRIPT: &str = r"
import sys
p = 2**448 - 2**224 - 1
v = lambda s: sum(int(x) << (56 * i) for i, x in enumerate(s.split(',')))
for line in sys.stdin:
    e, a, b = line.split(';')
    a, b = v(a), v(b)
    print(hex(eval(e) % p))
";

    #[test]
    fn proof_against_exact_integers() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let s = MASK + 17;
        let mut pool = vec![
            Fe([s; 8]),
            Fe([MASK; 8]),
            Fe([0; 8]),
            Fe::ONE,
            Fe([MASK, MASK, MASK, MASK, MASK - 1, MASK, MASK, MASK]), // p
            Fe([MASK + 1, MASK, MASK, MASK, MASK, MASK, MASK, MASK]), // 2⁴⁴⁸ − 1 + 1
            Fe([0, 0, 0, 0, MASK + 1, MASK, MASK, MASK]),
            Fe([MASK, 0, 0, 0, MASK, 0, 0, MASK + 16]),
        ];
        for _ in 0..40 {
            pool.push(Fe(core::array::from_fn(|_| rng.next() & MASK)));
            pool.push(Fe(core::array::from_fn(|_| {
                (rng.next() & MASK) + (rng.next() & 16)
            })));
        }
        let mut input = String::new();
        let mut got = Vec::new();
        let mut case = |e: &str, a: &Fe, b: &Fe, r: Fe| {
            input.push_str(&format!("{e};{};{}\n", limbs(&a.0), limbs(&b.0)));
            got.push((e.to_owned(), norm_hex(&le_hex(&r.to_bytes()))));
        };
        for (i, a) in pool.iter().enumerate() {
            let b = &pool[(i * 7 + 3) % pool.len()];
            case("a*b", a, b, a.mul(b));
            case("a*a", a, b, a.sqr());
            case("a+b", a, b, a.add(b));
            case("a-b", a, b, a.sub(b));
            case("-a", a, b, a.neg());
            case("39081*a", a, b, a.mul_small(39_081));
            case("a", a, b, *a);
            if i % 5 == 0 {
                case("pow(a,p-2,p)", a, b, a.invert());
                case("pow(a,(p-3)//4,p)", a, b, a.pow_p34());
            }
        }
        let want = python(SCRIPT, &input);
        assert_eq!(want.len(), got.len());
        for ((e, g), w) in got.iter().zip(&want) {
            assert_eq!(g, &norm_hex(w), "{e}");
        }
        // p ≡ 0 (non-canonical representation), equality, sign.
        let p = pool[4];
        assert_eq!(p.is_zero(), u64::MAX);
        assert_eq!(p.eq(&Fe::ZERO), u64::MAX);
        assert_eq!(Fe::ONE.is_negative(), 1);
        assert_eq!(p.add(&Fe::ONE).is_negative(), 1);
    }
}
