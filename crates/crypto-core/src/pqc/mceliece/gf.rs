//! Arithmetic in `F_q = F_2[z]/f(z)` (`q = 2^m`, `m ∈ {12, 13}`) and in
//! `F_{q^t} = F_q[y]/F(y)` (specification §2.1, ISO draft clause 6).
//!
//! Field polynomials: `f(z) = z^12 + z^3 + 1` (`m = 12`) and
//! `f(z) = z^13 + z^4 + z^3 + z + 1` (`m = 13`). An element of `F_q` is a
//! `u16` whose bit `i` is the coefficient of `z^i`.
//!
//! Constant time: products are schoolbook carry-less multiplications whose
//! operand bits select multiples by masking (no table lookup, no branch on
//! a value); inversion is a fixed exponentiation by `q − 2`. Only the
//! public parameters (`m`, `t`, loop bounds) drive control flow.

use super::{rd, upd};

/// Element of `F_q`.
pub(super) type Gf = u16;

/// The field `F_q`, `q = 2^m`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Field {
    /// Extension degree `m` (12 or 13).
    pub(super) m: u32,
}

impl Field {
    /// Mask of the `m` significant bits.
    #[inline]
    pub(super) const fn mask(self) -> Gf {
        ((1u32 << self.m) - 1) as Gf
    }

    /// Reduces a carry-less product (at most `2m − 1` bits) modulo `f(z)`.
    #[inline]
    fn reduce(self, mut r: u32) -> Gf {
        if self.m == 12 {
            // z^12 = z^3 + 1: bit k ≥ 12 folds onto k − 9 and k − 12.
            let t = r & 0x7F_C000;
            r ^= (t >> 9) ^ (t >> 12);
            let t = r & 0x3000;
            r ^= (t >> 9) ^ (t >> 12);
            (r & 0xFFF) as Gf
        } else {
            // z^13 = z^4 + z^3 + z + 1: bit k ≥ 13 folds onto k − 9,
            // k − 10, k − 12 and k − 13.
            let t = r & 0x1FF_0000;
            r ^= (t >> 9) ^ (t >> 10) ^ (t >> 12) ^ (t >> 13);
            let t = r & 0xE000;
            r ^= (t >> 9) ^ (t >> 10) ^ (t >> 12) ^ (t >> 13);
            (r & 0x1FFF) as Gf
        }
    }

    /// Product `a · b`.
    #[inline]
    pub(super) fn mul(self, a: Gf, b: Gf) -> Gf {
        let a = u32::from(a);
        let b = u32::from(b);
        let mut r = 0u32;
        // a · (b & 2^i) is 0 or a shifted copy of a: no data-dependent
        // branch, and integer multiplication is constant time.
        for i in 0..self.m {
            r ^= a.wrapping_mul(b & (1 << i));
        }
        self.reduce(r)
    }

    /// Square `a²`.
    #[inline]
    pub(super) fn sq(self, a: Gf) -> Gf {
        self.mul(a, a)
    }

    /// Inverse `a^(q−2)` (`0` maps to `0`): `m − 1` squarings and `m − 2`
    /// products, independent of `a`.
    pub(super) fn inv(self, a: Gf) -> Gf {
        // x = a^(2^k − 1) after iteration k.
        let mut x = a;
        for _ in 1..self.m - 1 {
            x = self.mul(self.sq(x), a);
        }
        // a^(2^(m−1) − 1) squared = a^(2^m − 2).
        self.sq(x)
    }

    /// `num / den` (`0` if `den = 0`).
    #[inline]
    pub(super) fn frac(self, den: Gf, num: Gf) -> Gf {
        self.mul(self.inv(den), num)
    }

    /// `0xFFFF` if `a == 0`, else `0` (constant time).
    #[inline]
    pub(super) fn is_zero_mask(a: Gf) -> Gf {
        let t = u32::from(a).wrapping_sub(1) >> 31;
        (t as Gf).wrapping_neg()
    }

    /// `f(a)` for a polynomial `f` given by its coefficients (lowest
    /// first), Horner's rule.
    pub(super) fn eval(self, f: &[Gf], a: Gf) -> Gf {
        let mut it = f.iter().rev();
        let mut r = it.next().copied().unwrap_or(0);
        for &c in it {
            r = self.mul(r, a) ^ c;
        }
        r
    }

    /// Bit reversal of an `m`-bit value: `α = Σ π_j z^(m−1−j)` (field
    /// ordering, specification §2.4 / ISO 9.2.10).
    #[inline]
    pub(super) fn bitrev(self, a: Gf) -> Gf {
        a.reverse_bits() >> (16 - self.m)
    }
}

/// Product in `F_{q^t} = F_q[y]/F(y)`: `out = a · b` for `a, b` of `t`
/// coefficients. `F(y) = y^t + Σ c_j y^j` is given by its low terms
/// `(j, c_j)` (`red`).
pub(super) fn ext_mul(fld: Field, red: &[(usize, Gf)], out: &mut [Gf], a: &[Gf], b: &[Gf]) {
    let t = a.len();
    let mut prod = [0 as Gf; 2 * 128 - 1];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            let k = i + j;
            upd(&mut prod, k, |v| v ^ fld.mul(x, y));
        }
    }
    // y^t = Σ c_j y^j: fold the high coefficients from the top down.
    for i in (t..2 * t - 1).rev() {
        let hi = rd(&prod, i);
        for &(j, c) in red {
            let k = i - t + j;
            let v = if c == 1 { hi } else { fld.mul(hi, c) };
            upd(&mut prod, k, |x| x ^ v);
        }
    }
    for (o, &p) in out.iter_mut().zip(prod.iter()) {
        *o = p;
    }
    crate::sys::zeroize(&mut prod);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    /// Slow reference: bitwise polynomial product reduced by long division.
    fn slow_mul(m: u32, poly: u32, a: Gf, b: Gf) -> Gf {
        let mut r = 0u32;
        for i in 0..m {
            if b >> i & 1 == 1 {
                r ^= u32::from(a) << i;
            }
        }
        for k in (m..2 * m).rev() {
            if r >> k & 1 == 1 {
                r ^= poly << (k - m);
            }
        }
        r as Gf
    }

    #[test]
    fn mul_matches_long_division_and_inverse() {
        for (m, poly) in [(12u32, 0x1009u32), (13, 0x201B)] {
            let f = Field { m };
            let mut x = 1u32;
            for _ in 0..3000 {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let a = (x >> 7) as Gf & f.mask();
                let b = (x >> 17) as Gf & f.mask();
                assert_eq!(f.mul(a, b), slow_mul(m, poly, a, b));
                if a != 0 {
                    assert_eq!(f.mul(a, f.inv(a)), 1);
                }
            }
            assert_eq!(f.inv(0), 0);
            assert_eq!(Field::is_zero_mask(0), 0xFFFF);
            assert_eq!(Field::is_zero_mask(1), 0);
            assert_eq!(f.bitrev(1), 1 << (m - 1));
        }
    }
}
