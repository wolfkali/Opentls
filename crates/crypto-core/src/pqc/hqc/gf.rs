//! Arithmetic in `GF(2^8)` with the HQC v5.1 polynomial
//! `p(x) = x^8 + x^4 + x^3 + x + 1` (`0x11B`) and primitive element
//! `α = x + 1` (`0x03`), specification §3.5.2.
//!
//! Multiplication is a fixed sequence of masked shifts and XORs (no table
//! lookup indexed by a secret, no secret-dependent branch); inversion is
//! the fixed exponentiation `a^254` (so `inv(0) = 0`). The power table
//! [`EXP`] is computed at compile time and only ever indexed by public
//! exponents (Reed–Solomon evaluation points), never by field elements.
//!
//! Rejected alternative: the reference's carry-less multiplication by 2-bit
//! windows with a selection loop; the bit-serial form below gives the
//! same products with a simpler constant-time argument.

/// Reduction polynomial `x^8 + x^4 + x^3 + x + 1`.
const POLY: u16 = 0x11B;

/// Order of the multiplicative group.
pub(super) const ORDER: usize = 255;

/// Product in `GF(2^8)` (constant time).
#[inline]
#[must_use]
pub(super) const fn mul(a: u8, b: u8) -> u8 {
    let a = a as u16;
    let mut r: u16 = 0;
    let mut i = 0;
    while i < 8 {
        let m = ((b as u16 >> i) & 1).wrapping_neg();
        r ^= (a << i) & m;
        i += 1;
    }
    // Reduce degrees 14 down to 8.
    let mut j = 14;
    while j >= 8 {
        let m = ((r >> j) & 1).wrapping_neg();
        r ^= (POLY << (j - 8)) & m;
        j -= 1;
    }
    r as u8
}

/// Inverse `a^254` (`0` for `0`), fixed addition chain.
#[must_use]
pub(super) const fn inv(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a3 = mul(a2, a);
    let a4 = mul(a2, a2);
    let a7 = mul(a4, a3);
    let a11 = mul(a4, a7);
    let a15 = mul(a11, a4);
    let a30 = mul(a15, a15);
    let a60 = mul(a30, a30);
    let a120 = mul(a60, a60);
    let a127 = mul(a120, a7);
    mul(a127, a127)
}

/// `EXP[i] = α^i` for `0 ≤ i < 255`.
// Compile-time evaluation: an out-of-range index would be a build error,
// never a run-time panic.
#[allow(clippy::indexing_slicing)]
pub(super) const EXP: [u8; ORDER] = {
    let mut t = [0u8; ORDER];
    let mut e: u8 = 1;
    let mut i = 0;
    while i < ORDER {
        t[i] = e;
        e = mul(e, 3);
        i += 1;
    }
    t
};

/// `α^e` for a **public** exponent `e`.
#[inline]
#[must_use]
pub(super) fn alpha_pow(e: usize) -> u8 {
    EXP.get(e % ORDER).copied().unwrap_or(0)
}

/// Generator polynomial of the Reed–Solomon code, `Π_{i=1}^{G-1} (x − α^i)`
/// (low degree first, monic, `G = 2δ + 1`), computed at compile time.
// Compile-time evaluation only (see `EXP`).
#[allow(clippy::indexing_slicing)]
pub(super) const fn rs_generator<const G: usize>() -> [u8; G] {
    let mut poly = [0u8; G];
    poly[0] = 1;
    let mut deg = 0;
    let mut i = 1;
    while i < G {
        let root = EXP[i % ORDER];
        let mut j = deg;
        while j > 0 {
            poly[j] = mul(poly[j], root) ^ poly[j - 1];
            j -= 1;
        }
        poly[0] = mul(poly[0], root);
        deg += 1;
        poly[deg] = 1;
        i += 1;
    }
    poly
}
