//! Signed integers for the C ABI's `BIGNUM` (`BN_sub`, `BN_div`,
//! `BN_cmp`, `BN_is_bit_set`, shifts…), **constant time** with respect to
//! the values (decisions.md §1.28), except [`is_probable_prime`].
//!
//! Operands are big-endian magnitudes with a sign; their **lengths are
//! public** and fix the working width (limbs). Every operation scans all
//! limbs of that width with masks: no branch, no memory index and no loop
//! bound depends on a value, a sign or a comparison result. Results are
//! returned over a width derived from the operand lengths only (leading
//! zero bytes included); trimming them is the caller's business and
//! reveals the byte length of the result, like `BN_num_bytes`.
//!
//! Built on the limb primitives of the internal `bigint` module
//! (`adc`, `sbb`, `select`, `lt_mask`); the long division is bit-serial
//! (restoring division with a masked subtraction at each step), the same
//! technique as `bigint::mod_any`.
//!
//! Validation: module tests (known answers, comparison with `u128`
//! arithmetic over random values); constant time: `examples/ct_audit`
//! (section `bignum`).

use core::cmp::Ordering;
use core::fmt;

use crate::Error;
use crate::bigint::{add_assign, lt_mask, mask_bit, mask_nonzero, select, sub_assign, zero_mask};
use crate::secret::SecretLimbs;

/// Maximum operand size: 16384 bits (the largest RSA modulus) doubled,
/// for products and dividends.
pub const MAX_BYTES: usize = 4096;

/// Signed operand: big-endian magnitude (any length, public) and sign.
#[derive(Clone, Copy)]
pub struct Operand<'a> {
    /// Absolute value, big-endian.
    pub magnitude: &'a [u8],
    /// Negative (ignored for a zero magnitude).
    pub negative: bool,
}

impl fmt::Debug for Operand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Operand({} bytes, ..)", self.magnitude.len())
    }
}

/// Signed result: big-endian magnitude over a width fixed by the operand
/// lengths (leading zeros kept), wiped on drop.
pub struct CtInt {
    /// Absolute value, big-endian.
    magnitude: Vec<u8>,
    /// Negative (never for zero).
    negative: bool,
}

impl CtInt {
    /// Absolute value (big-endian, with leading zeros).
    #[must_use]
    pub fn magnitude(&self) -> &[u8] {
        &self.magnitude
    }

    /// Negative (false for zero).
    #[must_use]
    pub fn is_negative(&self) -> bool {
        self.negative
    }
}

impl Drop for CtInt {
    fn drop(&mut self) {
        crate::sys::zeroize(self.magnitude.as_mut_slice());
    }
}

impl fmt::Debug for CtInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CtInt({} bytes, ..)", self.magnitude.len())
    }
}

/// Limbs of a magnitude over `words` limbs (no leading-zero skipping).
fn limbs(bytes: &[u8], words: usize) -> SecretLimbs {
    let mut out = SecretLimbs::zeroed(words);
    load_be_ct(bytes, &mut out);
    out
}

/// Big-endian bytes → little-endian limbs, without skipping leading
/// zeros (constant time for a given length); excess bytes are ignored.
pub(crate) fn load_be_ct(bytes: &[u8], out: &mut [u64]) {
    out.fill(0);
    for (i, &b) in bytes.iter().rev().enumerate() {
        if let Some(w) = out.get_mut(i / 8) {
            *w |= u64::from(b) << (8 * (i % 8));
        }
    }
}

/// Big-endian bytes of `a` (all limbs).
fn bytes_of(a: &[u64]) -> Vec<u8> {
    let mut out = vec![0u8; a.len() * 8];
    for (i, w) in a.iter().enumerate() {
        let be = w.to_be_bytes();
        let pos = out.len() - 8 * (i + 1);
        if let Some(d) = out.get_mut(pos..pos + 8) {
            d.copy_from_slice(&be);
        }
    }
    out
}

/// Number of limbs for `n` bytes (at least one).
fn words(n: usize) -> usize {
    n.div_ceil(8).max(1)
}

/// Checks the size cap.
fn check(o: &Operand<'_>) -> Result<(), Error> {
    if o.magnitude.len() > MAX_BYTES {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// Mask of a boolean (public bit → mask; no branch).
fn mask(b: bool) -> u64 {
    mask_bit(u64::from(b))
}

/// `a + b` (signed). Width: the larger operand plus one limb.
///
/// # Errors
///
/// [`Error::InvalidLength`] beyond [`MAX_BYTES`].
pub fn add(a: Operand<'_>, b: Operand<'_>) -> Result<CtInt, Error> {
    check(&a)?;
    check(&b)?;
    let w = words(a.magnitude.len().max(b.magnitude.len())) + 1;
    let x = limbs(a.magnitude, w);
    let y = limbs(b.magnitude, w);
    let sa = mask(a.negative) & !zero_mask(&x);
    let sb = mask(b.negative) & !zero_mask(&y);
    // Same signs: |a| + |b|, sign of a.
    let mut sum = SecretLimbs::from_slice(&x);
    add_assign(&mut sum, &y);
    // Different signs: |a| − |b| (sign of a) or |b| − |a| (sign of b).
    let mut d1 = SecretLimbs::from_slice(&x);
    let borrow = mask_bit(sub_assign(&mut d1, &y));
    let mut d2 = SecretLimbs::from_slice(&y);
    sub_assign(&mut d2, &x);
    let differ = sa ^ sb;
    let mut out = sum;
    select(&mut out, &d1, differ & !borrow);
    select(&mut out, &d2, differ & borrow);
    let sign = (sa & !(differ & borrow)) | (sb & differ & borrow);
    let sign = sign & !zero_mask(&out);
    Ok(CtInt {
        magnitude: bytes_of(&out),
        negative: sign & 1 == 1,
    })
}

/// `a − b` (signed, `BN_sub`).
///
/// # Errors
///
/// As [`add`].
pub fn sub(a: Operand<'_>, b: Operand<'_>) -> Result<CtInt, Error> {
    add(
        a,
        Operand {
            magnitude: b.magnitude,
            negative: !b.negative,
        },
    )
}

/// Truncated division (`BN_div`): `q = trunc(a / d)`, `r = a − q·d`
/// (`r` has the sign of `a`, `|r| < |d|`). Bit-serial restoring division
/// over the public widths of `a` and `d`.
///
/// # Errors
///
/// [`Error::InvalidInput`] if `d = 0`; [`Error::InvalidLength`] beyond
/// [`MAX_BYTES`].
pub fn div_rem(a: Operand<'_>, d: Operand<'_>) -> Result<(CtInt, CtInt), Error> {
    check(&a)?;
    check(&d)?;
    let wa = words(a.magnitude.len());
    let wd = words(d.magnitude.len());
    let x = limbs(a.magnitude, wa);
    let dv = limbs(d.magnitude, wd + 1);
    // Division by zero: an error, as for OpenSSL (the caller learns it anyway).
    if zero_mask(&dv) != 0 {
        return Err(Error::InvalidInput);
    }
    let mut q = SecretLimbs::zeroed(wa);
    let mut r = SecretLimbs::zeroed(wd + 1);
    let mut t = SecretLimbs::zeroed(wd + 1);
    for i in (0..wa * 64).rev() {
        // r ← 2r + bit i of a (r < d before, so 2r + 1 < 2d fits in wd + 1
        // limbs).
        let mut carry = x.get(i / 64).map_or(0, |w| (w >> (i % 64)) & 1);
        for w in r.iter_mut() {
            let next = *w >> 63;
            *w = (*w << 1) | carry;
            carry = next;
        }
        t.copy_from_slice(&r);
        let ge = !mask_bit(sub_assign(&mut t, &dv));
        select(&mut r, &t, ge);
        if let Some(qw) = q.get_mut(i / 64) {
            *qw |= (ge & 1) << (i % 64);
        }
    }
    let sa = mask(a.negative) & !zero_mask(&x);
    let sd = mask(d.negative);
    let qneg = (sa ^ sd) & !zero_mask(&q);
    let rneg = sa & !zero_mask(&r);
    Ok((
        CtInt {
            magnitude: bytes_of(&q),
            negative: qneg & 1 == 1,
        },
        CtInt {
            magnitude: bytes_of(r.get(..wd).unwrap_or(&[])),
            negative: rneg & 1 == 1,
        },
    ))
}

/// Comparison of absolute values (`BN_ucmp`), constant time.
#[must_use]
pub fn cmp_magnitude(a: &[u8], b: &[u8]) -> Ordering {
    let w = words(a.len().max(b.len()));
    let (x, y) = (limbs(a, w), limbs(b, w));
    let lt = lt_mask(&x, &y) & 1;
    let gt = lt_mask(&y, &x) & 1;
    // −1, 0 or 1 without branch.
    let v = i64::from(gt as u8) - i64::from(lt as u8);
    v.cmp(&0)
}

/// Signed comparison (`BN_cmp`), constant time (zero is never negative).
#[must_use]
pub fn cmp(a: Operand<'_>, b: Operand<'_>) -> Ordering {
    let w = words(a.magnitude.len().max(b.magnitude.len()));
    let (x, y) = (limbs(a.magnitude, w), limbs(b.magnitude, w));
    let sa = (mask(a.negative) & mask_nonzero(x.iter().fold(0, |acc, &v| acc | v))) & 1;
    let sb = (mask(b.negative) & mask_nonzero(y.iter().fold(0, |acc, &v| acc | v))) & 1;
    let lt = lt_mask(&x, &y) & 1;
    let gt = lt_mask(&y, &x) & 1;
    let u = gt as i64 - lt as i64;
    // s = +1 for a ≥ 0, −1 for a < 0.
    let s = 1 - 2 * sa as i64;
    let differ = (sa ^ sb) as i64;
    let v = differ * s + (1 - differ) * s * u;
    v.cmp(&0)
}

/// Bit `n` of the absolute value (`BN_is_bit_set`): the index is public,
/// the bit read is not branched on. Beyond the width: 0.
#[must_use]
pub fn bit(magnitude: &[u8], n: usize) -> bool {
    let len = magnitude.len();
    let byte = n / 8;
    if byte >= len {
        return false;
    }
    magnitude
        .get(len - 1 - byte)
        .is_some_and(|b| (b >> (n % 8)) & 1 == 1)
}

/// Bits of `b` moved up by `n` places (`BN_lshift`); the shift count is
/// public, the time depends on it and on the operand length only.
///
/// # Errors
///
/// [`Error::InvalidLength`] if the operand or the result exceeds
/// [`MAX_BYTES`].
pub fn shl(a: Operand<'_>, n: usize) -> Result<CtInt, Error> {
    check(&a)?;
    let (skip, bits) = (n / 8, n % 8);
    let width = a.magnitude.len().saturating_add(skip).saturating_add(1);
    if width > MAX_BYTES {
        return Err(Error::InvalidLength);
    }
    let mut out = vec![0u8; width];
    for (i, &b) in a.magnitude.iter().enumerate() {
        let [hi, lo] = (u16::from(b) << bits).to_be_bytes();
        if let Some(d) = out.get_mut(i) {
            *d |= hi;
        }
        if let Some(d) = out.get_mut(i + 1) {
            *d |= lo;
        }
    }
    Ok(signed(out, a.negative))
}

/// Bits of `a` moved down by `n` places (`BN_rshift`): the absolute value
/// is truncated, the sign kept (zero is never negative). The shift count is
/// public.
///
/// # Errors
///
/// [`Error::InvalidLength`] beyond [`MAX_BYTES`].
pub fn shr(a: Operand<'_>, n: usize) -> Result<CtInt, Error> {
    check(&a)?;
    let (skip, bits) = (n / 8, n % 8);
    let kept = a.magnitude.len().saturating_sub(skip);
    let mut out = Vec::with_capacity(kept);
    let mut high = 0u8;
    for &b in a.magnitude.iter().take(kept) {
        out.push((u16::from_be_bytes([high, b]) >> bits) as u8);
        high = b;
    }
    Ok(signed(out, a.negative))
}

/// Absolute value with bit `n` set (`BN_set_bit`): the index is public.
///
/// # Errors
///
/// [`Error::InvalidLength`] if the operand or the bit is beyond
/// [`MAX_BYTES`].
pub fn set_bit(a: Operand<'_>, n: usize) -> Result<CtInt, Error> {
    check(&a)?;
    let width = a.magnitude.len().max(n / 8 + 1);
    if width > MAX_BYTES {
        return Err(Error::InvalidLength);
    }
    let mut out = vec![0u8; width];
    if let Some(d) = out.get_mut(width - a.magnitude.len()..) {
        d.copy_from_slice(a.magnitude);
    }
    if let Some(d) = out.get_mut(width - 1 - n / 8) {
        *d |= 1 << (n % 8);
    }
    Ok(signed(out, a.negative))
}

/// Result with the sign `negative` (cleared for zero, without branching on
/// the value).
fn signed(magnitude: Vec<u8>, negative: bool) -> CtInt {
    let any = magnitude.iter().fold(0u64, |acc, &b| acc | u64::from(b));
    CtInt {
        negative: mask(negative) & mask_nonzero(any) & 1 == 1,
        magnitude,
    }
}

/// Top bits imposed by [`random`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopBits {
    /// None: the value may be shorter than requested.
    Any,
    /// The most significant bit: exactly the requested size.
    One,
    /// The two most significant bits.
    Two,
}

/// Uniform integer of at most `bits` bits from the private random
/// generator (`BN_rand`), with the `top` bits imposed and, if `odd`, the
/// lowest bit set.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `bits` is too small for the bits imposed;
/// [`Error::InvalidLength`] beyond [`MAX_BYTES`]; [`Error::EntropySource`]
/// if the generator fails.
pub fn random(bits: usize, top: TopBits, odd: bool) -> Result<CtInt, Error> {
    if (bits == 0 && (top != TopBits::Any || odd)) || (bits == 1 && top == TopBits::Two) {
        return Err(Error::InvalidParameter);
    }
    let len = bits.div_ceil(8);
    if len > MAX_BYTES {
        return Err(Error::InvalidLength);
    }
    // Built first, so that the buffer is wiped on every path.
    let mut out = CtInt {
        magnitude: vec![0u8; len],
        negative: false,
    };
    crate::rand::priv_bytes(&mut out.magnitude)?;
    if let Some(b) = out.magnitude.first_mut() {
        *b &= 0xff >> (len * 8 - bits);
    }
    let imposed = match top {
        TopBits::Any => 0,
        TopBits::One => 1,
        TopBits::Two => 2,
    };
    for bit in (0..imposed).filter_map(|i| bits.checked_sub(1 + i)) {
        if let Some(b) = out.magnitude.get_mut(len - 1 - bit / 8) {
            *b |= 1 << (bit % 8);
        }
    }
    if odd && let Some(b) = out.magnitude.last_mut() {
        *b |= 1;
    }
    Ok(out)
}

/// Probabilistic primality test (`BN_is_prime_ex`): the sieve and the
/// Miller–Rabin rounds (random bases) of the RSA key generation, with at
/// least the 64 rounds (128 above 2048 bits) OpenSSL imposes.
///
/// **Variable time**, like every primality test here: the duration reveals
/// why a composite was rejected and the size of the candidate.
///
/// # Errors
///
/// [`Error::InvalidLength`] beyond [`MAX_BYTES`]; [`Error::EntropySource`]
/// if the random generator fails.
pub fn is_probable_prime(magnitude: &[u8], rounds: usize) -> Result<bool, Error> {
    if magnitude.len() > MAX_BYTES {
        return Err(Error::InvalidLength);
    }
    let n = limbs(magnitude, words(magnitude.len()));
    let floor = if crate::bigint::bit_len_vartime(&n) > 2048 {
        128
    } else {
        64
    };
    crate::bigint::is_probable_prime(&n, rounds.max(floor))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn op(v: i128) -> (Vec<u8>, bool) {
        let m = v.unsigned_abs().to_be_bytes().to_vec();
        let start = m.iter().position(|&b| b != 0).unwrap_or(m.len());
        (m[start..].to_vec(), v < 0)
    }

    fn val(c: &CtInt) -> i128 {
        let mut m = [0u8; 16];
        let mag = c.magnitude();
        let start = mag.iter().position(|&b| b != 0).unwrap_or(mag.len());
        let mag = &mag[start..];
        m[16 - mag.len()..].copy_from_slice(mag);
        let v = u128::from_be_bytes(m) as i128;
        if c.is_negative() { -v } else { v }
    }

    fn o((m, n): &(Vec<u8>, bool)) -> Operand<'_> {
        Operand {
            magnitude: m,
            negative: *n,
        }
    }

    #[test]
    fn known_answers() {
        let samples: [i128; 12] = [
            0,
            1,
            -1,
            7,
            -7,
            255,
            256,
            -65_537,
            0x1234_5678_9abc_def0,
            -0x0fed_cba9_8765_4321_0011,
            i64::MAX as i128,
            -(u64::MAX as i128) * 3,
        ];
        for &a in &samples {
            for &b in &samples {
                let (x, y) = (op(a), op(b));
                assert_eq!(val(&sub(o(&x), o(&y)).unwrap()), a - b, "{a} - {b}");
                assert_eq!(val(&add(o(&x), o(&y)).unwrap()), a + b, "{a} + {b}");
                assert_eq!(cmp(o(&x), o(&y)), a.cmp(&b), "cmp {a} {b}");
                assert_eq!(cmp_magnitude(&x.0, &y.0), a.abs().cmp(&b.abs()));
                if b == 0 {
                    assert!(div_rem(o(&x), o(&y)).is_err());
                } else {
                    let (q, r) = div_rem(o(&x), o(&y)).unwrap();
                    assert_eq!(val(&q), a / b, "{a} / {b}");
                    assert_eq!(val(&r), a % b, "{a} % {b}");
                }
            }
        }
        // Zero never comes out negative.
        let one = op(1);
        let r = sub(o(&one), o(&one)).unwrap();
        assert!(!r.is_negative());
    }

    #[test]
    fn shifts_and_set_bit() {
        for v in [0i128, 1, -1, 0xF0F1, -0x1234_5678_9abc, i64::MAX as i128] {
            let x = op(v);
            for n in [0usize, 1, 7, 8, 9, 31, 47, 60] {
                assert_eq!(val(&shl(o(&x), n).unwrap()), v << n, "{v} << {n}");
                let want = (v.abs() >> n) * v.signum();
                assert_eq!(val(&shr(o(&x), n).unwrap()), want, "{v} >> {n}");
                let set = v.abs() | (1 << n);
                let want = if v < 0 { -set } else { set };
                assert_eq!(val(&set_bit(o(&x), n).unwrap()), want, "{v} | 2^{n}");
            }
        }
        let zero = op(0);
        assert!(!shr(o(&op(-3)), 2).unwrap().is_negative());
        assert!(shr(o(&zero), 100_000).unwrap().magnitude().is_empty());
        assert!(shl(o(&op(1)), MAX_BYTES * 8).is_err());
        assert!(set_bit(o(&zero), MAX_BYTES * 8).is_err());
        assert!(shl(o(&op(1)), usize::MAX).is_err());
    }

    #[test]
    fn random_shapes() {
        for bits in [1usize, 2, 7, 8, 9, 64, 65, 511] {
            for (top, need) in [(TopBits::Any, 0), (TopBits::One, 1), (TopBits::Two, 2)] {
                for odd in [false, true] {
                    let r = random(bits, top, odd);
                    if bits < need {
                        assert_eq!(r.unwrap_err(), Error::InvalidParameter);
                        continue;
                    }
                    let r = r.unwrap();
                    assert!(!bit(r.magnitude(), bits), "{bits}");
                    for i in 0..need {
                        assert!(bit(r.magnitude(), bits - 1 - i), "{bits} {top:?}");
                    }
                    assert!(!odd || bit(r.magnitude(), 0));
                }
            }
        }
        assert!(
            random(0, TopBits::Any, false)
                .unwrap()
                .magnitude()
                .is_empty()
        );
        assert!(random(0, TopBits::One, false).is_err());
        assert!(random(0, TopBits::Any, true).is_err());
        assert!(random(MAX_BYTES * 8 + 1, TopBits::Any, false).is_err());
    }

    #[test]
    fn primality() {
        for (v, want) in [
            (0u32, false),
            (1, false),
            (2, true),
            (97, true),
            (561, false),
        ] {
            assert_eq!(is_probable_prime(&v.to_be_bytes(), 0).unwrap(), want, "{v}");
        }
        // 2^127 − 1 (prime) and 2^128 − 1 (composite).
        let mut m127 = [0xffu8; 16];
        m127[0] = 0x7f;
        assert!(is_probable_prime(&m127, 1).unwrap());
        assert!(!is_probable_prime(&[0xff; 16], 1).unwrap());
    }

    #[test]
    fn bits_and_widths() {
        let m = [0x80u8, 0x01];
        assert!(bit(&m, 0));
        assert!(!bit(&m, 1));
        assert!(bit(&m, 15));
        assert!(!bit(&m, 16));
        assert!(!bit(&[], 0));
        // Width fixed by the operands, not by the values.
        let big = [0u8; 40];
        let r = sub(
            Operand {
                magnitude: &big,
                negative: false,
            },
            Operand {
                magnitude: &[1],
                negative: false,
            },
        )
        .unwrap();
        assert_eq!(r.magnitude().len(), 48);
        // Large division: (2^512 − 1) / (2^256 − 1) = 2^256 + 1, remainder 0.
        let a = [0xffu8; 64];
        let d = [0xffu8; 32];
        let (q, r) = div_rem(
            Operand {
                magnitude: &a,
                negative: false,
            },
            Operand {
                magnitude: &d,
                negative: false,
            },
        )
        .unwrap();
        let qm = q.magnitude();
        assert_eq!(qm[qm.len() - 1], 1);
        assert_eq!(qm[qm.len() - 33], 1);
        assert_eq!(qm.iter().map(|&b| u32::from(b)).sum::<u32>(), 2);
        assert!(r.magnitude().iter().all(|&b| b == 0));
    }
}
