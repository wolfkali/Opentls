//! Multiprecision integers for RSA and DH, **constant time** with respect to
//! values (only lengths, which are public, affect control flow).
//!
//! # Representation (DOD)
//!
//! An integer is a fixed-length little-endian slice of `u64` limbs
//! (`&[u64]` / `&mut [u64]`): no normalization, no opaque type, functions work
//! in place on the caller's buffers. [`Monty`] holds the Montgomery context of
//! an odd modulus (precomputed `R² mod n` and `−n⁻¹ mod 2⁶⁴`).
//!
//! Masks are `u64` values equal to `0` or `u64::MAX`.
//!
//! Implementation choices (§1.7):
//! - Montgomery multiplication by finely integrated product scanning (FIPS,
//!   Koç–Acar–Kaliski 1996): constant-length kernels for 256–4096 bits, two
//!   interleaved column accumulators (≈ 20 % better than CIOS, measured);
//!   squarings at these sizes use the same kernel (a dedicated squaring, with
//!   its non-interleaved reduction chain, was not faster); generic CIOS and
//!   dedicated squaring for other lengths; scratch buffers supplied by the
//!   caller and wiped once at the end of the operation, not on every product;
//! - rejected (measured or analysed): one-level Karatsuba followed by a
//!   separate reduction (2048 bits: 1.6 µs vs 1.3 µs for integrated scanning;
//!   the separate reduction loses the interleaving); "almost" Montgomery
//!   (skipping the final subtraction requires `R > 4n`, hence one more limb,
//!   since RSA/DH moduli have their top bit set);
//! - interleaved CRT exponentiations (`pow_pair`);
//! - fixed-window exponentiation (4 or 5 bits) with selection by a full scan
//!   of the table (against cache attacks such as CacheBleed), like
//!   BoringSSL/BearSSL;
//! - Jacobi symbol (public data): batches of 62 exact "posdivsteps"
//!   (Bernstein–Yang, Wuille's positive variant, libsecp256k1), with fallback
//!   to an exact binary algorithm (fused subtract-and-shift, active lengths);
//! - modular inverse and GCD: Pornin's *bingcd* (2020, Bernstein–Yang
//!   *safegcd* family), constant time, much faster than the classic binary GCD
//!   with `2·bits` iterations (comparison: ignored micro-benchmark test in
//!   `oracle_tests`);
//! - primality: trial division by groups of small primes (64-bit products)
//!   then Miller–Rabin (64 or 128 rounds, like OpenSSL 3); independent
//!   candidates (FIPS 186-5, BoringSSL) rather than OpenSSL's slightly biased
//!   incremental sieve.
//!
//! Validation: unit tests (`small_inverse_and_pow`, `inverse_mod_pow2`,
//! `bytes_round_trip`), `oracle_tests` (comparison with Python integers),
//! and indirectly `tests/rsa_oracles.rs` and `tests/ffc_oracles.rs`; constant
//! time: `examples/ct_audit` (`rsa` section).

mod prime;
mod rfc6979;
mod safegcd;
mod strength;

pub(crate) use rfc6979::{bits2int as rfc6979_bits2int, rfc6979_k};

pub(crate) use strength::ifc_ffc_security_bits;

pub(crate) use prime::{is_probable_prime, mr_rounds, random_prime};

use crate::Error;
use crate::secret::SecretLimbs;
use crate::sys::zeroize;
use crate::util::SliceExt;

/// Maximum modulus size: 16384 bits (RSA, like OpenSSL).
pub(crate) const MAX_LIMBS: usize = 256;

// ---------------------------------------------------------------------------
// Limb primitives
// ---------------------------------------------------------------------------

/// `acc + a·b + carry` on 128 bits → (low limb, high limb). Cannot overflow:
/// `(2⁶⁴−1)² + 2·(2⁶⁴−1) < 2¹²⁸`.
#[inline(always)]
pub(crate) fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = u128::from(acc) + u128::from(a) * u128::from(b) + u128::from(carry);
    (t as u64, (t >> 64) as u64)
}

/// Addition with carry-in → (sum, carry ∈ {0, 1}).
#[inline(always)]
pub(crate) fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = u128::from(a) + u128::from(b) + u128::from(carry);
    (t as u64, (t >> 64) as u64)
}

/// Subtraction with borrow-in → (difference, borrow ∈ {0, 1}).
#[inline(always)]
pub(crate) fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = u128::from(a)
        .wrapping_sub(u128::from(b))
        .wrapping_sub(u128::from(borrow));
    (t as u64, ((t >> 64) as u64) & 1)
}

/// Mask `u64::MAX` if `x != 0`.
#[inline(always)]
pub(crate) fn mask_nonzero(x: u64) -> u64 {
    0u64.wrapping_sub((x | x.wrapping_neg()) >> 63)
}

/// Mask `u64::MAX` if `bit == 1` (bit ∈ {0, 1}).
#[inline(always)]
pub(crate) fn mask_bit(bit: u64) -> u64 {
    0u64.wrapping_sub(bit & 1)
}

// ---------------------------------------------------------------------------
// Slice operations (public lengths)
// ---------------------------------------------------------------------------

/// `a ← a + b` (b may be shorter); returns the carry.
pub(crate) fn add_assign(a: &mut [u64], b: &[u64]) -> u64 {
    let mut carry = 0;
    let mut bs = b.iter();
    for x in a.iter_mut() {
        let y = bs.next().copied().unwrap_or(0);
        (*x, carry) = adc(*x, y, carry);
    }
    carry
}

/// `a ← a − b` (b may be shorter); returns the borrow (0 or 1).
pub(crate) fn sub_assign(a: &mut [u64], b: &[u64]) -> u64 {
    let mut borrow = 0;
    let mut bs = b.iter();
    for x in a.iter_mut() {
        let y = bs.next().copied().unwrap_or(0);
        (*x, borrow) = sbb(*x, y, borrow);
    }
    borrow
}

/// `a ← a + (b & mask)`; returns the carry.
pub(crate) fn cond_add(a: &mut [u64], b: &[u64], mask: u64) -> u64 {
    let mut carry = 0;
    let mut bs = b.iter();
    for x in a.iter_mut() {
        let y = bs.next().copied().unwrap_or(0) & mask;
        (*x, carry) = adc(*x, y, carry);
    }
    carry
}

/// `dst ← mask ? src : dst`.
#[inline]
pub(crate) fn select(dst: &mut [u64], src: &[u64], mask: u64) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= (*d ^ s) & mask;
    }
}

/// Mask "`a < b`" (same length or `b` shorter).
pub(crate) fn lt_mask(a: &[u64], b: &[u64]) -> u64 {
    let mut borrow = 0;
    let mut bs = b.iter();
    for &x in a {
        let y = bs.next().copied().unwrap_or(0);
        (_, borrow) = sbb(x, y, borrow);
    }
    // Limbs of `b` beyond `a`: `a < b` if any of them is nonzero.
    let rest = bs.fold(0u64, |acc, &y| acc | y);
    mask_bit(borrow) | mask_nonzero(rest)
}

/// Mask "`a == 0`".
pub(crate) fn zero_mask(a: &[u64]) -> u64 {
    !mask_nonzero(a.iter().fold(0, |acc, &x| acc | x))
}

/// Mask "`a == b`" (arbitrary lengths).
pub(crate) fn eq_mask(a: &[u64], b: &[u64]) -> u64 {
    let n = a.len().max(b.len());
    let mut diff = 0;
    for i in 0..n {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    !mask_nonzero(diff)
}

/// Shift right by one bit; `top` (0/1) enters at the top.
pub(crate) fn shr1(a: &mut [u64], top: u64) {
    let mut carry = top & 1;
    for x in a.iter_mut().rev() {
        let next = *x & 1;
        *x = (*x >> 1) | (carry << 63);
        carry = next;
    }
}

/// `out ← a · b` (schoolbook); `out` must have at least `a.len() + b.len()`
/// limbs (the excess is zeroed).
pub(crate) fn mul_wide(a: &[u64], b: &[u64], out: &mut [u64]) {
    out.fill(0);
    for (i, &bi) in b.iter().enumerate() {
        let mut carry = 0;
        let row = out.get_mut(i..).unwrap_or(&mut []);
        let mut cells = row.iter_mut();
        for &aj in a {
            if let Some(c) = cells.next() {
                (*c, carry) = mac(*c, aj, bi, carry);
            }
        }
        if let Some(c) = cells.next() {
            *c = carry;
        }
    }
}

/// Number of significant bits (variable time: public values).
pub(crate) fn bit_len_vartime(a: &[u64]) -> usize {
    for (i, &x) in a.iter().enumerate().rev() {
        if x != 0 {
            return 64 * i + 64 - x.leading_zeros() as usize;
        }
    }
    0
}

/// Bit `i` of `a` (public index).
#[inline]
pub(crate) fn bit(a: &[u64], i: usize) -> u64 {
    a.get(i / 64).map_or(0, |w| (w >> (i % 64)) & 1)
}

/// Loads a big-endian integer into `out` (zeroed beyond).
///
/// # Errors
///
/// [`Error::InvalidLength`] if the value does not fit in `out`.
pub(crate) fn from_be_bytes(bytes: &[u8], out: &mut [u64]) -> Result<(), Error> {
    out.fill(0);
    // Leading zero bytes ignored (public length).
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let bytes = bytes.get(start..).unwrap_or(&[]);
    if bytes.len() > out.len() * 8 {
        return Err(Error::InvalidLength);
    }
    for (i, &b) in bytes.iter().rev().enumerate() {
        if let Some(w) = out.get_mut(i / 8) {
            *w |= u64::from(b) << (8 * (i % 8));
        }
    }
    Ok(())
}

/// Writes `a` big-endian on exactly `out.len()` bytes.
///
/// # Errors
///
/// [`Error::InvalidLength`] if the value does not fit.
pub(crate) fn to_be_bytes(a: &[u64], out: &mut [u8]) -> Result<(), Error> {
    let mut overflow = 0u64;
    for (i, &w) in a.iter().enumerate() {
        for k in 0..8 {
            let byte = (w >> (8 * k)) as u8;
            let pos = 8 * i + k;
            match out.len().checked_sub(pos + 1).and_then(|p| out.get_mut(p)) {
                Some(o) => *o = byte,
                None => overflow |= u64::from(byte),
            }
        }
    }
    for pos in a.len() * 8..out.len() {
        if let Some(o) = out.len().checked_sub(pos + 1).and_then(|p| out.get_mut(p)) {
            *o = 0;
        }
    }
    if overflow != 0 {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// Number of limbs needed for `bits` bits.
#[inline]
pub(crate) const fn limbs_for_bits(bits: usize) -> usize {
    bits.div_ceil(64)
}

/// Copies `src` onto `len` limbs (truncated or padded), into a buffer wiped
/// on drop.
pub(crate) fn resized(src: &[u64], len: usize) -> SecretLimbs {
    SecretLimbs::resized(src, len)
}

/// Inverse of `a` (odd) mod 2⁶⁴, by Newton iteration.
pub(crate) fn inv_mod_2_64(a: u64) -> u64 {
    let mut x = a; // correct to 3 bits for odd a
    for _ in 0..5 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
    }
    x
}

/// `out ← a⁻¹ mod 2^(64·out.len())` for odd `a` (Newton, constant
/// time).
pub(crate) fn inv_mod_pow2(a: &[u64], out: &mut [u64]) {
    let len = out.len();
    let a = resized(a, len);
    out.fill(0);
    if let Some(o) = out.first_mut() {
        *o = inv_mod_2_64(a.first().copied().unwrap_or(1));
    }
    // x ← x·(2 − a·x) doubles the precision each iteration.
    let mut prod = SecretLimbs::zeroed(2 * len);
    let mut t = SecretLimbs::zeroed(len);
    let mut prec = 64;
    while prec < 64 * len {
        mul_wide(&a, out, &mut prod);
        // t = 2 − a·x (mod 2^k)
        t.fill(0);
        if let Some(w) = t.first_mut() {
            *w = 2;
        }
        sub_assign(&mut t, prod.get(..len).unwrap_or(&[]));
        mul_wide(out, &t, &mut prod);
        out.copy_clamped(prod.get(..len).unwrap_or(&[]));
        prec *= 2;
    }
}

// ---------------------------------------------------------------------------
// Montgomery
// ---------------------------------------------------------------------------

/// Montgomery context for an odd modulus `n` (R = 2^(64·L)).
#[derive(Clone)]
pub(crate) struct Monty {
    /// Modulus (odd); a secret copy, since it may be a prime factor.
    n: SecretLimbs,
    /// −n⁻¹ mod 2⁶⁴.
    n0: u64,
    /// −n⁻¹ mod 2²⁵⁶ for the dedicated kernel (`arch::mont_hw`), else empty;
    /// wiped like `n`, whose low words it reveals.
    nn: SecretLimbs,
    /// R² mod n.
    rr: SecretLimbs,
    /// `2^(104·L) mod n` for the hardware exponentiation path (radix 2⁵²),
    /// computed on first use then reused (an RSA key serves many operations).
    hw_rr: std::sync::OnceLock<Option<SecretLimbs>>,
}

impl Monty {
    /// Builds the context. L is the length of `n` without its leading zero limbs
    /// (public length).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if `n` is even, ≤ 1, or too large.
    pub(crate) fn new(n: &[u64]) -> Result<Self, Error> {
        let len = limbs_for_bits(bit_len_vartime(n));
        if len == 0 || len > MAX_LIMBS || n.first().is_none_or(|w| w & 1 == 0) {
            return Err(Error::InvalidInput);
        }
        if len == 1 && n.first() == Some(&1) {
            return Err(Error::InvalidInput);
        }
        let n = resized(n, len);
        let n0 = inv_mod_2_64(n.first().copied().unwrap_or(1)).wrapping_neg();
        let mut nn = SecretLimbs::zeroed(if crate::arch::mont_hw(len) { 4 } else { 0 });
        if !nn.is_empty() {
            // −x = 0 − x.
            let mut inv = SecretLimbs::zeroed(4);
            inv_mod_pow2(&n, &mut inv);
            sub_assign(&mut nn, &inv);
        }
        // R² mod n by repeated doubling of 1 (2·64·L times).
        let mut x = SecretLimbs::zeroed(len);
        if let Some(w) = x.first_mut() {
            *w = 1;
        }
        let mut t = SecretLimbs::zeroed(len);
        for _ in 0..2 * 64 * len {
            let carry = add_assign_self_double(&mut x);
            t.copy_clamped(&x);
            let borrow = sub_assign(&mut t, &n);
            // x ≥ n (or overflow) ⇒ keep x − n.
            select(&mut x, &t, mask_nonzero(carry) | !mask_bit(borrow));
        }
        Ok(Self {
            n,
            n0,
            nn,
            rr: x,
            hw_rr: std::sync::OnceLock::new(),
        })
    }

    /// Length L in words.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.n.len()
    }

    /// The modulus.
    #[inline]
    pub(crate) fn modulus(&self) -> &[u64] {
        &self.n
    }

    /// `out ← a·b·R⁻¹ mod n` (CIOS). Requires `a < R`, `b < n`; result < n.
    /// Scratch buffers on the stack up to 32 limbs, heap-allocated beyond; hot
    /// loops use [`Monty::mul_with`].
    pub(crate) fn mul(&self, a: &[u64], b: &[u64], out: &mut [u64]) {
        let len = self.len();
        if len <= 32 {
            let mut scratch = [0u64; 64];
            self.mul_with(a, b, out, &mut scratch);
            zeroize(&mut scratch);
        } else {
            let mut scratch = SecretLimbs::zeroed(2 * len);
            self.mul_with(a, b, out, &mut scratch);
            zeroize(&mut scratch);
        }
    }

    /// Like [`Monty::mul`], with a scratch buffer of at least `2·L` limbs
    /// supplied by the caller (neither zeroed nor wiped here).
    ///
    /// aarch64: dedicated kernel (`arch::mont_mul_hw`). Otherwise, common sizes
    /// (256 to 4096 bits) go through a constant-length kernel
    /// ([`mont_mul_fixed`]) that the compiler unrolls; others through the generic
    /// kernel.
    pub(crate) fn mul_with(&self, a: &[u64], b: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        if let Some(nn) = self.nn.first_chunk()
            && crate::arch::mont_mul_hw(a, b, &self.n, nn, out, scratch)
        {
            return;
        }
        self.mul_with_portable(a, b, out, scratch);
    }

    /// [`Monty::mul_with`] without the dedicated kernel (reference of its
    /// tests).
    fn mul_with_portable(&self, a: &[u64], b: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        macro_rules! fixed {
            ($($l:literal),*) => {
                match self.len() {
                    $($l => {
                        let (sm, st) = scratch.split_at_mut_clamped($l.min(scratch.len()));
                        if let (Ok(a), Ok(b), Ok(n), Ok(o), Ok(m), Some(Ok(t))) = (
                            <&[u64; $l]>::try_from(a),
                            <&[u64; $l]>::try_from(b),
                            <&[u64; $l]>::try_from(&*self.n),
                            <&mut [u64; $l]>::try_from(&mut *out),
                            <&mut [u64; $l]>::try_from(sm),
                            st.get_mut(..$l).map(<&mut [u64; $l]>::try_from),
                        ) {
                            mont_mul_fixed(a, b, n, self.n0, o, m, t);
                            return;
                        }
                    })*
                    _ => {}
                }
            };
        }
        fixed!(4, 5, 6, 8, 9, 12, 16, 24, 32, 48, 64);
        self.mul_with_generic(a, b, out, scratch);
    }

    /// Generic CIOS kernel (any length).
    fn mul_with_generic(&self, a: &[u64], b: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        let len = self.len();
        let (t, rest) = scratch.split_at_mut_clamped(len.min(scratch.len()));
        let mut t: &mut [u64] = t;
        let mut u: &mut [u64] = rest.get_mut(..len).unwrap_or(&mut []);
        t.fill(0);
        let mut hi0 = 0u64;
        for &bi in b.iter().take(len) {
            let mut carry = 0;
            for (tj, &aj) in t.iter_mut().zip(a) {
                (*tj, carry) = mac(*tj, aj, bi, carry);
            }
            (hi0, carry) = adc(hi0, carry, 0);
            let hi1 = carry;
            let t0 = t.first().copied().unwrap_or(0);
            let m = t0.wrapping_mul(self.n0);
            let (_, mut carry) = mac(t0, m, self.n.first().copied().unwrap_or(0), 0);
            // u[j−1] = t[j] + m·n[j] + carry.
            for ((uj, &tj), &nj) in u
                .iter_mut()
                .zip(t.iter().skip(1))
                .zip(self.n.iter().skip(1))
            {
                (*uj, carry) = mac(tj, m, nj, carry);
            }
            let (last, c) = adc(hi0, carry, 0);
            if let Some(ul) = u.last_mut() {
                *ul = last;
            }
            hi0 = hi1 + c;
            core::mem::swap(&mut t, &mut u);
        }
        out.copy_clamped(t);
        // Final conditional subtraction.
        u.copy_clamped(t);
        let borrow = sub_assign(u, &self.n);
        select(out, u, mask_nonzero(hi0) | !mask_bit(borrow));
    }

    /// `out ← a²·R⁻¹ mod n`, `a < n`: squaring via doubled cross products
    /// (L(L+1)/2 multiplications) then a separate Montgomery reduction
    /// (L² multiplications), i.e. ≈ 25 % fewer than [`Monty::mul_with`].
    /// `scratch`: at least `2·L + 1` limbs.
    pub(crate) fn sqr_with(&self, a: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        if let Some(nn) = self.nn.first_chunk()
            && crate::arch::mont_sqr_hw(a, &self.n, nn, out, scratch)
        {
            return;
        }
        macro_rules! fixed {
            ($($l:literal),*) => {
                match self.len() {
                    $($l => {
                        let (sm, st) = scratch.split_at_mut_clamped($l.min(scratch.len()));
                        if let (Ok(a), Ok(n), Ok(o), Ok(m), Some(Ok(t))) = (
                            <&[u64; $l]>::try_from(a),
                            <&[u64; $l]>::try_from(&*self.n),
                            <&mut [u64; $l]>::try_from(&mut *out),
                            <&mut [u64; $l]>::try_from(sm),
                            st.get_mut(..$l).map(<&mut [u64; $l]>::try_from),
                        ) {
                            // Measured: at these sizes, the product with two
                            // interleaved accumulators beats a dedicated squaring
                            // (fewer products, but a non-interleaved
                            // dependency chain).
                            mont_mul_fixed(a, a, n, self.n0, o, m, t);
                            return;
                        }
                    })*
                    _ => {}
                }
            };
        }
        fixed!(4, 5, 6, 8, 9, 12, 16, 24, 32, 48, 64);
        self.sqr_with_generic(a, out, scratch);
    }

    /// Generic squaring (any length), see [`Monty::sqr_with`].
    fn sqr_with_generic(&self, a: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        let len = self.len();
        let Some(t) = scratch.get_mut(..2 * len + 1) else {
            return;
        };
        t.fill(0);
        // Cross products a_i·a_j (i < j), then ×2, then diagonal squares.
        for (i, &ai) in a.iter().enumerate().take(len) {
            let mut carry = 0;
            let row = t.get_mut(2 * i + 1..).unwrap_or(&mut []);
            let mut cells = row.iter_mut();
            for &aj in a.iter().take(len).skip(i + 1) {
                if let Some(c) = cells.next() {
                    (*c, carry) = mac(*c, ai, aj, carry);
                }
            }
            if let Some(c) = cells.next() {
                *c = carry;
            }
        }
        let mut top = 0;
        for w in t.iter_mut() {
            let next = *w >> 63;
            *w = (*w << 1) | top;
            top = next;
        }
        let mut carry = 0;
        for (i, &ai) in a.iter().enumerate().take(len) {
            let sq = u128::from(ai) * u128::from(ai);
            let (lo, hi) = (sq as u64, (sq >> 64) as u64);
            if let Some(c) = t.get_mut(2 * i) {
                (*c, carry) = adc(*c, lo, carry);
            }
            if let Some(c) = t.get_mut(2 * i + 1) {
                (*c, carry) = adc(*c, hi, carry);
            }
        }
        // Limb-by-limb Montgomery reduction (REDC).
        let mut extra = 0u64;
        for i in 0..len {
            let m = t.get(i).copied().unwrap_or(0).wrapping_mul(self.n0);
            let mut c = 0;
            let window = t.get_mut(i..).unwrap_or(&mut []);
            let mut cells = window.iter_mut();
            for &nj in &self.n {
                if let Some(x) = cells.next() {
                    (*x, c) = mac(*x, m, nj, c);
                }
            }
            if let Some(x) = cells.next() {
                let (v, c2) = adc(*x, c, extra);
                *x = v;
                extra = c2;
            }
        }
        let hi = t.get(len..2 * len).unwrap_or(&[]);
        out.copy_clamped(hi);
        let (u, _) = t.split_at_mut_clamped(len);
        u.copy_clamped(out);
        let borrow = sub_assign(u, &self.n);
        select(out, u, mask_nonzero(extra) | !mask_bit(borrow));
    }

    /// `out ← a·R mod n` (input in normal form, `a < R`).
    pub(crate) fn to_mont(&self, a: &[u64], out: &mut [u64]) {
        self.mul(a, &self.rr, out);
    }

    /// `out ← a·R⁻¹ mod n` (conversion out of Montgomery form).
    pub(crate) fn leave_mont(&self, a: &[u64], out: &mut [u64]) {
        let mut one = SecretLimbs::zeroed(self.len());
        if let Some(w) = one.first_mut() {
            *w = 1;
        }
        self.mul(a, &one, out);
    }

    /// R mod n (Montgomery's 1).
    pub(crate) fn one(&self) -> SecretLimbs {
        let mut one = SecretLimbs::zeroed(self.len());
        let mut r = SecretLimbs::zeroed(self.len());
        if let Some(w) = one.first_mut() {
            *w = 1;
        }
        self.to_mont(&one, &mut r);
        r
    }

    /// `out ← x mod n` for `x` of any length (Horner in Montgomery form,
    /// constant time).
    pub(crate) fn reduce(&self, x: &[u64], out: &mut [u64]) {
        let len = self.len();
        let mut acc = SecretLimbs::zeroed(len);
        let mut t = SecretLimbs::zeroed(len);
        let mut c = SecretLimbs::zeroed(len);
        let chunks = x.len().div_ceil(len);
        for k in (0..chunks).rev() {
            // acc ← acc·R + chunk·R  (Montgomery form of acc·R + chunk)
            self.mul(&acc.clone(), &self.rr, &mut acc);
            c.fill(0);
            for (d, s) in c.iter_mut().zip(x.iter().skip(k * len)) {
                *d = *s;
            }
            self.mul(&c, &self.rr, &mut t);
            self.add_mod(&mut acc, &t);
        }
        self.leave_mont(&acc, out);
    }

    /// `a ← (a + b) mod n` for `a, b < n`.
    pub(crate) fn add_mod(&self, a: &mut [u64], b: &[u64]) {
        let carry = add_assign(a, b);
        let mut t = a.to_vec();
        let borrow = sub_assign(&mut t, &self.n);
        select(a, &t, mask_nonzero(carry) | !mask_bit(borrow));
    }

    /// `a ← (a − b) mod n` for `a, b < n`.
    pub(crate) fn sub_mod(&self, a: &mut [u64], b: &[u64]) {
        let borrow = sub_assign(a, b);
        cond_add(a, &self.n, mask_bit(borrow));
    }

    /// `out ← base^exp mod n`, **constant time** (fixed 4-bit window, table
    /// selection by scan). `base < n` in normal form; every bit of `exp` (public
    /// length) is processed.
    pub(crate) fn pow(&self, base: &[u64], exp: &[u64], out: &mut [u64]) {
        // Hardware path (AVX-512 IFMA, 1,024 to 4,096 bits).
        if let Some(rr) = self.hw_rr() {
            let mut jobs = [crate::arch::ModexpJob {
                n: &self.n,
                rr,
                base,
                exp,
                out: &mut *out,
            }];
            if crate::arch::modexp_hw(&mut jobs) {
                return;
            }
        }
        self.pow_portable(base, exp, out);
    }

    /// `2^(104·L) mod n` for the hardware exponentiation path (radix 2⁵², `L`
    /// lanes), if it supports this modulus.
    fn hw_rr(&self) -> Option<&SecretLimbs> {
        self.hw_rr.get_or_init(|| self.compute_hw_rr()).as_ref()
    }

    /// Computation of [`Monty::hw_rr`].
    fn compute_hw_rr(&self) -> Option<SecretLimbs> {
        let l52 = crate::arch::modexp_lanes(self.len())?;
        let bits = 104 * l52;
        let mut x = SecretLimbs::zeroed(bits / 64 + 1);
        if let Some(w) = x.get_mut(bits / 64) {
            *w = 1 << (bits % 64);
        }
        let mut out = SecretLimbs::zeroed(self.len());
        self.reduce(&x, &mut out);
        Some(out)
    }

    /// [`Monty::pow`], portable core (reference for the equality tests against
    /// the hardware path).
    pub(crate) fn pow_portable(&self, base: &[u64], exp: &[u64], out: &mut [u64]) {
        let len = self.len();
        let bits = exp.len() * 64;
        // Fixed window: 5 bits beyond 512 exponent bits (32-entry table amortized),
        // 4 otherwise. The size depends on the (public) exponent length, never on
        // its value.
        let w = if bits > 512 { 5 } else { 4 };
        let entries = 1usize << w;
        let mut table = SecretLimbs::zeroed(entries * len);
        let one = self.one();
        if let Some(t0) = table.get_mut(..len) {
            t0.copy_clamped(&one);
        }
        let mut bm = SecretLimbs::zeroed(len);
        self.to_mont(base, &mut bm);
        let mut scratch = SecretLimbs::zeroed(2 * len + 1);
        for k in 1..entries {
            let (prev, cur) = table.split_at_mut_clamped(k * len);
            let prev = prev.get((k - 1) * len..).unwrap_or(&[]);
            if let Some(cur) = cur.get_mut(..len) {
                self.mul_with(prev, &bm, cur, &mut scratch);
            }
        }
        let mut acc = one;
        let mut tmp = SecretLimbs::zeroed(len);
        let mut entry = SecretLimbs::zeroed(len);
        let mut first = true;
        for win in (0..bits.div_ceil(w)).rev() {
            if !first {
                for _ in 0..w {
                    // Fixed-kernel lengths: `sqr_with` and `mul_with` use the
                    // same kernel. Generic lengths: the dedicated squaring
                    // only wins from 32 limbs up (measured).
                    // The dedicated kernel has a real squaring.
                    if len >= 32 || crate::arch::mont_hw(len) {
                        self.sqr_with(&acc, &mut tmp, &mut scratch);
                    } else {
                        self.mul_with(&acc, &acc, &mut tmp, &mut scratch);
                    }
                    acc.copy_clamped(&tmp);
                }
            }
            first = false;
            let idx = (0..w).fold(0u64, |v, b| v | (bit(exp, w * win + b) << b));
            // Constant-time selection: every entry is read.
            entry.fill(0);
            for (k, e) in table.chunks_exact(len).enumerate() {
                select(&mut entry, e, !mask_nonzero(k as u64 ^ idx));
            }
            self.mul_with(&acc, &entry, &mut tmp, &mut scratch);
            acc.copy_clamped(&tmp);
        }
        self.leave_mont(&acc, out);
    }

    /// Two **interleaved** constant-time exponentiations:
    /// `oa ← ba^ea mod a.n` and `ob ← bb^eb mod b.n` (RSA CRT). Each step
    /// (squaring, product by the table entry) is done for both moduli one after
    /// the other: the two independent dependency chains overlap in the CPU
    /// (instruction-level parallelism), instead of two successive
    /// exponentiations. Same guarantees as [`Monty::pow`] (fixed window,
    /// selection by scan). Requires moduli and exponents of equal lengths;
    /// otherwise, two calls to [`Monty::pow`].
    #[allow(clippy::too_many_arguments)] // two triples (base, exponent, output)
    pub(crate) fn pow_pair(
        a: &Self,
        ba: &[u64],
        ea: &[u64],
        oa: &mut [u64],
        b: &Self,
        bb: &[u64],
        eb: &[u64],
        ob: &mut [u64],
    ) {
        let len = a.len();
        if b.len() != len || ea.len() != eb.len() {
            a.pow(ba, ea, oa);
            b.pow(bb, eb, ob);
            return;
        }
        // Hardware path: both exponentiations interleaved.
        if let (Some(ra), Some(rb)) = (a.hw_rr(), b.hw_rr()) {
            let mut jobs = [
                crate::arch::ModexpJob {
                    n: &a.n,
                    rr: ra,
                    base: ba,
                    exp: ea,
                    out: &mut *oa,
                },
                crate::arch::ModexpJob {
                    n: &b.n,
                    rr: rb,
                    base: bb,
                    exp: eb,
                    out: &mut *ob,
                },
            ];
            if crate::arch::modexp_hw(&mut jobs) {
                return;
            }
        }
        let bits = ea.len() * 64;
        let w = if bits > 512 { 5 } else { 4 };
        let entries = 1usize << w;
        // Tables, accumulators and buffers of both moduli.
        let mut ta = SecretLimbs::zeroed(entries * len);
        let mut tb = SecretLimbs::zeroed(entries * len);
        let mut sa = SecretLimbs::zeroed(2 * len + 1);
        let mut sb = SecretLimbs::zeroed(2 * len + 1);
        for (m, base, table, scratch) in [(a, ba, &mut ta, &mut sa), (b, bb, &mut tb, &mut sb)] {
            let one = m.one();
            if let Some(t0) = table.get_mut(..len) {
                t0.copy_clamped(&one);
            }
            let mut bm = SecretLimbs::zeroed(len);
            m.to_mont(base, &mut bm);
            for k in 1..entries {
                let (prev, cur) = table.split_at_mut_clamped(k * len);
                let prev = prev.get((k - 1) * len..).unwrap_or(&[]);
                if let Some(cur) = cur.get_mut(..len) {
                    m.mul_with(prev, &bm, cur, scratch);
                }
            }
        }
        let (mut acc_a, mut acc_b) = (a.one(), b.one());
        let (mut tmp_a, mut tmp_b) = (SecretLimbs::zeroed(len), SecretLimbs::zeroed(len));
        let (mut ent_a, mut ent_b) = (SecretLimbs::zeroed(len), SecretLimbs::zeroed(len));
        let mut first = true;
        for win in (0..bits.div_ceil(w)).rev() {
            if !first {
                for _ in 0..w {
                    a.sqr_with(&acc_a, &mut tmp_a, &mut sa);
                    b.sqr_with(&acc_b, &mut tmp_b, &mut sb);
                    acc_a.copy_clamped(&tmp_a);
                    acc_b.copy_clamped(&tmp_b);
                }
            }
            first = false;
            let ia = (0..w).fold(0u64, |v, k| v | (bit(ea, w * win + k) << k));
            let ib = (0..w).fold(0u64, |v, k| v | (bit(eb, w * win + k) << k));
            ent_a.fill(0);
            ent_b.fill(0);
            for (k, (xa, xb)) in ta.chunks_exact(len).zip(tb.chunks_exact(len)).enumerate() {
                select(&mut ent_a, xa, !mask_nonzero(k as u64 ^ ia));
                select(&mut ent_b, xb, !mask_nonzero(k as u64 ^ ib));
            }
            a.mul_with(&acc_a, &ent_a, &mut tmp_a, &mut sa);
            b.mul_with(&acc_b, &ent_b, &mut tmp_b, &mut sb);
            acc_a.copy_clamped(&tmp_a);
            acc_b.copy_clamped(&tmp_b);
        }
        a.leave_mont(&acc_a, oa);
        b.leave_mont(&acc_b, ob);
    }

    /// `out ← base^exp mod n` in **variable** time (public exponent: RSA
    /// verification, exponent e).
    pub(crate) fn pow_vartime(&self, base: &[u64], exp: &[u64], out: &mut [u64]) {
        if let Some(rr) = self.hw_rr() {
            let mut job = crate::arch::ModexpJob {
                n: &self.n,
                rr,
                base,
                exp,
                out: &mut *out,
            };
            if crate::arch::modexp_vartime_hw(&mut job) {
                return;
            }
        }
        self.pow_vartime_portable(base, exp, out);
    }

    /// [`Monty::pow_vartime`], portable core.
    pub(crate) fn pow_vartime_portable(&self, base: &[u64], exp: &[u64], out: &mut [u64]) {
        let len = self.len();
        let mut bm = SecretLimbs::zeroed(len);
        self.to_mont(base, &mut bm);
        let mut acc = self.one();
        let mut tmp = SecretLimbs::zeroed(len);
        let mut scratch = SecretLimbs::zeroed(2 * len);
        for i in (0..bit_len_vartime(exp)).rev() {
            if crate::arch::mont_hw(len) {
                self.sqr_with(&acc, &mut tmp, &mut scratch);
            } else {
                self.mul_with(&acc, &acc, &mut tmp, &mut scratch);
            }
            if bit(exp, i) == 1 {
                self.mul_with(&tmp, &bm, &mut acc, &mut scratch);
            } else {
                acc.copy_clamped(&tmp);
            }
        }
        self.leave_mont(&acc, out);
    }

    /// Constant-time modular inverse: `out ← a⁻¹ mod n` and a success mask
    /// (`u64::MAX` if `gcd(a, n) = 1`). `a < n`.
    pub(crate) fn inv(&self, a: &[u64], out: &mut [u64]) -> u64 {
        inv_odd(a, &self.n, out)
    }
}

/// Three-limb column accumulator (`lo`, `mid`, `top`) for product scanning:
/// each 64 × 64-bit product is added with no row-by-row carry chain.
#[derive(Clone, Copy, Default)]
struct Acc {
    /// Low word.
    lo: u64,
    /// Middle limb.
    mid: u64,
    /// High limb (overflows).
    top: u64,
}

impl Acc {
    /// `acc += x·y`.
    #[inline(always)]
    fn add(&mut self, x: u64, y: u64) {
        let p = u128::from(x) * u128::from(y);
        let s = ((u128::from(self.mid) << 64) | u128::from(self.lo)).overflowing_add(p);
        self.lo = s.0 as u64;
        self.mid = (s.0 >> 64) as u64;
        self.top += u64::from(s.1);
    }
    /// `acc += o`.
    #[inline(always)]
    fn merge(&mut self, o: Self) {
        let (l, c) = adc(self.lo, o.lo, 0);
        let (m, c) = adc(self.mid, o.mid, c);
        self.lo = l;
        self.mid = m;
        self.top += o.top + c;
    }
    /// Moves to the next column (`acc ← acc / 2⁶⁴`).
    #[inline(always)]
    fn shift(&mut self) {
        self.lo = self.mid;
        self.mid = self.top;
        self.top = 0;
    }
}

/// End of column `k`: for `k < L`, computes `m_k` that cancels the low limb
/// and adds it; for `k ≥ L`, writes the result limb into `t`.
#[inline(always)]
fn column_end<const L: usize>(
    k: usize,
    acc: &mut Acc,
    n: &[u64; L],
    n0: u64,
    m: &mut [u64; L],
    t: &mut [u64; L],
) {
    if k < L {
        let mk = acc.lo.wrapping_mul(n0);
        if let Some(slot) = m.get_mut(k) {
            *slot = mk;
        }
        acc.add(mk, n.first().copied().unwrap_or(0));
    } else if let Some(slot) = t.get_mut(k - L) {
        *slot = acc.lo;
    }
    acc.shift();
}

/// Constant-length `L` Montgomery product by **finely integrated product
/// scanning** (FIPS, Koç–Acar–Kaliski 1996): column by column, the products
/// `a_j·b_{k−j}` and `m_j·n_{k−j}` accumulate, in the same loop, on two
/// independent accumulators (two short interleaved dependency chains instead
/// of CIOS's row-by-row carry chains).
///
/// `m`, `t`: caller's scratch buffers (the secret `m_j`, then the result
/// before subtraction); neither zeroed on return nor wiped here — wiping
/// happens once, at the end of the operation, on the caller's buffer,
/// instead of one wiping barrier per product. Requires `a < R`, `b < n`;
/// output `< n`. Constant time: no value-dependent branch or access (loop
/// bounds depend only on `L`).
#[inline(always)]
pub(crate) fn mont_mul_fixed<const L: usize>(
    a: &[u64; L],
    b: &[u64; L],
    n: &[u64; L],
    n0: u64,
    out: &mut [u64; L],
    m: &mut [u64; L],
    t: &mut [u64; L],
) {
    let g = |v: &[u64; L], i: usize| v.get(i).copied().unwrap_or(0);
    let mut acc = Acc::default();
    for k in 0..2 * L - 1 {
        let (mut x, mut y) = (Acc::default(), Acc::default());
        if k < L {
            for j in 0..k {
                x.add(g(a, j), g(b, k - j));
                y.add(g(m, j), g(n, k - j));
            }
            x.add(g(a, k), g(b, 0));
        } else {
            for j in k + 1 - L..L {
                x.add(g(a, j), g(b, k - j));
                y.add(g(m, j), g(n, k - j));
            }
        }
        acc.merge(x);
        acc.merge(y);
        column_end(k, &mut acc, n, n0, m, t);
    }
    // Column 2L − 1: carry only.
    if let Some(slot) = t.last_mut() {
        *slot = acc.lo;
    }
    final_sub(t, n, acc.mid, out);
}

/// Constant-time final Montgomery subtraction: `out ← t − n` if
/// `hi·2^(64L) + t ≥ n`, else `t` (one subtraction pass, one masked
/// selection).
#[inline(always)]
fn final_sub<const L: usize>(t: &[u64; L], n: &[u64; L], hi: u64, out: &mut [u64; L]) {
    let mut borrow = 0;
    for ((o, &ti), &ni) in out.iter_mut().zip(t).zip(n) {
        (*o, borrow) = sbb(ti, ni, borrow);
    }
    let keep_sub = mask_nonzero(hi) | !mask_bit(borrow);
    for (o, &ti) in out.iter_mut().zip(t) {
        *o = ti ^ ((ti ^ *o) & keep_sub);
    }
}

/// `x ← 2x`; returns the bit shifted out.
fn add_assign_self_double(x: &mut [u64]) -> u64 {
    let mut carry = 0;
    for w in x.iter_mut() {
        let next = *w >> 63;
        *w = (*w << 1) | carry;
        carry = next;
    }
    carry
}

/// Constant-time modular inverse for an odd modulus `n` (`a < n`): Pornin's
/// optimized binary GCD ([`safegcd::bingcd`]). Returns the success mask
/// (`gcd(a, n) = 1`); on failure, `out` holds a meaningless value.
pub(crate) fn inv_odd(a: &[u64], n: &[u64], out: &mut [u64]) -> u64 {
    let mut g = SecretLimbs::zeroed(n.len());
    safegcd::bingcd(a, n, &mut g, out)
}

/// GCD of `a` and odd `n`, in constant time.
pub(crate) fn gcd_odd(a: &[u64], n: &[u64], out: &mut [u64]) {
    let len = n.len().max(a.len());
    let ar = resized(a, len);
    let nr = resized(n, len);
    let mut g = SecretLimbs::zeroed(len);
    let mut inv = SecretLimbs::zeroed(len);
    safegcd::bingcd(&ar, &nr, &mut g, &mut inv);
    for (o, x) in out.iter_mut().zip(g.iter()) {
        *o = *x;
    }
}

/// `x mod m` for any nonzero modulus (constant-time bit-by-bit long division;
/// public sizes). Slow: reserved for one-off computations (parameter
/// generation, checks).
pub(crate) fn mod_any(x: &[u64], m: &[u64]) -> SecretLimbs {
    let len = m.len() + 1;
    let mut r = SecretLimbs::zeroed(len);
    let mut t = SecretLimbs::zeroed(len);
    let ml = resized(m, len);
    for i in (0..x.len() * 64).rev() {
        // r ← 2r + bit
        let mut carry = bit(x, i);
        for w in r.iter_mut() {
            let next = *w >> 63;
            *w = (*w << 1) | carry;
            carry = next;
        }
        t.copy_clamped(&r);
        let borrow = sub_assign(&mut t, &ml);
        select(&mut r, &t, !mask_bit(borrow));
    }

    resized(&r, m.len())
}

/// Clears the bits at positions ≥ `bits`.
fn mask_bits(a: &mut [u64], bits: usize) {
    for (i, w) in a.iter_mut().enumerate() {
        let lo = 64 * i;
        if lo >= bits {
            *w = 0;
        } else if bits - lo < 64 {
            *w &= (1u64 << (bits - lo)) - 1;
        }
    }
}

/// Uniform random integer in `[1, 2^bits − 1]`, rejected and redrawn if
/// `≥ bound` (FIPS 186-5 A.2.2; steps 3–7 of
/// `ossl_ffc_generate_private_key`). Used for elliptic-curve scalars and
/// blinding factors.
///
/// # Errors
///
/// Random generator error, or [`Error::InvalidLength`] if `bits` exceeds
/// `64 · len`.
pub(crate) fn random_below(bits: usize, bound: &[u64], len: usize) -> Result<SecretLimbs, Error> {
    let mut bytes = crate::secret::SecretBuf::zeroed(bits.div_ceil(8));
    let mut x = SecretLimbs::zeroed(len);
    loop {
        crate::rand::priv_bytes(&mut bytes)?;
        from_be_bytes(&bytes, &mut x)?;
        mask_bits(&mut x, bits);
        // c + 1 with c ∈ [0, 2^bits − 1]; rejected if c + 1 ≥ bound.
        let carry = add_assign(&mut x, &[1]);
        if carry == 0 && lt_mask(&x, bound) != 0 {
            return Ok(x);
        }
    }
}

#[cfg(test)]
mod oracle_tests;

#[cfg(test)]
mod tests {

    use super::*;

    /// Dedicated Montgomery kernel (aarch64) against the portable code: product
    /// and squaring for every supported length up to 64 words, extreme moduli
    /// (`2^(64L) − 1`, `2^(64L−1) + 1`, sparse, random) and operands (0, 1,
    /// `n − 1`, all-ones first operand, alternating words, random).
    #[test]
    fn mont_hw_matches_portable() {
        let mut st = 0x0bad_c0de_5eed_0a64u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        let mut checked = 0;
        for len in (1..=64).filter(|&l| crate::arch::mont_hw(l)) {
            let mut moduli = vec![vec![u64::MAX; len], vec![0; len], vec![0; len]];
            moduli[1][0] = 1;
            moduli[1][len - 1] = 1 << 63;
            moduli[2][0] = u64::MAX;
            moduli[2][len - 1] = 1;
            for _ in 0..3 {
                let mut n: Vec<u64> = (0..len).map(|_| rnd()).collect();
                n[0] |= 1;
                n[len - 1] |= 1;
                moduli.push(n);
            }
            for n in moduli {
                let m = Monty::new(&n).unwrap();
                let mut nm1 = n.clone();
                nm1[0] -= 1;
                let mut one = vec![0; len];
                one[0] = 1;
                let mut alt: Vec<u64> = (0..len).map(|i| [u64::MAX, 0][i % 2]).collect();
                alt[len - 1] = 0;
                let mut ops = vec![vec![0; len], one, nm1, alt];
                for _ in 0..4 {
                    let mut x: Vec<u64> = (0..len).map(|_| rnd()).collect();
                    x[len - 1] %= n[len - 1];
                    ops.push(x);
                }
                let mut firsts = ops.clone();
                firsts.push(vec![u64::MAX; len]); // a < R, not < n
                let mut s = vec![0xa5a5; 2 * len + 1];
                for a in &firsts {
                    for b in &ops {
                        let (mut want, mut got) = (vec![0; len], vec![7; len]);
                        m.mul_with_portable(a, b, &mut want, &mut s);
                        m.mul_with(a, b, &mut got, &mut s);
                        assert_eq!(got, want, "mul, {len} words");
                        checked += 1;
                    }
                }
                for a in &ops {
                    let (mut want, mut got) = (vec![0; len], vec![7; len]);
                    m.mul_with_portable(a, a, &mut want, &mut s);
                    m.sqr_with(a, &mut got, &mut s);
                    assert_eq!(got, want, "sqr, {len} words");
                }
            }
        }
        assert_eq!(checked > 0, cfg!(target_arch = "aarch64"));
    }

    #[test]
    fn small_inverse_and_pow() {
        let m = Monty::new(&[1_000_000_007]).unwrap();
        let mut out = [0u64; 1];
        m.pow(&[2], &[1_000_000_005], &mut out);
        let mut inv = [0u64; 1];
        assert_eq!(m.inv(&[2], &mut inv), u64::MAX);
        assert_eq!(out, inv);
        assert_eq!(inv[0] * 2 % 1_000_000_007, 1);
        assert_eq!(m.inv(&[0], &mut inv), 0);
        let mut g = [0u64; 1];
        gcd_odd(&[12], &[45], &mut g);
        assert_eq!(g, [3]);
    }

    #[test]
    fn inverse_mod_pow2() {
        let a = [0x1234_5678_9abc_def1u64, 0x0fed_cba9, 77];
        let mut x = [0u64; 3];
        inv_mod_pow2(&a, &mut x);
        let mut p = [0u64; 6];
        mul_wide(&a, &x, &mut p);
        assert_eq!(&p[..3], &[1, 0, 0]);
    }

    #[test]
    fn bytes_round_trip() {
        let mut l = [0u64; 2];
        from_be_bytes(&[0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9], &mut l).unwrap();
        assert_eq!(l, [0x0203_0405_0607_0809, 0x01]);
        let mut b = [0u8; 12];
        to_be_bytes(&l, &mut b).unwrap();
        assert_eq!(b, [0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let mut short = [0u8; 8];
        assert!(to_be_bytes(&l, &mut short).is_err());
        assert!(from_be_bytes(&[1; 17], &mut l).is_err());
    }

    /// Hardware exponentiation (AVX-512 IFMA, if present) matches the portable
    /// core: random 1,024- to 4,096-bit moduli (extreme top and low bits), bases
    /// 0, 1, n − 1 and random, short and long exponents, one and two instances.
    #[test]
    fn ifma_pow_matches_portable() {
        if !crate::arch::modexp_hw_available() {
            eprintln!("AVX-512 IFMA absent: test skipped");
            return;
        }
        let mut st = 0x5eed_0f1f_a000_0001u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for len in [16usize, 24, 32, 48, 64] {
            for trial in 0..3 {
                let mut n: Vec<u64> = (0..len).map(|_| rnd()).collect();
                n[0] |= 1;
                n[len - 1] |= 1 << 63;
                if trial == 1 {
                    n.iter_mut().for_each(|w| *w = u64::MAX); // 2^(64L) − 1
                }
                let m = Monty::new(&n).unwrap();
                let mut nm1 = n.clone();
                nm1[0] -= 1;
                let rand_base = |r: &mut dyn FnMut() -> u64| {
                    let mut b: Vec<u64> = (0..len).map(|_| r()).collect();
                    b[len - 1] >>= 1;
                    b
                };
                let mut zero = vec![0u64; len];
                let mut one = vec![0u64; len];
                one[0] = 1;
                let bases = [
                    zero.clone(),
                    one,
                    nm1,
                    rand_base(&mut rnd),
                    rand_base(&mut rnd),
                ];
                for base in &bases {
                    for elen in [1usize, len / 2, len] {
                        let e: Vec<u64> = (0..elen).map(|_| rnd()).collect();
                        let mut want = vec![0u64; len];
                        let mut got = vec![0u64; len];
                        m.pow_portable(base, &e, &mut want);
                        m.pow(base, &e, &mut got);
                        assert_eq!(got, want, "{len} words, exponent {elen} words");
                        m.pow_vartime_portable(base, &e, &mut want);
                        m.pow_vartime(base, &e, &mut got);
                        assert_eq!(got, want, "vartime, {len} words, exponent {elen} words");
                    }
                }
                // Two interleaved instances (CRT).
                let mut n2: Vec<u64> = (0..len).map(|_| rnd()).collect();
                n2[0] |= 1;
                n2[len - 1] |= 1 << 62;
                let m2 = Monty::new(&n2).unwrap();
                let b1 = rand_base(&mut rnd);
                let mut b2 = rand_base(&mut rnd);
                b2[len - 1] >>= 2;
                let e1: Vec<u64> = (0..len).map(|_| rnd()).collect();
                let e2: Vec<u64> = (0..len).map(|_| rnd()).collect();
                let (mut w1, mut w2) = (vec![0u64; len], vec![0u64; len]);
                m.pow_portable(&b1, &e1, &mut w1);
                m2.pow_portable(&b2, &e2, &mut w2);
                let (mut g1, mut g2) = (vec![0u64; len], vec![0u64; len]);
                Monty::pow_pair(&m, &b1, &e1, &mut g1, &m2, &b2, &e2, &mut g2);
                assert_eq!((g1, g2), (w1, w2), "pair, {len} words");
                zero.fill(0);
            }
        }
    }
}
