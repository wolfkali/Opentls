//! Scalar recodings shared by the curves (Weierstrass, Edwards).
//!
//! - **Signed Booth** of width 5 (digits in `[−16, 16]`), branch-free:
//!   for **secret** multiplications, a table of 16
//!   multiples is enough (negation is free on a curve);
//! - **NAF** of width 5 (odd digits in `[−15, 15]`, at most one
//!   non-zero in 5): **variable time**, reserved for public scalars.
//!
//! Validation: test `recodings_reconstruct_the_scalar`; barriers
//! checked by `examples/ct_audit` (sections `ec`, `edwards`).

use core::hint::black_box;

/// Width of the Booth windows.
pub(crate) const W: usize = 5;
/// Number of non-zero multiples in a Booth table (`2^(W−1)`).
pub(crate) const TBL: usize = 1 << (W - 1);

/// Bits `[pos, pos + width)` of little-endian words (missing words = 0;
/// `pos` public, `width ≤ 64`).
#[inline(always)]
pub(crate) fn bits_at(words: &[u64], pos: usize, width: usize) -> u64 {
    let (wi, off) = (pos / 64, pos % 64);
    let lo = words.get(wi).copied().unwrap_or(0) >> off;
    let hi = if off == 0 {
        0
    } else {
        words.get(wi + 1).copied().unwrap_or(0) << (64 - off)
    };
    (lo | hi) & ((1u64 << width) - 1)
}

/// Recoding of a `W + 1`-bit window (low bit: last
/// bit of the previous window) into (absolute value, sign mask).
/// Branch-free arithmetic (OpenSSL's `_booth_recode_w5`).
#[inline(always)]
pub(crate) fn booth_recode(v: u64) -> (u64, u64) {
    booth_recode_w::<W>(v)
}

/// [`booth_recode`] for an arbitrary window width `WW` (fixed
/// generator table of the Weierstrass curves: `WW = 6`).
#[inline(always)]
pub(crate) fn booth_recode_w<const WW: usize>(v: u64) -> (u64, u64) {
    let s = ((v >> WW) & 1).wrapping_neg();
    let mut d = (1u64 << (WW + 1)) - v - 1;
    d = (d & s) | (v & !s);
    // Barrier: the compiler must not know that `s` is 0 or −1
    // (otherwise it could replace the selection with a branch).
    (black_box((d >> 1) + (d & 1)), black_box(s))
}

/// Booth digit of window `i` of a scalar in words.
#[inline(always)]
pub(crate) fn booth_digit(words: &[u64], i: usize) -> (u64, u64) {
    let v = if i == 0 {
        (bits_at(words, 0, W) << 1) & ((1 << (W + 1)) - 1)
    } else {
        bits_at(words, W * i - 1, W + 1)
    };
    booth_recode(v)
}

/// Number of Booth windows for a scalar `< 2^bits`.
pub(crate) const fn booth_windows(bits: usize) -> usize {
    bits / W + 1
}

/// Mask "`a == b`" on small integers, opaque to the optimiser.
///
/// Without the `black_box` barrier, LLVM recognises `(a == b) ? −1 : 0` and
/// turns the table selection loop (16 entries of more than
/// 100 bytes) into a conditional jump followed by a copy: a **branch on
/// the secret digit**, detected by `examples/ct_audit` (section
/// `edwards`, Ed25519 `k·B`) before the barrier was added.
#[inline(always)]
pub(crate) fn eq_small(a: u64, b: u64) -> u64 {
    black_box(!crate::bigint::mask_nonzero(a ^ b))
}

/// Width-5 NAF of `k` (**public**) into `out` (digit `i` = weight
/// `2^i`); returns the number of digits written. `out` must have at
/// least `64·k.len() + 1` slots.
pub(crate) fn wnaf5(k: &[u64], out: &mut [i8]) -> usize {
    wnaf::<5>(k, out)
}

/// Width-`W` NAF (2 ≤ `W` ≤ 8) of `k` (**public**): odd digits
/// in `]−2^(W−1), 2^(W−1)[` or zero, at most one non-zero in `W`
/// consecutive; same conventions as [`wnaf5`].
pub(crate) fn wnaf<const W: u32>(k: &[u64], out: &mut [i8]) -> usize {
    let mut x = [0u64; 10];
    for (o, &w) in x.iter_mut().zip(k) {
        *o = w;
    }
    let mut n = 0;
    while x.iter().any(|&w| w != 0) && n < out.len() {
        let x0 = x.first().copied().unwrap_or(0);
        let mut d = 0i64;
        if x0 & 1 == 1 {
            d = (x0 & ((1 << W) - 1)) as i64;
            if d >= 1 << (W - 1) {
                d -= 1 << W;
            }
            // x −= d: x stays ≥ 0 and becomes even.
            let mut c = d.unsigned_abs();
            for w in x.iter_mut() {
                let (v, o) = if d > 0 {
                    w.overflowing_sub(c)
                } else {
                    w.overflowing_add(c)
                };
                *w = v;
                c = u64::from(o);
            }
        }
        if let Some(o) = out.get_mut(n) {
            *o = d as i8;
        }
        let mut carry = 0;
        for w in x.iter_mut().rev() {
            let nb = *w & 1;
            *w = (*w >> 1) | (carry << 63);
            carry = nb;
        }
        n += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(digits: &[i64], base: i128) -> i128 {
        digits
            .iter()
            .rev()
            .fold(0i128, |acc, &d| acc * base + i128::from(d))
    }

    #[test]
    fn recodings_reconstruct_the_scalar() {
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..2000 {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            let k = [st & 0x7fff_ffff_ffff_ffff, 0];
            let nw = booth_windows(64);
            let digits: Vec<i64> = (0..nw)
                .map(|i| {
                    let (m, s) = booth_digit(&k, i);
                    assert!(m <= 16);
                    if s != 0 { -(m as i64) } else { m as i64 }
                })
                .collect();
            assert_eq!(value(&digits, 32), i128::from(k[0]));
            let mut naf = [0i8; 129];
            let n = wnaf5(&k, &mut naf);
            let d: Vec<i64> = naf[..n].iter().map(|&x| i64::from(x)).collect();
            assert!(d.iter().all(|&x| x == 0 || (x % 2 != 0 && x.abs() <= 15)));
            assert_eq!(value(&d, 2), i128::from(k[0]));
            // Width 8: odd digits ≤ 127, one non-zero in 8.
            let n = wnaf::<8>(&k, &mut naf);
            let d: Vec<i64> = naf[..n].iter().map(|&x| i64::from(x)).collect();
            assert!(d.iter().all(|&x| x == 0 || (x % 2 != 0 && x.abs() <= 127)));
            assert!(
                d.windows(8)
                    .all(|w| w.iter().filter(|&&x| x != 0).count() <= 1)
            );
            assert_eq!(value(&d, 2), i128::from(k[0]));
        }
    }
}
