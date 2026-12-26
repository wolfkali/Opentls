//! Constant-time operations (independent of secret values).
//!
//! Execution time depends only on **lengths**, never on content.
//! `core::hint::black_box` acts as a barrier: it stops the compiler from
//! turning the accumulation into an early exit.
//!
//! Implementation choice (§1.7): OR-accumulation of differences with a
//! `black_box` barrier, like `CRYPTO_memcmp`; checked by `examples/ct_audit`.
//!
//! Tests: `eq_semantics`, `masks_and_select`; `examples/ct_audit` (section
//! `ct::eq`).

use core::hint::black_box;

/// Overwrites `buf` with zeros in a way the compiler cannot elide (volatile
/// writes and a compiler fence), for buffers outside [`crate::secret`] that
/// held sensitive data (decrypted plaintext, intermediate values).
pub fn wipe(buf: &mut [u8]) {
    crate::sys::zeroize_bytes(buf);
}

/// Compares two slices in constant time.
///
/// Returns `false` immediately if the lengths differ (length is not
/// considered secret, as with OpenSSL's `CRYPTO_memcmp`).
#[must_use]
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= black_box(x ^ y);
    }
    black_box(acc) == 0
}

/// Mask `0xFF…` if `bit == 1`, `0` if `bit == 0` (u64).
#[inline(always)]
#[must_use]
pub const fn mask_u64(bit: u64) -> u64 {
    (bit & 1).wrapping_neg()
}

/// Mask `0xFF…` if `bit == 1`, `0` if `bit == 0` (u32).
#[inline(always)]
#[must_use]
pub const fn mask_u32(bit: u32) -> u32 {
    (bit & 1).wrapping_neg()
}

/// Branchless select: `a` if `mask == 0`, `b` if `mask == !0`.
#[inline(always)]
#[must_use]
pub const fn select_u64(mask: u64, a: u64, b: u64) -> u64 {
    a ^ (mask & (a ^ b))
}

/// Branchless select: `a` if `mask == 0`, `b` if `mask == !0`.
#[inline(always)]
#[must_use]
pub const fn select_u32(mask: u32, a: u32, b: u32) -> u32 {
    a ^ (mask & (a ^ b))
}

/// Constant-time conditional swap of two equal-length slices.
#[inline]
pub fn cswap_u64(mask: u64, a: &mut [u64], b: &mut [u64]) {
    for (x, y) in a.iter_mut().zip(b.iter_mut()) {
        let t = mask & (*x ^ *y);
        *x ^= t;
        *y ^= t;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_zeroes_every_byte() {
        let mut b = [0xA5u8; 21];
        super::wipe(&mut b);
        assert_eq!(b, [0u8; 21]);
    }

    #[test]
    fn eq_semantics() {
        assert!(eq(b"", b""));
        assert!(eq(b"abc", b"abc"));
        assert!(!eq(b"abc", b"abd"));
        assert!(!eq(b"abc", b"ab"));
    }

    #[test]
    fn masks_and_select() {
        assert_eq!(mask_u64(1), u64::MAX);
        assert_eq!(mask_u64(0), 0);
        assert_eq!(select_u64(0, 1, 2), 1);
        assert_eq!(select_u64(u64::MAX, 1, 2), 2);
        let (mut a, mut b) = ([1u64, 2], [3u64, 4]);
        cswap_u64(u64::MAX, &mut a, &mut b);
        assert_eq!((a, b), ([3, 4], [1, 2]));
        cswap_u64(0, &mut a, &mut b);
        assert_eq!((a, b), ([3, 4], [1, 2]));
    }
}
