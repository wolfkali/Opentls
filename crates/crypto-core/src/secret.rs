//! Secret containers (decisions.md §1.1, confidentiality).
//!
//! Every secret that **leaves** `crypto-core` (exported private key, secret
//! integer, key material) or lives long in a structure is carried by one of
//! these types:
//!
//! - [`SecretBytes`]: bytes of a size fixed at creation, on the heap
//!   (`Box<[u8]>`, never reallocated, hence never copied by a resize);
//! - [`SecretArray`]: constant-size array, no allocation;
//! - `SecretLimbs` (internal): limbs of a secret big integer.
//!
//! Common guarantees:
//!
//! - non-optimizable wiping (`write_volatile` + barrier) on `Drop`;
//! - no implicit `Clone` (explicit duplication via `duplicate()`), no
//!   `Copy`, no `Deref`, no `Display`;
//! - redacted `Debug` (only the public length is shown);
//! - equality only in constant time (`ct_eq`);
//! - explicit plaintext access: `expose_secret()` / `expose_secret_mut()`,
//!   easy to grep in a review.
//!
//! Accepted limitation: Rust may move a value (bitwise copy); heap types
//! ([`SecretBytes`], `SecretLimbs`) move only their pointer, which makes
//! them the choice for any large or long-lived secret.
//!
//! Tests: `debug_is_redacted_and_eq_is_constant_time` (redaction,
//! comparison, locked region on Linux).

use crate::util::SliceExt;
use core::fmt;

use crate::ct;
use crate::sys::locked::LockedBuf;
use crate::sys::zeroize;

/// Fixed-length secret bytes, wiped on free.
///
/// Stored in a protected region (`sys::locked`: memory-locked, excluded
/// from core dumps, surrounded by guard pages) when the system allows it,
/// otherwise on the heap.
pub struct SecretBytes(LockedBuf<u8>);

impl SecretBytes {
    /// `len` zero bytes.
    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        Self(LockedBuf::zeroed(len))
    }

    /// Copies `data` into a new container (the source remains the caller's
    /// responsibility).
    #[must_use]
    pub fn from_slice(data: &[u8]) -> Self {
        let mut s = Self::zeroed(data.len());
        s.0.as_mut_slice().copy_clamped(data);
        s
    }

    /// Takes ownership of `v`: its content is copied into the protected
    /// region, then the vector (its whole capacity) is wiped.
    #[must_use]
    pub fn from_vec(mut v: Vec<u8>) -> Self {
        let s = Self::from_slice(&v);
        v.resize(v.capacity(), 0);
        zeroize(&mut v);
        s
    }

    /// Length (public).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.as_slice().len()
    }

    /// True if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Read access to the secret.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Write access to the secret.
    pub fn expose_secret_mut(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    /// Constant-time comparison (public lengths).
    #[must_use]
    pub fn ct_eq(&self, other: &[u8]) -> bool {
        ct::eq(self.0.as_slice(), other)
    }

    /// Explicit duplication.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::from_slice(self.0.as_slice())
    }

    /// True if the secret is memory-locked (not swappable).
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(len = {})", self.len())
    }
}

/// Constant-size secret array, no allocation.
pub struct SecretArray<const N: usize>([u8; N]);

impl<const N: usize> SecretArray<N> {
    /// Zeroed array.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self([0; N])
    }

    /// Takes ownership of `a` (the caller must wipe its other copies).
    #[must_use]
    pub const fn new(a: [u8; N]) -> Self {
        Self(a)
    }

    /// Read access.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; N] {
        &self.0
    }

    /// Write access.
    pub fn expose_secret_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// Constant-time comparison.
    #[must_use]
    pub fn ct_eq(&self, other: &[u8]) -> bool {
        ct::eq(&self.0, other)
    }

    /// Explicit duplication.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self(self.0)
    }
}

impl<const N: usize> Drop for SecretArray<N> {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

impl<const N: usize> fmt::Debug for SecretArray<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretArray<{N}>")
    }
}

/// `u64` limbs of a secret big integer, fixed length, wiped on `Drop`.
///
/// Crate-internal: `Clone` is allowed here (each copy is itself wiped),
/// unlike the public types.
#[derive(Clone)]
pub(crate) struct SecretLimbs(Box<[u64]>);

impl SecretLimbs {
    /// Zeroed buffer of `len` words.
    pub(crate) fn zeroed(len: usize) -> Self {
        Self(vec![0u64; len].into_boxed_slice())
    }

    /// Copy of `src`.
    pub(crate) fn from_slice(src: &[u64]) -> Self {
        let mut s = Self::zeroed(src.len());
        s.0.copy_clamped(src);
        s
    }

    /// Copies `src` (truncated or zero-padded) onto `len` limbs.
    pub(crate) fn resized(src: &[u64], len: usize) -> Self {
        let mut s = Self::zeroed(len);
        for (d, x) in s.0.iter_mut().zip(src) {
            *d = *x;
        }
        s
    }
}

impl core::ops::Deref for SecretLimbs {
    type Target = [u64];
    fn deref(&self) -> &[u64] {
        &self.0
    }
}

impl core::ops::DerefMut for SecretLimbs {
    fn deref_mut(&mut self) -> &mut [u64] {
        &mut self.0
    }
}

impl<'a> IntoIterator for &'a SecretLimbs {
    type Item = &'a u64;
    type IntoIter = core::slice::Iter<'a, u64>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl Drop for SecretLimbs {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

impl fmt::Debug for SecretLimbs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretLimbs(len = {})", self.0.len())
    }
}

/// Limbs of a **long-lived** secret big integer (private key), in a
/// protected region (see [`SecretBytes`]). For computation temporaries, see
/// [`SecretLimbs`] (ordinary heap, no system call).
pub(crate) struct KeyLimbs(LockedBuf<u64>);

impl KeyLimbs {
    /// Copy of `src` in a protected region.
    pub(crate) fn from_slice(src: &[u64]) -> Self {
        let mut b = LockedBuf::zeroed(src.len());
        b.as_mut_slice().copy_clamped(src);
        Self(b)
    }

    /// Copy of `src` onto `len` limbs (truncated or zero-padded).
    pub(crate) fn resized(src: &[u64], len: usize) -> Self {
        let mut b = LockedBuf::<u64>::zeroed(len);
        for (d, x) in b.as_mut_slice().iter_mut().zip(src) {
            *d = *x;
        }
        Self(b)
    }

    /// Working copy (ordinary heap, wiped on `Drop`).
    pub(crate) fn duplicate(&self) -> SecretLimbs {
        SecretLimbs::from_slice(self.0.as_slice())
    }
}

impl Clone for KeyLimbs {
    fn clone(&self) -> Self {
        Self::from_slice(self.0.as_slice())
    }
}

impl core::ops::Deref for KeyLimbs {
    type Target = [u64];
    fn deref(&self) -> &[u64] {
        self.0.as_slice()
    }
}

impl core::ops::DerefMut for KeyLimbs {
    fn deref_mut(&mut self) -> &mut [u64] {
        self.0.as_mut_slice()
    }
}

impl fmt::Debug for KeyLimbs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyLimbs(len = {})", self.0.as_slice().len())
    }
}

/// Internal secret byte buffer (with `Deref`), wiped on `Drop`.
pub(crate) struct SecretBuf(Box<[u8]>);

impl SecretBuf {
    /// Zeroed buffer of `len` bytes.
    pub(crate) fn zeroed(len: usize) -> Self {
        Self(vec![0u8; len].into_boxed_slice())
    }

    /// Copy of `src`.
    pub(crate) fn from_slice(src: &[u8]) -> Self {
        let mut s = Self::zeroed(src.len());
        s.0.copy_clamped(src);
        s
    }
}

/// Internal vector of secret blocks `[T; N]` (Argon2), wiped on `Drop`, even
/// on an early return.
pub(crate) struct WipedVec<T: Copy + Default, const N: usize>(pub(crate) Vec<[T; N]>);

impl<T: Copy + Default, const N: usize> WipedVec<T, N> {
    /// `len` zeroed arrays, with fallible allocation: `None` instead of an
    /// abort if the allocator refuses (or the size overflows).
    pub(crate) fn try_zeroed(len: usize) -> Option<Self> {
        let mut v = Vec::new();
        v.try_reserve_exact(len).ok()?;
        v.resize(len, [T::default(); N]);
        Some(Self(v))
    }
}

impl<T: Copy + Default, const N: usize> core::ops::Deref for WipedVec<T, N> {
    type Target = [[T; N]];
    fn deref(&self) -> &[[T; N]] {
        &self.0
    }
}

impl<T: Copy + Default, const N: usize> core::ops::DerefMut for WipedVec<T, N> {
    fn deref_mut(&mut self) -> &mut [[T; N]] {
        &mut self.0
    }
}

impl<T: Copy + Default, const N: usize> Drop for WipedVec<T, N> {
    fn drop(&mut self) {
        for b in &mut self.0 {
            zeroize(b);
        }
    }
}

impl core::ops::Deref for SecretBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl core::ops::DerefMut for SecretBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

/// Internal guard for a temporary stack array: wiped on `Drop`, including on
/// early returns (`?`), accessible via `Deref`.
pub(crate) struct Wiped<T: Copy + Default, const N: usize>(pub(crate) [T; N]);

impl<T: Copy + Default, const N: usize> Wiped<T, N> {
    /// Guards `a`.
    pub(crate) fn new(a: [T; N]) -> Self {
        Self(a)
    }
}

impl<T: Copy + Default, const N: usize> core::ops::Deref for Wiped<T, N> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Copy + Default, const N: usize> core::ops::DerefMut for Wiped<T, N> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<'a, T: Copy + Default, const N: usize> IntoIterator for &'a Wiped<T, N> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<T: Copy + Default, const N: usize> Drop for Wiped<T, N> {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

/// Internal guard for any `Copy` value (point, struct): wiped on `Drop`,
/// accessible via `Deref`.
pub(crate) struct WipedCell<T: Copy + Default>(pub(crate) T);

impl<T: Copy + Default> core::ops::Deref for WipedCell<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Copy + Default> Drop for WipedCell<T> {
    fn drop(&mut self) {
        zeroize(core::slice::from_mut(&mut self.0));
    }
}

/// Stack scrubbing on exit from a secret operation (libsodium's
/// `sodium_stackzero` technique).
///
/// Functions called by a secret operation (field products, NTT, hash
/// rounds…) leave secret-derived temporaries on the stack below the
/// caller's frame; the compiler also stores copies there that no `Drop`
/// reaches. Wiping each micro-temporary would be costly and still not
/// exhaustive. This guard, declared **at the top** of the high-level
/// function, runs on its exit (on **all** paths, including errors and early
/// returns, like any `Drop`) and overwrites with volatile writes `W` words
/// (`8·W` bytes) of stack in a frame placed just below the current frame —
/// the area the callees' frames occupied. Fixed cost per operation (`W`
/// writes).
///
/// `W` must cover the stack depth of the function's secret calls; it is
/// chosen per operation (`SCRUB_*` constants).
pub(crate) struct StackScrub<const W: usize>;

impl<const W: usize> Drop for StackScrub<W> {
    #[inline(never)]
    fn drop(&mut self) {
        scrub_stack::<W>();
    }
}

/// Overwrites `W` stack words in a dedicated frame (array of `W` words,
/// volatile writes the optimizer cannot remove, array made opaque by
/// `black_box`).
#[inline(never)]
fn scrub_stack<const W: usize>() {
    let mut a = [0u64; W];
    zeroize(&mut a);
    core::hint::black_box(&a);
}

/// Runs `f` out of line, then scrubs `W` words of stack (every exit path):
/// unlike a guard declared inside a function, this also covers **that
/// function's own frame**, where the compiler keeps copies of temporaries that
/// no `Drop` reaches. For operations with large local arrays.
///
/// `R` leaves the scrubbed area: it must have no byte that `f` may leave
/// uninitialised (padding, unused bytes of an enum variant such as `Err`). The
/// compiler may build it where a secret was and copies those bytes too, above
/// the scrubbed area. Return `()` or a small error and write anything else
/// through a capture. Exception: a [`SecretArray`] is returned directly, since
/// every byte of it is initialised and moving it out of a capture afterwards
/// would leave a copy in the caller's frame.
#[inline(always)]
pub(crate) fn scrubbed<const W: usize, R>(f: impl FnOnce() -> R) -> R {
    /// Keeps the frame of `f` below the one of the guard.
    #[inline(never)]
    fn outlined<R>(f: impl FnOnce() -> R) -> R {
        f()
    }
    let _scrub = StackScrub::<W>;
    outlined(f)
}

/// 4 KiB: X25519, X448 (Montgomery ladder, field elements on the stack).
pub(crate) const SCRUB_SMALL: usize = 512;
/// 16 KiB: EdDSA, ECDSA/ECDH (point tables), RSA, DH, Argon2.
pub(crate) const SCRUB_MEDIUM: usize = 2048;
/// 32 KiB: ML-KEM, ML-DSA, SLH-DSA (polynomials and vectors on the stack).
pub(crate) const SCRUB_LARGE: usize = 4096;
/// 80 KiB: ML-DSA signing, own frame of about 64 KiB included
/// ([`scrubbed`]).
pub(crate) const SCRUB_SIGN: usize = 10240;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted_and_eq_is_constant_time() {
        let s = SecretBytes::from_slice(b"hunter2");
        assert_eq!(format!("{s:?}"), "SecretBytes(len = 7)");
        assert!(s.ct_eq(b"hunter2"));
        assert!(!s.ct_eq(b"hunter3"));
        let a = SecretArray::new([7u8; 4]);
        assert_eq!(format!("{a:?}"), "SecretArray<4>");
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(b"key");
        let s = SecretBytes::from_vec(v);
        assert_eq!(s.expose_secret(), b"key");
        assert_eq!(s.duplicate().expose_secret(), b"key");
        // Protected region (mlock + MADV_DONTDUMP + guards) on Linux.
        #[cfg(target_os = "linux")]
        assert!(s.is_locked());
    }
}
