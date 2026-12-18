//! Low-level interactions. With `arch`, the only module where `unsafe` is allowed
//! (decisions.md §1.4); every block is justified by a `SAFETY` comment.
//!
//! Validation: test `zeroize_clears_all_words`; see also `entropy` and
//! `locked`.

#![allow(unsafe_code)]

pub(crate) mod entropy;
pub(crate) mod locked;

use core::sync::atomic::{Ordering, compiler_fence};

/// Zeroes `buf` in a way the compiler cannot elide
/// (volatile writes + compiler fence).
///
/// `T: Copy` guarantees that no destructor is bypassed.
#[inline(never)]
pub(crate) fn zeroize<T: Copy + Default>(buf: &mut [T]) {
    for x in buf.iter_mut() {
        let p: *mut T = x;
        // SAFETY: `p` comes from a live `&mut T` reference: it is non-null,
        // aligned, valid for writes and unaliased for the duration of the call.
        // `T: Copy` has no `Drop`, so overwriting leaks no resource.
        unsafe { core::ptr::write_volatile(p, T::default()) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::zeroize;

    #[test]
    fn zeroize_clears_all_words() {
        let mut a = [0xAAu8; 37];
        zeroize(&mut a);
        assert!(a.iter().all(|&b| b == 0));
        let mut b = [u64::MAX; 8];
        zeroize(&mut b);
        assert_eq!(b, [0; 8]);
    }
}
