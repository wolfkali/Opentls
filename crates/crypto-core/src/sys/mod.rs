//! Low-level interactions. With `arch`, the only module where `unsafe` is allowed
//! (decisions.md §1.4); every block is justified by a `SAFETY` comment.
//!
//! Validation: test `zeroize_clears_all_words`; see also `entropy`,
//! `isolated`, `ktls` and `locked`.

#![allow(unsafe_code)]

pub(crate) mod entropy;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "opt-in storage without a user yet; remove once `vault` uses it"
    )
)]
pub(crate) mod isolated;
#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little"
))]
pub(crate) mod ktls;
pub(crate) mod locked;
#[cfg(test)]
pub(crate) mod stack_probe;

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

/// [`zeroize`] for byte buffers, by 8-byte words (one volatile store per
/// word instead of one per byte), then the tail byte by byte.
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    let (words, tail) = buf.as_chunks_mut::<8>();
    zeroize(words);
    zeroize(tail);
}

#[cfg(test)]
mod tests {
    use super::{zeroize, zeroize_bytes};

    #[test]
    fn zeroize_clears_all_words() {
        let mut a = [0xAAu8; 37];
        zeroize(&mut a);
        assert!(a.iter().all(|&b| b == 0));
        let mut b = [u64::MAX; 8];
        zeroize(&mut b);
        assert_eq!(b, [0; 8]);
        for len in [0usize, 1, 7, 8, 9, 840] {
            let mut c = vec![0x5Au8; len];
            zeroize_bytes(&mut c);
            assert!(c.iter().all(|&b| b == 0), "{len}");
        }
    }
}
