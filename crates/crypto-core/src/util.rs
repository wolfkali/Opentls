//! Small panic-free utilities on byte slices.
//!
//! [`SliceExt`] replaces, crate-wide, the standard library methods that
//! **panic** on an unexpected length (`copy_from_slice`, `split_at`,
//! `split_at_mut`) and that the `indexing_slicing` lints do not catch: in
//! release builds they clamp the operation instead of panicking ("zero
//! panic" policy, §8/§1.1); in debug builds an assertion flags any
//! unexpected length, so tests catch the underlying logic error.
//!
//! Tests: `add_be_carries_and_wraps`, `copy_at_is_bounded`.

/// Bounded slice operations, panic-free in release builds.
pub(crate) trait SliceExt<T> {
    /// Bounded `copy_from_slice`: copies `min(len)` elements.
    fn copy_clamped(&mut self, src: &[T])
    where
        T: Copy;
    /// Bounded `split_at`: `mid` clamped to the length.
    fn split_at_clamped(&self, mid: usize) -> (&[T], &[T]);
    /// Bounded `split_at_mut`: `mid` clamped to the length.
    fn split_at_mut_clamped(&mut self, mid: usize) -> (&mut [T], &mut [T]);
}

impl<T> SliceExt<T> for [T] {
    #[inline(always)]
    fn copy_clamped(&mut self, src: &[T])
    where
        T: Copy,
    {
        debug_assert_eq!(self.len(), src.len(), "copy_clamped: lengths");
        let n = self.len().min(src.len());
        if let (Some(d), Some(s)) = (self.get_mut(..n), src.get(..n)) {
            d.copy_from_slice(s);
        }
    }
    #[inline(always)]
    fn split_at_clamped(&self, mid: usize) -> (&[T], &[T]) {
        debug_assert!(mid <= self.len(), "split_at_clamped: index");
        self.split_at_checked(mid.min(self.len()))
            .unwrap_or((self, &[]))
    }
    #[inline(always)]
    fn split_at_mut_clamped(&mut self, mid: usize) -> (&mut [T], &mut [T]) {
        debug_assert!(mid <= self.len(), "split_at_mut_clamped: index");
        let m = mid.min(self.len());
        self.split_at_mut(m)
    }
}

/// Copies `src` into `dst` from index `at`, as far as space allows. Returns
/// the number of bytes copied. Never panics.
#[inline]
pub(crate) fn copy_at(dst: &mut [u8], at: usize, src: &[u8]) -> usize {
    let Some(dst) = dst.get_mut(at..) else {
        return 0;
    };
    let n = dst.len().min(src.len());
    match (dst.get_mut(..n), src.get(..n)) {
        (Some(d), Some(s)) => {
            d.copy_from_slice(s);
            n
        }
        _ => 0,
    }
}

/// First `n` bytes of `buf` (all of `buf` if shorter).
#[inline]
pub(crate) fn prefix(buf: &[u8], n: usize) -> &[u8] {
    let n = n.min(buf.len());
    buf.get(..n).unwrap_or(&[])
}

/// Mutable version of [`prefix`].
#[inline]
pub(crate) fn prefix_mut(buf: &mut [u8], n: usize) -> &mut [u8] {
    let n = n.min(buf.len());
    buf.split_at_mut(n).0
}

/// `acc ← (acc + x) mod 2^(8·acc.len())`, right-aligned big-endian integers
/// (`x` may be shorter than `acc`). No value-dependent branch.
pub(crate) fn add_be(acc: &mut [u8], x: &[u8]) {
    let mut carry = 0u16;
    let mut xs = x.iter().rev();
    for a in acc.iter_mut().rev() {
        let b = xs.next().copied().unwrap_or(0);
        let s = u16::from(*a) + u16::from(b) + carry;
        *a = s as u8;
        carry = s >> 8;
    }
}

#[cfg(test)]
mod tests {
    use super::{add_be, copy_at, prefix};

    #[test]
    fn add_be_carries_and_wraps() {
        let mut a = [0x00, 0xff, 0xff];
        add_be(&mut a, &[0x01]);
        assert_eq!(a, [0x01, 0x00, 0x00]);
        let mut b = [0xff, 0xff];
        add_be(&mut b, &[0x00, 0x02]);
        assert_eq!(b, [0x00, 0x01]);
        assert_eq!(prefix(&[1, 2, 3], 2), &[1, 2]);
        assert_eq!(prefix(&[1], 5), &[1]);
    }

    #[test]
    fn copy_at_is_bounded() {
        let mut dst = [0u8; 4];
        assert_eq!(copy_at(&mut dst, 2, &[1, 2, 3]), 2);
        assert_eq!(dst, [0, 0, 1, 2]);
        assert_eq!(copy_at(&mut dst, 4, &[9]), 0);
        assert_eq!(copy_at(&mut dst, 10, &[9]), 0);
        assert_eq!(copy_at(&mut dst, 0, &[]), 0);
    }
}
