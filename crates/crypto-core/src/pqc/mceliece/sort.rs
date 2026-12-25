//! Constant-time sorting networks (`djbsort`, as in the reference
//! implementation's `int32_sort.h` / `uint64_sort.h`).
//!
//! The sequence of compared positions depends only on the length; each
//! comparison is a branch-free min / max. Used by the field-ordering
//! generation (sorting the secret random keys `perm`) and by the control
//! bits computation (sorting secret permutations).

use super::{rd, wr};

/// Sorts `x` with the comparator network of `djbsort`; `mm(a, b)` returns
/// `(min, max)` without branching.
fn network<T: Copy + Default>(x: &mut [T], mm: impl Fn(T, T) -> (T, T)) {
    let n = x.len();
    if n < 2 {
        return;
    }
    let mut top = 1usize;
    while top < n - top {
        top += top;
    }
    let mut p = top;
    while p > 0 {
        for i in 0..n - p {
            if i & p == 0 {
                let (lo, hi) = mm(rd(x, i), rd(x, i + p));
                wr(x, i, lo);
                wr(x, i + p, hi);
            }
        }
        let mut i = 0;
        let mut q = top;
        while q > p {
            while i < n - q {
                if i & p == 0 {
                    let mut a = rd(x, i + p);
                    let mut r = q;
                    while r > p {
                        let (lo, hi) = mm(a, rd(x, i + r));
                        a = lo;
                        wr(x, i + r, hi);
                        r >>= 1;
                    }
                    wr(x, i + p, a);
                }
                i += 1;
            }
            q >>= 1;
        }
        p >>= 1;
    }
}

/// Branch-free `(min, max)` of two signed 32-bit integers (the
/// reference's `int32_MINMAX`, overflow-safe).
#[inline]
pub(super) fn minmax_i32(a: i32, b: i32) -> (i32, i32) {
    let ab = b ^ a;
    let mut c = b.wrapping_sub(a);
    c ^= ab & (c ^ b);
    c >>= 31;
    c &= ab;
    (a ^ c, b ^ c)
}

/// Branch-free `min` of two signed 32-bit integers.
#[inline]
pub(super) fn min_i32(a: i32, b: i32) -> i32 {
    minmax_i32(a, b).0
}

/// Sorts signed 32-bit integers in constant time.
pub(super) fn sort_i32(x: &mut [i32]) {
    network(x, minmax_i32);
}

/// Sorts 64-bit integers below `2^63` in constant time (the reference's
/// `uint64_MINMAX` reads the borrow from bit 63).
pub(super) fn sort_u64(x: &mut [u64]) {
    network(x, |a, b| {
        let c = (b.wrapping_sub(a) >> 63).wrapping_neg() & (a ^ b);
        (a ^ c, b ^ c)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_like_std() {
        let mut s = 0x1234_5678u64;
        for n in [0usize, 1, 2, 3, 7, 64, 100, 4096] {
            let v: Vec<u64> = (0..n)
                .map(|_| {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    s >> 1
                })
                .collect();
            let mut a = v.clone();
            sort_u64(&mut a);
            let mut b = v.clone();
            b.sort_unstable();
            assert_eq!(a, b);
            let mut c: Vec<i32> = v.iter().map(|&x| x as i32).collect();
            sort_i32(&mut c);
            let mut d: Vec<i32> = v.iter().map(|&x| x as i32).collect();
            d.sort_unstable();
            assert_eq!(c, d);
        }
        assert_eq!(minmax_i32(i32::MIN, i32::MAX), (i32::MIN, i32::MAX));
        assert_eq!(minmax_i32(5, -3), (-3, 5));
    }
}
