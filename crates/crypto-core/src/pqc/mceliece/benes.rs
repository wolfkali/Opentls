//! Field orderings as control bits of an in-place Beneš network
//! (specification §2.4 / ISO draft 9.2.10).
//!
//! [`controlbits`] converts a permutation `π` of `{0, …, 2^w − 1}` into the
//! `(2w − 1)·2^(w−1)` control bits mandated by the specification (the
//! Python `controlbits` of ISO 9.2.10), with the constant-time
//! Nassimi–Sahni-style recursion of the reference implementation
//! (`controlbits.c`, D. J. Bernstein, "Verified fast formulas for control
//! bits for permutation networks", 2020): every step is a sorting network
//! ([`super::sort`]) or a branch-free min, so the running time depends on
//! `w` only. [`apply`] runs the network (conditional swaps by masking) and
//! is how decapsulation recovers the secret support from the private key.

use super::sort::{min_i32, sort_i32};
use super::{Buf, rd, wr};
use crate::Error;

/// XORs `bit` into control bit number `pos` of `out`.
#[inline]
fn put_bit(out: &mut [u8], pos: usize, bit: i32) {
    let byte = rd(out, pos >> 3);
    wr(out, pos >> 3, byte ^ (((bit & 1) as u8) << (pos & 7)));
}

/// One recursion level of the reference's `cbrecursion`, for `pi` of
/// length `n = 2^w`. Writes the outer layers at `pos, pos + step, …`, then
/// recurses on the two halves. `temp` holds `2n` words, `qbuf` at least
/// `2n` entries (this level takes the first `n`, the children share the
/// rest one after the other).
fn cbrecursion(
    out: &mut [u8],
    pos: usize,
    step: usize,
    pi: &[i16],
    w: usize,
    temp: &mut [i32],
    qbuf: &mut [i16],
) {
    let n = pi.len();
    if w == 1 {
        put_bit(out, pos, i32::from(rd(pi, 0)));
        return;
    }
    let Some((a, rest)) = temp.split_at_mut_checked(n) else {
        return;
    };
    let Some(b) = rest.get_mut(..n) else {
        return;
    };
    let x32 = |x: usize| x as i32;

    for (x, ax) in a.iter_mut().enumerate() {
        *ax = ((i32::from(rd(pi, x)) ^ 1) << 16) | i32::from(rd(pi, x ^ 1));
    }
    sort_i32(a); // a = (id << 16) + pibar
    for (x, (ax, bx)) in a.iter().zip(b.iter_mut()).enumerate() {
        let px = ax & 0xffff;
        let cx = min_i32(px, x32(x));
        *bx = (px << 16) | cx;
    }
    // b = (p << 16) + c
    for (x, ax) in a.iter_mut().enumerate() {
        *ax = (*ax << 16) | x32(x); // (pibar << 16) + id
    }
    sort_i32(a); // (id << 16) + pibar^-1
    for (ax, bx) in a.iter_mut().zip(b.iter()) {
        *ax = (*ax << 16).wrapping_add(bx >> 16); // (pibar^-1 << 16) + pibar
    }
    sort_i32(a); // (id << 16) + pibar^2

    if w <= 10 {
        for (ax, bx) in a.iter().zip(b.iter_mut()) {
            *bx = ((ax & 0xffff) << 10) | (*bx & 0x3ff);
        }
        for _ in 1..w - 1 {
            // b = (p << 10) + c
            for (x, (ax, bx)) in a.iter_mut().zip(b.iter()).enumerate() {
                *ax = ((bx & !0x3ff) << 6) | x32(x); // (p << 16) + id
            }
            sort_i32(a); // (id << 16) + p^-1
            for (ax, bx) in a.iter_mut().zip(b.iter()) {
                *ax = (*ax << 20) | bx; // (p^-1 << 20) + (p << 10) + c
            }
            sort_i32(a); // (id << 20) + (pp << 10) + cp
            for (ax, bx) in a.iter().zip(b.iter_mut()) {
                let ppcpx = ax & 0xfffff;
                let ppcx = (ax & 0xffc00) | (*bx & 0x3ff);
                *bx = min_i32(ppcx, ppcpx);
            }
        }
        for bx in b.iter_mut() {
            *bx &= 0x3ff;
        }
    } else {
        for (ax, bx) in a.iter().zip(b.iter_mut()) {
            *bx = (ax << 16) | (*bx & 0xffff);
        }
        for i in 1..w - 1 {
            // b = (p << 16) + c
            for (x, (ax, bx)) in a.iter_mut().zip(b.iter()).enumerate() {
                *ax = (bx & !0xffff) | x32(x);
            }
            sort_i32(a); // (id << 16) + p^-1
            for (ax, bx) in a.iter_mut().zip(b.iter()) {
                *ax = (*ax << 16) | (bx & 0xffff); // (p^-1 << 16) + c
            }
            if i < w - 2 {
                for (ax, bx) in a.iter().zip(b.iter_mut()) {
                    *bx = (ax & !0xffff) | (*bx >> 16); // (p^-1 << 16) + p
                }
                sort_i32(b); // (id << 16) + p^-2
                for (ax, bx) in a.iter().zip(b.iter_mut()) {
                    *bx = (*bx << 16) | (ax & 0xffff); // (p^-2 << 16) + c
                }
            }
            sort_i32(a); // (id << 16) + cp
            for (ax, bx) in a.iter().zip(b.iter_mut()) {
                let cpx = (*bx & !0xffff) | (ax & 0xffff);
                *bx = min_i32(*bx, cpx);
            }
        }
        for bx in b.iter_mut() {
            *bx &= 0xffff;
        }
    }

    for (x, ax) in a.iter_mut().enumerate() {
        *ax = (i32::from(rd(pi, x)) << 16).wrapping_add(x32(x));
    }
    sort_i32(a); // (id << 16) + pi^-1

    // First layer: f.
    let half = n / 2;
    let mut p = pos;
    for j in 0..half {
        let x = 2 * j;
        let fj = rd(b, x) & 1;
        let fx = x32(x) + fj;
        let fx1 = fx ^ 1;
        put_bit(out, p, fj);
        p += step;
        wr(b, x, (rd(a, x) << 16) | fx);
        wr(b, x + 1, (rd(a, x + 1) << 16) | fx1);
    }
    // b = (pi^-1 << 16) + F
    sort_i32(b); // (id << 16) + F(pi)

    // Last layer: l, at pos + (2w − 2)·step·n/2.
    let mut p = pos + (2 * w - 2) * step * half;
    for k in 0..half {
        let y = 2 * k;
        let lk = rd(b, y) & 1;
        let ly = x32(y) + lk;
        let ly1 = ly ^ 1;
        put_bit(out, p, lk);
        p += step;
        wr(a, y, (ly << 16) | (rd(b, y) & 0xffff));
        wr(a, y + 1, (ly1 << 16) | (rd(b, y + 1) & 0xffff));
    }
    // a = (L << 16) + F(pi)
    sort_i32(a); // (id << 16) + F(pi(L)) = (id << 16) + M

    let Some((q, child_q)) = qbuf.split_at_mut_checked(n) else {
        return;
    };
    for j in 0..half {
        wr(q, j, ((rd(a, 2 * j) & 0xffff) >> 1) as i16);
        wr(q, j + half, ((rd(a, 2 * j + 1) & 0xffff) >> 1) as i16);
    }
    let (q0, q1) = q.split_at(half);
    let inner = pos + step * half;
    cbrecursion(out, inner, step * 2, q0, w - 1, temp, child_q);
    cbrecursion(out, inner + step, step * 2, q1, w - 1, temp, child_q);
}

/// One stage of the in-place Beneš network on `p` (swap distance `2^s`),
/// driven by the `n/2` control bits of `cb`.
fn layer(p: &mut [i16], cb: &[u8], s: u32) {
    let n = p.len();
    let stride = 1usize << s;
    let mut index = 0usize;
    let mut i = 0;
    while i < n {
        for j in 0..stride {
            let (u, v) = (i + j, i + j + stride);
            let m = -i16::from((rd(cb, index >> 3) >> (index & 7)) & 1);
            let d = (rd(p, u) ^ rd(p, v)) & m;
            wr(p, u, rd(p, u) ^ d);
            wr(p, v, rd(p, v) ^ d);
            index += 1;
        }
        i += 2 * stride;
    }
}

/// Runs the network given by `cb` on `p` (length `2^w`): stages with swap
/// distances `1, 2, …, 2^(w−1), …, 2, 1`.
pub(super) fn apply(p: &mut [i16], cb: &[u8], w: u32) {
    let step = p.len() >> 4;
    let mut off = 0usize;
    let stages = (0..w).chain((0..w.saturating_sub(1)).rev());
    for s in stages {
        layer(p, cb.get(off..).unwrap_or(&[]), s);
        off += step;
    }
}

/// Control bits of the permutation `pi` of `{0, …, 2^w − 1}` into `out`
/// (`(2w − 1)·2^(w−4)` bytes), checked by running the network on the
/// identity.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if the scratch buffers cannot be allocated;
/// [`Error::FaultDetected`] if the network does not realise `pi` (never
/// for a permutation: the reference loops forever there, the computation
/// being deterministic).
pub(super) fn controlbits(out: &mut [u8], pi: &[i16], w: u32) -> Result<(), Error> {
    let n = pi.len();
    out.iter_mut().for_each(|b| *b = 0);
    let mut temp = Buf::<i32>::new(2 * n)?;
    let mut qbuf = Buf::<i16>::new(2 * n)?;
    cbrecursion(out, 0, 1, pi, w as usize, &mut temp, &mut qbuf);
    let mut test = Buf::<i16>::new(n)?;
    for (i, v) in test.iter_mut().enumerate() {
        *v = i as i16;
    }
    apply(&mut test, out, w);
    let diff = pi
        .iter()
        .zip(test.iter())
        .fold(0i16, |acc, (&a, &b)| acc | (a ^ b));
    if diff == 0 {
        Ok(())
    } else {
        Err(Error::FaultDetected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controlbits_realise_permutations() {
        for w in [4u32, 5, 6, 10, 11, 12, 13] {
            let n = 1usize << w;
            // Pseudo-random permutation (Fisher–Yates, test only).
            let mut pi: Vec<i16> = (0..n as i16).collect();
            let mut s = 0x9e37_79b9u32 ^ w;
            for i in (1..n).rev() {
                s ^= s << 13;
                s ^= s >> 17;
                s ^= s << 5;
                pi.swap(i, s as usize % (i + 1));
            }
            let mut cb = vec![0u8; ((2 * w as usize - 1) * n / 2).div_ceil(8)];
            controlbits(&mut cb, &pi, w).unwrap();
        }
    }
}
