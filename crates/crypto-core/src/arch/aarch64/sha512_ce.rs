//! SHA-512 compression with the Armv8.2 SHA-512 instructions (`SHA512H`,
//! `SHA512H2`, `SHA512SU0`, `SHA512SU1`, feature `FEAT_SHA512`).
//!
//! The state is held in four vectors `AB`, `CD`, `EF`, `GH`; each
//! `SHA512H` / `SHA512H2` pair runs two rounds, after which the roles of the
//! four vectors rotate (`(ab, cd, ef, gh)` → `(gh, ab, cd, ef)`): the caller of
//! `pair!` rotates the names, over eight pairs written out, since array shifts
//! were left as register moves by the compiler (2.8 times the instructions).
//! The message schedule is a sliding window of eight vectors: the next one is
//! `SU1(SU0(w₀, w₁), w₇, EXT(w₄, w₅))`. Message words are byte-swapped by
//! `REV64`. Same sequence as the Arm reference (Linux `sha512-ce-core.S`).
//!
//! [`compress_x2`] interleaves one block of two independent messages, as
//! `sha256_ce::compress_x2` does (static estimates in
//! `docs/performance-aarch64.md`).
//!
//! Validation: tests `arch::tests::sha2_ce_matches_portable_bit_for_bit`,
//! `sha512_multibuffer_matches_portable` and
//! `lane_state_kernels_match_portable` (run on aarch64 only); SHA-384 / SHA-512 vectors in `tests/digest_kat.rs` through
//! the dispatcher.

use core::arch::aarch64::{
    uint64x2_t, vaddq_u64, vdupq_n_u64, vextq_u64, vreinterpretq_u64_u8, vrev64q_u8,
    vsha512h2q_u64, vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64,
};

use super::{load, load_u64, store_u64};
use crate::digest::sha2::sha512::K;

/// Next schedule vector, in place of the oldest one (`true`).
macro_rules! next {
    (true, $w0:ident, $w1:ident, $w4:ident, $w5:ident, $w7:ident) => {
        $w0 = vsha512su1q_u64(vsha512su0q_u64($w0, $w1), $w7, vextq_u64::<1>($w4, $w5));
    };
    (false, $($w:ident),+) => {};
}

/// Two rounds of one message: `$gh` becomes the next `ab`, `$cd` the next
/// `ef`; the oldest schedule vector `$w0` is replaced by the next one if
/// `$more`.
macro_rules! pair {
    ($k:expr, $more:tt, [$ab:ident, $cd:ident, $ef:ident, $gh:ident],
     $w0:ident, $w1:ident, $w4:ident, $w5:ident, $w7:ident) => {
        let ik = vaddq_u64($w0, $k);
        let sum = vaddq_u64(vextq_u64::<1>(ik, ik), $gh);
        let im = vsha512hq_u64(sum, vextq_u64::<1>($ef, $gh), vextq_u64::<1>($cd, $ef));
        $gh = vsha512h2q_u64(im, $cd, $ab);
        $cd = vaddq_u64($cd, im);
        next!($more, $w0, $w1, $w4, $w5, $w7);
    };
}

/// Sixteen rounds of each message (state names, schedule names), interleaved
/// pair by pair; the roles are back in place at the end.
macro_rules! group {
    ($kq:expr, $more:tt, $(([$a:ident, $c:ident, $e:ident, $g:ident],
      [$w0:ident, $w1:ident, $w2:ident, $w3:ident, $w4:ident, $w5:ident, $w6:ident, $w7:ident])),+) => {
        if let [k0, k1, k2, k3, k4, k5, k6, k7] = $kq.as_chunks::<2>().0 {
            let k = load_u64(k0);
            $(pair!(k, $more, [$a, $c, $e, $g], $w0, $w1, $w4, $w5, $w7);)+
            let k = load_u64(k1);
            $(pair!(k, $more, [$g, $a, $c, $e], $w1, $w2, $w5, $w6, $w0);)+
            let k = load_u64(k2);
            $(pair!(k, $more, [$e, $g, $a, $c], $w2, $w3, $w6, $w7, $w1);)+
            let k = load_u64(k3);
            $(pair!(k, $more, [$c, $e, $g, $a], $w3, $w4, $w7, $w0, $w2);)+
            let k = load_u64(k4);
            $(pair!(k, $more, [$a, $c, $e, $g], $w4, $w5, $w0, $w1, $w3);)+
            let k = load_u64(k5);
            $(pair!(k, $more, [$g, $a, $c, $e], $w5, $w6, $w1, $w2, $w4);)+
            let k = load_u64(k6);
            $(pair!(k, $more, [$e, $g, $a, $c], $w6, $w7, $w2, $w3, $w5);)+
            let k = load_u64(k7);
            $(pair!(k, $more, [$c, $e, $g, $a], $w7, $w0, $w3, $w4, $w6);)+
        }
    };
}

/// The state as four vectors.
#[inline]
#[target_feature(enable = "sha3")]
fn load_state(s: &[u64; 8]) -> [uint64x2_t; 4] {
    let zero = vdupq_n_u64(0);
    core::array::from_fn(|i| s.as_chunks::<2>().0.get(i).map_or(zero, |x| load_u64(x)))
}

/// `state ← state + v`: the initial state is read again rather than kept in
/// registers.
#[inline]
#[target_feature(enable = "sha3")]
fn add_state(state: &mut [u64; 8], v: [uint64x2_t; 4]) {
    for (d, v) in state.as_chunks_mut::<2>().0.iter_mut().zip(v) {
        let sum = vaddq_u64(load_u64(d), v);
        store_u64(d, sum);
    }
}

/// The sixteen message words, byte-swapped.
#[inline]
#[target_feature(enable = "sha3")]
fn words(b: &[u8; 128]) -> [uint64x2_t; 8] {
    let zero = vdupq_n_u64(0);
    core::array::from_fn(|i| {
        (b.as_chunks::<16>().0.get(i)).map_or(zero, |x| vreinterpretq_u64_u8(vrev64q_u8(load(x))))
    })
}

/// Compresses `blocks` into `state`.
#[target_feature(enable = "sha3")]
pub(crate) fn compress(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let Some((last, first)) = K.as_chunks::<16>().0.split_last() else {
        return;
    };
    for block in blocks {
        let [mut a, mut c, mut e, mut g] = load_state(state);
        let [
            mut w0,
            mut w1,
            mut w2,
            mut w3,
            mut w4,
            mut w5,
            mut w6,
            mut w7,
        ] = words(block);
        for kq in first {
            group!(kq, true, ([a, c, e, g], [w0, w1, w2, w3, w4, w5, w6, w7]));
        }
        group!(
            last,
            false,
            ([a, c, e, g], [w0, w1, w2, w3, w4, w5, w6, w7])
        );
        add_state(state, [a, c, e, g]);
    }
}

/// One block for each of two messages, each from its own state.
#[target_feature(enable = "sha3")]
pub(crate) fn compress_x2(states: &mut [[u64; 8]; 2], blocks: &[[u8; 128]; 2]) {
    let Some((last, first)) = K.as_chunks::<16>().0.split_last() else {
        return;
    };
    let [s, t] = states;
    let [b0, b1] = blocks;
    let [mut a, mut c, mut e, mut g] = load_state(s);
    let [mut b, mut d, mut f, mut h] = load_state(t);
    let [
        mut w0,
        mut w1,
        mut w2,
        mut w3,
        mut w4,
        mut w5,
        mut w6,
        mut w7,
    ] = words(b0);
    let [
        mut x0,
        mut x1,
        mut x2,
        mut x3,
        mut x4,
        mut x5,
        mut x6,
        mut x7,
    ] = words(b1);
    for kq in first {
        group!(
            kq,
            true,
            ([a, c, e, g], [w0, w1, w2, w3, w4, w5, w6, w7]),
            ([b, d, f, h], [x0, x1, x2, x3, x4, x5, x6, x7])
        );
    }
    group!(
        last,
        false,
        ([a, c, e, g], [w0, w1, w2, w3, w4, w5, w6, w7]),
        ([b, d, f, h], [x0, x1, x2, x3, x4, x5, x6, x7])
    );
    add_state(s, [a, c, e, g]);
    add_state(t, [b, d, f, h]);
}
