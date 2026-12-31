//! SHA-256 compression with the Armv8 SHA-2 instructions (`SHA256H`,
//! `SHA256H2`, `SHA256SU0`, `SHA256SU1`).
//!
//! The state is held in two vectors `ABCD` and `EFGH` (native word order, no
//! shuffle as with SHA-NI); each instruction pair runs four rounds. The
//! message schedule is a sliding window of four vectors (`w₀..w₃`): the next
//! one is `SU1(SU0(w₀, w₁), w₂, w₃)`, and the window shifts by one, so no
//! index is computed at run time. Message words are byte-swapped by `REV32`.
//!
//! [`compress_x2`] interleaves one block of two independent messages: the
//! latency of `SHA256H` (several cycles, one issued per cycle on the wide
//! cores) is filled by the other message (static estimates in
//! `docs/performance-aarch64.md`). Batch hashing and SLH-DSA use it through
//! `arch::Sha256Mb::Ce`.
//!
//! Validation: tests `arch::tests::sha2_ce_matches_portable_bit_for_bit`,
//! `sha256_multibuffer_matches_portable` and
//! `lane_state_kernels_match_portable` (run on aarch64 only); SHA-256 vectors in `tests/digest_kat.rs` through the
//! dispatcher.

use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vdupq_n_u32, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
    vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32,
};

use super::{load, load_u32, store_u32};
use crate::digest::sha2::sha256::K;

/// Compresses `blocks` into `state`.
#[target_feature(enable = "sha2")]
pub(crate) fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let (sq, _) = state.as_chunks::<4>();
    let (Some(s0), Some(s1)) = (sq.first(), sq.get(1)) else {
        return;
    };
    let mut abcd = load_u32(s0);
    let mut efgh = load_u32(s1);
    let (kq, _) = K.as_chunks::<4>();
    let k: [uint32x4_t; 16] = core::array::from_fn(|i| kq.get(i).map_or(abcd, |q| load_u32(q)));
    for block in blocks {
        let (abcd0, efgh0) = (abcd, efgh);
        let (bq, _) = block.as_chunks::<16>();
        let mut w: [uint32x4_t; 4] = core::array::from_fn(|i| {
            bq.get(i)
                .map_or(abcd, |b| vreinterpretq_u32_u8(vrev32q_u8(load(b))))
        });
        for (i, ki) in k.iter().enumerate() {
            let [w0, w1, w2, w3] = w;
            let t = vaddq_u32(w0, *ki);
            let prev = abcd;
            abcd = vsha256hq_u32(abcd, efgh, t);
            efgh = vsha256h2q_u32(efgh, prev, t);
            let next = if i < 12 {
                vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3)
            } else {
                w0
            };
            w = [w1, w2, w3, next];
        }
        abcd = vaddq_u32(abcd, abcd0);
        efgh = vaddq_u32(efgh, efgh0);
    }
    let (sq, _) = state.as_chunks_mut::<4>();
    if let [a, b] = sq {
        store_u32(a, abcd);
        store_u32(b, efgh);
    }
}

/// Next schedule vector, in place of the oldest one (`true`).
macro_rules! next {
    (true, $w0:ident, $w1:ident, $w2:ident, $w3:ident) => {
        $w0 = vsha256su1q_u32(vsha256su0q_u32($w0, $w1), $w2, $w3);
    };
    (false, $($w:ident),+) => {};
}

/// Four rounds of one message; the oldest schedule vector `$w0` is replaced by
/// the next one if `$more`. The caller rotates the names: no register move.
macro_rules! quad {
    ($a:ident, $e:ident, $k:expr, $more:tt, $w0:ident, $w1:ident, $w2:ident, $w3:ident) => {
        let (t, prev) = (vaddq_u32($w0, $k), $a);
        $a = vsha256hq_u32(prev, $e, t);
        $e = vsha256h2q_u32($e, prev, t);
        next!($more, $w0, $w1, $w2, $w3);
    };
}

/// One block for each of two messages, each from its own state.
#[target_feature(enable = "sha2")]
pub(crate) fn compress_x2(states: &mut [[u32; 8]; 2], blocks: &[[u8; 64]; 2]) {
    let zero = vdupq_n_u32(0);
    let half = |s: &[u32; 8], i: usize| s.as_chunks::<4>().0.get(i).map_or(zero, |x| load_u32(x));
    let words = |b: &[u8; 64]| -> [uint32x4_t; 4] {
        core::array::from_fn(|i| {
            (b.as_chunks::<16>().0.get(i))
                .map_or(zero, |x| vreinterpretq_u32_u8(vrev32q_u8(load(x))))
        })
    };
    let [s, t] = &*states;
    let (mut a, mut e) = (half(s, 0), half(s, 1));
    let (mut c, mut g) = (half(t, 0), half(t, 1));
    let [b0, b1] = blocks;
    let [mut w0, mut w1, mut w2, mut w3] = words(b0);
    let [mut x0, mut x1, mut x2, mut x3] = words(b1);
    // Sixteen rounds of both messages.
    macro_rules! group {
        ($kq:expr, $more:tt) => {
            if let [k0, k1, k2, k3] = $kq.as_chunks::<4>().0 {
                let k = load_u32(k0);
                quad!(a, e, k, $more, w0, w1, w2, w3);
                quad!(c, g, k, $more, x0, x1, x2, x3);
                let k = load_u32(k1);
                quad!(a, e, k, $more, w1, w2, w3, w0);
                quad!(c, g, k, $more, x1, x2, x3, x0);
                let k = load_u32(k2);
                quad!(a, e, k, $more, w2, w3, w0, w1);
                quad!(c, g, k, $more, x2, x3, x0, x1);
                let k = load_u32(k3);
                quad!(a, e, k, $more, w3, w0, w1, w2);
                quad!(c, g, k, $more, x3, x0, x1, x2);
            }
        };
    }
    if let Some((last, first)) = K.as_chunks::<16>().0.split_last() {
        for kq in first {
            group!(kq, true);
        }
        group!(last, false);
    }
    // The initial states are read again rather than kept in registers.
    for (st, v) in states.iter_mut().zip([[a, e], [c, g]]) {
        for (d, v) in st.as_chunks_mut::<4>().0.iter_mut().zip(v) {
            let sum = vaddq_u32(load_u32(d), v);
            store_u32(d, sum);
        }
    }
}
