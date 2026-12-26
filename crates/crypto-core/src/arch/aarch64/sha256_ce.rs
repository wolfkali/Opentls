//! SHA-256 compression with the Armv8 SHA-2 instructions (`SHA256H`,
//! `SHA256H2`, `SHA256SU0`, `SHA256SU1`).
//!
//! The state is held in two vectors `ABCD` and `EFGH` (native word order, no
//! shuffle as with SHA-NI); each instruction pair runs four rounds. The
//! message schedule is a sliding window of four vectors (`w₀..w₃`): the next
//! one is `SU1(SU0(w₀, w₁), w₂, w₃)`, and the window shifts by one, so no
//! index is computed at run time. Message words are byte-swapped by `REV32`.
//!
//! Validation: test `arch::tests::sha2_ce_matches_portable_bit_for_bit` (run on
//! aarch64 only); SHA-256 vectors in `tests/digest_kat.rs` through the
//! dispatcher.

use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32, vsha256hq_u32,
    vsha256su0q_u32, vsha256su1q_u32,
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
