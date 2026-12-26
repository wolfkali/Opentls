//! SHA-512 compression with the Armv8.2 SHA-512 instructions (`SHA512H`,
//! `SHA512H2`, `SHA512SU0`, `SHA512SU1`, feature `FEAT_SHA512`).
//!
//! The state is held in four vectors `AB`, `CD`, `EF`, `GH`; each
//! `SHA512H` / `SHA512H2` pair runs two rounds, after which the roles of the
//! four vectors rotate (`(ab, cd, ef, gh)` → `(gh, ab, cd, ef)`): the rotation
//! is an array shift, resolved into register renaming by the compiler. The
//! message schedule is a sliding window of eight vectors: the next one is
//! `SU1(SU0(w₀, w₁), w₇, EXT(w₄, w₅))`. Message words are byte-swapped by
//! `REV64`. Same sequence as the Arm reference (Linux `sha512-ce-core.S`).
//!
//! Validation: test `arch::tests::sha2_ce_matches_portable_bit_for_bit` (run on
//! aarch64 only); SHA-384 / SHA-512 vectors in `tests/digest_kat.rs` through
//! the dispatcher.

use core::arch::aarch64::{
    uint64x2_t, vaddq_u64, vextq_u64, vreinterpretq_u64_u8, vrev64q_u8, vsha512h2q_u64,
    vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64,
};

use super::{load, load_u64, store_u64};
use crate::digest::sha2::sha512::K;

/// Compresses `blocks` into `state`.
#[target_feature(enable = "sha3")]
pub(crate) fn compress(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let (sq, _) = state.as_chunks::<2>();
    let [Some(s0), Some(s1), Some(s2), Some(s3)] = [sq.first(), sq.get(1), sq.get(2), sq.get(3)]
    else {
        return;
    };
    let mut st = [load_u64(s0), load_u64(s1), load_u64(s2), load_u64(s3)];
    let (kq, _) = K.as_chunks::<2>();
    for block in blocks {
        let orig = st;
        let (bq, _) = block.as_chunks::<16>();
        let mut w: [uint64x2_t; 8] = core::array::from_fn(|i| {
            bq.get(i)
                .map_or(orig[0], |b| vreinterpretq_u64_u8(vrev64q_u8(load(b))))
        });
        // Roles: st = [ab, cd, ef, gh] for the current pair of rounds.
        for (i, kp) in kq.iter().enumerate() {
            let [ab, cd, ef, gh] = st;
            let [w0, w1, w2, w3, w4, w5, w6, w7] = w;
            let ik = vaddq_u64(w0, load_u64(kp));
            let sum = vaddq_u64(vextq_u64::<1>(ik, ik), gh);
            let im = vsha512hq_u64(sum, vextq_u64::<1>(ef, gh), vextq_u64::<1>(cd, ef));
            let gh2 = vsha512h2q_u64(im, cd, ab);
            let cd2 = vaddq_u64(cd, im);
            st = [gh2, ab, cd2, ef];
            let next = if i < 32 {
                vsha512su1q_u64(vsha512su0q_u64(w0, w1), w7, vextq_u64::<1>(w4, w5))
            } else {
                w0
            };
            w = [w1, w2, w3, w4, w5, w6, w7, next];
        }
        // 40 pairs of rounds: a whole number of role rotations (40 = 4 × 10).
        for (s, o) in st.iter_mut().zip(orig) {
            *s = vaddq_u64(*s, o);
        }
    }
    let (sq, _) = state.as_chunks_mut::<2>();
    for (d, v) in sq.iter_mut().zip(st) {
        store_u64(d, v);
    }
}
