//! SHA-256 compression with the Intel SHA instructions (SHA-NI).
//!
//! Register layout imposed by `SHA256RNDS2`: the state is held in two vectors
//! `ABEF` and `CDGH`. The message schedule is kept in four vectors `m0..m3`
//! (4 words each) updated by `SHA256MSG1` and `SHA256MSG2`.
//!
//! This file contains **no `unsafe`**: intrinsics are safe inside a function
//! that enables the required features (Rust ≥ 1.87). Only the call from
//! `arch` (after CPU detection) needs an `unsafe` block. Blocks are loaded via
//! `_mm_set_epi64x` (no raw pointer).
//!
//! Validation: test `arch::tests::sha_ni_matches_portable_bit_for_bit`;
//! SHA-256 vectors in `tests/digest_kat.rs`.

use core::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_extract_epi32, _mm_set_epi32,
    _mm_set_epi64x, _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32,
    _mm_shuffle_epi8, _mm_shuffle_epi32,
};

use crate::digest::sha2::sha256::K;

/// Loads 16 bytes (memory order) into a vector, without a raw pointer.
#[inline]
#[target_feature(enable = "sse2")]
fn load(bytes: &[u8; 16]) -> __m128i {
    let (halves, _) = bytes.as_chunks::<8>();
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    if let [l, h] = halves {
        lo = *l;
        hi = *h;
    }
    _mm_set_epi64x(i64::from_le_bytes(hi), i64::from_le_bytes(lo))
}

/// Four rounds: W + K, then two `SHA256RNDS2` (2 rounds each).
macro_rules! quad {
    ($s0:ident, $s1:ident, $m:ident, $g:literal) => {
        let msg = _mm_add_epi32(
            $m,
            _mm_set_epi32(
                K[4 * $g + 3] as i32,
                K[4 * $g + 2] as i32,
                K[4 * $g + 1] as i32,
                K[4 * $g] as i32,
            ),
        );
        $s1 = _mm_sha256rnds2_epu32($s1, $s0, msg);
        $s0 = _mm_sha256rnds2_epu32($s0, $s1, _mm_shuffle_epi32::<0x0E>(msg));
    };
}

/// Finishes computing 4 schedule words: `next` receives W[t..t+4].
macro_rules! msg2 {
    ($next:ident, $cur:ident, $prev:ident) => {
        $next = _mm_sha256msg2_epu32(
            _mm_add_epi32($next, _mm_alignr_epi8::<4>($cur, $prev)),
            $cur,
        );
    };
}

/// First half of the schedule computation (σ0).
macro_rules! msg1 {
    ($prev:ident, $cur:ident) => {
        $prev = _mm_sha256msg1_epu32($prev, $cur);
    };
}

/// Compresses a batch of 64-byte blocks into `state`.
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
pub(crate) fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let [a, b, c, d, e, f, g, h] = *state;
    // ABEF and CDGH (most significant word on the left).
    let mut s0 = _mm_set_epi32(a as i32, b as i32, e as i32, f as i32);
    let mut s1 = _mm_set_epi32(c as i32, d as i32, g as i32, h as i32);

    // Big-endian → 32-bit words, within each vector.
    let bswap = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);

    for block in blocks {
        let (save0, save1) = (s0, s1);
        let (chunks, _) = block.as_chunks::<16>();
        let [c0, c1, c2, c3] = chunks else {
            continue; // impossible: 64 = 4 × 16
        };
        let mut m0 = _mm_shuffle_epi8(load(c0), bswap);
        let mut m1 = _mm_shuffle_epi8(load(c1), bswap);
        let mut m2 = _mm_shuffle_epi8(load(c2), bswap);
        let mut m3 = _mm_shuffle_epi8(load(c3), bswap);

        quad!(s0, s1, m0, 0);
        quad!(s0, s1, m1, 1);
        msg1!(m0, m1);
        quad!(s0, s1, m2, 2);
        msg1!(m1, m2);
        quad!(s0, s1, m3, 3);
        msg2!(m0, m3, m2);
        msg1!(m2, m3);

        quad!(s0, s1, m0, 4);
        msg2!(m1, m0, m3);
        msg1!(m3, m0);
        quad!(s0, s1, m1, 5);
        msg2!(m2, m1, m0);
        msg1!(m0, m1);
        quad!(s0, s1, m2, 6);
        msg2!(m3, m2, m1);
        msg1!(m1, m2);
        quad!(s0, s1, m3, 7);
        msg2!(m0, m3, m2);
        msg1!(m2, m3);

        quad!(s0, s1, m0, 8);
        msg2!(m1, m0, m3);
        msg1!(m3, m0);
        quad!(s0, s1, m1, 9);
        msg2!(m2, m1, m0);
        msg1!(m0, m1);
        quad!(s0, s1, m2, 10);
        msg2!(m3, m2, m1);
        msg1!(m1, m2);
        quad!(s0, s1, m3, 11);
        msg2!(m0, m3, m2);
        msg1!(m2, m3);

        quad!(s0, s1, m0, 12);
        msg2!(m1, m0, m3);
        msg1!(m3, m0);
        quad!(s0, s1, m1, 13);
        msg2!(m2, m1, m0);
        quad!(s0, s1, m2, 14);
        msg2!(m3, m2, m1);
        quad!(s0, s1, m3, 15);

        s0 = _mm_add_epi32(s0, save0);
        s1 = _mm_add_epi32(s1, save1);
    }

    // Back to A..H order (lane 0 = first word).
    let tmp = _mm_shuffle_epi32::<0x1B>(s0); // lanes 0..3: A B E F
    let s1r = _mm_shuffle_epi32::<0xB1>(s1); // lanes 0..3: G H C D
    let abcd = _mm_blend_epi16::<0xF0>(tmp, s1r);
    let efgh = _mm_alignr_epi8::<8>(s1r, tmp);
    *state = [
        _mm_extract_epi32::<0>(abcd) as u32,
        _mm_extract_epi32::<1>(abcd) as u32,
        _mm_extract_epi32::<2>(abcd) as u32,
        _mm_extract_epi32::<3>(abcd) as u32,
        _mm_extract_epi32::<0>(efgh) as u32,
        _mm_extract_epi32::<1>(efgh) as u32,
        _mm_extract_epi32::<2>(efgh) as u32,
        _mm_extract_epi32::<3>(efgh) as u32,
    ];
}
