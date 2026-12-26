//! NEON ChaCha20 (RFC 8439): **4 blocks** per iteration.
//!
//! Word-sliced representation, as in the x86-64 kernels: register `v[i]`
//! holds word `i` of each of the 4 blocks (one block per 32-bit lane), so the
//! quarter rounds apply as is, with no diagonal shuffle. Rotations: `REV32` on
//! 16-bit halves for 16, a constant `TBL` byte permutation for 8 (fixed
//! indices, independent of the data), `SHL` + `SRI` for 12 and 7. After the 20
//! rounds and the addition of the initial state, a 4 × 4 transposition
//! (`TRN1` / `TRN2` on 32- then 64-bit elements) makes each block contiguous
//! for the XOR with the buffer.
//!
//! The counter (word 12) is `state[12] + lane`; the caller guarantees no lane
//! overflows (carry into word 13 is left to the portable version). ARX
//! operations only: constant time.
//!
//! Validation: `cipher::chacha20::tests::simd_matches_portable_bit_for_bit`
//! (run on aarch64 only); RFC 8439 vectors through the dispatcher.

use core::arch::aarch64::{
    uint8x16_t, uint32x4_t, vaddq_u32, vcombine_u64, vcreate_u64, vdupq_n_u32, veorq_u8, veorq_u32,
    vqtbl1q_u8, vreinterpretq_u8_u32, vreinterpretq_u16_u32, vreinterpretq_u32_u8,
    vreinterpretq_u32_u16, vreinterpretq_u32_u64, vreinterpretq_u64_u32, vrev32q_u16, vshlq_n_u32,
    vsriq_n_u32, vtrn1q_u32, vtrn1q_u64, vtrn2q_u32, vtrn2q_u64,
};

use super::{load, store};

/// `TBL` indices rotating each 32-bit word left by 8 bits.
const ROT8: [u8; 16] = [3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14];

/// Four 32-bit words in a register (lane 0 first).
#[inline]
#[target_feature(enable = "neon")]
fn u32x4(w: [u32; 4]) -> uint32x4_t {
    let lo = u64::from(w[0]) | (u64::from(w[1]) << 32);
    let hi = u64::from(w[2]) | (u64::from(w[3]) << 32);
    vreinterpretq_u32_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)))
}

/// Left rotation by 16.
#[inline]
#[target_feature(enable = "neon")]
fn rol16(x: uint32x4_t) -> uint32x4_t {
    vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x)))
}

/// Left rotation by 8 (constant byte permutation).
#[inline]
#[target_feature(enable = "neon")]
fn rol8(x: uint32x4_t, tbl: uint8x16_t) -> uint32x4_t {
    vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(x), tbl))
}

/// Quarter round on four words of the 4 blocks.
macro_rules! qr {
    ($v:ident, $t8:ident, $a:literal, $b:literal, $c:literal, $d:literal) => {
        $v[$a] = vaddq_u32($v[$a], $v[$b]);
        $v[$d] = rol16(veorq_u32($v[$d], $v[$a]));
        $v[$c] = vaddq_u32($v[$c], $v[$d]);
        let t = veorq_u32($v[$b], $v[$c]);
        $v[$b] = vsriq_n_u32::<20>(vshlq_n_u32::<12>(t), t);
        $v[$a] = vaddq_u32($v[$a], $v[$b]);
        $v[$d] = rol8(veorq_u32($v[$d], $v[$a]), $t8);
        $v[$c] = vaddq_u32($v[$c], $v[$d]);
        let t = veorq_u32($v[$b], $v[$c]);
        $v[$b] = vsriq_n_u32::<25>(vshlq_n_u32::<7>(t), t);
    };
}

/// 4 × 4 transposition: row `i` holds word `i` of blocks 0..3; returns, for
/// each block `j`, its 4 words.
#[inline]
#[target_feature(enable = "neon")]
fn transpose(r: [uint32x4_t; 4]) -> [uint8x16_t; 4] {
    let [r0, r1, r2, r3] = r;
    let t0 = vreinterpretq_u64_u32(vtrn1q_u32(r0, r1));
    let t1 = vreinterpretq_u64_u32(vtrn2q_u32(r0, r1));
    let t2 = vreinterpretq_u64_u32(vtrn1q_u32(r2, r3));
    let t3 = vreinterpretq_u64_u32(vtrn2q_u32(r2, r3));
    [
        vreinterpretq_u8_u32(vreinterpretq_u32_u64(vtrn1q_u64(t0, t2))),
        vreinterpretq_u8_u32(vreinterpretq_u32_u64(vtrn1q_u64(t1, t3))),
        vreinterpretq_u8_u32(vreinterpretq_u32_u64(vtrn2q_u64(t0, t2))),
        vreinterpretq_u8_u32(vreinterpretq_u32_u64(vtrn2q_u64(t1, t3))),
    ]
}

/// XORs the keystream into groups of 4 blocks (256 bytes) of `data`; returns
/// the number of blocks processed (multiple of 4, remaining bytes are left to
/// the caller).
#[target_feature(enable = "neon")]
pub(crate) fn xor_blocks(state: &[u32; 16], data: &mut [u8]) -> usize {
    let t8 = load(&ROT8);
    let mut init: [uint32x4_t; 16] = state.map(|w| vdupq_n_u32(w));
    init[12] = vaddq_u32(init[12], u32x4([0, 1, 2, 3]));
    let four = vdupq_n_u32(4);
    let (groups, _) = data.as_chunks_mut::<256>();
    let n = groups.len();
    for g in groups {
        let mut v = init;
        for _ in 0..10 {
            qr!(v, t8, 0, 4, 8, 12);
            qr!(v, t8, 1, 5, 9, 13);
            qr!(v, t8, 2, 6, 10, 14);
            qr!(v, t8, 3, 7, 11, 15);
            qr!(v, t8, 0, 5, 10, 15);
            qr!(v, t8, 1, 6, 11, 12);
            qr!(v, t8, 2, 7, 8, 13);
            qr!(v, t8, 3, 4, 9, 14);
        }
        for (x, i) in v.iter_mut().zip(init) {
            *x = vaddq_u32(*x, i);
        }
        let (rows, _) = v.as_chunks::<4>();
        let (out, _) = g.as_chunks_mut::<16>();
        // Words 4q..4q + 3 of block j: 16-byte chunk 4j + q.
        for (q, r) in rows.iter().enumerate() {
            for (j, ks) in transpose(*r).into_iter().enumerate() {
                if let Some(d) = out.get_mut(4 * j + q) {
                    store(d, veorq_u8(load(d), ks));
                }
            }
        }
        init[12] = vaddq_u32(init[12], four);
    }
    4 * n
}
