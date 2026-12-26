//! Multi-buffer SHA-512 compression (FIPS 180-4 §6.4.2) in AVX-512F/BW: one
//! block for each of 8 **independent** messages, lane `l` of register `j`
//! holding word `j` of message `l`.
//!
//! Used by SLH-DSA (FIPS 205): with `n > 16`, H and T use SHA-512, and the
//! Merkle levels (FORS and XMSS) are independent one-block hashes.
//!
//! The 8 byte blocks are decoded (`VPSHUFB`, big-endian) and interleaved in
//! registers (two 8 × 8 transpositions of 64-bit words), the 80 rounds use
//! `VPRORQ` and `VPTERNLOGQ` (`Σ`, `σ`: `0x96`; `Ch`: `0xCA`; `Maj`:
//! `0xE8`), then the states are transposed back. Additions, logic operations
//! and constant shifts only: constant time. Same result, lane by lane, as the
//! portable compression.
//!
//! Validation: `arch::tests::sha512_multibuffer_matches_portable`;
//! `pqc::slhdsa::tests::multibuffer_matches_scalar`.

use core::arch::x86_64::{
    __m512i, _mm512_add_epi64, _mm512_loadu_si512, _mm512_ror_epi64, _mm512_set_epi8,
    _mm512_set1_epi64, _mm512_shuffle_epi8, _mm512_shuffle_i64x2, _mm512_srli_epi64,
    _mm512_storeu_si512, _mm512_ternarylogic_epi64, _mm512_unpackhi_epi64, _mm512_unpacklo_epi64,
};

use crate::digest::sha2::sha512::K;

/// Lane-wise addition modulo 2^64.
#[inline]
#[target_feature(enable = "avx512f")]
fn add(a: __m512i, b: __m512i) -> __m512i {
    _mm512_add_epi64(a, b)
}

/// XOR of three registers.
#[inline]
#[target_feature(enable = "avx512f")]
fn x3(a: __m512i, b: __m512i, c: __m512i) -> __m512i {
    _mm512_ternarylogic_epi64::<0x96>(a, b, c)
}

/// Transposes the 8 × 8 matrix of 64-bit words held in `r` (row `i` =
/// register `i`): unpacking of 64-bit pairs, then two passes of 128-bit
/// chunk shuffles.
#[inline]
#[target_feature(enable = "avx512f")]
fn transpose8(r: [__m512i; 8]) -> [__m512i; 8] {
    let [r0, r1, r2, r3, r4, r5, r6, r7] = r;
    // t[2k + p], chunk c = words 2c + p of rows 2k, 2k + 1.
    let t0 = _mm512_unpacklo_epi64(r0, r1);
    let t1 = _mm512_unpackhi_epi64(r0, r1);
    let t2 = _mm512_unpacklo_epi64(r2, r3);
    let t3 = _mm512_unpackhi_epi64(r2, r3);
    let t4 = _mm512_unpacklo_epi64(r4, r5);
    let t5 = _mm512_unpackhi_epi64(r4, r5);
    let t6 = _mm512_unpacklo_epi64(r6, r7);
    let t7 = _mm512_unpackhi_epi64(r6, r7);
    // Chunks 0 and 2 (`0x88`) or 1 and 3 (`0xDD`) of each operand.
    let a0 = _mm512_shuffle_i64x2::<0x88>(t0, t2);
    let a1 = _mm512_shuffle_i64x2::<0x88>(t1, t3);
    let b0 = _mm512_shuffle_i64x2::<0xDD>(t0, t2);
    let b1 = _mm512_shuffle_i64x2::<0xDD>(t1, t3);
    let c0 = _mm512_shuffle_i64x2::<0x88>(t4, t6);
    let c1 = _mm512_shuffle_i64x2::<0x88>(t5, t7);
    let d0 = _mm512_shuffle_i64x2::<0xDD>(t4, t6);
    let d1 = _mm512_shuffle_i64x2::<0xDD>(t5, t7);
    [
        _mm512_shuffle_i64x2::<0x88>(a0, c0),
        _mm512_shuffle_i64x2::<0x88>(a1, c1),
        _mm512_shuffle_i64x2::<0x88>(b0, d0),
        _mm512_shuffle_i64x2::<0x88>(b1, d1),
        _mm512_shuffle_i64x2::<0xDD>(a0, c0),
        _mm512_shuffle_i64x2::<0xDD>(a1, c1),
        _mm512_shuffle_i64x2::<0xDD>(b0, d0),
        _mm512_shuffle_i64x2::<0xDD>(b1, d1),
    ]
}

/// Sixteen unrolled rounds of chunk `$c` (literal schedule indices, rolling
/// 16-word window).
macro_rules! rounds512 {
    ($m:ident, $v:ident, $c:ident, $kc:ident, $($r:literal)+) => {
        $(
            if $c > 0 {
                let w15 = $m[($r + 1) & 15];
                let w2 = $m[($r + 14) & 15];
                let s0 = x3(
                    _mm512_ror_epi64::<1>(w15),
                    _mm512_ror_epi64::<8>(w15),
                    _mm512_srli_epi64::<7>(w15),
                );
                let s1 = x3(
                    _mm512_ror_epi64::<19>(w2),
                    _mm512_ror_epi64::<61>(w2),
                    _mm512_srli_epi64::<6>(w2),
                );
                $m[$r] = add(add($m[$r], s0), add($m[($r + 9) & 15], s1));
            }
            let [a, b, c, d, e, f, g, h] = $v;
            let bs1 = x3(
                _mm512_ror_epi64::<14>(e),
                _mm512_ror_epi64::<18>(e),
                _mm512_ror_epi64::<41>(e),
            );
            let ch = _mm512_ternarylogic_epi64::<0xCA>(e, f, g);
            let t1 = add(
                add(h, add($m[$r], _mm512_set1_epi64($kc[$r] as i64))),
                add(bs1, ch),
            );
            let bs0 = x3(
                _mm512_ror_epi64::<28>(a),
                _mm512_ror_epi64::<34>(a),
                _mm512_ror_epi64::<39>(a),
            );
            let maj = _mm512_ternarylogic_epi64::<0xE8>(a, b, c);
            $v = [add(t1, add(bs0, maj)), a, b, c, add(d, t1), e, f, g];
        )+
    };
}

/// The 80 rounds on 8 interleaved states `iv` (`iv[j]` = word `j` of every
/// lane) and the 8 byte blocks `blocks`; returns the new interleaved states
/// (feed-forward included).
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn rounds_x8(iv: [__m512i; 8], blocks: &[[u8; 128]; 8]) -> [__m512i; 8] {
    // Reverses the bytes of each 64-bit word.
    let bswap = _mm512_set_epi8(
        56, 57, 58, 59, 60, 61, 62, 63, 48, 49, 50, 51, 52, 53, 54, 55, 40, 41, 42, 43, 44, 45, 46,
        47, 32, 33, 34, 35, 36, 37, 38, 39, 24, 25, 26, 27, 28, 29, 30, 31, 16, 17, 18, 19, 20, 21,
        22, 23, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
    );
    let halves: [[__m512i; 2]; 8] = blocks.each_ref().map(|b| {
        let (lo, hi) = b.split_at(64);
        // SAFETY: `lo` and `hi` each point to 64 readable bytes; `loadu`
        // needs no alignment.
        let l = unsafe { _mm512_loadu_si512(lo.as_ptr().cast()) };
        // SAFETY: as above.
        let h = unsafe { _mm512_loadu_si512(hi.as_ptr().cast()) };
        [_mm512_shuffle_epi8(l, bswap), _mm512_shuffle_epi8(h, bswap)]
    });
    let [m0, m1, m2, m3, m4, m5, m6, m7] = transpose8(halves.map(|[l, _]| l));
    let [m8, m9, m10, m11, m12, m13, m14, m15] = transpose8(halves.map(|[_, h]| h));
    let mut m = [
        m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15,
    ];
    let mut v = iv;
    for (c, kc) in K.as_chunks::<16>().0.iter().enumerate() {
        rounds512!(m, v, c, kc, 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
    }
    let [a, b, c, d, e, f, g, h] = v;
    let [ia, ib, ic, id, ie, if_, ig, ih] = iv;
    [
        add(a, ia),
        add(b, ib),
        add(c, ic),
        add(d, id),
        add(e, ie),
        add(f, if_),
        add(g, ig),
        add(h, ih),
    ]
}

/// One block for each of 8 messages starting from the same state `init`,
/// blocks given as bytes (`blocks[l]` = block of lane `l`); `out[l]` = new
/// state of lane `l`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(crate) fn compress_x8_blocks(
    init: &[u64; 8],
    blocks: &[[u8; 128]; 8],
    out: &mut [[u64; 8]; 8],
) {
    let iv: [__m512i; 8] = init.map(|x| _mm512_set1_epi64(x as i64));
    let fin = transpose8(rounds_x8(iv, blocks));
    for (o, r) in out.iter_mut().zip(fin) {
        // SAFETY: `o` points to 64 writable bytes, exclusive access;
        // `storeu` needs no alignment.
        unsafe { _mm512_storeu_si512(o.as_mut_ptr().cast(), r) }
    }
}

/// One block for each of 8 messages, each from **its own** state
/// (`state[l]` = state of lane `l`, updated in place; batch hashing,
/// decisions.md §1.38).
#[target_feature(enable = "avx512f,avx512bw")]
pub(crate) fn compress_x8_lanes(state: &mut [[u64; 8]; 8], blocks: &[[u8; 128]; 8]) {
    let rows: [__m512i; 8] = state.each_ref().map(|s| {
        // SAFETY: `s` points to 64 readable bytes; `loadu` needs no
        // alignment.
        unsafe { _mm512_loadu_si512(s.as_ptr().cast()) }
    });
    let fin = transpose8(rounds_x8(transpose8(rows), blocks));
    for (o, r) in state.iter_mut().zip(fin) {
        // SAFETY: `o` points to 64 writable bytes, exclusive access;
        // `storeu` needs no alignment.
        unsafe { _mm512_storeu_si512(o.as_mut_ptr().cast(), r) }
    }
}
