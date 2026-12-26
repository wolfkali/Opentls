//! Multi-buffer SHA-256 compression (FIPS 180-4 §6.2.2): one block for each
//! of 16 (AVX-512F) or 8 (AVX2) **independent** messages, lane `l` of
//! register `j` holding word `j` of message `l` (word-interleaved layout).
//!
//! Used by SLH-DSA (FIPS 205), whose WOTS+ chains, FORS leaves and Merkle
//! levels are many independent one-block hashes: SHA-NI compresses one block
//! at a time, here 16 blocks progress together.
//!
//! - AVX-512F: rotations by `VPRORD`, `Σ0`, `Σ1`, `σ0`, `σ1` and the 3-input
//!   XOR by `VPTERNLOGD` (table `0x96`), `Ch` (`0xCA`) and `Maj` (`0xE8`) by
//!   one `VPTERNLOGD` each;
//! - AVX2: rotations by two shifts and an OR, `Ch` and `Maj` by
//!   AND / ANDNOT / XOR.
//!
//! Additions, logic operations and constant shifts only: constant time.
//! Same result, lane by lane, as the portable compression.
//!
//! The byte-block entry point ([`compress_x16_blocks`]) decodes and
//! interleaves the 16 blocks in registers (`VPSHUFB`, 16 × 16 transposition)
//! and transposes the states back: no scalar scatter of words (whose
//! store-to-load forwarding stalls cost more than the compression).
//!
//! Validation: `arch::tests::sha256_multibuffer_matches_portable`;
//! `pqc::slhdsa::tests::multibuffer_matches_scalar`.

use core::arch::x86_64::{
    __m256i, __m512i, _mm256_add_epi32, _mm256_loadu_si256, _mm256_storeu_si256, _mm512_add_epi32,
    _mm512_castsi512_si256, _mm512_loadu_si512, _mm512_set_epi8, _mm512_set1_epi32,
    _mm512_setzero_si512, _mm512_shuffle_epi8, _mm512_shuffle_i32x4, _mm512_storeu_si512,
    _mm512_unpackhi_epi32, _mm512_unpackhi_epi64, _mm512_unpacklo_epi32, _mm512_unpacklo_epi64,
    _mm512_zextsi256_si512,
};

use crate::digest::sha2::sha256::K;

/// The 64 rounds (FIPS 180-4 §6.2.2 steps 2–4) on the registers `$m`
/// (message words, rolling 16-word schedule) and `$v` (working variables
/// `a…h`), with the kernel's operations `$o` (module of `#[inline]`
/// functions `add`, `k`, `s0`, `s1`, `bs0`, `bs1`, `ch`, `maj`). Literal
/// indices only: the schedule window rotates through the unrolled rounds.
macro_rules! rounds {
    ($o:ident, $m:ident, $v:ident) => {
        for (c, kc) in K.as_chunks::<16>().0.iter().enumerate() {
            rounds!(@r $o, $m, $v, c, kc, 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
        }
    };
    (@r $o:ident, $m:ident, $v:ident, $c:ident, $kc:ident, $($r:literal)+) => {
        $(
            if $c > 0 {
                $m[$r] = $o::add(
                    $o::add($m[$r], $o::s0($m[($r + 1) & 15])),
                    $o::add($m[($r + 9) & 15], $o::s1($m[($r + 14) & 15])),
                );
            }
            let [a, b, c, d, e, f, g, h] = $v;
            let t1 = $o::add(
                $o::add(h, $o::add($m[$r], $o::k($kc[$r]))),
                $o::add($o::bs1(e), $o::ch(e, f, g)),
            );
            let t2 = $o::add($o::bs0(a), $o::maj(a, b, c));
            $v = [$o::add(t1, t2), a, b, c, $o::add(d, t1), e, f, g];
        )+
    };
}

/// AVX-512F operations.
mod z {
    use core::arch::x86_64::{
        __m512i, _mm512_add_epi32, _mm512_ror_epi32, _mm512_set1_epi32, _mm512_srli_epi32,
        _mm512_ternarylogic_epi32,
    };

    /// Lane-wise addition modulo 2^32.
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(super) fn add(a: __m512i, b: __m512i) -> __m512i {
        _mm512_add_epi32(a, b)
    }
    /// Round constant in every lane.
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(super) fn k(k: u32) -> __m512i {
        _mm512_set1_epi32(k as i32)
    }
    /// `σ0` (FIPS 180-4 (4.6)).
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(super) fn s0(x: __m512i) -> __m512i {
        _mm512_ternarylogic_epi32::<0x96>(
            _mm512_ror_epi32::<7>(x),
            _mm512_ror_epi32::<18>(x),
            _mm512_srli_epi32::<3>(x),
        )
    }
    /// `σ1` (FIPS 180-4 (4.7)).
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(super) fn s1(x: __m512i) -> __m512i {
        _mm512_ternarylogic_epi32::<0x96>(
            _mm512_ror_epi32::<17>(x),
            _mm512_ror_epi32::<19>(x),
            _mm512_srli_epi32::<10>(x),
        )
    }
    /// `Σ0` (FIPS 180-4 (4.4)).
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(super) fn bs0(x: __m512i) -> __m512i {
        _mm512_ternarylogic_epi32::<0x96>(
            _mm512_ror_epi32::<2>(x),
            _mm512_ror_epi32::<13>(x),
            _mm512_ror_epi32::<22>(x),
        )
    }
    /// `Σ1` (FIPS 180-4 (4.5)).
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(super) fn bs1(x: __m512i) -> __m512i {
        _mm512_ternarylogic_epi32::<0x96>(
            _mm512_ror_epi32::<6>(x),
            _mm512_ror_epi32::<11>(x),
            _mm512_ror_epi32::<25>(x),
        )
    }
    /// `(e ∧ f) ∨ (¬e ∧ g)`: table `0xCA`.
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(super) fn ch(e: __m512i, f: __m512i, g: __m512i) -> __m512i {
        _mm512_ternarylogic_epi32::<0xCA>(e, f, g)
    }
    /// Majority: table `0xE8`.
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(super) fn maj(a: __m512i, b: __m512i, c: __m512i) -> __m512i {
        _mm512_ternarylogic_epi32::<0xE8>(a, b, c)
    }
}

/// AVX2 operations.
mod y {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi32, _mm256_and_si256, _mm256_andnot_si256, _mm256_or_si256,
        _mm256_set1_epi32, _mm256_slli_epi32, _mm256_srli_epi32, _mm256_xor_si256,
    };

    /// Rotation right (two shifts and an OR).
    macro_rules! ror {
        ($x:expr, $n:literal) => {
            _mm256_or_si256(
                _mm256_srli_epi32::<$n>($x),
                _mm256_slli_epi32::<{ 32 - $n }>($x),
            )
        };
    }

    /// Lane-wise addition modulo 2^32.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn add(a: __m256i, b: __m256i) -> __m256i {
        _mm256_add_epi32(a, b)
    }
    /// Round constant in every lane.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn k(k: u32) -> __m256i {
        _mm256_set1_epi32(k as i32)
    }
    /// XOR of three registers.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn x3(a: __m256i, b: __m256i, c: __m256i) -> __m256i {
        _mm256_xor_si256(_mm256_xor_si256(a, b), c)
    }
    /// `σ0` (FIPS 180-4 (4.6)).
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn s0(x: __m256i) -> __m256i {
        x3(ror!(x, 7), ror!(x, 18), _mm256_srli_epi32::<3>(x))
    }
    /// `σ1` (FIPS 180-4 (4.7)).
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn s1(x: __m256i) -> __m256i {
        x3(ror!(x, 17), ror!(x, 19), _mm256_srli_epi32::<10>(x))
    }
    /// `Σ0` (FIPS 180-4 (4.4)).
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn bs0(x: __m256i) -> __m256i {
        x3(ror!(x, 2), ror!(x, 13), ror!(x, 22))
    }
    /// `Σ1` (FIPS 180-4 (4.5)).
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn bs1(x: __m256i) -> __m256i {
        x3(ror!(x, 6), ror!(x, 11), ror!(x, 25))
    }
    /// `Ch`.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn ch(e: __m256i, f: __m256i, g: __m256i) -> __m256i {
        _mm256_xor_si256(_mm256_and_si256(e, f), _mm256_andnot_si256(e, g))
    }
    /// Majority: `b ⊕ ((a ⊕ b) ∧ (b ⊕ c))`.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn maj(a: __m256i, b: __m256i, c: __m256i) -> __m256i {
        _mm256_xor_si256(
            b,
            _mm256_and_si256(_mm256_xor_si256(a, b), _mm256_xor_si256(b, c)),
        )
    }
}

/// One block for each of 16 messages: `state[i][l]` = word `i` of the state
/// of lane `l`, `w[j][l]` = message word `j` (already decoded big-endian) of
/// lane `l`.
#[target_feature(enable = "avx512f")]
pub(crate) fn compress_x16(state: &mut [[u32; 16]; 8], w: &[[u32; 16]; 16]) {
    let mut m: [__m512i; 16] = w.each_ref().map(|x| {
        // SAFETY: `x` points to 64 readable bytes; `loadu` needs no
        // alignment.
        unsafe { _mm512_loadu_si512(x.as_ptr().cast()) }
    });
    let init: [__m512i; 8] = state.each_ref().map(|x| {
        // SAFETY: as above.
        unsafe { _mm512_loadu_si512(x.as_ptr().cast()) }
    });
    let mut v = init;
    rounds!(z, m, v);
    for (x, (r, i)) in state.iter_mut().zip(v.into_iter().zip(init)) {
        let sum = _mm512_add_epi32(r, i);
        // SAFETY: `x` points to 64 writable bytes, exclusive access;
        // `storeu` needs no alignment.
        unsafe { _mm512_storeu_si512(x.as_mut_ptr().cast(), sum) }
    }
}

/// One block for each of 8 messages (same layout as [`compress_x16`], eight
/// lanes).
#[target_feature(enable = "avx2")]
pub(crate) fn compress_x8(state: &mut [[u32; 8]; 8], w: &[[u32; 8]; 16]) {
    let mut m: [__m256i; 16] = w.each_ref().map(|x| {
        // SAFETY: `x` points to 32 readable bytes; `loadu` needs no
        // alignment.
        unsafe { _mm256_loadu_si256(x.as_ptr().cast()) }
    });
    let init: [__m256i; 8] = state.each_ref().map(|x| {
        // SAFETY: as above.
        unsafe { _mm256_loadu_si256(x.as_ptr().cast()) }
    });
    let mut v = init;
    rounds!(y, m, v);
    for (x, (r, i)) in state.iter_mut().zip(v.into_iter().zip(init)) {
        let sum = _mm256_add_epi32(r, i);
        // SAFETY: `x` points to 32 writable bytes, exclusive access;
        // `storeu` needs no alignment.
        unsafe { _mm256_storeu_si256(x.as_mut_ptr().cast(), sum) }
    }
}

/// Transposes the 16 × 16 matrix of 32-bit words held in `r` (row `i` =
/// register `i`): unpacking of 32-bit then 64-bit pairs (4 × 4 blocks inside
/// each 128-bit chunk), then two passes of 128-bit chunk shuffles.
#[inline]
#[target_feature(enable = "avx512f")]
fn transpose16(r: &[__m512i; 16]) -> [__m512i; 16] {
    let [
        r0,
        r1,
        r2,
        r3,
        r4,
        r5,
        r6,
        r7,
        r8,
        r9,
        r10,
        r11,
        r12,
        r13,
        r14,
        r15,
    ] = *r;
    let t = [
        _mm512_unpacklo_epi32(r0, r1),
        _mm512_unpackhi_epi32(r0, r1),
        _mm512_unpacklo_epi32(r2, r3),
        _mm512_unpackhi_epi32(r2, r3),
        _mm512_unpacklo_epi32(r4, r5),
        _mm512_unpackhi_epi32(r4, r5),
        _mm512_unpacklo_epi32(r6, r7),
        _mm512_unpackhi_epi32(r6, r7),
        _mm512_unpacklo_epi32(r8, r9),
        _mm512_unpackhi_epi32(r8, r9),
        _mm512_unpacklo_epi32(r10, r11),
        _mm512_unpackhi_epi32(r10, r11),
        _mm512_unpacklo_epi32(r12, r13),
        _mm512_unpackhi_epi32(r12, r13),
        _mm512_unpacklo_epi32(r14, r15),
        _mm512_unpackhi_epi32(r14, r15),
    ];
    // u[4g + c], 128-bit chunk k = column 4k + c of rows 4g … 4g + 3.
    let [
        t0,
        t1,
        t2,
        t3,
        t4,
        t5,
        t6,
        t7,
        t8,
        t9,
        t10,
        t11,
        t12,
        t13,
        t14,
        t15,
    ] = t;
    let u = [
        _mm512_unpacklo_epi64(t0, t2),
        _mm512_unpackhi_epi64(t0, t2),
        _mm512_unpacklo_epi64(t1, t3),
        _mm512_unpackhi_epi64(t1, t3),
        _mm512_unpacklo_epi64(t4, t6),
        _mm512_unpackhi_epi64(t4, t6),
        _mm512_unpacklo_epi64(t5, t7),
        _mm512_unpackhi_epi64(t5, t7),
        _mm512_unpacklo_epi64(t8, t10),
        _mm512_unpackhi_epi64(t8, t10),
        _mm512_unpacklo_epi64(t9, t11),
        _mm512_unpackhi_epi64(t9, t11),
        _mm512_unpacklo_epi64(t12, t14),
        _mm512_unpackhi_epi64(t12, t14),
        _mm512_unpacklo_epi64(t13, t15),
        _mm512_unpackhi_epi64(t13, t15),
    ];
    let [
        u0,
        u1,
        u2,
        u3,
        u4,
        u5,
        u6,
        u7,
        u8,
        u9,
        u10,
        u11,
        u12,
        u13,
        u14,
        u15,
    ] = u;
    // Chunks 0 and 2 (`0x88`) or 1 and 3 (`0xDD`) of each operand.
    let x = [
        _mm512_shuffle_i32x4::<0x88>(u0, u4),
        _mm512_shuffle_i32x4::<0x88>(u1, u5),
        _mm512_shuffle_i32x4::<0x88>(u2, u6),
        _mm512_shuffle_i32x4::<0x88>(u3, u7),
    ];
    let y = [
        _mm512_shuffle_i32x4::<0xDD>(u0, u4),
        _mm512_shuffle_i32x4::<0xDD>(u1, u5),
        _mm512_shuffle_i32x4::<0xDD>(u2, u6),
        _mm512_shuffle_i32x4::<0xDD>(u3, u7),
    ];
    let xp = [
        _mm512_shuffle_i32x4::<0x88>(u8, u12),
        _mm512_shuffle_i32x4::<0x88>(u9, u13),
        _mm512_shuffle_i32x4::<0x88>(u10, u14),
        _mm512_shuffle_i32x4::<0x88>(u11, u15),
    ];
    let yp = [
        _mm512_shuffle_i32x4::<0xDD>(u8, u12),
        _mm512_shuffle_i32x4::<0xDD>(u9, u13),
        _mm512_shuffle_i32x4::<0xDD>(u10, u14),
        _mm512_shuffle_i32x4::<0xDD>(u11, u15),
    ];
    let [x0, x1, x2, x3] = x;
    let [y0, y1, y2, y3] = y;
    let [xp0, xp1, xp2, xp3] = xp;
    let [yp0, yp1, yp2, yp3] = yp;
    [
        _mm512_shuffle_i32x4::<0x88>(x0, xp0),
        _mm512_shuffle_i32x4::<0x88>(x1, xp1),
        _mm512_shuffle_i32x4::<0x88>(x2, xp2),
        _mm512_shuffle_i32x4::<0x88>(x3, xp3),
        _mm512_shuffle_i32x4::<0x88>(y0, yp0),
        _mm512_shuffle_i32x4::<0x88>(y1, yp1),
        _mm512_shuffle_i32x4::<0x88>(y2, yp2),
        _mm512_shuffle_i32x4::<0x88>(y3, yp3),
        _mm512_shuffle_i32x4::<0xDD>(x0, xp0),
        _mm512_shuffle_i32x4::<0xDD>(x1, xp1),
        _mm512_shuffle_i32x4::<0xDD>(x2, xp2),
        _mm512_shuffle_i32x4::<0xDD>(x3, xp3),
        _mm512_shuffle_i32x4::<0xDD>(y0, yp0),
        _mm512_shuffle_i32x4::<0xDD>(y1, yp1),
        _mm512_shuffle_i32x4::<0xDD>(y2, yp2),
        _mm512_shuffle_i32x4::<0xDD>(y3, yp3),
    ]
}

/// One block for each of 16 messages starting from the same state `init`,
/// blocks given as bytes (`blocks[l]` = block of lane `l`): big-endian
/// decoding (`VPSHUFB`) and word interleaving (16 × 16 transposition) in
/// registers, then the 64 rounds; `out[l]` = new state of lane `l`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(crate) fn compress_x16_blocks(
    init: &[u32; 8],
    blocks: &[[u8; 64]; 16],
    out: &mut [[u32; 8]; 16],
) {
    // Reverses the bytes of each 32-bit word.
    let bswap = _mm512_set_epi8(
        60, 61, 62, 63, 56, 57, 58, 59, 52, 53, 54, 55, 48, 49, 50, 51, 44, 45, 46, 47, 40, 41, 42,
        43, 36, 37, 38, 39, 32, 33, 34, 35, 28, 29, 30, 31, 24, 25, 26, 27, 20, 21, 22, 23, 16, 17,
        18, 19, 12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3,
    );
    let rows: [__m512i; 16] = blocks.each_ref().map(|b| {
        // SAFETY: `b` points to 64 readable bytes; `loadu` needs no
        // alignment.
        let v = unsafe { _mm512_loadu_si512(b.as_ptr().cast()) };
        _mm512_shuffle_epi8(v, bswap)
    });
    let mut m = transpose16(&rows);
    let iv: [__m512i; 8] = init.map(|x| _mm512_set1_epi32(x as i32));
    let mut v = iv;
    rounds!(z, m, v);
    let z0 = _mm512_setzero_si512();
    let [a, b, c, d, e, f, g, h] = v;
    let [ia, ib, ic, id, ie, if_, ig, ih] = iv;
    let fin = [
        _mm512_add_epi32(a, ia),
        _mm512_add_epi32(b, ib),
        _mm512_add_epi32(c, ic),
        _mm512_add_epi32(d, id),
        _mm512_add_epi32(e, ie),
        _mm512_add_epi32(f, if_),
        _mm512_add_epi32(g, ig),
        _mm512_add_epi32(h, ih),
        z0,
        z0,
        z0,
        z0,
        z0,
        z0,
        z0,
        z0,
    ];
    for (o, r) in out.iter_mut().zip(transpose16(&fin)) {
        let lo = _mm512_castsi512_si256(r);
        // SAFETY: `o` points to 32 writable bytes, exclusive access;
        // `storeu` needs no alignment.
        unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast(), lo) }
    }
}

/// One block for each of 16 messages, each from **its own** state
/// (`state[l]` = state of lane `l`, updated in place; batch hashing,
/// decisions.md §1.38): states and blocks are interleaved in registers
/// (16 × 16 transpositions), as in [`compress_x16_blocks`].
#[target_feature(enable = "avx512f,avx512bw")]
pub(crate) fn compress_x16_lanes(state: &mut [[u32; 8]; 16], blocks: &[[u8; 64]; 16]) {
    // Reverses the bytes of each 32-bit word.
    let bswap = _mm512_set_epi8(
        60, 61, 62, 63, 56, 57, 58, 59, 52, 53, 54, 55, 48, 49, 50, 51, 44, 45, 46, 47, 40, 41, 42,
        43, 36, 37, 38, 39, 32, 33, 34, 35, 28, 29, 30, 31, 24, 25, 26, 27, 20, 21, 22, 23, 16, 17,
        18, 19, 12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3,
    );
    let rows: [__m512i; 16] = blocks.each_ref().map(|b| {
        // SAFETY: `b` points to 64 readable bytes; `loadu` needs no
        // alignment.
        let v = unsafe { _mm512_loadu_si512(b.as_ptr().cast()) };
        _mm512_shuffle_epi8(v, bswap)
    });
    let mut m = transpose16(&rows);
    let srows: [__m512i; 16] = state.each_ref().map(|s| {
        // SAFETY: `s` points to 32 readable bytes; `loadu` needs no
        // alignment.
        let lo = unsafe { _mm256_loadu_si256(s.as_ptr().cast()) };
        _mm512_zextsi256_si512(lo)
    });
    let [i0, i1, i2, i3, i4, i5, i6, i7, ..] = transpose16(&srows);
    let iv = [i0, i1, i2, i3, i4, i5, i6, i7];
    let mut v = iv;
    rounds!(z, m, v);
    let z0 = _mm512_setzero_si512();
    let [a, b, c, d, e, f, g, h] = v;
    let fin = [
        _mm512_add_epi32(a, i0),
        _mm512_add_epi32(b, i1),
        _mm512_add_epi32(c, i2),
        _mm512_add_epi32(d, i3),
        _mm512_add_epi32(e, i4),
        _mm512_add_epi32(f, i5),
        _mm512_add_epi32(g, i6),
        _mm512_add_epi32(h, i7),
        z0,
        z0,
        z0,
        z0,
        z0,
        z0,
        z0,
        z0,
    ];
    for (o, r) in state.iter_mut().zip(transpose16(&fin)) {
        let lo = _mm512_castsi512_si256(r);
        // SAFETY: `o` points to 32 writable bytes, exclusive access;
        // `storeu` needs no alignment.
        unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast(), lo) }
    }
}
