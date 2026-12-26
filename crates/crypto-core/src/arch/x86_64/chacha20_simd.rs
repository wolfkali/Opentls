//! Vectorized ChaCha20 (RFC 8439): **8 blocks** per iteration in AVX2,
//! **16 blocks** in AVX-512.
//!
//! Word-sliced representation: register `v[i]` holds word `i` of the state of
//! each of the 8 (or 16) blocks, one block per 32-bit lane; quarter rounds
//! therefore apply as is, with no diagonal shuffle. Rotations: `VPSHUFB` for
//! 16 and 8 bits, shifts and `OR` for 12 and 7 (AVX2); native `VPROLD` in
//! AVX-512. After the 20 rounds and the addition of the initial state, an
//! in-register transposition (`VPUNPCK*`, `VPERM2I128` / `VSHUFI32X4`) makes
//! each block contiguous again for the XOR with the buffer: the keystream
//! never goes through memory.
//!
//! The counter (word 12) is `state[12] + lane`; the caller guarantees no lane
//! overflows (OpenSSL-style overflow, which carries into word 13, is still
//! handled by the portable version). ARX operations only: constant time.
//!
//! Validation: `cipher::chacha20::tests::simd_matches_portable_bit_for_bit`;
//! differential tests `tests/chacha_poly.rs`.

use core::arch::x86_64::{
    __m256i, __m512i, _mm256_add_epi32, _mm256_loadu_si256, _mm256_or_si256,
    _mm256_permute2x128_si256, _mm256_set_epi8, _mm256_set1_epi32, _mm256_setr_epi32,
    _mm256_shuffle_epi8, _mm256_slli_epi32, _mm256_srli_epi32, _mm256_storeu_si256,
    _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
    _mm256_xor_si256, _mm512_add_epi32, _mm512_loadu_si512, _mm512_rol_epi32, _mm512_set1_epi32,
    _mm512_setr_epi32, _mm512_shuffle_i32x4, _mm512_storeu_si512, _mm512_unpackhi_epi32,
    _mm512_unpackhi_epi64, _mm512_unpacklo_epi32, _mm512_unpacklo_epi64, _mm512_xor_si512,
};

/// `dst ← dst ⊕ k` over 32 bytes.
#[inline]
#[target_feature(enable = "avx2")]
fn xor32(dst: &mut [u8; 32], k: __m256i) {
    // SAFETY: `dst` points to 32 readable and writable bytes, exclusive
    // access (`&mut`); `loadu` / `storeu` need no alignment.
    let v = unsafe { _mm256_loadu_si256(dst.as_ptr().cast()) };
    let x = _mm256_xor_si256(v, k);
    // SAFETY: idem.
    unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast(), x) }
}

/// `dst ← dst ⊕ k` over 64 bytes.
#[inline]
#[target_feature(enable = "avx512f")]
fn xor64(dst: &mut [u8; 64], k: __m512i) {
    // SAFETY: `dst` points to 64 readable and writable bytes, exclusive
    // access; `loadu` / `storeu` need no alignment.
    let v = unsafe { _mm512_loadu_si512(dst.as_ptr().cast()) };
    let x = _mm512_xor_si512(v, k);
    // SAFETY: idem.
    unsafe { _mm512_storeu_si512(dst.as_mut_ptr().cast(), x) }
}

/// Left rotation by `N` bits (`M = 32 − N`), AVX2.
#[inline]
#[target_feature(enable = "avx2")]
fn rotl<const N: i32, const M: i32>(x: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_slli_epi32::<N>(x), _mm256_srli_epi32::<M>(x))
}

/// AVX2 quarter round on words `a, b, c, d` of the 8 blocks.
macro_rules! qr8 {
    ($v:ident, $r16:ident, $r8:ident, $a:literal, $b:literal, $c:literal, $d:literal) => {
        $v[$a] = _mm256_add_epi32($v[$a], $v[$b]);
        $v[$d] = _mm256_shuffle_epi8(_mm256_xor_si256($v[$d], $v[$a]), $r16);
        $v[$c] = _mm256_add_epi32($v[$c], $v[$d]);
        $v[$b] = rotl::<12, 20>(_mm256_xor_si256($v[$b], $v[$c]));
        $v[$a] = _mm256_add_epi32($v[$a], $v[$b]);
        $v[$d] = _mm256_shuffle_epi8(_mm256_xor_si256($v[$d], $v[$a]), $r8);
        $v[$c] = _mm256_add_epi32($v[$c], $v[$d]);
        $v[$b] = rotl::<7, 25>(_mm256_xor_si256($v[$b], $v[$c]));
    };
}

/// AVX-512 quarter round on words `a, b, c, d` of the 16 blocks.
macro_rules! qr16 {
    ($v:ident, $a:literal, $b:literal, $c:literal, $d:literal) => {
        $v[$a] = _mm512_add_epi32($v[$a], $v[$b]);
        $v[$d] = _mm512_rol_epi32::<16>(_mm512_xor_si512($v[$d], $v[$a]));
        $v[$c] = _mm512_add_epi32($v[$c], $v[$d]);
        $v[$b] = _mm512_rol_epi32::<12>(_mm512_xor_si512($v[$b], $v[$c]));
        $v[$a] = _mm512_add_epi32($v[$a], $v[$b]);
        $v[$d] = _mm512_rol_epi32::<8>(_mm512_xor_si512($v[$d], $v[$a]));
        $v[$c] = _mm512_add_epi32($v[$c], $v[$d]);
        $v[$b] = _mm512_rol_epi32::<7>(_mm512_xor_si512($v[$b], $v[$c]));
    };
}

/// 4 × 4 interleave of 32-bit words per 128-bit lane: output `j` holds, in
/// each lane, the words of `x[0..4]` for block `j` of that lane.
#[inline]
#[target_feature(enable = "avx2")]
fn unpack8(x: [__m256i; 4]) -> [__m256i; 4] {
    let [a, b, c, d] = x;
    let t0 = _mm256_unpacklo_epi32(a, b);
    let t1 = _mm256_unpackhi_epi32(a, b);
    let t2 = _mm256_unpacklo_epi32(c, d);
    let t3 = _mm256_unpackhi_epi32(c, d);
    [
        _mm256_unpacklo_epi64(t0, t2),
        _mm256_unpackhi_epi64(t0, t2),
        _mm256_unpacklo_epi64(t1, t3),
        _mm256_unpackhi_epi64(t1, t3),
    ]
}

/// [`unpack8`] on 512-bit registers.
#[inline]
#[target_feature(enable = "avx512f")]
fn unpack16(x: [__m512i; 4]) -> [__m512i; 4] {
    let [a, b, c, d] = x;
    let t0 = _mm512_unpacklo_epi32(a, b);
    let t1 = _mm512_unpackhi_epi32(a, b);
    let t2 = _mm512_unpacklo_epi32(c, d);
    let t3 = _mm512_unpackhi_epi32(c, d);
    [
        _mm512_unpacklo_epi64(t0, t2),
        _mm512_unpackhi_epi64(t0, t2),
        _mm512_unpacklo_epi64(t1, t3),
        _mm512_unpackhi_epi64(t1, t3),
    ]
}

/// XORs the keystream into groups of 8 blocks (512 bytes) of `data`, in AVX2;
/// returns the number of blocks processed (multiple of 8, remaining bytes are
/// left to the caller).
#[target_feature(enable = "avx2")]
pub(crate) fn xor_blocks_avx2(state: &[u32; 16], data: &mut [u8]) -> usize {
    let r16 = _mm256_set_epi8(
        13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2, 13, 12, 15, 14, 9, 8, 11, 10, 5, 4,
        7, 6, 1, 0, 3, 2,
    );
    let r8 = _mm256_set_epi8(
        14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3, 14, 13, 12, 15, 10, 9, 8, 11, 6, 5,
        4, 7, 2, 1, 0, 3,
    );
    let mut init: [__m256i; 16] = state.map(|w| _mm256_set1_epi32(w as i32));
    init[12] = _mm256_add_epi32(init[12], _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
    let eight = _mm256_set1_epi32(8);
    let (groups, _) = data.as_chunks_mut::<512>();
    let n = groups.len();
    for g in groups {
        let mut v = init;
        for _ in 0..10 {
            qr8!(v, r16, r8, 0, 4, 8, 12);
            qr8!(v, r16, r8, 1, 5, 9, 13);
            qr8!(v, r16, r8, 2, 6, 10, 14);
            qr8!(v, r16, r8, 3, 7, 11, 15);
            qr8!(v, r16, r8, 0, 5, 10, 15);
            qr8!(v, r16, r8, 1, 6, 11, 12);
            qr8!(v, r16, r8, 2, 7, 8, 13);
            qr8!(v, r16, r8, 3, 4, 9, 14);
        }
        for (x, i) in v.iter_mut().zip(init) {
            *x = _mm256_add_epi32(*x, i);
        }
        // Transposition: `q[g][j]` = words 4g..4g+3 of blocks j (low
        // lane) and j + 4 (high lane); half h of a block = groups 2h and
        // 2h + 1.
        let [
            v0,
            v1,
            v2,
            v3,
            v4,
            v5,
            v6,
            v7,
            v8,
            v9,
            v10,
            v11,
            v12,
            v13,
            v14,
            v15,
        ] = v;
        let q = [
            unpack8([v0, v1, v2, v3]),
            unpack8([v4, v5, v6, v7]),
            unpack8([v8, v9, v10, v11]),
            unpack8([v12, v13, v14, v15]),
        ];
        let (out, _) = g.as_chunks_mut::<32>();
        let (halves, _) = q.as_chunks::<2>();
        for (half, [qa, qb]) in halves.iter().enumerate() {
            for (j, (a, b)) in qa.iter().zip(qb).enumerate() {
                let lo = _mm256_permute2x128_si256::<0x20>(*a, *b);
                let hi = _mm256_permute2x128_si256::<0x31>(*a, *b);
                // Block j: half-block `half` at index 2j + half; block
                // j + 4: 2(j + 4) + half.
                if let Some(d) = out.get_mut(2 * j + half) {
                    xor32(d, lo);
                }
                if let Some(d) = out.get_mut(2 * (j + 4) + half) {
                    xor32(d, hi);
                }
            }
        }
        init[12] = _mm256_add_epi32(init[12], eight);
    }
    8 * n
}

/// 4 × 4 transposition of 128-bit lanes: returns `X_k = [A_k, B_k,
/// C_k, D_k]`.
#[inline]
#[target_feature(enable = "avx512f")]
fn transpose4(a: __m512i, b: __m512i, c: __m512i, d: __m512i) -> [__m512i; 4] {
    let p = _mm512_shuffle_i32x4::<0x44>(a, b);
    let q = _mm512_shuffle_i32x4::<0xEE>(a, b);
    let r = _mm512_shuffle_i32x4::<0x44>(c, d);
    let s = _mm512_shuffle_i32x4::<0xEE>(c, d);
    [
        _mm512_shuffle_i32x4::<0x88>(p, r),
        _mm512_shuffle_i32x4::<0xDD>(p, r),
        _mm512_shuffle_i32x4::<0x88>(q, s),
        _mm512_shuffle_i32x4::<0xDD>(q, s),
    ]
}

/// XORs the keystream into groups of 16 blocks (1,024 bytes) of `data`, in
/// AVX-512; returns the number of blocks processed (multiple of 16).
#[target_feature(enable = "avx512f")]
pub(crate) fn xor_blocks_avx512(state: &[u32; 16], data: &mut [u8]) -> usize {
    let mut init: [__m512i; 16] = state.map(|w| _mm512_set1_epi32(w as i32));
    init[12] = _mm512_add_epi32(
        init[12],
        _mm512_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    );
    let sixteen = _mm512_set1_epi32(16);
    let (groups, _) = data.as_chunks_mut::<1024>();
    let n = groups.len();
    for g in groups {
        let mut v = init;
        for _ in 0..10 {
            qr16!(v, 0, 4, 8, 12);
            qr16!(v, 1, 5, 9, 13);
            qr16!(v, 2, 6, 10, 14);
            qr16!(v, 3, 7, 11, 15);
            qr16!(v, 0, 5, 10, 15);
            qr16!(v, 1, 6, 11, 12);
            qr16!(v, 2, 7, 8, 13);
            qr16!(v, 3, 4, 9, 14);
        }
        for (x, i) in v.iter_mut().zip(init) {
            *x = _mm512_add_epi32(*x, i);
        }
        // `u[w][j]`: lane k = words 4w..4w+3 of block 4k + j.
        let [
            v0,
            v1,
            v2,
            v3,
            v4,
            v5,
            v6,
            v7,
            v8,
            v9,
            v10,
            v11,
            v12,
            v13,
            v14,
            v15,
        ] = v;
        let [u0, u1, u2, u3] = [
            unpack16([v0, v1, v2, v3]),
            unpack16([v4, v5, v6, v7]),
            unpack16([v8, v9, v10, v11]),
            unpack16([v12, v13, v14, v15]),
        ];
        let (out, _) = g.as_chunks_mut::<64>();
        for (j, (((a, b), c), d)) in u0.iter().zip(&u1).zip(&u2).zip(&u3).enumerate() {
            let x = transpose4(*a, *b, *c, *d);
            for (k, xk) in x.into_iter().enumerate() {
                if let Some(dst) = out.get_mut(4 * k + j) {
                    xor64(dst, xk);
                }
            }
        }
        init[12] = _mm512_add_epi32(init[12], sixteen);
    }
    16 * n
}

/// One keystream block for each of 16 **independent** states (batch API,
/// decisions.md §1.38): `cols[i][l]` = word `i` of the state of lane `l`
/// (word-interleaved, so each register loads as is); `out[l]` = block of
/// lane `l`. Same rounds and transposition as [`xor_blocks_avx512`], but
/// every lane has its own key, nonce and counter.
#[target_feature(enable = "avx512f")]
pub(crate) fn blocks_multi_avx512(cols: &[[u32; 16]; 16], out: &mut [[u8; 64]; 16]) {
    let init: [__m512i; 16] = cols.each_ref().map(|c| {
        // SAFETY: `c` points to 16 readable `u32` (64 bytes); `loadu`
        // needs no alignment.
        unsafe { _mm512_loadu_si512(c.as_ptr().cast()) }
    });
    let mut v = init;
    for _ in 0..10 {
        qr16!(v, 0, 4, 8, 12);
        qr16!(v, 1, 5, 9, 13);
        qr16!(v, 2, 6, 10, 14);
        qr16!(v, 3, 7, 11, 15);
        qr16!(v, 0, 5, 10, 15);
        qr16!(v, 1, 6, 11, 12);
        qr16!(v, 2, 7, 8, 13);
        qr16!(v, 3, 4, 9, 14);
    }
    for (x, i) in v.iter_mut().zip(init) {
        *x = _mm512_add_epi32(*x, i);
    }
    let [
        v0,
        v1,
        v2,
        v3,
        v4,
        v5,
        v6,
        v7,
        v8,
        v9,
        v10,
        v11,
        v12,
        v13,
        v14,
        v15,
    ] = v;
    let [u0, u1, u2, u3] = [
        unpack16([v0, v1, v2, v3]),
        unpack16([v4, v5, v6, v7]),
        unpack16([v8, v9, v10, v11]),
        unpack16([v12, v13, v14, v15]),
    ];
    for (j, (((a, b), c), d)) in u0.iter().zip(&u1).zip(&u2).zip(&u3).enumerate() {
        let x = transpose4(*a, *b, *c, *d);
        for (k, xk) in x.into_iter().enumerate() {
            if let Some(dst) = out.get_mut(4 * k + j) {
                // SAFETY: `dst` points to 64 writable bytes, exclusive
                // access; `storeu` needs no alignment.
                unsafe { _mm512_storeu_si512(dst.as_mut_ptr().cast(), xk) }
            }
        }
    }
}

/// [`blocks_multi_avx512`] for 8 independent states in AVX2:
/// `cols[i][l]` = word `i` of lane `l`; `out[l]` = block of lane `l`.
#[target_feature(enable = "avx2")]
pub(crate) fn blocks_multi_avx2(cols: &[[u32; 8]; 16], out: &mut [[u8; 64]; 8]) {
    let r16 = _mm256_set_epi8(
        13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2, 13, 12, 15, 14, 9, 8, 11, 10, 5, 4,
        7, 6, 1, 0, 3, 2,
    );
    let r8 = _mm256_set_epi8(
        14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3, 14, 13, 12, 15, 10, 9, 8, 11, 6, 5,
        4, 7, 2, 1, 0, 3,
    );
    let init: [__m256i; 16] = cols.each_ref().map(|c| {
        // SAFETY: `c` points to 8 readable `u32` (32 bytes); `loadu`
        // needs no alignment.
        unsafe { _mm256_loadu_si256(c.as_ptr().cast()) }
    });
    let mut v = init;
    for _ in 0..10 {
        qr8!(v, r16, r8, 0, 4, 8, 12);
        qr8!(v, r16, r8, 1, 5, 9, 13);
        qr8!(v, r16, r8, 2, 6, 10, 14);
        qr8!(v, r16, r8, 3, 7, 11, 15);
        qr8!(v, r16, r8, 0, 5, 10, 15);
        qr8!(v, r16, r8, 1, 6, 11, 12);
        qr8!(v, r16, r8, 2, 7, 8, 13);
        qr8!(v, r16, r8, 3, 4, 9, 14);
    }
    for (x, i) in v.iter_mut().zip(init) {
        *x = _mm256_add_epi32(*x, i);
    }
    let [
        v0,
        v1,
        v2,
        v3,
        v4,
        v5,
        v6,
        v7,
        v8,
        v9,
        v10,
        v11,
        v12,
        v13,
        v14,
        v15,
    ] = v;
    let q = [
        unpack8([v0, v1, v2, v3]),
        unpack8([v4, v5, v6, v7]),
        unpack8([v8, v9, v10, v11]),
        unpack8([v12, v13, v14, v15]),
    ];
    let (halves, _) = q.as_chunks::<2>();
    for (half, [qa, qb]) in halves.iter().enumerate() {
        for (j, (a, b)) in qa.iter().zip(qb).enumerate() {
            let lo = _mm256_permute2x128_si256::<0x20>(*a, *b);
            let hi = _mm256_permute2x128_si256::<0x31>(*a, *b);
            for (lane, x) in [(j, lo), (j + 4, hi)] {
                if let Some(d) = out
                    .get_mut(lane)
                    .and_then(|blk| blk.get_mut(32 * half..32 * half + 32))
                {
                    // SAFETY: `d` points to 32 writable bytes (checked
                    // sub-slice), exclusive access; `storeu` needs no
                    // alignment.
                    unsafe { _mm256_storeu_si256(d.as_mut_ptr().cast(), x) }
                }
            }
        }
    }
}
