//! Argon2 compression `G` (RFC 9106 §3.5, BlaMka permutation §3.6) in
//! **AVX2**: same computation as `kdf::argon2::fill_block`, bit-identical
//! result.
//!
//! Layout (that of the authors' optimized reference code,
//! `blamka-round-opt.h`): the 128-word block is seen as 32 registers of 4
//! words. A BLAKE2 round works on 16 words `(a, b, c, d)` of 4 words each:
//! `G` is applied lane by lane (columns), then to the diagonals after rotating
//! the lanes of `b`, `c`, `d` (`VPERMQ`), then the lanes are put back.
//!
//! - Row rounds (8 rows of 16 contiguous words): four consecutive registers
//!   per row, two rows processed together (parallelism).
//! - Column rounds (words `2c, 2c + 1, 2c + 16, 2c + 17, …`): columns `2p` and
//!   `2p + 1` occupy the low and high halves of the same registers; they are
//!   split by `VPERM2I128`, processed together, then recombined.
//! - BlaMka `x + y + 2·lo(x)·lo(y)`: `VPMULUDQ` (product of the low 32 bits)
//!   and additions; rotations by 32 (`VPSHUFD`), 24 and 16 (`VPSHUFB`) and
//!   63 (`x + x ⊕ x >> 63`).
//!
//! Arithmetic and logic operations with no branch or data-dependent access
//! (Argon2d block indices depend on the password, but that choice is made
//! outside this module, as in the portable version).
//!
//! Validation: `kdf::argon2::tests::fill_block_avx2_matches_portable`,
//! RFC 9106 vectors (`tests/kdf_oracles.rs`).

use core::arch::x86_64::{
    __m256i, _mm256_add_epi64, _mm256_loadu_si256, _mm256_mul_epu32, _mm256_permute2x128_si256,
    _mm256_permute4x64_epi64, _mm256_setr_epi8, _mm256_setzero_si256, _mm256_shuffle_epi8,
    _mm256_shuffle_epi32, _mm256_srli_epi64, _mm256_storeu_si256, _mm256_xor_si256,
};

/// 1 KiB Argon2 block.
type Block = [u64; 128];

/// The four registers of a round (`a`, `b`, `c`, `d`).
type Quad = [__m256i; 4];

/// `x + y + 2·lo(x)·lo(y)` lane by lane.
#[inline]
#[target_feature(enable = "avx2")]
fn blamka(x: __m256i, y: __m256i) -> __m256i {
    let m = _mm256_mul_epu32(x, y);
    _mm256_add_epi64(_mm256_add_epi64(x, y), _mm256_add_epi64(m, m))
}

/// Right rotations by 24 and 16 bits (byte shuffles).
#[inline]
#[target_feature(enable = "avx2")]
fn rot_masks() -> (__m256i, __m256i) {
    let r24 = _mm256_setr_epi8(
        3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13,
        14, 15, 8, 9, 10,
    );
    let r16 = _mm256_setr_epi8(
        2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12,
        13, 14, 15, 8, 9,
    );
    (r24, r16)
}

/// BlaMka `G` on two interleaved independent rounds.
#[inline]
#[target_feature(enable = "avx2")]
fn g2(p: &mut Quad, q: &mut Quad, r24: __m256i, r16: __m256i) {
    for v in [&mut *p, &mut *q] {
        let [a, b, c, d] = v;
        *a = blamka(*a, *b);
        *d = _mm256_shuffle_epi32::<0b1011_0001>(_mm256_xor_si256(*d, *a));
        *c = blamka(*c, *d);
        *b = _mm256_shuffle_epi8(_mm256_xor_si256(*b, *c), r24);
        *a = blamka(*a, *b);
        *d = _mm256_shuffle_epi8(_mm256_xor_si256(*d, *a), r16);
        *c = blamka(*c, *d);
        let x = _mm256_xor_si256(*b, *c);
        *b = _mm256_xor_si256(_mm256_add_epi64(x, x), _mm256_srli_epi64::<63>(x));
    }
}

/// Rotates the lanes of `b`, `c`, `d` by 1, 2, 3 (diagonals) or back.
#[inline]
#[target_feature(enable = "avx2")]
fn diag(v: &mut Quad, back: bool) {
    let [_, b, c, d] = v;
    if back {
        *b = _mm256_permute4x64_epi64::<0b1001_0011>(*b);
        *d = _mm256_permute4x64_epi64::<0b0011_1001>(*d);
    } else {
        *b = _mm256_permute4x64_epi64::<0b0011_1001>(*b);
        *d = _mm256_permute4x64_epi64::<0b1001_0011>(*d);
    }
    *c = _mm256_permute4x64_epi64::<0b0100_1110>(*c);
}

/// Full BLAKE2 round (columns then diagonals) on two rounds.
#[inline]
#[target_feature(enable = "avx2")]
fn round2(p: &mut Quad, q: &mut Quad, r24: __m256i, r16: __m256i) {
    g2(p, q, r24, r16);
    diag(p, false);
    diag(q, false);
    g2(p, q, r24, r16);
    diag(p, true);
    diag(q, true);
}

/// Register `i` of `r` (zero if out of bounds, never reached).
#[inline]
#[target_feature(enable = "avx2")]
fn reg(r: &[__m256i; 32], i: usize) -> __m256i {
    r.get(i).copied().unwrap_or(_mm256_setzero_si256())
}

/// Writes register `i` of `r`.
#[inline]
fn set(r: &mut [__m256i; 32], i: usize, v: __m256i) {
    if let Some(x) = r.get_mut(i) {
        *x = v;
    }
}

/// `next ← G(prev, reference)` (`xor` false) or `next ← next ⊕ G(…)`
/// (later passes of version 0x13).
#[target_feature(enable = "avx2")]
pub(crate) fn fill_block(prev: &Block, reference: &Block, next: &mut Block, xor: bool) {
    let load = |b: &Block, i: usize| -> __m256i {
        match b
            .get(4 * i..4 * i + 4)
            .and_then(|s| <&[u64; 4]>::try_from(s).ok())
        {
            // SAFETY: `w` points to 32 readable bytes; `loadu` needs no
            // alignment.
            Some(w) => unsafe { _mm256_loadu_si256(w.as_ptr().cast()) },
            // Never reached (128 words = 32 registers).
            None => _mm256_setzero_si256(),
        }
    };
    let (r24, r16) = rot_masks();
    let mut r: [__m256i; 32] =
        core::array::from_fn(|i| _mm256_xor_si256(load(prev, i), load(reference, i)));
    let mut tmp = r;
    if xor {
        for (i, t) in tmp.iter_mut().enumerate() {
            *t = _mm256_xor_si256(*t, load(next, i));
        }
    }
    // Rows: registers 4·row … 4·row + 3, two rows at a time.
    for pair in 0..4 {
        let (l0, l1) = (8 * pair, 8 * pair + 4);
        let mut p: Quad = core::array::from_fn(|k| reg(&r, l0 + k));
        let mut q: Quad = core::array::from_fn(|k| reg(&r, l1 + k));
        round2(&mut p, &mut q, r24, r16);
        for (k, (x, y)) in p.into_iter().zip(q).enumerate() {
            set(&mut r, l0 + k, x);
            set(&mut r, l1 + k, y);
        }
    }
    // Columns 2p (low halves) and 2p + 1 (high halves): vector m built from
    // registers p + 8m and p + 8m + 4.
    for pc in 0..4 {
        let xs: [__m256i; 4] = core::array::from_fn(|m| reg(&r, pc + 8 * m));
        let ys: [__m256i; 4] = core::array::from_fn(|m| reg(&r, pc + 8 * m + 4));
        let mut lo = xs;
        let mut hi = xs;
        for ((l, h), (x, y)) in lo.iter_mut().zip(hi.iter_mut()).zip(xs.into_iter().zip(ys)) {
            *l = _mm256_permute2x128_si256::<0x20>(x, y);
            *h = _mm256_permute2x128_si256::<0x31>(x, y);
        }
        round2(&mut lo, &mut hi, r24, r16);
        for (m, (l, h)) in lo.into_iter().zip(hi).enumerate() {
            set(&mut r, pc + 8 * m, _mm256_permute2x128_si256::<0x20>(l, h));
            set(
                &mut r,
                pc + 8 * m + 4,
                _mm256_permute2x128_si256::<0x31>(l, h),
            );
        }
    }
    for (i, (t, x)) in tmp.iter().zip(r).enumerate() {
        let v = _mm256_xor_si256(*t, x);
        if let Some(w) = next
            .get_mut(4 * i..4 * i + 4)
            .and_then(|s| <&mut [u64; 4]>::try_from(s).ok())
        {
            // SAFETY: `w` points to 32 writable bytes, exclusive access;
            // `storeu` needs no alignment.
            unsafe { _mm256_storeu_si256(w.as_mut_ptr().cast(), v) };
        }
    }
}
