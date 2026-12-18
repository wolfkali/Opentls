//! Constant-time table lookup (AVX2): every table entry is read, ANDed with an
//! equality mask (`VPCMPEQQ` between the entry index and the wanted index) and
//! accumulated by `OR`; no branch or address depends on the secret index.
//! Vector equivalent of the masked selects of `ec::point` (one 4-limb
//! coordinate per `ymm` register), without a scalar optimization barrier
//! (vector operations are not converted into branches).
//!
//! Validation: `ec::point::tests::scalar_multiplications_are_consistent`
//! (AVX2 path active on CPUs that have it) and
//! `arch::tests::ct_select_matches_scalar`.

use core::arch::x86_64::{
    __m256i, _mm256_and_si256, _mm256_cmpeq_epi64, _mm256_loadu_si256, _mm256_or_si256,
    _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_storeu_si256,
};

/// Loads 4 words.
#[inline]
#[target_feature(enable = "avx2")]
fn load(w: &[u64; 4]) -> __m256i {
    // SAFETY: `w` points to 32 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm256_loadu_si256(w.as_ptr().cast()) }
}

/// Stores 4 words.
#[inline]
#[target_feature(enable = "avx2")]
fn store(w: &mut [u64; 4], v: __m256i) {
    // SAFETY: `w` points to 32 writable bytes, exclusive access;
    // `storeu` needs no alignment.
    unsafe { _mm256_storeu_si256(w.as_mut_ptr().cast(), v) }
}

/// Coordinates (`C` blocks of 4 limbs) of the entry at index `idx` (entries
/// numbered from 1); zeros if `idx = 0` or outside the table. Every entry is
/// read.
#[target_feature(enable = "avx2")]
pub(crate) fn lookup<const C: usize>(idx: u64, entries: &[[&[u64; 4]; C]]) -> [[u64; 4]; C] {
    let want = _mm256_set1_epi64x(idx as i64);
    let mut acc = [_mm256_setzero_si256(); C];
    for (j, e) in (1i64..).zip(entries) {
        let mask = _mm256_cmpeq_epi64(_mm256_set1_epi64x(j), want);
        for (a, w) in acc.iter_mut().zip(e) {
            *a = _mm256_or_si256(*a, _mm256_and_si256(load(w), mask));
        }
    }
    let mut out = [[0u64; 4]; C];
    for (o, a) in out.iter_mut().zip(acc) {
        store(o, a);
    }
    out
}
