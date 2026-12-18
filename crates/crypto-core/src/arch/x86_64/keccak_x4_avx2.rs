//! Four Keccak-f\[1600\] permutations (FIPS 202 §3) in parallel with
//! **AVX2**, for CPUs without AVX-512: lane `i` of register `j` holds word
//! `j` of state `i` (like `arch::x86_64::keccak_x8`, on four lanes instead
//! of eight). The eight-state interface (`arch::keccak_f1600_x8`) calls it
//! twice, once per half of the states, without copying.
//!
//! Same row-wise form as `digest::sha3::keccak` and the AVX-512 version,
//! with AVX2 operations:
//! - ρ: rotation via two shifts and an OR (`VPROLQ` does not exist);
//! - χ: `a ⊕ (¬b ∧ c)` via `VPANDN` then `VPXOR`;
//! - θ: 2-input XOR (no `VPTERNLOGQ`).
//!
//! The 25 words do not fit in the 16 `ymm` registers: the compiler keeps
//! part of the state in memory. Logic operations only: constant time. Result
//! identical to four calls of the portable permutation.
//!
//! Validation: `digest::sha3::tests::batched_shake_avx2_matches_scalar`.

use core::arch::x86_64::{
    __m256i, _mm256_andnot_si256, _mm256_loadu_si256, _mm256_or_si256, _mm256_set1_epi64x,
    _mm256_slli_epi64, _mm256_srli_epi64, _mm256_storeu_si256, _mm256_xor_si256,
};

/// Round constants ι.
const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Left rotation by `$r` bits (literal, 0 to 63).
macro_rules! rol {
    ($x:expr, $r:literal) => {{
        let x = $x;
        _mm256_or_si256(
            _mm256_slli_epi64::<$r>(x),
            _mm256_srli_epi64::<{ 64 - $r }>(x),
        )
    }};
}

/// `a ⊕ (¬b ∧ c)`.
#[inline]
#[target_feature(enable = "avx2")]
fn chi(a: __m256i, b: __m256i, c: __m256i) -> __m256i {
    _mm256_xor_si256(a, _mm256_andnot_si256(b, c))
}

/// XOR of five registers.
#[inline]
#[target_feature(enable = "avx2")]
fn xor5(a: __m256i, b: __m256i, c: __m256i, d: __m256i, e: __m256i) -> __m256i {
    _mm256_xor_si256(
        _mm256_xor_si256(_mm256_xor_si256(a, b), _mm256_xor_si256(c, d)),
        e,
    )
}

/// One output row: θ, ρ, π on five words of `s`, then χ.
macro_rules! row {
    ($s:ident, $a:ident, $o:literal, $( ($i:literal, $d:ident, $r:literal) ),+ $(,)?) => {
        let [b0, b1, b2, b3, b4] = [$( rol!(_mm256_xor_si256($s[$i], $d), $r) ),+];
        $a[$o] = chi(b0, b1, b2);
        $a[$o + 1] = chi(b1, b2, b3);
        $a[$o + 2] = chi(b2, b3, b4);
        $a[$o + 3] = chi(b3, b4, b0);
        $a[$o + 4] = chi(b4, b0, b1);
    };
}

/// One round from `s` to `a`.
#[inline]
#[target_feature(enable = "avx2")]
fn round(s: &[__m256i; 25], a: &mut [__m256i; 25], rc: u64) {
    let c0 = xor5(s[0], s[5], s[10], s[15], s[20]);
    let c1 = xor5(s[1], s[6], s[11], s[16], s[21]);
    let c2 = xor5(s[2], s[7], s[12], s[17], s[22]);
    let c3 = xor5(s[3], s[8], s[13], s[18], s[23]);
    let c4 = xor5(s[4], s[9], s[14], s[19], s[24]);
    let d0 = _mm256_xor_si256(c4, rol!(c1, 1));
    let d1 = _mm256_xor_si256(c0, rol!(c2, 1));
    let d2 = _mm256_xor_si256(c1, rol!(c3, 1));
    let d3 = _mm256_xor_si256(c2, rol!(c4, 1));
    let d4 = _mm256_xor_si256(c3, rol!(c0, 1));
    row!(
        s,
        a,
        0,
        (0, d0, 0),
        (6, d1, 44),
        (12, d2, 43),
        (18, d3, 21),
        (24, d4, 14)
    );
    row!(
        s,
        a,
        5,
        (3, d3, 28),
        (9, d4, 20),
        (10, d0, 3),
        (16, d1, 45),
        (22, d2, 61)
    );
    row!(
        s,
        a,
        10,
        (1, d1, 1),
        (7, d2, 6),
        (13, d3, 25),
        (19, d4, 8),
        (20, d0, 18)
    );
    row!(
        s,
        a,
        15,
        (4, d4, 27),
        (5, d0, 36),
        (11, d1, 10),
        (17, d2, 15),
        (23, d3, 56)
    );
    row!(
        s,
        a,
        20,
        (2, d2, 62),
        (8, d3, 55),
        (14, d4, 39),
        (15, d0, 41),
        (21, d1, 2)
    );
    a[0] = _mm256_xor_si256(a[0], _mm256_set1_epi64x(rc as i64));
}

/// Applies Keccak-f\[1600\] to the 4 states `4·half … 4·half + 3` of `st`
/// (word-interleaved layout: `st[j][i]` = word `j` of state `i`); `half` is
/// 0 or 1 (any other value: no-op).
#[target_feature(enable = "avx2")]
pub(crate) fn f1600_x4(st: &mut [[u64; 8]; 25], half: usize) {
    let at = 4 * half;
    let mut quads: [Option<&mut [u64; 4]>; 25] = core::array::from_fn(|_| None);
    for (q, w) in quads.iter_mut().zip(st.iter_mut()) {
        *q = w
            .get_mut(at..at + 4)
            .and_then(|s| <&mut [u64; 4]>::try_from(s).ok());
    }
    if quads.iter().any(Option::is_none) {
        return;
    }
    let mut s: [__m256i; 25] = quads.each_ref().map(|q| match q {
        // SAFETY: `q` points to 32 readable bytes; `loadu` needs no
        // alignment.
        Some(w) => unsafe { _mm256_loadu_si256(w.as_ptr().cast()) },
        None => _mm256_set1_epi64x(0),
    });
    let mut a = s;
    for rcs in RC.as_chunks::<2>().0 {
        round(&s, &mut a, rcs[0]);
        round(&a, &mut s, rcs[1]);
    }
    for (q, v) in quads.iter_mut().zip(s) {
        if let Some(w) = q {
            // SAFETY: `w` points to 32 writable bytes, exclusive access;
            // `storeu` needs no alignment.
            unsafe { _mm256_storeu_si256(w.as_mut_ptr().cast(), v) }
        }
    }
}
