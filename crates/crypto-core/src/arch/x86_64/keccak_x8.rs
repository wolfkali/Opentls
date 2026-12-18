//! Eight Keccak-f\[1600\] permutations (FIPS 202 §3) in parallel with
//! AVX-512F: lane `i` of register `j` holds word `j` of state `i`
//! (word-interleaved layout, 25 of the 32 `zmm` registers).
//!
//! Same row-wise form as `digest::sha3::keccak` (θ, ρ, π fused into the
//! computation of each row, then χ), with:
//! - θ: parities via two `VPTERNLOGQ` (3-input XOR, table `0x96`);
//! - ρ: `VPROLQ` (native rotation);
//! - χ: one `VPTERNLOGQ` per word (`a ⊕ (¬b ∧ c)`, table `0xD2`).
//!
//! Used by ML-KEM (matrix Â) and ML-DSA (ExpandA) sampling, which chain
//! independent XOFs. Logic operations only: constant time. Result identical to
//! eight calls of the portable permutation.
//!
//! Validation: `digest::sha3::tests::batched_shake_matches_scalar`.

use core::arch::x86_64::{
    __m512i, _mm512_loadu_si512, _mm512_rol_epi64, _mm512_set1_epi64, _mm512_storeu_si512,
    _mm512_ternarylogic_epi64, _mm512_xor_si512,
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

/// XOR of three registers.
#[inline]
#[target_feature(enable = "avx512f")]
fn xor3(a: __m512i, b: __m512i, c: __m512i) -> __m512i {
    _mm512_ternarylogic_epi64::<0x96>(a, b, c)
}

/// One output row: θ, ρ, π on five words of `s`, then χ.
macro_rules! row {
    ($s:ident, $a:ident, $o:literal, $( ($i:literal, $d:ident, $r:literal) ),+ $(,)?) => {
        let [b0, b1, b2, b3, b4] = [$( _mm512_rol_epi64::<$r>(_mm512_xor_si512($s[$i], $d)) ),+];
        $a[$o] = _mm512_ternarylogic_epi64::<0xD2>(b0, b1, b2);
        $a[$o + 1] = _mm512_ternarylogic_epi64::<0xD2>(b1, b2, b3);
        $a[$o + 2] = _mm512_ternarylogic_epi64::<0xD2>(b2, b3, b4);
        $a[$o + 3] = _mm512_ternarylogic_epi64::<0xD2>(b3, b4, b0);
        $a[$o + 4] = _mm512_ternarylogic_epi64::<0xD2>(b4, b0, b1);
    };
}

/// One round from `s` to `a`.
#[inline]
#[target_feature(enable = "avx512f")]
fn round(s: &[__m512i; 25], a: &mut [__m512i; 25], rc: u64) {
    let c0 = xor3(xor3(s[0], s[5], s[10]), s[15], s[20]);
    let c1 = xor3(xor3(s[1], s[6], s[11]), s[16], s[21]);
    let c2 = xor3(xor3(s[2], s[7], s[12]), s[17], s[22]);
    let c3 = xor3(xor3(s[3], s[8], s[13]), s[18], s[23]);
    let c4 = xor3(xor3(s[4], s[9], s[14]), s[19], s[24]);
    let d0 = _mm512_xor_si512(c4, _mm512_rol_epi64::<1>(c1));
    let d1 = _mm512_xor_si512(c0, _mm512_rol_epi64::<1>(c2));
    let d2 = _mm512_xor_si512(c1, _mm512_rol_epi64::<1>(c3));
    let d3 = _mm512_xor_si512(c2, _mm512_rol_epi64::<1>(c4));
    let d4 = _mm512_xor_si512(c3, _mm512_rol_epi64::<1>(c0));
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
    a[0] = _mm512_xor_si512(a[0], _mm512_set1_epi64(rc as i64));
}

/// Applies Keccak-f\[1600\] to the 8 states of `st` (word-interleaved layout:
/// `st[j][i]` = word `j` of state `i`).
#[target_feature(enable = "avx512f")]
pub(crate) fn f1600_x8(st: &mut [[u64; 8]; 25]) {
    let mut s: [__m512i; 25] = st.each_ref().map(|w| {
        // SAFETY: `w` points to 64 readable bytes; `loadu` needs no
        // alignment.
        unsafe { _mm512_loadu_si512(w.as_ptr().cast()) }
    });
    let mut a = s;
    for rcs in RC.as_chunks::<2>().0 {
        round(&s, &mut a, rcs[0]);
        round(&a, &mut s, rcs[1]);
    }
    for (w, v) in st.iter_mut().zip(s) {
        // SAFETY: `w` points to 64 writable bytes, exclusive access;
        // `storeu` needs no alignment.
        unsafe { _mm512_storeu_si512(w.as_mut_ptr().cast(), v) }
    }
}
