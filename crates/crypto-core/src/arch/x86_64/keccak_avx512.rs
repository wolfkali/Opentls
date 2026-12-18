//! Keccak-f\[1600\] (FIPS 202 §3) on **one** state with 128-bit AVX-512F/VL:
//! one state lane per `xmm` register (AVX-512VL gives 32 registers, enough
//! for the 25 lanes, the parities and the temporaries).
//!
//! Same row-wise form as `digest::sha3::keccak` and `keccak_x8` (θ, ρ, π
//! fused into the computation of each output row, then χ), where:
//! - π is only a register renaming (no lane shuffle);
//! - θ: parities via two `VPTERNLOGQ` (3-input XOR, table `0x96`);
//! - ρ: `VPROLQ` (native rotation, no copy or `OR`);
//! - χ: one `VPTERNLOGQ` per lane (`a ⊕ (¬b ∧ c)`, table `0xD2`), instead of
//!   `ANDN` + `XOR` in scalar code.
//!
//! ≈ 95 logic operations per round, spread over the three vector ports
//! (0, 1, 5 at 128 bits), without the copies and register spills of the
//! scalar code (25 lanes for 16 general-purpose registers). Rejected: one
//! state row per `zmm` register (θ and χ lane-wise, π via `VPERMQ` then a
//! `VPERMT2Q` transposition), limited by the permutations, all on port 5 and
//! serialized every round (`docs/performance-x86_64.md`).
//!
//! Logic operations only: constant time. Bit-identical to
//! `digest::sha3::keccak::f1600_body`.
//!
//! Validation: `arch::tests::keccak_avx512_matches_portable`;
//! `tests/digest_kat.rs`.

use core::arch::x86_64::{
    __m128i, _mm_cvtsi64_si128, _mm_cvtsi128_si64, _mm_rol_epi64, _mm_ternarylogic_epi64,
    _mm_xor_si128,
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
#[target_feature(enable = "avx512f,avx512vl")]
fn xor3(a: __m128i, b: __m128i, c: __m128i) -> __m128i {
    _mm_ternarylogic_epi64::<0x96>(a, b, c)
}

/// One output row: θ, ρ, π on five lanes of `s`, then χ.
macro_rules! row {
    ($s:ident, $a:ident, $o:literal, $( ($i:literal, $d:ident, $r:literal) ),+ $(,)?) => {
        let [b0, b1, b2, b3, b4] = [$( _mm_rol_epi64::<$r>(_mm_xor_si128($s[$i], $d)) ),+];
        $a[$o] = _mm_ternarylogic_epi64::<0xD2>(b0, b1, b2);
        $a[$o + 1] = _mm_ternarylogic_epi64::<0xD2>(b1, b2, b3);
        $a[$o + 2] = _mm_ternarylogic_epi64::<0xD2>(b2, b3, b4);
        $a[$o + 3] = _mm_ternarylogic_epi64::<0xD2>(b3, b4, b0);
        $a[$o + 4] = _mm_ternarylogic_epi64::<0xD2>(b4, b0, b1);
    };
}

/// One round from `s` to `a`.
#[inline]
#[target_feature(enable = "avx512f,avx512vl")]
fn round(s: &[__m128i; 25], a: &mut [__m128i; 25], rc: u64) {
    let c0 = xor3(xor3(s[0], s[5], s[10]), s[15], s[20]);
    let c1 = xor3(xor3(s[1], s[6], s[11]), s[16], s[21]);
    let c2 = xor3(xor3(s[2], s[7], s[12]), s[17], s[22]);
    let c3 = xor3(xor3(s[3], s[8], s[13]), s[18], s[23]);
    let c4 = xor3(xor3(s[4], s[9], s[14]), s[19], s[24]);
    let d0 = _mm_xor_si128(c4, _mm_rol_epi64::<1>(c1));
    let d1 = _mm_xor_si128(c0, _mm_rol_epi64::<1>(c2));
    let d2 = _mm_xor_si128(c1, _mm_rol_epi64::<1>(c3));
    let d3 = _mm_xor_si128(c2, _mm_rol_epi64::<1>(c4));
    let d4 = _mm_xor_si128(c3, _mm_rol_epi64::<1>(c0));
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
    // Bitwise conversion of the constant.
    a[0] = _mm_xor_si128(a[0], _mm_cvtsi64_si128(rc as i64));
}

/// Applies Keccak-f\[1600\] to `st` (lane (x, y) at index `x + 5y`); two
/// rounds per iteration between two alternating register sets.
#[target_feature(enable = "avx512f,avx512vl")]
pub(crate) fn f1600(st: &mut [u64; 25]) {
    // Bitwise conversions (`u64` ↔ `i64`).
    let mut s: [__m128i; 25] = st.map(|w| _mm_cvtsi64_si128(w as i64));
    let mut a = s;
    for rcs in RC.as_chunks::<2>().0 {
        round(&s, &mut a, rcs[0]);
        round(&a, &mut s, rcs[1]);
    }
    for (w, v) in st.iter_mut().zip(s) {
        *w = _mm_cvtsi128_si64(v) as u64;
    }
}
