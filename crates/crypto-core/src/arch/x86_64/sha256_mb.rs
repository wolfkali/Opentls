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
//! Validation: `arch::tests::sha256_multibuffer_matches_portable`;
//! `pqc::slhdsa::tests::multibuffer_matches_scalar`.

use core::arch::x86_64::{
    __m256i, __m512i, _mm256_add_epi32, _mm256_loadu_si256, _mm256_storeu_si256, _mm512_add_epi32,
    _mm512_loadu_si512, _mm512_storeu_si512,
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
