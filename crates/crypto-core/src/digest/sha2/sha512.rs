//! Portable SHA-512 compression (FIPS 180-4 §6.4), shared by SHA-384 and
//! SHA-512.
//!
//! Same structure as `sha256`: 16-word circular window, unrolled groups of
//! 16 rounds with constant indices, 5 groups for 80 rounds.
//!
//! Implementation choice (§1.7): direct FIPS 180-4 form; known gains go
//! through AVX2 (phase 2). Rejected (measured): Maj rewritten as
//! `b ⊕ ((a ⊕ b) ∧ (b ⊕ c))` reusing `a ⊕ b` in the next round — no gain,
//! the compiler already emits equivalent code.
//!
//! Tests: `tests/digest_kat.rs` (`sha2_vectors`, `million_a`).

/// Round constants K (FIPS 180-4 §4.2.3).
pub(crate) const K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Σ₀ (FIPS 180-4 §4.1.3).
#[inline(always)]
const fn big_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}
/// Σ₁ (FIPS 180-4 §4.1.3).
#[inline(always)]
const fn big_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}
/// σ₀ (FIPS 180-4 §4.1.3).
#[inline(always)]
const fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}
/// σ₁ (FIPS 180-4 §4.1.3).
#[inline(always)]
const fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}
/// Ch (FIPS 180-4 §4.1.3).
#[inline(always)]
const fn ch(e: u64, f: u64, g: u64) -> u64 {
    g ^ (e & (f ^ g))
}
/// Maj (FIPS 180-4 §4.1.3).
#[inline(always)]
const fn maj(a: u64, b: u64, c: u64) -> u64 {
    (a & b) | (c & (a | b))
}

/// One compression round (FIPS 180-4 §6.4.2, step 3), registers renamed
/// instead of shifted.
macro_rules! round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident,
     $k:ident, $w:ident, $j:literal) => {
        $h = $h
            .wrapping_add(big_sigma1($e))
            .wrapping_add(ch($e, $f, $g))
            .wrapping_add($k[$j])
            .wrapping_add($w[$j]);
        $d = $d.wrapping_add($h);
        $h = $h
            .wrapping_add(big_sigma0($a))
            .wrapping_add(maj($a, $b, $c));
    };
}

/// One schedule word in the 16-word circular window.
macro_rules! schedule {
    ($w:ident, $j:literal, $m2:literal, $m7:literal, $m15:literal) => {
        $w[$j] = $w[$j]
            .wrapping_add(small_sigma1($w[$m2]))
            .wrapping_add($w[$m7])
            .wrapping_add(small_sigma0($w[$m15]));
    };
}

/// Advances the schedule window by 16 positions.
#[inline(always)]
fn schedule16(w: &mut [u64; 16]) {
    schedule!(w, 0, 14, 9, 1);
    schedule!(w, 1, 15, 10, 2);
    schedule!(w, 2, 0, 11, 3);
    schedule!(w, 3, 1, 12, 4);
    schedule!(w, 4, 2, 13, 5);
    schedule!(w, 5, 3, 14, 6);
    schedule!(w, 6, 4, 15, 7);
    schedule!(w, 7, 5, 0, 8);
    schedule!(w, 8, 6, 1, 9);
    schedule!(w, 9, 7, 2, 10);
    schedule!(w, 10, 8, 3, 11);
    schedule!(w, 11, 9, 4, 12);
    schedule!(w, 12, 10, 5, 13);
    schedule!(w, 13, 11, 6, 14);
    schedule!(w, 14, 12, 7, 15);
    schedule!(w, 15, 13, 8, 0);
}

/// 16 consecutive rounds with constants `k` and window `w`.
#[inline(always)]
fn rounds16(s: &mut [u64; 8], k: &[u64; 16], w: &[u64; 16]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
    round!(a, b, c, d, e, f, g, h, k, w, 0);
    round!(h, a, b, c, d, e, f, g, k, w, 1);
    round!(g, h, a, b, c, d, e, f, k, w, 2);
    round!(f, g, h, a, b, c, d, e, k, w, 3);
    round!(e, f, g, h, a, b, c, d, k, w, 4);
    round!(d, e, f, g, h, a, b, c, k, w, 5);
    round!(c, d, e, f, g, h, a, b, k, w, 6);
    round!(b, c, d, e, f, g, h, a, k, w, 7);
    round!(a, b, c, d, e, f, g, h, k, w, 8);
    round!(h, a, b, c, d, e, f, g, k, w, 9);
    round!(g, h, a, b, c, d, e, f, k, w, 10);
    round!(f, g, h, a, b, c, d, e, k, w, 11);
    round!(e, f, g, h, a, b, c, d, k, w, 12);
    round!(d, e, f, g, h, a, b, c, k, w, 13);
    round!(c, d, e, f, g, h, a, b, k, w, 14);
    round!(b, c, d, e, f, g, h, a, k, w, 15);
    *s = [a, b, c, d, e, f, g, h];
}

/// Compresses a batch of 128-byte blocks into `state` (zero copy).
pub(crate) fn compress(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let (k_groups, _) = K.as_chunks::<16>();
    for block in blocks {
        let mut w = [0u64; 16];
        let (words, _) = block.as_chunks::<8>();
        for (wi, bytes) in w.iter_mut().zip(words) {
            *wi = u64::from_be_bytes(*bytes);
        }

        let mut work = *state;
        for (group, k) in k_groups.iter().enumerate() {
            if group != 0 {
                schedule16(&mut w);
            }
            rounds16(&mut work, k, &w);
        }

        for (s, v) in state.iter_mut().zip(work) {
            *s = s.wrapping_add(v);
        }
    }
}
