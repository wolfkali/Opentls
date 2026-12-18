//! Portable SHA-256 compression (FIPS 180-4 §6.2).
//!
//! The message schedule is kept in a 16-word circular window; the 64 rounds
//! run in fully unrolled groups of 16 with constant indices (no runtime
//! bounds checks, no dynamic indexing). No branch or memory access depends
//! on data.
//!
//! Implementation choice (§1.7): direct FIPS 180-4 form with a 16-word
//! window (OpenSSL/BoringSSL C); SHA-NI acceleration lives in `arch` with a
//! bit-for-bit tested twin.
//!
//! Tests: `tests/digest_kat.rs` (`sha2_vectors`, `million_a`);
//! `arch::tests::sha_ni_matches_portable_bit_for_bit`.

/// Round constants K (FIPS 180-4 §4.2.2). Shared with `arch`.
pub(crate) const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Σ₀ (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}
/// Σ₁ (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}
/// σ₀ (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
/// σ₁ (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}
/// Ch (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn ch(e: u32, f: u32, g: u32) -> u32 {
    g ^ (e & (f ^ g))
}
/// Maj (FIPS 180-4 §4.1.2).
#[inline(always)]
const fn maj(a: u32, b: u32, c: u32) -> u32 {
    (a & b) | (c & (a | b))
}

/// One round: working variables rotate by renaming (macro) instead of being
/// moved, which keeps everything in registers.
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

/// `W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]`, over the 16-word
/// window where the current index `j` holds W[t-16].
macro_rules! schedule {
    ($w:ident, $j:literal, $m2:literal, $m7:literal, $m15:literal) => {
        $w[$j] = $w[$j]
            .wrapping_add(small_sigma1($w[$m2]))
            .wrapping_add($w[$m7])
            .wrapping_add(small_sigma0($w[$m15]));
    };
}

/// Advances the 16-word schedule window by 16 positions.
#[inline(always)]
fn schedule16(w: &mut [u32; 16]) {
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
fn rounds16(s: &mut [u32; 8], k: &[u32; 16], w: &[u32; 16]) {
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

/// Compresses a batch of 64-byte blocks into `state`.
///
/// Blocks are read straight from the caller's buffer (zero copy).
pub(crate) fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let (k_groups, _) = K.as_chunks::<16>();
    for block in blocks {
        let mut w = [0u32; 16];
        let (words, _) = block.as_chunks::<4>();
        for (wi, bytes) in w.iter_mut().zip(words) {
            *wi = u32::from_be_bytes(*bytes);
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
