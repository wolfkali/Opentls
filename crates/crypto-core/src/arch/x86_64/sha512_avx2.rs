//! SHA-512 compression (FIPS 180-4 §6.4): vectorized message schedule and
//! scalar rounds compiled with BMI2 (`RORX`: three-operand rotations with no
//! flag dependency).
//!
//! - Schedule `W₁₆ … W₇₉` two words at a time in a circular window of 8
//!   registers (`W[t−15]` and `W[t−7]` via `PALIGNR`), `Wₜ + Kₜ` precomputed
//!   (Gulley et al., "Fast SHA-512 Implementations on Intel Architecture
//!   Processors", also used by OpenSSL).
//! - **Interleaving**: the next schedule pair is computed every 2 rounds,
//!   during the rounds of the current group (vector and scalar units in
//!   parallel).
//! - **Two blocks** at a time: one 128-bit lane per block in a `ymm`, the
//!   schedule of both blocks for the cost of one; the second block rereads its
//!   stored `Wₜ + Kₜ`. A trailing odd block goes alone.
//! - **Maj** as `((a ⊕ b) ∧ (b ⊕ c)) ⊕ b`, one round's `a ⊕ b` serving as the
//!   next round's `b ⊕ c` (one operation fewer per round).
//!
//! Arithmetic and logic operations only: constant time. Bit-identical to
//! `digest::sha2::sha512`.
//!
//! Validation: `arch::tests::sha512_avx2_matches_portable_bit_for_bit`
//! (0 to 40 blocks, even and odd counts); `tests/digest_kat.rs`.

use core::arch::x86_64::{
    __m128i, _mm_add_epi64, _mm_alignr_epi8, _mm_loadu_si128, _mm_or_si128, _mm_set_epi8,
    _mm_shuffle_epi8, _mm_slli_epi64, _mm_srli_epi64, _mm_storeu_si128, _mm_xor_si128,
};

/// Round constants (FIPS 180-4 §4.2.3), in pairs.
const K: &[[u64; 2]] = crate::digest::sha2::sha512::K.as_chunks::<2>().0;

/// Loads 16 bytes.
#[inline]
#[target_feature(enable = "sse2")]
fn load(b: &[u8; 16]) -> __m128i {
    // SAFETY: `b` points to 16 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm_loadu_si128(b.as_ptr().cast()) }
}

/// Loads a pair of constants.
#[inline]
#[target_feature(enable = "sse2")]
fn load_k(k: &[u64; 2]) -> __m128i {
    // SAFETY: `k` points to 16 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm_loadu_si128(k.as_ptr().cast()) }
}

/// Stores a pair of words.
#[inline]
#[target_feature(enable = "sse2")]
fn store(d: &mut [u64; 2], v: __m128i) {
    // SAFETY: `d` points to 16 writable bytes, exclusive access;
    // `storeu` needs no alignment.
    unsafe { _mm_storeu_si128(d.as_mut_ptr().cast(), v) }
}

/// Right rotation by `N` bits (`M = 64 − N`) on both words.
#[inline]
#[target_feature(enable = "sse2")]
fn ror<const N: i32, const M: i32>(x: __m128i) -> __m128i {
    _mm_or_si128(_mm_srli_epi64::<N>(x), _mm_slli_epi64::<M>(x))
}

/// σ₀ on two words.
#[inline]
#[target_feature(enable = "sse2")]
fn sigma0(x: __m128i) -> __m128i {
    _mm_xor_si128(
        _mm_xor_si128(ror::<1, 63>(x), ror::<8, 56>(x)),
        _mm_srli_epi64::<7>(x),
    )
}

/// σ₁ on two words.
#[inline]
#[target_feature(enable = "sse2")]
fn sigma1(x: __m128i) -> __m128i {
    _mm_xor_si128(
        _mm_xor_si128(ror::<19, 45>(x), ror::<61, 3>(x)),
        _mm_srli_epi64::<6>(x),
    )
}

/// New pair `W[t], W[t+1]` in the window `x` (8 pairs): `$i` is the slot
/// replaced (pair `t − 16`), the others are relative.
macro_rules! sched {
    ($x:ident, $i:literal, $m1:literal, $m3:literal, $m4:literal, $m7:literal) => {{
        let w15 = _mm_alignr_epi8::<8>($x[$m7], $x[$i]);
        let w7 = _mm_alignr_epi8::<8>($x[$m3], $x[$m4]);
        $x[$i] = _mm_add_epi64(
            _mm_add_epi64($x[$i], sigma0(w15)),
            _mm_add_epi64(w7, sigma1($x[$m1])),
        );
        $x[$i]
    }};
}

/// One round (FIPS 180-4 §6.4.2), registers renamed; `$wk` = `Wₜ + Kₜ`.
/// `$y` holds `b ⊕ c`: `Maj(a, b, c) = ((a ⊕ b) ∧ (b ⊕ c)) ⊕ b`, and this
/// round's `a ⊕ b` is the next round's `b ⊕ c` (one operation fewer per
/// round, trick from OpenSSL's `sha512-x86_64`).
macro_rules! round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident,
     $wk:expr, $y:ident) => {
        // `h + Wₜ + Kₜ` is ready before `e`: only Σ₁(e) and Ch(e, f, g),
        // computed in parallel, remain on the critical path.
        $h = $h
            .wrapping_add($wk)
            .wrapping_add($g ^ ($e & ($f ^ $g)))
            .wrapping_add($e.rotate_right(14) ^ $e.rotate_right(18) ^ $e.rotate_right(41));
        $d = $d.wrapping_add($h);
        let x = $a ^ $b;
        $h = $h
            .wrapping_add($a.rotate_right(28) ^ $a.rotate_right(34) ^ $a.rotate_right(39))
            .wrapping_add((x & $y) ^ $b);
        $y = x;
    };
}

/// Compresses a batch of 128-byte blocks into `state`. The schedule of the
/// next 16-word group is computed **during** the 16 rounds of the current
/// group (one word pair every 2 rounds): vector and scalar units work in
/// parallel instead of in turn.
#[target_feature(enable = "sse2,ssse3,avx,avx2,bmi2")]
fn compress1(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    // Byte reversal of each 64-bit word (big-endian).
    let bswap = _mm_set_epi8(8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7);
    let (kp, _) = K.as_chunks::<8>();
    for block in blocks {
        let (words, _) = block.as_chunks::<16>();
        let mut x: [__m128i; 8] = [bswap; 8];
        for (xi, b) in x.iter_mut().zip(words) {
            *xi = _mm_shuffle_epi8(load(b), bswap);
        }
        let mut cur = [[0u64; 2]; 8];
        let k0 = kp.first().copied().unwrap_or_default();
        for ((d, xi), k) in cur.iter_mut().zip(x).zip(&k0) {
            store(d, _mm_add_epi64(xi, load_k(k)));
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        let mut y = b ^ c;
        for gi in 0..5 {
            let more = gi < 4;
            let kn = kp.get(gi + 1).copied().unwrap_or_default();
            let mut nxt = [[0u64; 2]; 8];
            // Pair `$p` of the next schedule, if the block is not finished.
            macro_rules! pair {
                ($p:literal, $m1:literal, $m3:literal, $m4:literal, $m7:literal) => {
                    if more {
                        let v = sched!(x, $p, $m1, $m3, $m4, $m7);
                        store(&mut nxt[$p], _mm_add_epi64(v, load_k(&kn[$p])));
                    }
                };
            }
            let [
                [w0, w1],
                [w2, w3],
                [w4, w5],
                [w6, w7],
                [w8, w9],
                [w10, w11],
                [w12, w13],
                [w14, w15],
            ] = cur;
            round!(a, b, c, d, e, f, g, h, w0, y);
            round!(h, a, b, c, d, e, f, g, w1, y);
            pair!(0, 7, 5, 4, 1);
            round!(g, h, a, b, c, d, e, f, w2, y);
            round!(f, g, h, a, b, c, d, e, w3, y);
            pair!(1, 0, 6, 5, 2);
            round!(e, f, g, h, a, b, c, d, w4, y);
            round!(d, e, f, g, h, a, b, c, w5, y);
            pair!(2, 1, 7, 6, 3);
            round!(c, d, e, f, g, h, a, b, w6, y);
            round!(b, c, d, e, f, g, h, a, w7, y);
            pair!(3, 2, 0, 7, 4);
            round!(a, b, c, d, e, f, g, h, w8, y);
            round!(h, a, b, c, d, e, f, g, w9, y);
            pair!(4, 3, 1, 0, 5);
            round!(g, h, a, b, c, d, e, f, w10, y);
            round!(f, g, h, a, b, c, d, e, w11, y);
            pair!(5, 4, 2, 1, 6);
            round!(e, f, g, h, a, b, c, d, w12, y);
            round!(d, e, f, g, h, a, b, c, w13, y);
            pair!(6, 5, 3, 2, 7);
            round!(c, d, e, f, g, h, a, b, w14, y);
            round!(b, c, d, e, f, g, h, a, w15, y);
            pair!(7, 6, 4, 3, 0);
            cur = nxt;
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

// ------------------------------------------- two blocks at a time (AVX2)

use core::arch::x86_64::{
    __m256i, _mm256_add_epi64, _mm256_alignr_epi8, _mm256_broadcastsi128_si256, _mm256_or_si256,
    _mm256_set_m128i, _mm256_shuffle_epi8, _mm256_slli_epi64, _mm256_srli_epi64, _mm256_xor_si256,
};

/// Right rotation by `N` bits on 4 words.
#[inline]
#[target_feature(enable = "avx2")]
fn ror4<const N: i32, const M: i32>(x: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_srli_epi64::<N>(x), _mm256_slli_epi64::<M>(x))
}

/// σ₀ on 4 words.
#[inline]
#[target_feature(enable = "avx2")]
fn sigma0x2(x: __m256i) -> __m256i {
    _mm256_xor_si256(
        _mm256_xor_si256(ror4::<1, 63>(x), ror4::<8, 56>(x)),
        _mm256_srli_epi64::<7>(x),
    )
}

/// σ₁ on 4 words.
#[inline]
#[target_feature(enable = "avx2")]
fn sigma1x2(x: __m256i) -> __m256i {
    _mm256_xor_si256(
        _mm256_xor_si256(ror4::<19, 45>(x), ror4::<61, 3>(x)),
        _mm256_srli_epi64::<6>(x),
    )
}

/// [`sched!`] for two blocks (one 128-bit lane per block; `VPALIGNR`
/// works lane by lane).
macro_rules! sched2 {
    ($x:ident, $i:literal, $m1:literal, $m3:literal, $m4:literal, $m7:literal) => {{
        let w15 = _mm256_alignr_epi8::<8>($x[$m7], $x[$i]);
        let w7 = _mm256_alignr_epi8::<8>($x[$m3], $x[$m4]);
        $x[$i] = _mm256_add_epi64(
            _mm256_add_epi64($x[$i], sigma0x2(w15)),
            _mm256_add_epi64(w7, sigma1x2($x[$m1])),
        );
        $x[$i]
    }};
}

/// 16 rounds (one group) on the `Wₜ + Kₜ` pairs `$w`, `$step!(p)` run after
/// pair `p` (interleaved schedule).
macro_rules! rounds16 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $y:ident,
     $w:expr, $step:ident) => {{
        let [
            [w0, w1],
            [w2, w3],
            [w4, w5],
            [w6, w7],
            [w8, w9],
            [w10, w11],
            [w12, w13],
            [w14, w15],
        ] = $w;
        round!($a, $b, $c, $d, $e, $f, $g, $h, w0, $y);
        round!($h, $a, $b, $c, $d, $e, $f, $g, w1, $y);
        $step!(0, 7, 5, 4, 1);
        round!($g, $h, $a, $b, $c, $d, $e, $f, w2, $y);
        round!($f, $g, $h, $a, $b, $c, $d, $e, w3, $y);
        $step!(1, 0, 6, 5, 2);
        round!($e, $f, $g, $h, $a, $b, $c, $d, w4, $y);
        round!($d, $e, $f, $g, $h, $a, $b, $c, w5, $y);
        $step!(2, 1, 7, 6, 3);
        round!($c, $d, $e, $f, $g, $h, $a, $b, w6, $y);
        round!($b, $c, $d, $e, $f, $g, $h, $a, w7, $y);
        $step!(3, 2, 0, 7, 4);
        round!($a, $b, $c, $d, $e, $f, $g, $h, w8, $y);
        round!($h, $a, $b, $c, $d, $e, $f, $g, w9, $y);
        $step!(4, 3, 1, 0, 5);
        round!($g, $h, $a, $b, $c, $d, $e, $f, w10, $y);
        round!($f, $g, $h, $a, $b, $c, $d, $e, w11, $y);
        $step!(5, 4, 2, 1, 6);
        round!($e, $f, $g, $h, $a, $b, $c, $d, w12, $y);
        round!($d, $e, $f, $g, $h, $a, $b, $c, w13, $y);
        $step!(6, 5, 3, 2, 7);
        round!($c, $d, $e, $f, $g, $h, $a, $b, w14, $y);
        round!($b, $c, $d, $e, $f, $g, $h, $a, w15, $y);
        $step!(7, 6, 4, 3, 0);
    }};
}

/// Compresses two consecutive blocks: the schedule of **both** blocks is
/// computed together (one 128-bit lane per block: `VPALIGNR` and the shifts
/// work lane by lane), interleaved with the rounds of the first block; the
/// second block rereads its stored `Wₜ + Kₜ`.
#[target_feature(enable = "sse2,ssse3,avx,avx2,bmi2")]
fn compress2(state: &mut [u64; 8], ba: &[u8; 128], bb: &[u8; 128]) {
    use core::arch::x86_64::{_mm256_castsi256_si128, _mm256_extracti128_si256};
    let bswap = _mm256_broadcastsi128_si256(_mm_set_epi8(
        8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
    ));
    let (kp, _) = K.as_chunks::<8>();
    let (wa, _) = ba.as_chunks::<16>();
    let (wb, _) = bb.as_chunks::<16>();
    let mut x: [__m256i; 8] = [bswap; 8];
    for ((xi, a), b) in x.iter_mut().zip(wa).zip(wb) {
        *xi = _mm256_shuffle_epi8(_mm256_set_m128i(load(b), load(a)), bswap);
    }
    let kv = |k: &[u64; 2]| _mm256_broadcastsi128_si256(load_k(k));
    // Block A: current group; block B: all 40 pairs.
    let mut cur = [[0u64; 2]; 8];
    let mut wkb = [[[0u64; 2]; 8]; 5];
    let k0 = kp.first().copied().unwrap_or_default();
    for (((ca, cb), xi), k) in cur.iter_mut().zip(wkb[0].iter_mut()).zip(x).zip(&k0) {
        let v = _mm256_add_epi64(xi, kv(k));
        store(ca, _mm256_castsi256_si128(v));
        store(cb, _mm256_extracti128_si256::<1>(v));
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut y = b ^ c;
    for (gi, wbg) in (0..5usize).zip(1..) {
        let more = gi < 4;
        let kn = kp.get(gi + 1).copied().unwrap_or_default();
        let mut nxt = [[0u64; 2]; 8];
        let mut nb = [[0u64; 2]; 8];
        macro_rules! pair {
            ($p:literal, $m1:literal, $m3:literal, $m4:literal, $m7:literal) => {
                if more {
                    let v = _mm256_add_epi64(sched2!(x, $p, $m1, $m3, $m4, $m7), kv(&kn[$p]));
                    store(&mut nxt[$p], _mm256_castsi256_si128(v));
                    store(&mut nb[$p], _mm256_extracti128_si256::<1>(v));
                }
            };
        }
        rounds16!(a, b, c, d, e, f, g, h, y, cur, pair);
        cur = nxt;
        if let Some(slot) = wkb.get_mut(wbg) {
            *slot = nb;
        }
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
    // Block B: rounds only.
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut y = b ^ c;
    macro_rules! nothing {
        ($p:literal, $m1:literal, $m3:literal, $m4:literal, $m7:literal) => {};
    }
    for w in wkb {
        rounds16!(a, b, c, d, e, f, g, h, y, w, nothing);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// Compresses a batch of 128-byte blocks into `state`: in pairs (shared
/// schedule), then a trailing odd block alone.
#[target_feature(enable = "sse2,ssse3,avx,avx2,bmi2")]
pub(crate) fn compress(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let (pairs, rest) = blocks.as_chunks::<2>();
    for [a, b] in pairs {
        compress2(state, a, b);
    }
    compress1(state, rest);
}
