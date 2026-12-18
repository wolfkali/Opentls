//! SHA-512 compression (FIPS 180-4 §6.4) with AVX-512 and BMI2: the message
//! schedule of **four blocks** is computed together in `zmm` registers, then
//! the 80 rounds of each block run in scalar assembly (`RORX`).
//!
//! - **Schedule**: one 128-bit lane per block; `VPALIGNR` works lane by lane,
//!   `VPRORQ` does rotations in one instruction and `VPTERNLOGQ` (table
//!   `0x96`) the 3-input XOR: σ₀ and σ₁ cost 4 instructions instead of 9 in
//!   AVX2, for four blocks at once. The `Wₜ + Kₜ` are stored by word pairs,
//!   one 64-byte row per pair (`A₂ₚ A₂ₚ₊₁ B₂ₚ B₂ₚ₊₁ C… D…`), in a single
//!   write.
//! - **Rounds**: unrolled `asm!` block, fixed registers (state in
//!   `r8`–`r15`, renamed every round without `MOV`), operation order
//!   enforced; `Maj` in OpenSSL's form `((a ⊕ b) ∧ (b ⊕ c)) ⊕ b`, one round's
//!   `a ⊕ b` serving as the next round's `b ⊕ c`.
//!
//! The two passes are separate: the rounds are bound by micro-op throughput
//! (≈ 2.9 per cycle on Tiger Lake), so interleaving the schedule with them
//! gains nothing measurable, even written in assembly without register spills
//! (`docs/performance-x86_64.md`).
//!
//! Arithmetic and logic operations only, with no data-dependent branch or
//! memory access: constant time. Bit-identical to `digest::sha2::sha512`.
//!
//! Validation: `arch::tests::sha512_avx512_matches_portable_bit_for_bit`
//! (0 to 40 blocks, remainders of 0 to 3 blocks); `tests/digest_kat.rs`.

use core::arch::x86_64::{
    __m512i, _mm_loadu_si128, _mm_set_epi8, _mm512_add_epi64, _mm512_alignr_epi8,
    _mm512_broadcast_i32x4, _mm512_castsi128_si512, _mm512_inserti32x4, _mm512_ror_epi64,
    _mm512_shuffle_epi8, _mm512_srli_epi64, _mm512_storeu_si512, _mm512_ternarylogic_epi64,
};

/// Round constants (FIPS 180-4 §4.2.3), in pairs.
const K: &[[u64; 2]] = crate::digest::sha2::sha512::K.as_chunks::<2>().0;

/// `Wₜ + Kₜ` of four blocks: row `p` = word pair `2p, 2p + 1` of each block
/// (16 bytes per block).
type Wk4 = [[u64; 8]; 40];

/// Loads the 16 bytes of pair `p` of a block.
#[inline]
#[target_feature(enable = "sse2")]
fn load(b: &[u8; 16]) -> core::arch::x86_64::__m128i {
    // SAFETY: `b` points to 16 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm_loadu_si128(b.as_ptr().cast()) }
}

/// Constant pair `Kₜ, Kₜ₊₁` broadcast to the four lanes.
#[inline]
#[target_feature(enable = "avx512f")]
fn load_k(k: &[u64; 2]) -> __m512i {
    // SAFETY: `k` points to 16 readable bytes; `loadu` needs no
    // alignment.
    _mm512_broadcast_i32x4(unsafe { _mm_loadu_si128(k.as_ptr().cast()) })
}

/// σ₀ on 8 words: `ROTR¹ ⊕ ROTR⁸ ⊕ SHR⁷`.
#[inline]
#[target_feature(enable = "avx512f")]
fn sigma0(x: __m512i) -> __m512i {
    _mm512_ternarylogic_epi64::<0x96>(
        _mm512_ror_epi64::<1>(x),
        _mm512_ror_epi64::<8>(x),
        _mm512_srli_epi64::<7>(x),
    )
}

/// σ₁ on 8 words: `ROTR¹⁹ ⊕ ROTR⁶¹ ⊕ SHR⁶`.
#[inline]
#[target_feature(enable = "avx512f")]
fn sigma1(x: __m512i) -> __m512i {
    _mm512_ternarylogic_epi64::<0x96>(
        _mm512_ror_epi64::<19>(x),
        _mm512_ror_epi64::<61>(x),
        _mm512_srli_epi64::<6>(x),
    )
}

/// Schedule of four blocks into `out`. Circular window of 8 pairs
/// (`x[i]` = pair `t − 16` being replaced; `W[t−15]` and `W[t−7]` via
/// `VPALIGNR`).
#[target_feature(enable = "avx512f,avx512bw")]
fn schedule4(blocks: [&[u8; 128]; 4], out: &mut Wk4) {
    let bswap = _mm512_broadcast_i32x4(_mm_set_epi8(
        8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
    ));
    let [b0, b1, b2, b3] = blocks.map(|b| b.as_chunks::<16>().0);
    let mut x: [__m512i; 8] = [bswap; 8];
    for (i, xi) in x.iter_mut().enumerate() {
        let (Some(p0), Some(p1), Some(p2), Some(p3)) = (b0.get(i), b1.get(i), b2.get(i), b3.get(i))
        else {
            continue;
        };
        let v = _mm512_castsi128_si512(load(p0));
        let v = _mm512_inserti32x4::<1>(v, load(p1));
        let v = _mm512_inserti32x4::<2>(v, load(p2));
        let v = _mm512_inserti32x4::<3>(v, load(p3));
        *xi = _mm512_shuffle_epi8(v, bswap);
    }
    let (kp, _) = K.as_chunks::<8>();
    for (gi, (kg, rows)) in kp.iter().zip(out.as_chunks_mut::<8>().0).enumerate() {
        macro_rules! pair {
            ($p:literal, $m1:literal, $m3:literal, $m4:literal, $m7:literal) => {{
                if gi > 0 {
                    let w15 = _mm512_alignr_epi8::<8>(x[$m7], x[$p]);
                    let w7 = _mm512_alignr_epi8::<8>(x[$m3], x[$m4]);
                    x[$p] = _mm512_add_epi64(
                        _mm512_add_epi64(x[$p], sigma0(w15)),
                        _mm512_add_epi64(w7, sigma1(x[$m1])),
                    );
                }
                let v = _mm512_add_epi64(x[$p], load_k(&kg[$p]));
                // SAFETY: `rows[$p]` points to 64 writable bytes, exclusive
                // access; `storeu` needs no alignment.
                unsafe { _mm512_storeu_si512(rows[$p].as_mut_ptr().cast(), v) };
            }};
        }
        pair!(0, 7, 5, 4, 1);
        pair!(1, 0, 6, 5, 2);
        pair!(2, 1, 7, 6, 3);
        pair!(3, 2, 0, 7, 4);
        pair!(4, 3, 1, 0, 5);
        pair!(5, 4, 2, 1, 6);
        pair!(6, 5, 3, 2, 7);
        pair!(7, 6, 4, 3, 0);
    }
}

/// One round (FIPS 180-4 §6.4.2) as assembly text, registers renamed; `rsi`
/// points to the block's `Wₜ + Kₜ` (`$off`: offset of word `t` in [`Wk4`]).
/// `h + Wₜ + Kₜ + Ch(e, f, g)` is formed during `Σ₁(e)`. `$y` holds `b ⊕ c`,
/// `$x` receives `a ⊕ b` (the next round's `b ⊕ c`).
macro_rules! round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident,
     $y:ident, $x:ident, $off:literal) => {
        concat!(
            "add ",
            stringify!($h),
            ", qword ptr [rsi + ",
            stringify!($off),
            "]\n",
            "mov rcx, ",
            stringify!($f),
            "\n",
            "xor rcx, ",
            stringify!($g),
            "\n",
            "and rcx, ",
            stringify!($e),
            "\n",
            "xor rcx, ",
            stringify!($g),
            "\n",
            "add ",
            stringify!($h),
            ", rcx\n",
            "rorx rcx, ",
            stringify!($e),
            ", 14\n",
            "rorx rdx, ",
            stringify!($e),
            ", 18\n",
            "xor rcx, rdx\n",
            "rorx rdx, ",
            stringify!($e),
            ", 41\n",
            "xor rcx, rdx\n",
            "add ",
            stringify!($h),
            ", rcx\n",
            "add ",
            stringify!($d),
            ", ",
            stringify!($h),
            "\n",
            "rorx rcx, ",
            stringify!($a),
            ", 28\n",
            "rorx rdx, ",
            stringify!($a),
            ", 34\n",
            "xor rcx, rdx\n",
            "rorx rdx, ",
            stringify!($a),
            ", 39\n",
            "xor rcx, rdx\n",
            "add ",
            stringify!($h),
            ", rcx\n",
            "mov ",
            stringify!($x),
            ", ",
            stringify!($a),
            "\n",
            "xor ",
            stringify!($x),
            ", ",
            stringify!($b),
            "\n",
            "and ",
            stringify!($y),
            ", ",
            stringify!($x),
            "\n",
            "xor ",
            stringify!($y),
            ", ",
            stringify!($b),
            "\n",
            "add ",
            stringify!($h),
            ", ",
            stringify!($y),
            "\n",
        )
    };
}

/// The 80 rounds of block `j` (0 to 3) of `wk` on `state` (unrolled; after 80
/// rounds, a multiple of 8, registers are back to their initial roles).
#[target_feature(enable = "bmi2")]
fn rounds(state: &mut [u64; 8], wk: &Wk4, j: usize) {
    let Some(base) = wk.first().and_then(|row| row.get(2 * j..)) else {
        return;
    };
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let y = b ^ c;
    // SAFETY: `rsi` = `&wk[0][2j]` with `j ≤ 3` (checked by `get`); the reads
    // `[rsi + 64·⌊t/2⌋ + 8·(t mod 2)]` stay within the 2,560 bytes of `wk` (at
    // most 64·39 + 8 + 16·3 = 2,552). Read-only; every register written is
    // declared; stack not used.
    unsafe {
        core::arch::asm!(
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 0),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 8),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 64),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 72),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 128),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 136),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 192),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 200),
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 256),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 264),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 320),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 328),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 384),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 392),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 448),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 456),
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 512),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 520),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 576),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 584),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 640),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 648),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 704),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 712),
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 768),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 776),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 832),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 840),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 896),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 904),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 960),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 968),
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 1024),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 1032),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 1088),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 1096),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 1152),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 1160),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 1216),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 1224),
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 1280),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 1288),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 1344),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 1352),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 1408),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 1416),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 1472),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 1480),
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 1536),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 1544),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 1600),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 1608),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 1664),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 1672),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 1728),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 1736),
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 1792),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 1800),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 1856),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 1864),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 1920),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 1928),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 1984),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 1992),
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 2048),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 2056),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 2112),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 2120),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 2176),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 2184),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 2240),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 2248),
            round!(r8, r9, r10, r11, r12, r13, r14, r15, rax, rdi, 2304),
            round!(r15, r8, r9, r10, r11, r12, r13, r14, rdi, rax, 2312),
            round!(r14, r15, r8, r9, r10, r11, r12, r13, rax, rdi, 2368),
            round!(r13, r14, r15, r8, r9, r10, r11, r12, rdi, rax, 2376),
            round!(r12, r13, r14, r15, r8, r9, r10, r11, rax, rdi, 2432),
            round!(r11, r12, r13, r14, r15, r8, r9, r10, rdi, rax, 2440),
            round!(r10, r11, r12, r13, r14, r15, r8, r9, rax, rdi, 2496),
            round!(r9, r10, r11, r12, r13, r14, r15, r8, rdi, rax, 2504),
            inout("r8") a, inout("r9") b, inout("r10") c, inout("r11") d,
            inout("r12") e, inout("r13") f, inout("r14") g, inout("r15") h,
            inout("rax") y => _, out("rdi") _, out("rcx") _, out("rdx") _,
            in("rsi") base.as_ptr(),
            options(nostack, readonly),
        );
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// Compresses a batch of 128-byte blocks into `state`, four at a time; a
/// remainder of 1 to 3 blocks is padded by repeating the last one for the
/// schedule (rounds run on the real blocks only).
#[target_feature(enable = "avx512f,avx512bw,bmi2")]
pub(crate) fn compress(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let mut wk: Wk4 = [[0; 8]; 40];
    let (quads, rest) = blocks.as_chunks::<4>();
    for [b0, b1, b2, b3] in quads {
        schedule4([b0, b1, b2, b3], &mut wk);
        for j in 0..4 {
            rounds(state, &wk, j);
        }
    }
    if let Some(last) = rest.last() {
        let pick = |i: usize| rest.get(i).unwrap_or(last);
        schedule4([pick(0), pick(1), pick(2), pick(3)], &mut wk);
        for j in 0..rest.len() {
            rounds(state, &wk, j);
        }
    }
}
