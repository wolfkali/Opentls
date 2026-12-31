//! "Stitched" AES-GCM (encryption) in `asm!`: a single loop computes the
//! CTR32 keystream of the 16-block group `g` (512-bit VAES, 4 registers of 4
//! blocks) and absorbs the ciphertext of group `g − 1` into GHASH (512-bit
//! VPCLMULQDQ, **Karatsuba**: 3 products per block instead of 4). Technique
//! from Gueron ("Intel Carry-Less Multiplication Instruction and its Usage
//! for Computing the GCM Mode", §6), also used by OpenSSL.
//!
//! Design (measurements in `docs/performance-x86_64.md`, batch 7): on Tiger
//! Lake, the limit is the **total number of vector operations** (3 ports, 2
//! as soon as a 512-bit operation is in flight), not any one unit. 512 bits
//! halves that count for both AES and GHASH, and Karatsuba removes a quarter
//! of the `VPCLMULQDQ` (the cross term uses the precomputed
//! `(hᵢ_low ⊕ hᵢ_high)` and `(x_low ⊕ x_high)` via `VPSHUFD`). Block 0, the
//! only one depending on the previous group's accumulator, is processed last;
//! GHASH instructions are spread evenly between the AES rounds (generator
//! `gen/gcmz.py` from the development scratchpad, copied here).
//!
//! Registers: `zmm0–3` AES states, `zmm4–6`, `zmm13–15` temporaries,
//! `zmm7` counter byte reversal, `zmm8` counters, `zmm9` block byte
//! reversal, `zmm10–12` products (low, high, cross), `zmm16–30` round keys,
//! `xmm31` reduced accumulator.
//!
//! Bit-identical to `aes_ni::ctr32_xor_vaes` followed by
//! `polyval_clmul::blocks_vpclmul` (big-endian blocks, powers `H₁₆ … H₁`,
//! single Montgomery reduction by `0xC2…01`); constant time (no
//! data-dependent branch or address; the round count is public). Only
//! encryption is stitched: opening checks the tag **before** decrypting
//! (`aead::gcm`).
//!
//! Validation: `aead::gcm::tests::stitched_matches_two_pass`.

use core::arch::asm;

use super::aes_ni::RoundKeys;
use super::polyval_clmul::Powers;

/// Kernel context (layout fixed by the generator).
#[repr(C, align(64))]
struct Ctx {
    /// Round keys (first 16 bytes used, broadcast to 4 lanes).
    keys: [[u8; 32]; 15],
    /// Padding up to 512.
    _pad: [u8; 32],
    /// `H₁₆ … H₁` (low, high).
    pow: Powers,
    /// `hᵢ_low ⊕ hᵢ_high` (in both words), same order (Karatsuba).
    kpow: Powers,
    /// Offsets of the 4 states (lane `j` of state `i`: `4i + j`), then step.
    offs: [[u32; 16]; 5],
    /// Reversal of the last 4 bytes (32-bit big-endian counter).
    swap: [u8; 16],
    /// Counter block in native words (word 3: counter).
    base: [u32; 4],
    /// Reversal of the 16 bytes (big-endian GHASH blocks).
    bswap: [u8; 16],
    /// Reduction constant (low, high).
    poly: [u64; 2],
    /// GHASH accumulator (low, high).
    s: [u64; 2],
}

const _: () = assert!(core::mem::size_of::<Ctx>() == 1472);

/// Encrypts the 256-byte groups of `buf` in place (CTR32 from `ctr`, which
/// is advanced) and absorbs them into the GHASH accumulator `s`; returns the
/// number of bytes processed (multiple of 256; 0 below 2 groups).
#[target_feature(
    enable = "aes,sse2,ssse3,sse4.1,pclmulqdq,avx,avx2,avx512f,avx512bw,avx512vl,vaes,vpclmulqdq"
)]
pub(crate) fn seal(
    rk: &RoundKeys,
    rounds: usize,
    ctr: &mut [u8; 16],
    pow: &Powers,
    s: &mut (u64, u64),
    buf: &mut [u8],
) -> usize {
    let n_all = buf.len() / 256;
    if n_all < 2 || !matches!(rounds, 10 | 12 | 14) {
        return 0;
    }
    let done = 256 * n_all;
    let Some(work) = buf.get_mut(..done) else {
        return 0;
    };
    // Group 0: CTR keystream only (no previous ciphertext to absorb).
    super::aes_ni::ctr32_xor_vaes(rk, rounds, ctr, work.get_mut(..256).unwrap_or_default());
    let (w, _) = ctr.as_chunks::<4>();
    let w: [u32; 4] = core::array::from_fn(|i| w.get(i).map_or(0, |b| u32::from_le_bytes(*b)));
    let mut c = Ctx {
        keys: [[0; 32]; 15],
        _pad: [0; 32],
        pow: *pow,
        kpow: core::array::from_fn(|i| {
            let h = pow.get(i).copied().unwrap_or([0; 2]);
            [h[0] ^ h[1]; 2]
        }),
        offs: core::array::from_fn(|i| {
            core::array::from_fn(|l| match (i, l % 4) {
                (4, 3) => 16,
                (_, 3) => (4 * i + l / 4) as u32,
                _ => 0,
            })
        }),
        swap: core::array::from_fn(|b| if b < 12 { b as u8 } else { 27 - b as u8 }),
        base: [w[0], w[1], w[2], w[3].swap_bytes()],
        bswap: core::array::from_fn(|i| 15 - i as u8),
        poly: [1, 0xC200_0000_0000_0000],
        s: [s.0, s.1],
    };
    // Filled in place: built by value, the keys would leave copies behind.
    for (d, k) in c.keys.iter_mut().zip(rk) {
        for half in d.as_chunks_mut::<16>().0 {
            half.copy_from_slice(k);
        }
    }
    let n = n_all - 1;
    let p = work.as_mut_ptr().wrapping_add(256);
    let cp = core::ptr::addr_of_mut!(c);
    match rounds {
        10 => {
            // SAFETY: `c` points to the `Ctx` context (1,472 readable and
            // writable bytes, 64-byte aligned); `p` points to group 1 of
            // `buf`, and the `n ≥ 1` 256-byte groups starting at `p`
            // plus the 256 bytes before them (already encrypted group)
            // lie within `buf`, with exclusive access; every vector
            // register written is declared; the stack is not used.
            unsafe {
                asm!(
                    "vbroadcasti32x4 zmm16, xmmword ptr [{c} + 0]",
                    "vbroadcasti32x4 zmm17, xmmword ptr [{c} + 32]",
                    "vbroadcasti32x4 zmm18, xmmword ptr [{c} + 64]",
                    "vbroadcasti32x4 zmm19, xmmword ptr [{c} + 96]",
                    "vbroadcasti32x4 zmm20, xmmword ptr [{c} + 128]",
                    "vbroadcasti32x4 zmm21, xmmword ptr [{c} + 160]",
                    "vbroadcasti32x4 zmm22, xmmword ptr [{c} + 192]",
                    "vbroadcasti32x4 zmm23, xmmword ptr [{c} + 224]",
                    "vbroadcasti32x4 zmm24, xmmword ptr [{c} + 256]",
                    "vbroadcasti32x4 zmm25, xmmword ptr [{c} + 288]",
                    "vbroadcasti32x4 zmm26, xmmword ptr [{c} + 320]",
                    "vbroadcasti32x4 zmm9, xmmword ptr [{c} + 1376]",
                    "vbroadcasti32x4 zmm7, xmmword ptr [{c} + 1344]",
                    "vbroadcasti32x4 zmm8, xmmword ptr [{c} + 1360]",
                    "vmovdqu xmm10, xmmword ptr [{c} + 1408]",
                    "vmovdqa64 xmm31, xmm10",
                    "2:",
                    "vpaddd zmm0, zmm8, zmmword ptr [{c} + 1024]",
                    "vpshufb zmm0, zmm0, zmm7",
                    "vpxord zmm0, zmm0, zmm16",
                    "vpaddd zmm1, zmm8, zmmword ptr [{c} + 1088]",
                    "vpshufb zmm1, zmm1, zmm7",
                    "vpxord zmm1, zmm1, zmm16",
                    "vpaddd zmm2, zmm8, zmmword ptr [{c} + 1152]",
                    "vpshufb zmm2, zmm2, zmm7",
                    "vpxord zmm2, zmm2, zmm16",
                    "vpaddd zmm3, zmm8, zmmword ptr [{c} + 1216]",
                    "vpshufb zmm3, zmm3, zmm7",
                    "vpxord zmm3, zmm3, zmm16",
                    "vpaddd zmm8, zmm8, zmmword ptr [{c} + 1280]",
                    "vaesenc zmm0, zmm0, zmm17",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 192]",
                    "vaesenc zmm1, zmm1, zmm17",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 576]",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm2, zmm2, zmm17",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vpxord zmm15, zmm15, zmm13",
                    "vaesenc zmm3, zmm3, zmm17",
                    "vpclmulqdq zmm10, zmm13, zmm14, 0x00",
                    "vpclmulqdq zmm11, zmm13, zmm14, 0x11",
                    "vaesenc zmm0, zmm0, zmm18",
                    "vpclmulqdq zmm12, zmm15, zmmword ptr [{c} + 832], 0x00",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 128]",
                    "vaesenc zmm1, zmm1, zmm18",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 640]",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm2, zmm2, zmm18",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vpxord zmm15, zmm15, zmm13",
                    "vaesenc zmm3, zmm3, zmm18",
                    "vpclmulqdq zmm4, zmm13, zmm14, 0x00",
                    "vaesenc zmm0, zmm0, zmm19",
                    "vpxord zmm10, zmm10, zmm4",
                    "vpclmulqdq zmm5, zmm13, zmm14, 0x11",
                    "vaesenc zmm1, zmm1, zmm19",
                    "vpxord zmm11, zmm11, zmm5",
                    "vpclmulqdq zmm6, zmm15, zmmword ptr [{c} + 896], 0x00",
                    "vaesenc zmm2, zmm2, zmm19",
                    "vpxord zmm12, zmm12, zmm6",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 64]",
                    "vaesenc zmm3, zmm3, zmm19",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 704]",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm0, zmm0, zmm20",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vpxord zmm15, zmm15, zmm13",
                    "vaesenc zmm1, zmm1, zmm20",
                    "vpclmulqdq zmm4, zmm13, zmm14, 0x00",
                    "vpxord zmm10, zmm10, zmm4",
                    "vaesenc zmm2, zmm2, zmm20",
                    "vpclmulqdq zmm5, zmm13, zmm14, 0x11",
                    "vaesenc zmm3, zmm3, zmm20",
                    "vpxord zmm11, zmm11, zmm5",
                    "vpclmulqdq zmm6, zmm15, zmmword ptr [{c} + 960], 0x00",
                    "vaesenc zmm0, zmm0, zmm21",
                    "vpxord zmm12, zmm12, zmm6",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 256]",
                    "vaesenc zmm1, zmm1, zmm21",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 512]",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm2, zmm2, zmm21",
                    "vpxord zmm13, zmm13, zmm31",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vaesenc zmm3, zmm3, zmm21",
                    "vpxord zmm15, zmm15, zmm13",
                    "vpclmulqdq zmm4, zmm13, zmm14, 0x00",
                    "vaesenc zmm0, zmm0, zmm22",
                    "vpxord zmm10, zmm10, zmm4",
                    "vpclmulqdq zmm5, zmm13, zmm14, 0x11",
                    "vaesenc zmm1, zmm1, zmm22",
                    "vpxord zmm11, zmm11, zmm5",
                    "vaesenc zmm2, zmm2, zmm22",
                    "vpclmulqdq zmm6, zmm15, zmmword ptr [{c} + 768], 0x00",
                    "vpxord zmm12, zmm12, zmm6",
                    "vaesenc zmm3, zmm3, zmm22",
                    "vpternlogq zmm12, zmm10, zmm11, 0x96",
                    "vextracti64x4 ymm15, zmm10, 1",
                    "vaesenc zmm0, zmm0, zmm23",
                    "vpxord ymm10, ymm10, ymm15",
                    "vextracti128 xmm15, ymm10, 1",
                    "vaesenc zmm1, zmm1, zmm23",
                    "vpxor xmm10, xmm10, xmm15",
                    "vextracti64x4 ymm15, zmm11, 1",
                    "vaesenc zmm2, zmm2, zmm23",
                    "vpxord ymm11, ymm11, ymm15",
                    "vextracti128 xmm15, ymm11, 1",
                    "vaesenc zmm3, zmm3, zmm23",
                    "vpxor xmm11, xmm11, xmm15",
                    "vextracti64x4 ymm15, zmm12, 1",
                    "vaesenc zmm0, zmm0, zmm24",
                    "vpxord ymm12, ymm12, ymm15",
                    "vaesenc zmm1, zmm1, zmm24",
                    "vextracti128 xmm15, ymm12, 1",
                    "vpxor xmm12, xmm12, xmm15",
                    "vaesenc zmm2, zmm2, zmm24",
                    "vpslldq xmm15, xmm12, 8",
                    "vpxor xmm10, xmm10, xmm15",
                    "vaesenc zmm3, zmm3, zmm24",
                    "vpsrldq xmm12, xmm12, 8",
                    "vpxor xmm11, xmm11, xmm12",
                    "vaesenc zmm0, zmm0, zmm25",
                    "vpclmulqdq xmm15, xmm10, xmmword ptr [{c} + 1392], 0x10",
                    "vpshufd xmm10, xmm10, 0x4E",
                    "vaesenc zmm1, zmm1, zmm25",
                    "vpxor xmm10, xmm10, xmm15",
                    "vpclmulqdq xmm15, xmm10, xmmword ptr [{c} + 1392], 0x10",
                    "vaesenc zmm2, zmm2, zmm25",
                    "vpshufd xmm10, xmm10, 0x4E",
                    "vpxor xmm10, xmm10, xmm15",
                    "vaesenc zmm3, zmm3, zmm25",
                    "vpxor xmm10, xmm10, xmm11",
                    "vmovdqa64 xmm31, xmm10",
                    "vaesenclast zmm0, zmm0, zmm26",
                    "vpxord zmm0, zmm0, zmmword ptr [{p} + 0]",
                    "vmovdqu64 zmmword ptr [{p} + 0], zmm0",
                    "vaesenclast zmm1, zmm1, zmm26",
                    "vpxord zmm1, zmm1, zmmword ptr [{p} + 64]",
                    "vmovdqu64 zmmword ptr [{p} + 64], zmm1",
                    "vaesenclast zmm2, zmm2, zmm26",
                    "vpxord zmm2, zmm2, zmmword ptr [{p} + 128]",
                    "vmovdqu64 zmmword ptr [{p} + 128], zmm2",
                    "vaesenclast zmm3, zmm3, zmm26",
                    "vpxord zmm3, zmm3, zmmword ptr [{p} + 192]",
                    "vmovdqu64 zmmword ptr [{p} + 192], zmm3",
                    "add {p}, 256",
                    "dec {n}",
                    "jnz 2b",
                    "vmovdqu xmmword ptr [{c} + 1408], xmm10",
                    "vzeroupper",
                    c = in(reg) cp,
                    p = inout(reg) p => _,
                    n = inout(reg) n => _,
                    out("zmm0") _, out("zmm1") _, out("zmm2") _, out("zmm3") _, out("zmm4") _, out("zmm5") _, out("zmm6") _, out("zmm7") _, out("zmm8") _, out("zmm9") _, out("zmm10") _, out("zmm11") _, out("zmm12") _, out("zmm13") _, out("zmm14") _, out("zmm15") _, out("zmm16") _, out("zmm17") _, out("zmm18") _, out("zmm19") _, out("zmm20") _, out("zmm21") _, out("zmm22") _, out("zmm23") _, out("zmm24") _, out("zmm25") _, out("zmm26") _, out("zmm27") _, out("zmm28") _, out("zmm29") _, out("zmm30") _, out("zmm31") _,
                    options(nostack),
                );
            }
        }
        12 => {
            // SAFETY: `c` points to the `Ctx` context (1,472 readable and
            // writable bytes, 64-byte aligned); `p` points to group 1 of
            // `buf`, and the `n ≥ 1` 256-byte groups starting at `p`
            // plus the 256 bytes before them (already encrypted group)
            // lie within `buf`, with exclusive access; every vector
            // register written is declared; the stack is not used.
            unsafe {
                asm!(
                    "vbroadcasti32x4 zmm16, xmmword ptr [{c} + 0]",
                    "vbroadcasti32x4 zmm17, xmmword ptr [{c} + 32]",
                    "vbroadcasti32x4 zmm18, xmmword ptr [{c} + 64]",
                    "vbroadcasti32x4 zmm19, xmmword ptr [{c} + 96]",
                    "vbroadcasti32x4 zmm20, xmmword ptr [{c} + 128]",
                    "vbroadcasti32x4 zmm21, xmmword ptr [{c} + 160]",
                    "vbroadcasti32x4 zmm22, xmmword ptr [{c} + 192]",
                    "vbroadcasti32x4 zmm23, xmmword ptr [{c} + 224]",
                    "vbroadcasti32x4 zmm24, xmmword ptr [{c} + 256]",
                    "vbroadcasti32x4 zmm25, xmmword ptr [{c} + 288]",
                    "vbroadcasti32x4 zmm26, xmmword ptr [{c} + 320]",
                    "vbroadcasti32x4 zmm27, xmmword ptr [{c} + 352]",
                    "vbroadcasti32x4 zmm28, xmmword ptr [{c} + 384]",
                    "vbroadcasti32x4 zmm9, xmmword ptr [{c} + 1376]",
                    "vbroadcasti32x4 zmm7, xmmword ptr [{c} + 1344]",
                    "vbroadcasti32x4 zmm8, xmmword ptr [{c} + 1360]",
                    "vmovdqu xmm10, xmmword ptr [{c} + 1408]",
                    "vmovdqa64 xmm31, xmm10",
                    "2:",
                    "vpaddd zmm0, zmm8, zmmword ptr [{c} + 1024]",
                    "vpshufb zmm0, zmm0, zmm7",
                    "vpxord zmm0, zmm0, zmm16",
                    "vpaddd zmm1, zmm8, zmmword ptr [{c} + 1088]",
                    "vpshufb zmm1, zmm1, zmm7",
                    "vpxord zmm1, zmm1, zmm16",
                    "vpaddd zmm2, zmm8, zmmword ptr [{c} + 1152]",
                    "vpshufb zmm2, zmm2, zmm7",
                    "vpxord zmm2, zmm2, zmm16",
                    "vpaddd zmm3, zmm8, zmmword ptr [{c} + 1216]",
                    "vpshufb zmm3, zmm3, zmm7",
                    "vpxord zmm3, zmm3, zmm16",
                    "vpaddd zmm8, zmm8, zmmword ptr [{c} + 1280]",
                    "vaesenc zmm0, zmm0, zmm17",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 192]",
                    "vaesenc zmm1, zmm1, zmm17",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 576]",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm2, zmm2, zmm17",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vaesenc zmm3, zmm3, zmm17",
                    "vpxord zmm15, zmm15, zmm13",
                    "vpclmulqdq zmm10, zmm13, zmm14, 0x00",
                    "vaesenc zmm0, zmm0, zmm18",
                    "vpclmulqdq zmm11, zmm13, zmm14, 0x11",
                    "vaesenc zmm1, zmm1, zmm18",
                    "vpclmulqdq zmm12, zmm15, zmmword ptr [{c} + 832], 0x00",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 128]",
                    "vaesenc zmm2, zmm2, zmm18",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 640]",
                    "vaesenc zmm3, zmm3, zmm18",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vaesenc zmm0, zmm0, zmm19",
                    "vpxord zmm15, zmm15, zmm13",
                    "vaesenc zmm1, zmm1, zmm19",
                    "vpclmulqdq zmm4, zmm13, zmm14, 0x00",
                    "vpxord zmm10, zmm10, zmm4",
                    "vaesenc zmm2, zmm2, zmm19",
                    "vpclmulqdq zmm5, zmm13, zmm14, 0x11",
                    "vaesenc zmm3, zmm3, zmm19",
                    "vpxord zmm11, zmm11, zmm5",
                    "vpclmulqdq zmm6, zmm15, zmmword ptr [{c} + 896], 0x00",
                    "vaesenc zmm0, zmm0, zmm20",
                    "vpxord zmm12, zmm12, zmm6",
                    "vaesenc zmm1, zmm1, zmm20",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 64]",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 704]",
                    "vaesenc zmm2, zmm2, zmm20",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm3, zmm3, zmm20",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vpxord zmm15, zmm15, zmm13",
                    "vaesenc zmm0, zmm0, zmm21",
                    "vpclmulqdq zmm4, zmm13, zmm14, 0x00",
                    "vaesenc zmm1, zmm1, zmm21",
                    "vpxord zmm10, zmm10, zmm4",
                    "vpclmulqdq zmm5, zmm13, zmm14, 0x11",
                    "vaesenc zmm2, zmm2, zmm21",
                    "vpxord zmm11, zmm11, zmm5",
                    "vaesenc zmm3, zmm3, zmm21",
                    "vpclmulqdq zmm6, zmm15, zmmword ptr [{c} + 960], 0x00",
                    "vpxord zmm12, zmm12, zmm6",
                    "vaesenc zmm0, zmm0, zmm22",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 256]",
                    "vaesenc zmm1, zmm1, zmm22",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 512]",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm2, zmm2, zmm22",
                    "vpxord zmm13, zmm13, zmm31",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vaesenc zmm3, zmm3, zmm22",
                    "vpxord zmm15, zmm15, zmm13",
                    "vaesenc zmm0, zmm0, zmm23",
                    "vpclmulqdq zmm4, zmm13, zmm14, 0x00",
                    "vpxord zmm10, zmm10, zmm4",
                    "vaesenc zmm1, zmm1, zmm23",
                    "vpclmulqdq zmm5, zmm13, zmm14, 0x11",
                    "vaesenc zmm2, zmm2, zmm23",
                    "vpxord zmm11, zmm11, zmm5",
                    "vpclmulqdq zmm6, zmm15, zmmword ptr [{c} + 768], 0x00",
                    "vaesenc zmm3, zmm3, zmm23",
                    "vpxord zmm12, zmm12, zmm6",
                    "vaesenc zmm0, zmm0, zmm24",
                    "vpternlogq zmm12, zmm10, zmm11, 0x96",
                    "vextracti64x4 ymm15, zmm10, 1",
                    "vaesenc zmm1, zmm1, zmm24",
                    "vpxord ymm10, ymm10, ymm15",
                    "vaesenc zmm2, zmm2, zmm24",
                    "vextracti128 xmm15, ymm10, 1",
                    "vpxor xmm10, xmm10, xmm15",
                    "vaesenc zmm3, zmm3, zmm24",
                    "vextracti64x4 ymm15, zmm11, 1",
                    "vaesenc zmm0, zmm0, zmm25",
                    "vpxord ymm11, ymm11, ymm15",
                    "vextracti128 xmm15, ymm11, 1",
                    "vaesenc zmm1, zmm1, zmm25",
                    "vpxor xmm11, xmm11, xmm15",
                    "vaesenc zmm2, zmm2, zmm25",
                    "vextracti64x4 ymm15, zmm12, 1",
                    "vpxord ymm12, ymm12, ymm15",
                    "vaesenc zmm3, zmm3, zmm25",
                    "vextracti128 xmm15, ymm12, 1",
                    "vaesenc zmm0, zmm0, zmm26",
                    "vpxor xmm12, xmm12, xmm15",
                    "vpslldq xmm15, xmm12, 8",
                    "vaesenc zmm1, zmm1, zmm26",
                    "vpxor xmm10, xmm10, xmm15",
                    "vaesenc zmm2, zmm2, zmm26",
                    "vpsrldq xmm12, xmm12, 8",
                    "vpxor xmm11, xmm11, xmm12",
                    "vaesenc zmm3, zmm3, zmm26",
                    "vpclmulqdq xmm15, xmm10, xmmword ptr [{c} + 1392], 0x10",
                    "vaesenc zmm0, zmm0, zmm27",
                    "vpshufd xmm10, xmm10, 0x4E",
                    "vpxor xmm10, xmm10, xmm15",
                    "vaesenc zmm1, zmm1, zmm27",
                    "vpclmulqdq xmm15, xmm10, xmmword ptr [{c} + 1392], 0x10",
                    "vaesenc zmm2, zmm2, zmm27",
                    "vpshufd xmm10, xmm10, 0x4E",
                    "vpxor xmm10, xmm10, xmm15",
                    "vaesenc zmm3, zmm3, zmm27",
                    "vpxor xmm10, xmm10, xmm11",
                    "vmovdqa64 xmm31, xmm10",
                    "vaesenclast zmm0, zmm0, zmm28",
                    "vpxord zmm0, zmm0, zmmword ptr [{p} + 0]",
                    "vmovdqu64 zmmword ptr [{p} + 0], zmm0",
                    "vaesenclast zmm1, zmm1, zmm28",
                    "vpxord zmm1, zmm1, zmmword ptr [{p} + 64]",
                    "vmovdqu64 zmmword ptr [{p} + 64], zmm1",
                    "vaesenclast zmm2, zmm2, zmm28",
                    "vpxord zmm2, zmm2, zmmword ptr [{p} + 128]",
                    "vmovdqu64 zmmword ptr [{p} + 128], zmm2",
                    "vaesenclast zmm3, zmm3, zmm28",
                    "vpxord zmm3, zmm3, zmmword ptr [{p} + 192]",
                    "vmovdqu64 zmmword ptr [{p} + 192], zmm3",
                    "add {p}, 256",
                    "dec {n}",
                    "jnz 2b",
                    "vmovdqu xmmword ptr [{c} + 1408], xmm10",
                    "vzeroupper",
                    c = in(reg) cp,
                    p = inout(reg) p => _,
                    n = inout(reg) n => _,
                    out("zmm0") _, out("zmm1") _, out("zmm2") _, out("zmm3") _, out("zmm4") _, out("zmm5") _, out("zmm6") _, out("zmm7") _, out("zmm8") _, out("zmm9") _, out("zmm10") _, out("zmm11") _, out("zmm12") _, out("zmm13") _, out("zmm14") _, out("zmm15") _, out("zmm16") _, out("zmm17") _, out("zmm18") _, out("zmm19") _, out("zmm20") _, out("zmm21") _, out("zmm22") _, out("zmm23") _, out("zmm24") _, out("zmm25") _, out("zmm26") _, out("zmm27") _, out("zmm28") _, out("zmm29") _, out("zmm30") _, out("zmm31") _,
                    options(nostack),
                );
            }
        }
        _ => {
            // SAFETY: `c` points to the `Ctx` context (1,472 readable and
            // writable bytes, 64-byte aligned); `p` points to group 1 of
            // `buf`, and the `n ≥ 1` 256-byte groups starting at `p`
            // plus the 256 bytes before them (already encrypted group)
            // lie within `buf`, with exclusive access; every vector
            // register written is declared; the stack is not used.
            unsafe {
                asm!(
                    "vbroadcasti32x4 zmm16, xmmword ptr [{c} + 0]",
                    "vbroadcasti32x4 zmm17, xmmword ptr [{c} + 32]",
                    "vbroadcasti32x4 zmm18, xmmword ptr [{c} + 64]",
                    "vbroadcasti32x4 zmm19, xmmword ptr [{c} + 96]",
                    "vbroadcasti32x4 zmm20, xmmword ptr [{c} + 128]",
                    "vbroadcasti32x4 zmm21, xmmword ptr [{c} + 160]",
                    "vbroadcasti32x4 zmm22, xmmword ptr [{c} + 192]",
                    "vbroadcasti32x4 zmm23, xmmword ptr [{c} + 224]",
                    "vbroadcasti32x4 zmm24, xmmword ptr [{c} + 256]",
                    "vbroadcasti32x4 zmm25, xmmword ptr [{c} + 288]",
                    "vbroadcasti32x4 zmm26, xmmword ptr [{c} + 320]",
                    "vbroadcasti32x4 zmm27, xmmword ptr [{c} + 352]",
                    "vbroadcasti32x4 zmm28, xmmword ptr [{c} + 384]",
                    "vbroadcasti32x4 zmm29, xmmword ptr [{c} + 416]",
                    "vbroadcasti32x4 zmm30, xmmword ptr [{c} + 448]",
                    "vbroadcasti32x4 zmm9, xmmword ptr [{c} + 1376]",
                    "vbroadcasti32x4 zmm7, xmmword ptr [{c} + 1344]",
                    "vbroadcasti32x4 zmm8, xmmword ptr [{c} + 1360]",
                    "vmovdqu xmm10, xmmword ptr [{c} + 1408]",
                    "vmovdqa64 xmm31, xmm10",
                    "2:",
                    "vpaddd zmm0, zmm8, zmmword ptr [{c} + 1024]",
                    "vpshufb zmm0, zmm0, zmm7",
                    "vpxord zmm0, zmm0, zmm16",
                    "vpaddd zmm1, zmm8, zmmword ptr [{c} + 1088]",
                    "vpshufb zmm1, zmm1, zmm7",
                    "vpxord zmm1, zmm1, zmm16",
                    "vpaddd zmm2, zmm8, zmmword ptr [{c} + 1152]",
                    "vpshufb zmm2, zmm2, zmm7",
                    "vpxord zmm2, zmm2, zmm16",
                    "vpaddd zmm3, zmm8, zmmword ptr [{c} + 1216]",
                    "vpshufb zmm3, zmm3, zmm7",
                    "vpxord zmm3, zmm3, zmm16",
                    "vpaddd zmm8, zmm8, zmmword ptr [{c} + 1280]",
                    "vaesenc zmm0, zmm0, zmm17",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 192]",
                    "vaesenc zmm1, zmm1, zmm17",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 576]",
                    "vaesenc zmm2, zmm2, zmm17",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm3, zmm3, zmm17",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vpxord zmm15, zmm15, zmm13",
                    "vaesenc zmm0, zmm0, zmm18",
                    "vpclmulqdq zmm10, zmm13, zmm14, 0x00",
                    "vaesenc zmm1, zmm1, zmm18",
                    "vpclmulqdq zmm11, zmm13, zmm14, 0x11",
                    "vaesenc zmm2, zmm2, zmm18",
                    "vpclmulqdq zmm12, zmm15, zmmword ptr [{c} + 832], 0x00",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 128]",
                    "vaesenc zmm3, zmm3, zmm18",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 640]",
                    "vaesenc zmm0, zmm0, zmm19",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm1, zmm1, zmm19",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vaesenc zmm2, zmm2, zmm19",
                    "vpxord zmm15, zmm15, zmm13",
                    "vpclmulqdq zmm4, zmm13, zmm14, 0x00",
                    "vaesenc zmm3, zmm3, zmm19",
                    "vpxord zmm10, zmm10, zmm4",
                    "vaesenc zmm0, zmm0, zmm20",
                    "vpclmulqdq zmm5, zmm13, zmm14, 0x11",
                    "vaesenc zmm1, zmm1, zmm20",
                    "vpxord zmm11, zmm11, zmm5",
                    "vpclmulqdq zmm6, zmm15, zmmword ptr [{c} + 896], 0x00",
                    "vaesenc zmm2, zmm2, zmm20",
                    "vpxord zmm12, zmm12, zmm6",
                    "vaesenc zmm3, zmm3, zmm20",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 64]",
                    "vaesenc zmm0, zmm0, zmm21",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 704]",
                    "vaesenc zmm1, zmm1, zmm21",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vaesenc zmm2, zmm2, zmm21",
                    "vpxord zmm15, zmm15, zmm13",
                    "vaesenc zmm3, zmm3, zmm21",
                    "vpclmulqdq zmm4, zmm13, zmm14, 0x00",
                    "vaesenc zmm0, zmm0, zmm22",
                    "vpxord zmm10, zmm10, zmm4",
                    "vpclmulqdq zmm5, zmm13, zmm14, 0x11",
                    "vaesenc zmm1, zmm1, zmm22",
                    "vpxord zmm11, zmm11, zmm5",
                    "vaesenc zmm2, zmm2, zmm22",
                    "vpclmulqdq zmm6, zmm15, zmmword ptr [{c} + 960], 0x00",
                    "vaesenc zmm3, zmm3, zmm22",
                    "vpxord zmm12, zmm12, zmm6",
                    "vaesenc zmm0, zmm0, zmm23",
                    "vmovdqu64 zmm13, zmmword ptr [{p} - 256]",
                    "vmovdqu64 zmm14, zmmword ptr [{c} + 512]",
                    "vaesenc zmm1, zmm1, zmm23",
                    "vpshufb zmm13, zmm13, zmm9",
                    "vaesenc zmm2, zmm2, zmm23",
                    "vpxord zmm13, zmm13, zmm31",
                    "vaesenc zmm3, zmm3, zmm23",
                    "vpshufd zmm15, zmm13, 0x4E",
                    "vpxord zmm15, zmm15, zmm13",
                    "vaesenc zmm0, zmm0, zmm24",
                    "vpclmulqdq zmm4, zmm13, zmm14, 0x00",
                    "vaesenc zmm1, zmm1, zmm24",
                    "vpxord zmm10, zmm10, zmm4",
                    "vaesenc zmm2, zmm2, zmm24",
                    "vpclmulqdq zmm5, zmm13, zmm14, 0x11",
                    "vaesenc zmm3, zmm3, zmm24",
                    "vpxord zmm11, zmm11, zmm5",
                    "vpclmulqdq zmm6, zmm15, zmmword ptr [{c} + 768], 0x00",
                    "vaesenc zmm0, zmm0, zmm25",
                    "vpxord zmm12, zmm12, zmm6",
                    "vaesenc zmm1, zmm1, zmm25",
                    "vpternlogq zmm12, zmm10, zmm11, 0x96",
                    "vaesenc zmm2, zmm2, zmm25",
                    "vextracti64x4 ymm15, zmm10, 1",
                    "vpxord ymm10, ymm10, ymm15",
                    "vaesenc zmm3, zmm3, zmm25",
                    "vextracti128 xmm15, ymm10, 1",
                    "vaesenc zmm0, zmm0, zmm26",
                    "vpxor xmm10, xmm10, xmm15",
                    "vaesenc zmm1, zmm1, zmm26",
                    "vextracti64x4 ymm15, zmm11, 1",
                    "vaesenc zmm2, zmm2, zmm26",
                    "vpxord ymm11, ymm11, ymm15",
                    "vextracti128 xmm15, ymm11, 1",
                    "vaesenc zmm3, zmm3, zmm26",
                    "vpxor xmm11, xmm11, xmm15",
                    "vaesenc zmm0, zmm0, zmm27",
                    "vextracti64x4 ymm15, zmm12, 1",
                    "vaesenc zmm1, zmm1, zmm27",
                    "vpxord ymm12, ymm12, ymm15",
                    "vextracti128 xmm15, ymm12, 1",
                    "vaesenc zmm2, zmm2, zmm27",
                    "vpxor xmm12, xmm12, xmm15",
                    "vaesenc zmm3, zmm3, zmm27",
                    "vpslldq xmm15, xmm12, 8",
                    "vaesenc zmm0, zmm0, zmm28",
                    "vpxor xmm10, xmm10, xmm15",
                    "vaesenc zmm1, zmm1, zmm28",
                    "vpsrldq xmm12, xmm12, 8",
                    "vpxor xmm11, xmm11, xmm12",
                    "vaesenc zmm2, zmm2, zmm28",
                    "vpclmulqdq xmm15, xmm10, xmmword ptr [{c} + 1392], 0x10",
                    "vaesenc zmm3, zmm3, zmm28",
                    "vpshufd xmm10, xmm10, 0x4E",
                    "vaesenc zmm0, zmm0, zmm29",
                    "vpxor xmm10, xmm10, xmm15",
                    "vpclmulqdq xmm15, xmm10, xmmword ptr [{c} + 1392], 0x10",
                    "vaesenc zmm1, zmm1, zmm29",
                    "vpshufd xmm10, xmm10, 0x4E",
                    "vaesenc zmm2, zmm2, zmm29",
                    "vpxor xmm10, xmm10, xmm15",
                    "vaesenc zmm3, zmm3, zmm29",
                    "vpxor xmm10, xmm10, xmm11",
                    "vmovdqa64 xmm31, xmm10",
                    "vaesenclast zmm0, zmm0, zmm30",
                    "vpxord zmm0, zmm0, zmmword ptr [{p} + 0]",
                    "vmovdqu64 zmmword ptr [{p} + 0], zmm0",
                    "vaesenclast zmm1, zmm1, zmm30",
                    "vpxord zmm1, zmm1, zmmword ptr [{p} + 64]",
                    "vmovdqu64 zmmword ptr [{p} + 64], zmm1",
                    "vaesenclast zmm2, zmm2, zmm30",
                    "vpxord zmm2, zmm2, zmmword ptr [{p} + 128]",
                    "vmovdqu64 zmmword ptr [{p} + 128], zmm2",
                    "vaesenclast zmm3, zmm3, zmm30",
                    "vpxord zmm3, zmm3, zmmword ptr [{p} + 192]",
                    "vmovdqu64 zmmword ptr [{p} + 192], zmm3",
                    "add {p}, 256",
                    "dec {n}",
                    "jnz 2b",
                    "vmovdqu xmmword ptr [{c} + 1408], xmm10",
                    "vzeroupper",
                    c = in(reg) cp,
                    p = inout(reg) p => _,
                    n = inout(reg) n => _,
                    out("zmm0") _, out("zmm1") _, out("zmm2") _, out("zmm3") _, out("zmm4") _, out("zmm5") _, out("zmm6") _, out("zmm7") _, out("zmm8") _, out("zmm9") _, out("zmm10") _, out("zmm11") _, out("zmm12") _, out("zmm13") _, out("zmm14") _, out("zmm15") _, out("zmm16") _, out("zmm17") _, out("zmm18") _, out("zmm19") _, out("zmm20") _, out("zmm21") _, out("zmm22") _, out("zmm23") _, out("zmm24") _, out("zmm25") _, out("zmm26") _, out("zmm27") _, out("zmm28") _, out("zmm29") _, out("zmm30") _, out("zmm31") _,
                    options(nostack),
                );
            }
        }
    }
    *s = (c.s[0], c.s[1]);
    crate::sys::zeroize(c.keys.as_flattened_mut());
    crate::sys::zeroize(c.pow.as_flattened_mut());
    crate::sys::zeroize(c.kpow.as_flattened_mut());
    super::aes_ni::ctr32_advance(ctr, 16 * n);
    // Last group: GHASH only.
    let (blocks, _) = work.get(done - 256..).unwrap_or_default().as_chunks::<16>();
    super::polyval_clmul::blocks_vpclmul(pow, s, blocks, true);
    done
}
