//! "Stitched" AES-GCM (**sealing only**) with the Armv8 Cryptography
//! Extensions, in `asm!`: one loop computes the CTR32 keystream of the 8-block
//! group `g` (`AESE` / `AESMC`) and absorbs the ciphertext of group `g − 1`
//! into GHASH (`PMULL` / `PMULL2`).
//!
//! Implementation choice (§1.7): same structure as the x86-64 loop
//! (`x86_64::gcm_stitched`; Gueron, "Intel Carry-Less Multiplication
//! Instruction and its Usage for Computing the GCM Mode", §6) and as Arm's
//! AArch64cryptolib, the origin of OpenSSL's `aes-gcm-armv8_64.pl`: AES and
//! GHASH are two independent instruction streams, so running them together
//! fills the issue slots that each one leaves empty, and the data is walked
//! once. Details:
//! - 8 blocks per iteration, one GHASH block spread over each of the first 8
//!   AES rounds. Block 0, the only one that depends on the accumulator of the
//!   previous group, comes **last**, which hides the reduction latency;
//! - **Karatsuba**: 3 products per block instead of the 4 of
//!   `polyval_pmull` (the cross term uses `x_low ⊕ x_high` and the
//!   precomputed `hᵢ_low ⊕ hᵢ_high`);
//! - blocks are only byte-reversed within each 64-bit half (`REV64`): the
//!   powers are stored with their halves swapped, instead of swapping every
//!   block (`EXT`);
//! - one Montgomery reduction per group, by two `PMULL` by `0xC2…00`, spread
//!   over round 8 and the last round.
//!
//! Why `asm!`: the same loop written with intrinsics was tried first. LLVM
//! hoisted the round keys and the powers of `H` out of the loop and, short of
//! registers, kept copies of them in stack slots that nothing wipes; it also
//! undid the interleaving (a run of `PMULL`, then the AES states two by two).
//! Here the 15 round keys, the 8 states and the GHASH values fit the 32
//! registers and no secret is spilled. The static models of `llvm-mca` see no
//! speed difference between the two schedules (`docs/performance-aarch64.md`):
//! the reason is confidentiality first (§1.1).
//!
//! Other rejected alternatives: `EOR3` of FEAT_SHA3 (OpenSSL's 8× variant: a
//! second kernel to validate, for recent cores only); one reduction per 16
//! blocks (saves half of 16 instructions per group, needs `H₁₆ … H₉`);
//! stitched **opening**: it would produce plaintext before the tag is
//! checked, `aead::gcm` verifies first and decrypts in a second pass.
//!
//! Registers: `v0–7` AES states, `v8` next counter block (native words), `v9`,
//! `v13–15` temporaries, `v10–12` products (low, high, middle), `v16–30`
//! round keys, `v31` reduced accumulator (halves swapped).
//!
//! Bit-identical to `aes_ce::ctr32_xor` followed by `polyval_pmull::blocks`
//! (big-endian blocks). Constant time: no data-dependent branch or address;
//! the round count and the length are public. The round keys are read in
//! place; the context holding the powers is wiped.
//!
//! Validation: `aead::gcm::tests::stitched_matches_two_pass`,
//! `stitched_matches_fully_portable`, `stitched_counter_wraps`, `tampered_messages_write_nothing` and
//! `long_message_known_answers`.

use core::arch::asm;

use super::aes_ce::{RoundKeys, ctr32_advance, ctr32_xor};
use super::polyval_pmull::{Powers, blocks};

/// Bytes per group.
const GROUP: usize = 128;

/// Kernel context (offsets used by the assembly).
#[repr(C, align(16))]
struct Ctx {
    /// Offset 0: for `H₈ … H₁` (secret), `[high, low, low ⊕ high, 0]`.
    pow: [[u64; 4]; 8],
    /// Offset 256: reduction constant (low half).
    poly: [u64; 2],
    /// Offset 272: counter increment (word 3).
    one: [u32; 4],
    /// Offset 288: counter block in native words (word 3: counter).
    ctr: [u32; 4],
    /// Offset 304: GHASH accumulator (high, low).
    s: [u64; 2],
}

const _: () = assert!(core::mem::size_of::<Ctx>() == 320);
const _: () = assert!(core::mem::offset_of!(Ctx, poly) == 256);
const _: () = assert!(core::mem::offset_of!(Ctx, one) == 272);
const _: () = assert!(core::mem::offset_of!(Ctx, ctr) == 288);
const _: () = assert!(core::mem::offset_of!(Ctx, s) == 304);

/// One AES round (not the last) with key register `$k` on the 8 states, the
/// `AESE` / `AESMC` pairs kept adjacent (fused by most cores); `$g` are the
/// instructions slipped after each pair.
macro_rules! round {
    ($k:literal, $g0:expr, $g1:expr, $g2:expr, $g3:expr, $g4:expr, $g5:expr, $g6:expr, $g7:expr) => {
        concat!(
            "aese v0.16b, ",
            $k,
            ".16b\n aesmc v0.16b, v0.16b\n",
            $g0,
            "\n",
            "aese v1.16b, ",
            $k,
            ".16b\n aesmc v1.16b, v1.16b\n",
            $g1,
            "\n",
            "aese v2.16b, ",
            $k,
            ".16b\n aesmc v2.16b, v2.16b\n",
            $g2,
            "\n",
            "aese v3.16b, ",
            $k,
            ".16b\n aesmc v3.16b, v3.16b\n",
            $g3,
            "\n",
            "aese v4.16b, ",
            $k,
            ".16b\n aesmc v4.16b, v4.16b\n",
            $g4,
            "\n",
            "aese v5.16b, ",
            $k,
            ".16b\n aesmc v5.16b, v5.16b\n",
            $g5,
            "\n",
            "aese v6.16b, ",
            $k,
            ".16b\n aesmc v6.16b, v6.16b\n",
            $g6,
            "\n",
            "aese v7.16b, ",
            $k,
            ".16b\n aesmc v7.16b, v7.16b\n",
            $g7,
            "\n",
        )
    };
    ($k:literal) => {
        round!($k, "", "", "", "", "", "", "", "")
    };
}

/// AES round with key `$k`, stitched with the absorption of one ciphertext
/// block of the previous group: block at `$p` bytes, power at `$h` and its
/// Karatsuba fold at `$f` in the context. `$m` (block 0) merges the
/// accumulator. Products are XORed into `v10` (low), `v11` (high), `v12`
/// (middle).
macro_rules! round_ghash {
    ($k:literal, $p:literal, $h:literal, $f:literal, $m:literal) => {
        round!(
            $k,
            concat!("ldr q13, [{p}, #", $p, "]\n ldr q14, [{c}, #", $h, "]"),
            "rev64 v13.16b, v13.16b",
            $m,
            "ext v15.16b, v13.16b, v13.16b, #8\n pmull2 v9.1q, v13.2d, v14.2d",
            "eor v15.16b, v15.16b, v13.16b\n pmull v13.1q, v13.1d, v14.1d",
            concat!("ldr d14, [{c}, #", $f, "]\n eor v10.16b, v10.16b, v9.16b"),
            "pmull v15.1q, v15.1d, v14.1d\n eor v11.16b, v11.16b, v13.16b",
            "eor v12.16b, v12.16b, v15.16b"
        )
    };
}

/// State `$v` of the last round (keys `$kp`, `$kl`): keystream XORed into
/// the block at `$o` bytes; `$g`: instructions slipped in.
macro_rules! last {
    ($v:literal, $kp:literal, $kl:literal, $o:literal, $g:literal) => {
        concat!(
            "ldr q12, [{p}, #",
            $o,
            "]\n",
            "aese v",
            $v,
            ".16b, ",
            $kp,
            ".16b\n",
            "eor v12.16b, v12.16b, ",
            $kl,
            ".16b\n",
            $g,
            "\n",
            "eor v",
            $v,
            ".16b, v",
            $v,
            ".16b, v12.16b\n",
            "str q",
            $v,
            ", [{p}, #",
            $o,
            "]\n",
        )
    };
}

/// Next counter block into state `$v`.
macro_rules! next_ctr {
    ($v:literal) => {
        concat!(
            "rev32 v",
            $v,
            ".16b, v8.16b\n",
            "add v8.4s, v8.4s, v13.4s\n",
        )
    };
}

/// Encrypts the groups of `buf` but the first (in place) while absorbing the
/// ciphertext group that precedes each of them; the counter block and the
/// GHASH accumulator are taken from `c`, which receives the new accumulator.
/// The first group is already encrypted; the last one is not absorbed.
#[allow(unsafe_code)]
#[target_feature(enable = "aes")]
fn body(rk: &RoundKeys, rounds: usize, c: &mut Ctx, buf: &mut [[u8; GROUP]]) {
    let n = buf.len().saturating_sub(1);
    if n == 0 {
        return;
    }
    let p = buf.as_mut_ptr().cast::<u8>();
    let cp = core::ptr::from_mut(c);
    let rk = rk.as_ptr();
    /// The loop; `$mid`: rounds after round 8, `$kp` / `$kl`: last two keys.
    macro_rules! kernel {
        ([$($mid:expr),*], $kp:literal, $kl:literal) => {
            // SAFETY: (a) `rk`, `cp` and `p` come from live references:
            // non-null, and the loads and stores used need no alignment
            // beyond that of the types; (b) `rk` covers the 240 bytes read,
            // `cp` the 320 bytes of `Ctx`, and `p` the `n + 1` groups of
            // `buf`: iteration `j < n` reads group `j` and updates group
            // `j + 1`; (c) `rk` is a shared borrow, only read; `c` and `buf`
            // are exclusive borrows held for the whole block. Every register
            // written is declared, the flags are clobbered by default, the
            // stack is not used; FEAT_AES and FEAT_PMULL are enabled on this
            // function (`target_feature`).
            unsafe {
                asm!(
                    "ldp q16, q17, [{k}]",
                    "ldp q18, q19, [{k}, #32]",
                    "ldp q20, q21, [{k}, #64]",
                    "ldp q22, q23, [{k}, #96]",
                    "ldp q24, q25, [{k}, #128]",
                    "ldp q26, q27, [{k}, #160]",
                    "ldp q28, q29, [{k}, #192]",
                    "ldr q30, [{k}, #224]",
                    "ldr q8, [{c}, #288]",
                    "ldr q31, [{c}, #304]",
                    "2:",
                    "ldr q13, [{c}, #272]",
                    next_ctr!("0"),
                    next_ctr!("1"),
                    next_ctr!("2"),
                    next_ctr!("3"),
                    next_ctr!("4"),
                    next_ctr!("5"),
                    next_ctr!("6"),
                    next_ctr!("7"),
                    // Block 7 of the previous group (H₁) starts the products.
                    round!(
                        "v16",
                        "ldr q13, [{p}, #112]\n ldr q14, [{c}, #224]",
                        "rev64 v13.16b, v13.16b",
                        "",
                        "ext v15.16b, v13.16b, v13.16b, #8\n pmull2 v10.1q, v13.2d, v14.2d",
                        "eor v15.16b, v15.16b, v13.16b\n pmull v11.1q, v13.1d, v14.1d",
                        "ldr d14, [{c}, #240]",
                        "pmull v12.1q, v15.1d, v14.1d",
                        ""
                    ),
                    round_ghash!("v17", "96", "192", "208", ""),
                    round_ghash!("v18", "80", "160", "176", ""),
                    round_ghash!("v19", "64", "128", "144", ""),
                    round_ghash!("v20", "48", "96", "112", ""),
                    round_ghash!("v21", "32", "64", "80", ""),
                    round_ghash!("v22", "16", "32", "48", ""),
                    // Block 0 carries the accumulator.
                    round_ghash!("v23", "0", "0", "16", "eor v13.16b, v13.16b, v31.16b"),
                    // Cross term = middle ⊕ low ⊕ high, folded into both
                    // halves; first half of the reduction.
                    round!(
                        "v24",
                        "eor v12.16b, v12.16b, v10.16b",
                        "movi v13.2d, #0",
                        "eor v12.16b, v12.16b, v11.16b",
                        "ldr d9, [{c}, #256]",
                        "ext v14.16b, v13.16b, v12.16b, #8",
                        "ext v15.16b, v12.16b, v13.16b, #8",
                        "eor v10.16b, v10.16b, v14.16b",
                        "eor v11.16b, v11.16b, v15.16b"
                    ),
                    $($mid,)*
                    last!("0", $kp, $kl, "128", "pmull v14.1q, v10.1d, v9.1d"),
                    last!("1", $kp, $kl, "144", "ext v10.16b, v10.16b, v10.16b, #8"),
                    last!("2", $kp, $kl, "160", "eor v10.16b, v10.16b, v14.16b"),
                    last!("3", $kp, $kl, "176", "pmull v14.1q, v10.1d, v9.1d"),
                    last!("4", $kp, $kl, "192", "ext v10.16b, v10.16b, v10.16b, #8"),
                    last!("5", $kp, $kl, "208", "eor v11.16b, v11.16b, v14.16b"),
                    last!("6", $kp, $kl, "224", "eor v31.16b, v10.16b, v11.16b"),
                    last!("7", $kp, $kl, "240", "ext v31.16b, v31.16b, v31.16b, #8"),
                    "add {p}, {p}, #128",
                    "subs {n}, {n}, #1",
                    "b.ne 2b",
                    "str q31, [{c}, #304]",
                    k = in(reg) rk,
                    c = in(reg) cp,
                    p = inout(reg) p => _,
                    n = inout(reg) n => _,
                    out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                    out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                    out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                    out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                    out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                    out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                    out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                    out("v28") _, out("v29") _, out("v30") _, out("v31") _,
                    options(nostack),
                );
            }
        };
    }
    match rounds {
        10 => kernel!([], "v25", "v26"),
        12 => kernel!([round!("v25"), round!("v26")], "v27", "v28"),
        _ => kernel!(
            [round!("v25"), round!("v26"), round!("v27"), round!("v28")],
            "v29",
            "v30"
        ),
    }
}

/// Encrypts the 128-byte groups of `buf` in place (CTR32 from `ctr`, which
/// is advanced) and absorbs them into the GHASH accumulator `s` (powers
/// `pow`); returns the number of bytes processed (multiple of 128; 0 below 2
/// groups or for a round count other than 10, 12, 14, nothing being written).
#[target_feature(enable = "aes")]
pub(crate) fn seal(
    rk: &RoundKeys,
    rounds: usize,
    ctr: &mut [u8; 16],
    pow: &Powers,
    s: &mut (u64, u64),
    buf: &mut [u8],
) -> usize {
    let (groups, _) = buf.as_chunks_mut::<GROUP>();
    let n = groups.len();
    if n < 2 || !matches!(rounds, 10 | 12 | 14) {
        return 0;
    }
    // Group 0: keystream only (no previous ciphertext to absorb).
    if let Some(first) = groups.first_mut() {
        ctr32_xor(rk, rounds, ctr, first);
    }
    let (w, _) = ctr.as_chunks::<4>();
    let mut c = Ctx {
        // `pow` holds H₁₆ … H₁: the last 8 are used.
        pow: core::array::from_fn(|i| {
            let [lo, hi] = pow.get(8 + i).copied().unwrap_or([0; 2]);
            [hi, lo, lo ^ hi, 0]
        }),
        poly: [0xC200_0000_0000_0000, 0],
        one: [0, 0, 0, 1],
        ctr: core::array::from_fn(|i| w.get(i).map_or(0, |b| u32::from_be_bytes(*b))),
        s: [s.1, s.0],
    };
    body(rk, rounds, &mut c, groups);
    *s = (c.s[1], c.s[0]);
    crate::sys::zeroize(c.pow.as_flattened_mut());
    crate::sys::zeroize(&mut c.s);
    ctr32_advance(ctr, 8 * (n - 1));
    // Last group: GHASH only.
    if let Some(last) = groups.last() {
        blocks(pow, s, last.as_chunks::<16>().0, true);
    }
    GROUP * n
}
