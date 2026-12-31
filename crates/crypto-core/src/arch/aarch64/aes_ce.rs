//! AES with the Armv8 Cryptography Extensions (`AESE`, `AESMC`, `AESD`,
//! `AESIMC`).
//!
//! - `AESE(x, k)` = `SubBytes(ShiftRows(x ⊕ k))` and `AESMC` = `MixColumns`:
//!   the round key is XORed *before* the round, so a round is
//!   `AESMC(AESE(x, kᵢ))` and the last one `AESE(x, k_{N−1}) ⊕ k_N`.
//! - Decryption uses the same "equivalent inverse cipher" keys as the x86-64
//!   path (FIPS 197 §5.3.5: `dk[0] = ek[N]`, `dk[i] = InvMixColumns(ek[N − i])`,
//!   `dk[N] = ek[0]`): `AESIMC(AESD(x, dkᵢ))`, then `AESD(x, dk_{N−1}) ⊕ dk_N`.
//!   Both backends therefore share the round key layout (FIPS 197 bytes in
//!   memory order) and the `cipher::aes` code that builds it.
//! - **8 interleaved blocks** per iteration (independent `AESE`/`AESMC` pairs,
//!   which most cores fuse), then block by block; GCM **CTR32** with counters
//!   incremented in registers; CBC encryption, CBC-MAC and AES-KW sequential;
//!   parallel CBC decryption. Round keys are loaded from the context at each
//!   round, never copied to the stack (test
//!   `cipher::aes::batch_tests::processing_leaves_no_round_key_on_the_stack`).
//! - **Key schedule**: FIPS 197 §5.2 word by word, `SubWord` by `AESE` with a
//!   zero key on the word broadcast to the four columns (all columns equal:
//!   `ShiftRows` is the identity, only `SubBytes` acts). Table-free: constant
//!   time like the portable schedule.
//!
//! The AES instructions run in constant time (no table in memory). `unsafe`
//! is limited to the 16-byte loads and stores of the parent module.
//!
//! Validation: tests `cipher::aes::batch_tests::hardware_matches_portable_bit_for_bit`,
//! `cipher::aes::batch_tests::hardware_key_schedule_matches_portable`,
//! `cipher::aes::batch_tests::cmac_and_keywrap_hardware_match_portable` (run
//! on aarch64 only) and the FIPS 197 / GCM vectors of `tests/` through the
//! dispatcher.

use core::arch::aarch64::{
    uint8x16_t, vaddq_u32, vaesdq_u8, vaeseq_u8, vaesimcq_u8, vaesmcq_u8, vcombine_u64,
    vcreate_u64, vdupq_n_u8, vdupq_n_u32, veorq_u8, vgetq_lane_u32, vgetq_lane_u64,
    vreinterpretq_u8_u32, vreinterpretq_u8_u64, vreinterpretq_u32_u8, vreinterpretq_u64_u8,
    vrev32q_u8,
};

use super::{load, store};

/// Round keys in instruction layout (at most 15).
pub(crate) type RoundKeys = [[u8; 16]; 15];

/// Round constants (FIPS 197 §5.2).
const RCON: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

/// `SubWord(t)` (bytes in memory order, little-endian word) via `AESE` with
/// a zero key on `t` broadcast to the four columns.
#[inline]
#[target_feature(enable = "aes")]
fn sub_word(t: u32) -> u32 {
    let x = vreinterpretq_u8_u32(vdupq_n_u32(t));
    vgetq_lane_u32::<0>(vreinterpretq_u32_u8(vaeseq_u8(x, vdupq_n_u8(0))))
}

/// AES-128, AES-192 or AES-256 key schedule (FIPS 197 §5.2) into `rk`;
/// returns `false` writing nothing for any other length.
#[target_feature(enable = "aes")]
pub(crate) fn expand_key(key: &[u8], rk: &mut RoundKeys) -> bool {
    let nk = match key.len() {
        16 => 4,
        24 => 6,
        32 => 8,
        _ => return false,
    };
    let total = 4 * (nk + 7);
    let mut w = [0u32; 60];
    for (wi, c) in w.iter_mut().zip(key.as_chunks::<4>().0) {
        *wi = u32::from_le_bytes(*c);
    }
    for i in nk..total {
        let prev = w.get(i - 1).copied().unwrap_or(0);
        let temp = if i % nk == 0 {
            // RotWord (bytes [b0 b1 b2 b3] → [b1 b2 b3 b0]: right rotation of
            // the little-endian word) after SubWord, then rcon on byte 0.
            sub_word(prev).rotate_right(8) ^ RCON.get(i / nk - 1).copied().unwrap_or(0)
        } else if nk > 6 && i % nk == 4 {
            sub_word(prev)
        } else {
            prev
        };
        let back = w.get(i - nk).copied().unwrap_or(0);
        if let Some(x) = w.get_mut(i) {
            *x = back ^ temp;
        }
    }
    let used = w.get(..total).unwrap_or(&[]);
    for (r, words) in rk.iter_mut().zip(used.as_chunks::<4>().0) {
        for (c, wd) in r.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *c = wd.to_le_bytes();
        }
    }
    crate::sys::zeroize(&mut w);
    true
}

/// Round key `i` (`i` ≤ 14), loaded from the caller's context.
///
/// The keys are never gathered in an array of vectors: indexed by the round
/// count, it would live on the stack, a copy that nothing wipes.
#[inline]
#[target_feature(enable = "neon")]
fn key(k: &RoundKeys, i: usize) -> uint8x16_t {
    load(k.get(i).unwrap_or(&k[14]))
}

/// Decryption keys (equivalent inverse form) from the encryption keys.
#[target_feature(enable = "aes")]
pub(crate) fn dec_keys(ek: &RoundKeys, rounds: usize) -> RoundKeys {
    let mut dk = [[0u8; 16]; 15];
    for (i, d) in dk.iter_mut().enumerate().take(rounds + 1) {
        let src = ek.get(rounds - i).unwrap_or(&ek[0]);
        if i == 0 || i == rounds {
            *d = *src;
        } else {
            store(d, vaesimcq_u8(load(src)));
        }
    }
    dk
}

/// Encrypts one block in a register.
#[inline]
#[target_feature(enable = "aes")]
fn enc(k: &RoundKeys, rounds: usize, mut x: uint8x16_t) -> uint8x16_t {
    for kr in k.iter().take(rounds.saturating_sub(1)) {
        let kr = load(kr);
        x = vaesmcq_u8(vaeseq_u8(x, kr));
    }
    veorq_u8(
        vaeseq_u8(x, key(k, rounds.saturating_sub(1))),
        key(k, rounds),
    )
}

/// Decrypts one block in a register (decryption keys).
#[inline]
#[target_feature(enable = "aes")]
fn dec(k: &RoundKeys, rounds: usize, mut x: uint8x16_t) -> uint8x16_t {
    for kr in k.iter().take(rounds.saturating_sub(1)) {
        let kr = load(kr);
        x = vaesimcq_u8(vaesdq_u8(x, kr));
    }
    veorq_u8(
        vaesdq_u8(x, key(k, rounds.saturating_sub(1))),
        key(k, rounds),
    )
}

/// Encrypts 8 blocks in registers, rounds interleaved.
#[inline]
#[target_feature(enable = "aes")]
fn enc8(k: &RoundKeys, rounds: usize, x: &mut [uint8x16_t; 8]) {
    for kr in k.iter().take(rounds.saturating_sub(1)) {
        let kr = load(kr);
        for v in x.iter_mut() {
            *v = vaesmcq_u8(vaeseq_u8(*v, kr));
        }
    }
    let (kp, kl) = (key(k, rounds.saturating_sub(1)), key(k, rounds));
    for v in x.iter_mut() {
        *v = veorq_u8(vaeseq_u8(*v, kp), kl);
    }
}

/// Decrypts 8 blocks in registers, rounds interleaved (decryption keys).
#[inline]
#[target_feature(enable = "aes")]
fn dec8(k: &RoundKeys, rounds: usize, x: &mut [uint8x16_t; 8]) {
    for kr in k.iter().take(rounds.saturating_sub(1)) {
        let kr = load(kr);
        for v in x.iter_mut() {
            *v = vaesimcq_u8(vaesdq_u8(*v, kr));
        }
    }
    let (kp, kl) = (key(k, rounds.saturating_sub(1)), key(k, rounds));
    for v in x.iter_mut() {
        *v = veorq_u8(vaesdq_u8(*v, kp), kl);
    }
}

/// Encrypts a batch of blocks in place (8 lanes, then block by block).
/// `rounds` is 10, 12 or 14.
#[target_feature(enable = "aes")]
pub(crate) fn encrypt(rk: &RoundKeys, rounds: usize, blocks: &mut [[u8; 16]]) {
    let (groups, rest) = blocks.as_chunks_mut::<8>();
    for g in groups {
        let mut x: [uint8x16_t; 8] =
            core::array::from_fn(|i| g.get(i).map_or(key(rk, 0), |b| load(b)));
        enc8(rk, rounds, &mut x);
        for (b, v) in g.iter_mut().zip(x) {
            store(b, v);
        }
    }
    for b in rest {
        store(b, enc(rk, rounds, load(b)));
    }
}

/// Decrypts a batch of blocks in place ([`dec_keys`] keys).
#[target_feature(enable = "aes")]
pub(crate) fn decrypt(dk: &RoundKeys, rounds: usize, blocks: &mut [[u8; 16]]) {
    let (groups, rest) = blocks.as_chunks_mut::<8>();
    for g in groups {
        let mut x: [uint8x16_t; 8] =
            core::array::from_fn(|i| g.get(i).map_or(key(dk, 0), |b| load(b)));
        dec8(dk, rounds, &mut x);
        for (b, v) in g.iter_mut().zip(x) {
            store(b, v);
        }
    }
    for b in rest {
        store(b, dec(dk, rounds, load(b)));
    }
}

/// Advances the 32-bit big-endian counter (last 4 bytes) by `n` blocks.
#[inline]
pub(super) fn ctr32_advance(ctr: &mut [u8; 16], n: usize) {
    let mut c = [0u8; 4];
    crate::util::copy_at(&mut c, 0, ctr.get(12..).unwrap_or(&[]));
    let next = u32::from_be_bytes(c).wrapping_add(n as u32);
    crate::util::copy_at(ctr, 12, &next.to_be_bytes());
}

/// Counter block `base + j` (`base`: counter block with the 4 bytes of each
/// word reversed, so that lane 3 holds the counter as a native word).
#[inline]
#[target_feature(enable = "neon")]
fn ctr_block(base: uint8x16_t, j: u32) -> uint8x16_t {
    let inc = vreinterpretq_u32_u8(vreinterpretq_u8_u64(vcombine_u64(
        vcreate_u64(0),
        vcreate_u64(u64::from(j) << 32),
    )));
    vrev32q_u8(vreinterpretq_u8_u32(vaddq_u32(
        vreinterpretq_u32_u8(base),
        inc,
    )))
}

/// CTR32 keystream (GCM, SP 800-38D: increment mod 2³² of the last 4 bytes)
/// XORed into `buf`, 8 lanes then block by block; `ctr` is advanced.
#[target_feature(enable = "aes")]
pub(crate) fn ctr32_xor(rk: &RoundKeys, rounds: usize, ctr: &mut [u8; 16], buf: &mut [u8]) {
    let base = vrev32q_u8(load(ctr));
    let (groups, _) = buf.as_chunks_mut::<128>();
    let ngroups = groups.len();
    for (gi, g) in groups.iter_mut().enumerate() {
        let off = (8 * gi) as u32;
        let mut x: [uint8x16_t; 8] =
            core::array::from_fn(|j| ctr_block(base, off.wrapping_add(j as u32)));
        enc8(rk, rounds, &mut x);
        let (blocks, _) = g.as_chunks_mut::<16>();
        for (b, v) in blocks.iter_mut().zip(x) {
            store(b, veorq_u8(load(b), v));
        }
    }
    ctr32_advance(ctr, 8 * ngroups);
    let rest = buf.get_mut(128 * ngroups..).unwrap_or_default();
    let base = vrev32q_u8(load(ctr));
    let mut used = 0u32;
    // Wiped once, after the loop: a call inside it would make the compiler
    // save the round keys it holds in registers to the stack.
    let mut ks = [0u8; 16];
    for chunk in rest.chunks_mut(16) {
        store(&mut ks, enc(rk, rounds, ctr_block(base, used)));
        for (b, s) in chunk.iter_mut().zip(ks) {
            *b ^= s;
        }
        used = used.wrapping_add(1);
    }
    crate::sys::zeroize(&mut ks);
    ctr32_advance(ctr, used as usize);
}

/// CBC encryption (inherently sequential); `iv` is
/// updated.
#[target_feature(enable = "aes")]
pub(crate) fn cbc_encrypt(
    rk: &RoundKeys,
    rounds: usize,
    iv: &mut [u8; 16],
    blocks: &mut [[u8; 16]],
) {
    let mut c = load(iv);
    for b in blocks.iter_mut() {
        c = enc(rk, rounds, veorq_u8(load(b), c));
        store(b, c);
    }
    store(iv, c);
}

/// CBC decryption (parallel), 8 lanes: the 8 ciphertexts are loaded before
/// any store, so in-place processing needs no backup copy; `iv` is updated.
#[target_feature(enable = "aes")]
pub(crate) fn cbc_decrypt(
    dk: &RoundKeys,
    rounds: usize,
    iv: &mut [u8; 16],
    blocks: &mut [[u8; 16]],
) {
    let mut prev = load(iv);
    let (groups, rest) = blocks.as_chunks_mut::<8>();
    for g in groups {
        let c: [uint8x16_t; 8] = core::array::from_fn(|i| g.get(i).map_or(prev, |b| load(b)));
        let mut x = c;
        dec8(dk, rounds, &mut x);
        for ((b, v), ci) in g.iter_mut().zip(x).zip(c) {
            store(b, veorq_u8(v, prev));
            prev = ci;
        }
    }
    for b in rest {
        let ci = load(b);
        store(b, veorq_u8(dec(dk, rounds, ci), prev));
        prev = ci;
    }
    store(iv, prev);
}

/// CBC-MAC: `state ← E(state ⊕ bᵢ)` for each block (CMAC,
/// AES-SIV S2V).
#[target_feature(enable = "aes")]
pub(crate) fn cbc_mac(rk: &RoundKeys, rounds: usize, state: &mut [u8; 16], blocks: &[[u8; 16]]) {
    let mut x = load(state);
    for b in blocks {
        x = enc(rk, rounds, veorq_u8(x, load(b)));
    }
    store(state, x);
}

/// Block `A ‖ R` (two little-endian 64-bit lanes).
#[inline]
#[target_feature(enable = "neon")]
fn ar_block(a: u64, r: &[u8; 8]) -> uint8x16_t {
    vreinterpretq_u8_u64(vcombine_u64(
        vcreate_u64(a),
        vcreate_u64(u64::from_le_bytes(*r)),
    ))
}

/// `(A, R)` halves of a block.
#[inline]
#[target_feature(enable = "neon")]
fn split(b: uint8x16_t) -> (u64, [u8; 8]) {
    let v = vreinterpretq_u64_u8(b);
    (vgetq_lane_u64::<0>(v), vgetq_lane_u64::<1>(v).to_le_bytes())
}

/// Block function of AES-KW: encryption, or decryption with the
/// [`dec_keys`] keys if `dec`.
#[inline]
#[target_feature(enable = "aes")]
fn kw_block(k: &RoundKeys, rounds: usize, dec_mode: bool, b: uint8x16_t) -> uint8x16_t {
    if dec_mode {
        dec(k, rounds, b)
    } else {
        enc(k, rounds, b)
    }
}

/// SP 800-38F algorithm W (AES-KW / KWP, RFC 3394 / 5649) over `a` and the
/// semiblocks `r`; `dec`: decryption block function
/// (inverse variants, [`dec_keys`] keys). `t` is XORed big-endian into `A`.
#[target_feature(enable = "aes")]
pub(crate) fn kw_wrap(
    rk: &RoundKeys,
    rounds: usize,
    dec_mode: bool,
    a: &mut [u8; 8],
    r: &mut [[u8; 8]],
) {
    let n = r.len() as u64;
    let mut av = u64::from_le_bytes(*a);
    for j in 0..6u64 {
        for (i, ri) in r.iter_mut().enumerate() {
            let (na, nr) = split(kw_block(rk, rounds, dec_mode, ar_block(av, ri)));
            *ri = nr;
            av = na ^ (n * j + i as u64 + 1).swap_bytes();
        }
    }
    *a = av.to_le_bytes();
}

/// Algorithm W⁻¹ (same conventions as [`kw_wrap`]).
#[target_feature(enable = "aes")]
pub(crate) fn kw_unwrap(
    rk: &RoundKeys,
    rounds: usize,
    dec_mode: bool,
    a: &mut [u8; 8],
    r: &mut [[u8; 8]],
) {
    let n = r.len() as u64;
    let mut av = u64::from_le_bytes(*a);
    for j in (0..6u64).rev() {
        for (i, ri) in r.iter_mut().enumerate().rev() {
            av ^= (n * j + i as u64 + 1).swap_bytes();
            let (na, nr) = split(kw_block(rk, rounds, dec_mode, ar_block(av, ri)));
            *ri = nr;
            av = na;
        }
    }
    *a = av.to_le_bytes();
}
