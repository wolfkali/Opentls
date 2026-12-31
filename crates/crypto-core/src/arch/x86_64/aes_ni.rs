//! AES with the AES-NI (128-bit) and VAES instructions (AVX-512, 4 blocks per
//! register; AVX2, 2 blocks per register).
//!
//! - **AES-NI**: 8 interleaved blocks per iteration (`AESENC` latency 3–4
//!   cycles, throughput one per cycle: 8 independent streams saturate the
//!   unit), then the remainder block by block.
//! - **VAES** (`VAESENC zmm`): 4 512-bit registers, i.e. 16 blocks per
//!   iteration, each round key broadcast to the 4 lanes; the remainder goes
//!   through AES-NI.
//! - **256-bit VAES** (`VAESENC ymm`, CPUs without AVX-512): 8 registers,
//!   16 blocks per iteration.
//! - GCM **CTR32** keystream with counters incremented in registers; **CBC**:
//!   encryption sequential, parallel decryption
//!   in registers (ciphertexts loaded before any store, each lane's previous
//!   ciphertext rebuilt by `VALIGNQ` or `VPERM2I128`).
//!
//! Round keys are loaded from the context at each round, never copied to the
//! stack (test
//! `cipher::aes::batch_tests::kernels_leave_no_round_key_on_the_stack`).
//!
//! Round keys are those of FIPS 197 §5.2 (computed by `cipher::aes`, in
//! constant time); decryption keys use the "equivalent inverse cipher" form
//! (FIPS 197 §5.3.5: `AESIMC` on the middle rounds). AES-NI instructions run in
//! constant time (no in-memory table): no cache attack.
//!
//! `unsafe` is limited to unaligned loads and stores (pointers derived from
//! exactly sized references); intrinsics are safe inside a function that
//! enables the required features.
//!
//! - **Key schedule** (128, 192 and 256 bits) via `AESKEYGENASSIST` (Gueron,
//!   "Intel Advanced Encryption Standard (AES) New Instructions Set", §4):
//!   table-free instruction, hence constant time like the portable schedule;
//!   AES-192 (`Nk = 6`) word by word, only `SubWord` / `RotWord` done by the
//!   instruction.
//!
//! Validation: tests `cipher::aes::batch_tests::hardware_matches_portable_bit_for_bit`,
//! `cipher::aes::batch_tests::hardware_key_schedule_matches_portable`;
//! FIPS 197 vectors and differential tests (`tests/aes_modes.rs`,
//! `tests/aes_aead.rs`).

use core::arch::x86_64::{
    __m128i, __m512i, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_aesenc_si128,
    _mm_aesenclast_si128, _mm_aesimc_si128, _mm_cvtsi128_si64, _mm_loadu_si128, _mm_set_epi64x,
    _mm_setzero_si128, _mm_storeu_si128, _mm_unpackhi_epi64, _mm_unpacklo_epi64, _mm_xor_si128,
    _mm512_aesdec_epi128, _mm512_aesdeclast_epi128, _mm512_aesenc_epi128, _mm512_aesenclast_epi128,
    _mm512_broadcast_i32x4, _mm512_loadu_si512, _mm512_setzero_si512, _mm512_storeu_si512,
    _mm512_xor_si512,
};

/// Round keys in instruction layout (at most 15).
pub(crate) type RoundKeys = [[u8; 16]; 15];

/// `w ⊕ (w ≪ 32) ⊕ (w ≪ 64) ⊕ (w ≪ 96)`: running XOR of the previous key's
/// words (FIPS 197 §5.2, `w[i] = w[i − Nk] ⊕ temp`).
#[inline]
#[target_feature(enable = "sse2")]
fn prefix_xor(mut w: __m128i) -> __m128i {
    use core::arch::x86_64::_mm_slli_si128;
    let mut t = _mm_slli_si128::<4>(w);
    w = _mm_xor_si128(w, t);
    t = _mm_slli_si128::<4>(t);
    w = _mm_xor_si128(w, t);
    t = _mm_slli_si128::<4>(t);
    _mm_xor_si128(w, t)
}

/// `RotWord(SubWord(t)) ⊕ rcon` (FIPS 197 §5.2) via `AESKEYGENASSIST`
/// (word 3 of the result), table-free: constant time.
#[inline]
#[target_feature(enable = "aes,sse2")]
fn sub_rot(t: u32, round: usize) -> u32 {
    use core::arch::x86_64::{
        _mm_aeskeygenassist_si128 as assist, _mm_cvtsi128_si32, _mm_set_epi32, _mm_shuffle_epi32,
    };
    let x = _mm_set_epi32(t as i32, 0, 0, 0);
    let r = match round {
        1 => assist::<0x01>(x),
        2 => assist::<0x02>(x),
        3 => assist::<0x04>(x),
        4 => assist::<0x08>(x),
        5 => assist::<0x10>(x),
        6 => assist::<0x20>(x),
        7 => assist::<0x40>(x),
        _ => assist::<0x80>(x),
    };
    _mm_cvtsi128_si32(_mm_shuffle_epi32::<0xFF>(r)) as u32
}

/// AES-192 key schedule (FIPS 197 §5.2, `Nk = 6`, 52 words): `SubWord` and
/// `RotWord` via `AESKEYGENASSIST` ([`sub_rot`]), the rest as word XORs.
#[target_feature(enable = "aes,sse2")]
fn expand192(key: &[u8; 24], rk: &mut RoundKeys) {
    let mut w = [0u32; 52];
    for (wi, c) in w.iter_mut().zip(key.as_chunks::<4>().0) {
        *wi = u32::from_le_bytes(*c);
    }
    for i in 6..52 {
        let prev = w.get(i - 1).copied().unwrap_or(0);
        let temp = if i % 6 == 0 {
            sub_rot(prev, i / 6)
        } else {
            prev
        };
        let back = w.get(i - 6).copied().unwrap_or(0);
        if let Some(x) = w.get_mut(i) {
            *x = back ^ temp;
        }
    }
    for (r, words) in rk.iter_mut().zip(w.as_chunks::<4>().0) {
        for (c, wd) in r.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *c = wd.to_le_bytes();
        }
    }
    crate::sys::zeroize(&mut w);
}

/// AES-128, AES-192 or AES-256 key schedule via `AESKEYGENASSIST` into `rk`
/// (round keys in instruction layout); returns `false` writing nothing for any
/// other length.
#[target_feature(enable = "aes,sse2")]
pub(crate) fn expand_key(key: &[u8], rk: &mut RoundKeys) -> bool {
    use core::arch::x86_64::{_mm_aeskeygenassist_si128 as assist, _mm_shuffle_epi32};
    // Word 3 of `AESKEYGENASSIST` (`RotWord(SubWord(w₃)) ⊕ rcon`), broadcast.
    macro_rules! next128 {
        ($k:expr, $rc:literal) => {
            _mm_xor_si128(prefix_xor($k), _mm_shuffle_epi32::<0xFF>(assist::<$rc>($k)))
        };
    }
    // Word 2 (`SubWord(w₇)`, no rotation or rcon): even half-step of AES-256.
    macro_rules! next256b {
        ($a:expr, $b:expr) => {
            _mm_xor_si128(prefix_xor($b), _mm_shuffle_epi32::<0xAA>(assist::<0>($a)))
        };
    }
    macro_rules! next256a {
        ($a:expr, $b:expr, $rc:literal) => {
            _mm_xor_si128(prefix_xor($a), _mm_shuffle_epi32::<0xFF>(assist::<$rc>($b)))
        };
    }
    if let Ok(k) = <&[u8; 24]>::try_from(key) {
        expand192(k, rk);
        return true;
    }
    match key.as_chunks::<16>() {
        ([k], []) => {
            let mut k = load(k);
            store(&mut rk[0], k);
            k = next128!(k, 0x01);
            store(&mut rk[1], k);
            k = next128!(k, 0x02);
            store(&mut rk[2], k);
            k = next128!(k, 0x04);
            store(&mut rk[3], k);
            k = next128!(k, 0x08);
            store(&mut rk[4], k);
            k = next128!(k, 0x10);
            store(&mut rk[5], k);
            k = next128!(k, 0x20);
            store(&mut rk[6], k);
            k = next128!(k, 0x40);
            store(&mut rk[7], k);
            k = next128!(k, 0x80);
            store(&mut rk[8], k);
            k = next128!(k, 0x1B);
            store(&mut rk[9], k);
            k = next128!(k, 0x36);
            store(&mut rk[10], k);
        }
        ([a, b], []) => {
            let (mut a, mut b) = (load(a), load(b));
            store(&mut rk[0], a);
            store(&mut rk[1], b);
            a = next256a!(a, b, 0x01);
            store(&mut rk[2], a);
            b = next256b!(a, b);
            store(&mut rk[3], b);
            a = next256a!(a, b, 0x02);
            store(&mut rk[4], a);
            b = next256b!(a, b);
            store(&mut rk[5], b);
            a = next256a!(a, b, 0x04);
            store(&mut rk[6], a);
            b = next256b!(a, b);
            store(&mut rk[7], b);
            a = next256a!(a, b, 0x08);
            store(&mut rk[8], a);
            b = next256b!(a, b);
            store(&mut rk[9], b);
            a = next256a!(a, b, 0x10);
            store(&mut rk[10], a);
            b = next256b!(a, b);
            store(&mut rk[11], b);
            a = next256a!(a, b, 0x20);
            store(&mut rk[12], a);
            b = next256b!(a, b);
            store(&mut rk[13], b);
            a = next256a!(a, b, 0x40);
            store(&mut rk[14], a);
        }
        _ => return false,
    }
    true
}

/// Loads 16 bytes.
#[inline]
#[target_feature(enable = "sse2")]
fn load(b: &[u8; 16]) -> __m128i {
    // SAFETY: `b` points to 16 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm_loadu_si128(b.as_ptr().cast()) }
}

/// Stores 16 bytes.
#[inline]
#[target_feature(enable = "sse2")]
fn store(b: &mut [u8; 16], v: __m128i) {
    // SAFETY: `b` points to 16 writable bytes, exclusive access (`&mut`);
    // `storeu` needs no alignment.
    unsafe { _mm_storeu_si128(b.as_mut_ptr().cast(), v) }
}

/// Loads 64 bytes (4 blocks).
#[inline]
#[target_feature(enable = "avx512f")]
fn load4(b: &[u8; 64]) -> __m512i {
    // SAFETY: `b` points to 64 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm512_loadu_si512(b.as_ptr().cast()) }
}

/// Stores 64 bytes (4 blocks).
#[inline]
#[target_feature(enable = "avx512f")]
fn store4(b: &mut [u8; 64], v: __m512i) {
    // SAFETY: `b` points to 64 writable bytes, exclusive access;
    // `storeu` needs no alignment.
    unsafe { _mm512_storeu_si512(b.as_mut_ptr().cast(), v) }
}

/// Round key `i` (`i` ≤ 14), loaded from the caller's context.
///
/// The keys are never gathered in an array of vectors: indexed by the round
/// count, it would live on the stack, a copy that nothing wipes.
#[inline]
#[target_feature(enable = "sse2")]
fn key(k: &RoundKeys, i: usize) -> __m128i {
    load(k.get(i).unwrap_or(&k[14]))
}

/// The same round keys through a pointer the compiler knows nothing about.
///
/// Taken at each iteration over the data, it keeps the loads of the round
/// keys inside that iteration: hoisted out of the loop, more keys than there
/// are free registers would be saved on the stack.
#[inline(always)]
fn fresh(k: &RoundKeys) -> &RoundKeys {
    core::hint::black_box(k)
}

/// Round key `i` broadcast to the 4 lanes of a `zmm` (see [`key`]).
#[inline]
#[target_feature(enable = "avx512f")]
fn key4(k: &RoundKeys, i: usize) -> __m512i {
    _mm512_broadcast_i32x4(key(k, i))
}

/// Decryption keys (equivalent inverse form) from the encryption keys:
/// `dk[0] = ek[N]`, `dk[i] = AESIMC(ek[N − i])`, `dk[N] = ek[0]`.
#[target_feature(enable = "aes,sse2")]
pub(crate) fn dec_keys(ek: &RoundKeys, rounds: usize) -> RoundKeys {
    let mut dk = [[0u8; 16]; 15];
    for (i, d) in dk.iter_mut().enumerate().take(rounds + 1) {
        let src = ek.get(rounds - i).unwrap_or(&ek[0]);
        if i == 0 || i == rounds {
            *d = *src;
        } else {
            store(d, _mm_aesimc_si128(load(src)));
        }
    }
    dk
}

/// Encrypts one block (AES-NI).
#[inline]
#[target_feature(enable = "aes,sse2")]
fn enc1(k: &RoundKeys, rounds: usize, b: &mut [u8; 16]) {
    let mut x = _mm_xor_si128(load(b), key(k, 0));
    for kr in k.iter().take(rounds).skip(1) {
        let kr = load(kr);
        x = _mm_aesenc_si128(x, kr);
    }
    store(b, _mm_aesenclast_si128(x, key(k, rounds)));
}

/// Decrypts one block (AES-NI, decryption keys).
#[inline]
#[target_feature(enable = "aes,sse2")]
fn dec1(k: &RoundKeys, rounds: usize, b: &mut [u8; 16]) {
    let mut x = _mm_xor_si128(load(b), key(k, 0));
    for kr in k.iter().take(rounds).skip(1) {
        let kr = load(kr);
        x = _mm_aesdec_si128(x, kr);
    }
    store(b, _mm_aesdeclast_si128(x, key(k, rounds)));
}

/// CBC-MAC: `state ← E(state ⊕ bᵢ)` for each block, (CMAC,
/// AES-SIV S2V). The chain is inherently sequential:
/// one block at a time.
#[target_feature(enable = "aes,sse2")]
pub(crate) fn cbc_mac(rk: &RoundKeys, rounds: usize, state: &mut [u8; 16], blocks: &[[u8; 16]]) {
    let k = rk;
    let mut x = load(state);
    for b in blocks {
        let k = fresh(k);
        x = _mm_xor_si128(_mm_xor_si128(x, load(b)), key(k, 0));
        for kr in k.iter().take(rounds).skip(1) {
            let kr = load(kr);
            x = _mm_aesenc_si128(x, kr);
        }
        let kl = key(k, rounds);
        x = _mm_aesenclast_si128(x, kl);
    }
    store(state, x);
}

/// Block `A ‖ R` run through the block function (encryption, or decryption
/// with the [`dec_keys`] keys if `dec`), in a register.
#[inline]
#[target_feature(enable = "aes,sse2")]
fn kw_block(k: &RoundKeys, rounds: usize, dec: bool, b: __m128i) -> __m128i {
    let mut x = _mm_xor_si128(b, key(k, 0));
    if dec {
        for kr in k.iter().take(rounds).skip(1) {
            let kr = load(kr);
            x = _mm_aesdec_si128(x, kr);
        }
        let kl = key(k, rounds);
        _mm_aesdeclast_si128(x, kl)
    } else {
        for kr in k.iter().take(rounds).skip(1) {
            let kr = load(kr);
            x = _mm_aesenc_si128(x, kr);
        }
        let kl = key(k, rounds);
        _mm_aesenclast_si128(x, kl)
    }
}

/// 8-byte semiblock in the low half of a register.
#[inline]
#[target_feature(enable = "sse2")]
fn load8(b: &[u8; 8]) -> __m128i {
    _mm_set_epi64x(0, i64::from_le_bytes(*b))
}

/// Low half of a register as 8 bytes.
#[inline]
#[target_feature(enable = "sse2")]
fn store8(v: __m128i) -> [u8; 8] {
    (_mm_cvtsi128_si64(v)).to_le_bytes()
}

/// `t` (big-endian in memory) in the low half of a register.
#[inline]
#[target_feature(enable = "sse2")]
fn t_reg(t: u64) -> __m128i {
    _mm_set_epi64x(0, i64::from_le_bytes(t.to_be_bytes()))
}

/// SP 800-38F algorithm W (AES-KW / KWP, RFC 3394 / 5649) over `a` and the
/// semiblocks `r`, `A` in a register; `dec`: decryption block
/// function (inverse variants, [`dec_keys`] keys).
#[target_feature(enable = "aes,sse2")]
pub(crate) fn kw_wrap(
    rk: &RoundKeys,
    rounds: usize,
    dec: bool,
    a: &mut [u8; 8],
    r: &mut [[u8; 8]],
) {
    let k = rk;
    let n = r.len() as u64;
    let mut av = load8(a);
    for j in 0..6u64 {
        for (i, ri) in r.iter_mut().enumerate() {
            let k = fresh(k);
            let b = kw_block(k, rounds, dec, _mm_unpacklo_epi64(av, load8(ri)));
            *ri = store8(_mm_unpackhi_epi64(b, b));
            av = _mm_xor_si128(b, t_reg(n * j + i as u64 + 1));
        }
    }
    *a = store8(av);
}

/// Algorithm W⁻¹ (same conventions as [`kw_wrap`]).
#[target_feature(enable = "aes,sse2")]
pub(crate) fn kw_unwrap(
    rk: &RoundKeys,
    rounds: usize,
    dec: bool,
    a: &mut [u8; 8],
    r: &mut [[u8; 8]],
) {
    let k = rk;
    let n = r.len() as u64;
    let mut av = load8(a);
    for j in (0..6u64).rev() {
        for (i, ri) in r.iter_mut().enumerate().rev() {
            let k = fresh(k);
            av = _mm_xor_si128(av, t_reg(n * j + i as u64 + 1));
            let b = kw_block(k, rounds, dec, _mm_unpacklo_epi64(av, load8(ri)));
            *ri = store8(_mm_unpackhi_epi64(b, b));
            av = b;
        }
    }
    *a = store8(av);
}

/// Applies `round`/`last` to 8 interleaved blocks, then to the remainder.
macro_rules! eight_way {
    ($k:ident, $rounds:ident, $blocks:ident, $round:ident, $last:ident, $one:ident) => {{
        let (groups, rest) = $blocks.as_chunks_mut::<8>();
        for g in groups {
            let k = fresh($k);
            let mut x: [__m128i; 8] = [_mm_setzero_si128(); 8];
            for (v, b) in x.iter_mut().zip(g.iter()) {
                *v = _mm_xor_si128(load(b), key(k, 0));
            }
            for kr in k.iter().take($rounds).skip(1) {
                let kr = load(kr);
                for v in &mut x {
                    *v = $round(*v, kr);
                }
            }
            let kl = key(k, $rounds);
            for (b, v) in g.iter_mut().zip(x) {
                store(b, $last(v, kl));
            }
        }
        for b in rest {
            let k = fresh($k);
            $one(k, $rounds, b);
        }
    }};
}

/// Encrypts a batch of blocks in place (AES-NI, 8 lanes).
#[target_feature(enable = "aes,sse2")]
pub(crate) fn encrypt(rk: &RoundKeys, rounds: usize, blocks: &mut [[u8; 16]]) {
    let k = rk;
    eight_way!(
        k,
        rounds,
        blocks,
        _mm_aesenc_si128,
        _mm_aesenclast_si128,
        enc1
    );
}

/// Decrypts a batch of blocks in place (AES-NI, 8 lanes, [`dec_keys`]
/// keys).
#[target_feature(enable = "aes,sse2")]
pub(crate) fn decrypt(dk: &RoundKeys, rounds: usize, blocks: &mut [[u8; 16]]) {
    let k = dk;
    eight_way!(
        k,
        rounds,
        blocks,
        _mm_aesdec_si128,
        _mm_aesdeclast_si128,
        dec1
    );
}

/// Processes 16 blocks per iteration (4 512-bit registers), then AES-NI.
macro_rules! sixteen_way {
    ($rk:ident, $rounds:ident, $blocks:ident, $round:ident, $last:ident, $tail:ident) => {{
        let k = $rk;
        let (groups, rest) = $blocks.as_chunks_mut::<16>();
        for g in groups {
            let k = fresh(k);
            let (quads, _) = g.as_flattened_mut().as_chunks_mut::<64>();
            let mut x: [__m512i; 4] = [_mm512_setzero_si512(); 4];
            for (v, q) in x.iter_mut().zip(quads.iter()) {
                *v = _mm512_xor_si512(load4(q), key4(k, 0));
            }
            for kr in k.iter().take($rounds).skip(1) {
                let kr = _mm512_broadcast_i32x4(load(kr));
                for v in &mut x {
                    *v = $round(*v, kr);
                }
            }
            let kl = key4(k, $rounds);
            for (q, v) in quads.iter_mut().zip(x) {
                store4(q, $last(v, kl));
            }
        }
        $tail($rk, $rounds, rest);
    }};
}

/// Encrypts a batch of blocks in place (AVX-512 VAES, 16 blocks per iteration).
#[target_feature(enable = "aes,sse2,avx512f,vaes")]
pub(crate) fn encrypt_vaes(rk: &RoundKeys, rounds: usize, blocks: &mut [[u8; 16]]) {
    sixteen_way!(
        rk,
        rounds,
        blocks,
        _mm512_aesenc_epi128,
        _mm512_aesenclast_epi128,
        encrypt
    );
}

/// Decrypts a batch of blocks in place (AVX-512 VAES, [`dec_keys`]
/// keys).
#[target_feature(enable = "aes,sse2,avx512f,vaes")]
pub(crate) fn decrypt_vaes(dk: &RoundKeys, rounds: usize, blocks: &mut [[u8; 16]]) {
    sixteen_way!(
        dk,
        rounds,
        blocks,
        _mm512_aesdec_epi128,
        _mm512_aesdeclast_epi128,
        decrypt
    );
}

/// Mask reversing the last 4 bytes of a block (32-bit big-endian counter ↔
/// native word), on each 128-bit lane.
#[inline]
#[target_feature(enable = "sse2")]
fn ctr_swap128() -> __m128i {
    core::arch::x86_64::_mm_set_epi8(12, 13, 14, 15, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)
}

/// Tail of the CTR32 keystream block by block (AES-NI): `ctr` is the next
/// counter block; the remaining bytes of `buf` (< one group) are XORed.
#[target_feature(enable = "aes,sse2")]
fn ctr32_tail(k: &RoundKeys, rounds: usize, ctr: &mut [u8; 16], buf: &mut [u8]) {
    for chunk in buf.chunks_mut(16) {
        let mut ks = *ctr;
        enc1(fresh(k), rounds, &mut ks);
        for (b, s) in chunk.iter_mut().zip(ks) {
            *b ^= s;
        }
        let mut c = [0u8; 4];
        crate::util::copy_at(&mut c, 0, ctr.get(12..).unwrap_or(&[]));
        let next = u32::from_be_bytes(c).wrapping_add(1);
        crate::util::copy_at(ctr, 12, &next.to_be_bytes());
        crate::sys::zeroize(&mut ks);
    }
}

/// Advances the 32-bit big-endian counter by `n` blocks.
#[inline]
pub(crate) fn ctr32_advance(ctr: &mut [u8; 16], n: usize) {
    let mut c = [0u8; 4];
    crate::util::copy_at(&mut c, 0, ctr.get(12..).unwrap_or(&[]));
    let next = u32::from_be_bytes(c).wrapping_add(n as u32);
    crate::util::copy_at(ctr, 12, &next.to_be_bytes());
}

/// CTR32 keystream (GCM, SP 800-38D: increment mod 2³² of the last 4 bytes)
/// XORed into `buf`, 8-lane AES-NI; `ctr` is advanced.
#[target_feature(enable = "aes,sse2,ssse3")]
pub(crate) fn ctr32_xor(rk: &RoundKeys, rounds: usize, ctr: &mut [u8; 16], buf: &mut [u8]) {
    use core::arch::x86_64::{_mm_add_epi32, _mm_set_epi32, _mm_shuffle_epi8};
    let k = rk;
    let swap = ctr_swap128();
    let base = _mm_shuffle_epi8(load(ctr), swap);
    let (groups, _) = buf.as_chunks_mut::<128>();
    let ngroups = groups.len();
    for (gi, g) in groups.iter_mut().enumerate() {
        let k = fresh(k);
        let off = (8 * gi) as i32;
        let mut x: [__m128i; 8] = [_mm_setzero_si128(); 8];
        for (j, v) in x.iter_mut().enumerate() {
            let c = _mm_add_epi32(base, _mm_set_epi32(off + j as i32, 0, 0, 0));
            *v = _mm_xor_si128(_mm_shuffle_epi8(c, swap), key(k, 0));
        }
        for kr in k.iter().take(rounds).skip(1) {
            let kr = load(kr);
            for v in &mut x {
                *v = _mm_aesenc_si128(*v, kr);
            }
        }
        let kl = key(k, rounds);
        let (blocks, _) = g.as_chunks_mut::<16>();
        for (b, v) in blocks.iter_mut().zip(x) {
            store(b, _mm_xor_si128(load(b), _mm_aesenclast_si128(v, kl)));
        }
    }
    ctr32_advance(ctr, 8 * ngroups);
    let rest = buf.get_mut(128 * ngroups..).unwrap_or_default();
    ctr32_tail(k, rounds, ctr, rest);
}

/// CTR32 keystream XORed into `buf`, AVX-512 VAES (16 blocks per iteration,
/// counters incremented in registers); `ctr` is advanced.
#[target_feature(enable = "aes,sse2,ssse3,avx512f,avx512bw,vaes")]
pub(crate) fn ctr32_xor_vaes(rk: &RoundKeys, rounds: usize, ctr: &mut [u8; 16], buf: &mut [u8]) {
    use core::arch::x86_64::{_mm512_add_epi32, _mm512_set_epi32, _mm512_shuffle_epi8};
    let k = rk;
    let swap = _mm512_broadcast_i32x4(ctr_swap128());
    // Counters of the 4 lanes: base + 0, 1, 2, 3 (most significant word of each
    // lane, after reversing the last 4 bytes).
    let mut c = _mm512_add_epi32(
        _mm512_shuffle_epi8(_mm512_broadcast_i32x4(load(ctr)), swap),
        _mm512_set_epi32(3, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0),
    );
    let four = _mm512_set_epi32(4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0);
    let (groups, _) = buf.as_chunks_mut::<256>();
    let ngroups = groups.len();
    for g in groups.iter_mut() {
        let k = fresh(k);
        let mut x: [__m512i; 4] = [_mm512_setzero_si512(); 4];
        for v in &mut x {
            *v = _mm512_xor_si512(_mm512_shuffle_epi8(c, swap), key4(k, 0));
            c = _mm512_add_epi32(c, four);
        }
        for kr in k.iter().take(rounds).skip(1) {
            let kr = _mm512_broadcast_i32x4(load(kr));
            for v in &mut x {
                *v = _mm512_aesenc_epi128(*v, kr);
            }
        }
        let kl = key4(k, rounds);
        let (quads, _) = g.as_chunks_mut::<64>();
        for (q, v) in quads.iter_mut().zip(x) {
            store4(
                q,
                _mm512_xor_si512(load4(q), _mm512_aesenclast_epi128(v, kl)),
            );
        }
    }
    ctr32_advance(ctr, 16 * ngroups);
    let rest = buf.get_mut(256 * ngroups..).unwrap_or_default();
    ctr32_xor(rk, rounds, ctr, rest);
}

/// CBC encryption (inherently sequential); `iv` is updated.
#[target_feature(enable = "aes,sse2")]
pub(crate) fn cbc_encrypt(
    rk: &RoundKeys,
    rounds: usize,
    iv: &mut [u8; 16],
    blocks: &mut [[u8; 16]],
) {
    let k = rk;
    let mut c = load(iv);
    for b in blocks.iter_mut() {
        let k = fresh(k);
        let mut x = _mm_xor_si128(_mm_xor_si128(load(b), c), key(k, 0));
        for kr in k.iter().take(rounds).skip(1) {
            let kr = load(kr);
            x = _mm_aesenc_si128(x, kr);
        }
        let kl = key(k, rounds);
        c = _mm_aesenclast_si128(x, kl);
        store(b, c);
    }
    store(iv, c);
}

/// CBC decryption (parallel) in registers, 8-lane AES-NI: the 8 ciphertexts
/// are loaded before any store, so in-place processing needs no backup copy;
/// `iv` is updated.
#[target_feature(enable = "aes,sse2")]
pub(crate) fn cbc_decrypt(
    dk: &RoundKeys,
    rounds: usize,
    iv: &mut [u8; 16],
    blocks: &mut [[u8; 16]],
) {
    let k = dk;
    let mut prev = load(iv);
    let (groups, rest) = blocks.as_chunks_mut::<8>();
    for g in groups {
        let k = fresh(k);
        let mut c: [__m128i; 8] = [prev; 8];
        for (v, b) in c.iter_mut().zip(g.iter()) {
            *v = load(b);
        }
        let mut x = c;
        for v in &mut x {
            *v = _mm_xor_si128(*v, key(k, 0));
        }
        for kr in k.iter().take(rounds).skip(1) {
            let kr = load(kr);
            for v in &mut x {
                *v = _mm_aesdec_si128(*v, kr);
            }
        }
        let kl = key(k, rounds);
        for ((b, v), ci) in g.iter_mut().zip(x).zip(c) {
            store(b, _mm_xor_si128(_mm_aesdeclast_si128(v, kl), prev));
            prev = ci;
        }
    }
    for b in rest {
        let k = fresh(k);
        let ci = load(b);
        let mut x = _mm_xor_si128(ci, key(k, 0));
        for kr in k.iter().take(rounds).skip(1) {
            let kr = load(kr);
            x = _mm_aesdec_si128(x, kr);
        }
        let kl = key(k, rounds);
        store(b, _mm_xor_si128(_mm_aesdeclast_si128(x, kl), prev));
        prev = ci;
    }
    store(iv, prev);
}

/// AVX-512 VAES CBC decryption, 16 blocks per iteration; each lane's previous
/// ciphertext is rebuilt in registers (`VALIGNQ` of the current and previous
/// registers). The remainder goes through [`cbc_decrypt`].
#[target_feature(enable = "aes,sse2,avx512f,vaes")]
pub(crate) fn cbc_decrypt_vaes(
    dk: &RoundKeys,
    rounds: usize,
    iv: &mut [u8; 16],
    blocks: &mut [[u8; 16]],
) {
    use core::arch::x86_64::_mm512_alignr_epi64;
    let k = dk;
    // High lane = last ciphertext processed (or IV).
    let mut last = _mm512_broadcast_i32x4(load(iv));
    let (groups, _) = blocks.as_chunks_mut::<16>();
    let ngroups = groups.len();
    for g in groups {
        let k = fresh(k);
        let (quads, _) = g.as_flattened_mut().as_chunks_mut::<64>();
        let mut c = [last; 4];
        for (v, q) in c.iter_mut().zip(quads.iter()) {
            *v = load4(q);
        }
        let mut p = [last; 4];
        let mut before = last;
        for (pv, cv) in p.iter_mut().zip(c) {
            *pv = _mm512_alignr_epi64::<6>(cv, before);
            before = cv;
        }
        let mut x = c;
        for v in &mut x {
            *v = _mm512_xor_si512(*v, key4(k, 0));
        }
        for kr in k.iter().take(rounds).skip(1) {
            let kr = _mm512_broadcast_i32x4(load(kr));
            for v in &mut x {
                *v = _mm512_aesdec_epi128(*v, kr);
            }
        }
        let kl = key4(k, rounds);
        for ((q, v), pv) in quads.iter_mut().zip(x).zip(p) {
            store4(q, _mm512_xor_si512(_mm512_aesdeclast_epi128(v, kl), pv));
        }
        last = before;
    }
    if ngroups > 0 {
        let mut t = [0u8; 64];
        store4(&mut t, last);
        crate::util::copy_at(iv, 0, t.get(48..).unwrap_or(&[]));
    }
    let rest = blocks.get_mut(16 * ngroups..).unwrap_or_default();
    cbc_decrypt(dk, rounds, iv, rest);
}

// ------------------------------------------------- 256-bit VAES (AVX2)
//
// CPUs with VAES but no AVX-512 (Alder Lake, Raptor Lake, Zen 3): 2 blocks
// per `ymm` register, 8 registers, i.e. 16 blocks per iteration; same
// computations as the 512-bit paths.

use core::arch::x86_64::{
    __m256i, _mm256_aesdec_epi128, _mm256_aesdeclast_epi128, _mm256_aesenc_epi128,
    _mm256_aesenclast_epi128, _mm256_broadcastsi128_si256, _mm256_loadu_si256,
    _mm256_setzero_si256, _mm256_storeu_si256, _mm256_xor_si256,
};

/// Loads 32 bytes (2 blocks).
#[inline]
#[target_feature(enable = "avx")]
fn load2(b: &[u8; 32]) -> __m256i {
    // SAFETY: `b` points to 32 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm256_loadu_si256(b.as_ptr().cast()) }
}

/// Stores 32 bytes (2 blocks).
#[inline]
#[target_feature(enable = "avx")]
fn store2(b: &mut [u8; 32], v: __m256i) {
    // SAFETY: `b` points to 32 writable bytes, exclusive access;
    // `storeu` needs no alignment.
    unsafe { _mm256_storeu_si256(b.as_mut_ptr().cast(), v) }
}

/// Round key `i` broadcast to the 2 lanes of a `ymm` (see [`key`]).
#[inline]
#[target_feature(enable = "avx2")]
fn key2(k: &RoundKeys, i: usize) -> __m256i {
    _mm256_broadcastsi128_si256(key(k, i))
}

/// 16 blocks per iteration (8 256-bit registers), then AES-NI.
macro_rules! sixteen_way_256 {
    ($rk:ident, $rounds:ident, $blocks:ident, $round:ident, $last:ident, $tail:ident) => {{
        let k = $rk;
        let (groups, rest) = $blocks.as_chunks_mut::<16>();
        for g in groups {
            let k = fresh(k);
            let (pairs, _) = g.as_flattened_mut().as_chunks_mut::<32>();
            let mut x: [__m256i; 8] = [_mm256_setzero_si256(); 8];
            for (v, p) in x.iter_mut().zip(pairs.iter()) {
                *v = _mm256_xor_si256(load2(p), key2(k, 0));
            }
            for kr in k.iter().take($rounds).skip(1) {
                let kr = _mm256_broadcastsi128_si256(load(kr));
                for v in &mut x {
                    *v = $round(*v, kr);
                }
            }
            let kl = key2(k, $rounds);
            for (p, v) in pairs.iter_mut().zip(x) {
                store2(p, $last(v, kl));
            }
        }
        $tail($rk, $rounds, rest);
    }};
}

/// Encrypts a batch of blocks in place (256-bit VAES).
#[target_feature(enable = "aes,sse2,avx,avx2,vaes")]
pub(crate) fn encrypt_vaes256(rk: &RoundKeys, rounds: usize, blocks: &mut [[u8; 16]]) {
    sixteen_way_256!(
        rk,
        rounds,
        blocks,
        _mm256_aesenc_epi128,
        _mm256_aesenclast_epi128,
        encrypt
    );
}

/// Decrypts a batch of blocks in place (256-bit VAES, [`dec_keys`]
/// keys).
#[target_feature(enable = "aes,sse2,avx,avx2,vaes")]
pub(crate) fn decrypt_vaes256(dk: &RoundKeys, rounds: usize, blocks: &mut [[u8; 16]]) {
    sixteen_way_256!(
        dk,
        rounds,
        blocks,
        _mm256_aesdec_epi128,
        _mm256_aesdeclast_epi128,
        decrypt
    );
}

/// CTR32 keystream XORed into `buf`, 256-bit VAES (16 blocks per iteration,
/// counters in registers); `ctr` is advanced.
#[target_feature(enable = "aes,sse2,ssse3,avx,avx2,vaes")]
pub(crate) fn ctr32_xor_vaes256(rk: &RoundKeys, rounds: usize, ctr: &mut [u8; 16], buf: &mut [u8]) {
    use core::arch::x86_64::{_mm256_add_epi32, _mm256_set_epi32, _mm256_shuffle_epi8};
    let k = rk;
    let swap = _mm256_broadcastsi128_si256(ctr_swap128());
    let mut c = _mm256_add_epi32(
        _mm256_shuffle_epi8(_mm256_broadcastsi128_si256(load(ctr)), swap),
        _mm256_set_epi32(1, 0, 0, 0, 0, 0, 0, 0),
    );
    let two = _mm256_set_epi32(2, 0, 0, 0, 2, 0, 0, 0);
    let (groups, _) = buf.as_chunks_mut::<256>();
    let ngroups = groups.len();
    for g in groups.iter_mut() {
        let k = fresh(k);
        let mut x: [__m256i; 8] = [_mm256_setzero_si256(); 8];
        for v in &mut x {
            *v = _mm256_xor_si256(_mm256_shuffle_epi8(c, swap), key2(k, 0));
            c = _mm256_add_epi32(c, two);
        }
        for kr in k.iter().take(rounds).skip(1) {
            let kr = _mm256_broadcastsi128_si256(load(kr));
            for v in &mut x {
                *v = _mm256_aesenc_epi128(*v, kr);
            }
        }
        let (pairs, _) = g.as_chunks_mut::<32>();
        let kl = key2(k, rounds);
        for (p, v) in pairs.iter_mut().zip(x) {
            store2(
                p,
                _mm256_xor_si256(load2(p), _mm256_aesenclast_epi128(v, kl)),
            );
        }
    }
    ctr32_advance(ctr, 16 * ngroups);
    let rest = buf.get_mut(256 * ngroups..).unwrap_or_default();
    ctr32_xor(rk, rounds, ctr, rest);
}

/// 256-bit VAES CBC decryption, 16 blocks per iteration (each lane's previous
/// ciphertext rebuilt by `VPERM2I128`).
#[target_feature(enable = "aes,sse2,ssse3,avx,avx2,vaes")]
pub(crate) fn cbc_decrypt_vaes256(
    dk: &RoundKeys,
    rounds: usize,
    iv: &mut [u8; 16],
    blocks: &mut [[u8; 16]],
) {
    use core::arch::x86_64::{_mm256_extracti128_si256, _mm256_permute2x128_si256};
    let k = dk;
    // High lane = last ciphertext processed (or IV).
    let mut last = _mm256_broadcastsi128_si256(load(iv));
    let (groups, _) = blocks.as_chunks_mut::<16>();
    let ngroups = groups.len();
    for g in groups {
        let k = fresh(k);
        let (pairs, _) = g.as_flattened_mut().as_chunks_mut::<32>();
        let mut c = [last; 8];
        for (v, p) in c.iter_mut().zip(pairs.iter()) {
            *v = load2(p);
        }
        // Previous blocks: [high lane of the preceding register, low lane of the
        // current register].
        let mut p = [last; 8];
        let mut before = last;
        for (pv, cv) in p.iter_mut().zip(c) {
            *pv = _mm256_permute2x128_si256::<0x03>(cv, before);
            before = cv;
        }
        let mut x = c;
        for v in &mut x {
            *v = _mm256_xor_si256(*v, key2(k, 0));
        }
        for kr in k.iter().take(rounds).skip(1) {
            let kr = _mm256_broadcastsi128_si256(load(kr));
            for v in &mut x {
                *v = _mm256_aesdec_epi128(*v, kr);
            }
        }
        let kl = key2(k, rounds);
        for ((q, v), pv) in pairs.iter_mut().zip(x).zip(p) {
            store2(q, _mm256_xor_si256(_mm256_aesdeclast_epi128(v, kl), pv));
        }
        last = before;
    }
    if ngroups > 0 {
        store(iv, _mm256_extracti128_si256::<1>(last));
    }
    let rest = blocks.get_mut(16 * ngroups..).unwrap_or_default();
    cbc_decrypt(dk, rounds, iv, rest);
}

/// Batch API (decisions.md §1.38): encrypts `blocks[i]` with **its own**
/// key schedule `keys[i]` (all with `rounds` rounds), eight blocks of
/// different keys interleaved per iteration so that the `AESENC` latency of
/// one message is hidden by the others (round keys read from memory, one
/// load per round and block). Missing keys (fewer keys than blocks) leave
/// the extra blocks untouched.
#[target_feature(enable = "aes,sse2")]
pub(crate) fn encrypt_multi_key(keys: &[&RoundKeys], rounds: usize, blocks: &mut [[u8; 16]]) {
    let zero = [0u8; 16];
    for (kc, bc) in keys.chunks(8).zip(blocks.chunks_mut(8)) {
        let Some(&k0) = kc.first() else { continue };
        // Eight lanes always (unused lanes repeat the first key on a zero
        // block): explicit unrolling keeps the eight states in registers,
        // results of unused lanes are discarded.
        let key = |i: usize| kc.get(i).copied().unwrap_or(k0);
        let (q0, q1, q2, q3, q4, q5, q6, q7) = (
            key(0),
            key(1),
            key(2),
            key(3),
            key(4),
            key(5),
            key(6),
            key(7),
        );
        let blk = |i: usize| load(bc.get(i).unwrap_or(&zero));
        let rk = |k: &RoundKeys, r: usize| load(k.get(r).unwrap_or(&zero));
        let mut x0 = _mm_xor_si128(blk(0), rk(q0, 0));
        let mut x1 = _mm_xor_si128(blk(1), rk(q1, 0));
        let mut x2 = _mm_xor_si128(blk(2), rk(q2, 0));
        let mut x3 = _mm_xor_si128(blk(3), rk(q3, 0));
        let mut x4 = _mm_xor_si128(blk(4), rk(q4, 0));
        let mut x5 = _mm_xor_si128(blk(5), rk(q5, 0));
        let mut x6 = _mm_xor_si128(blk(6), rk(q6, 0));
        let mut x7 = _mm_xor_si128(blk(7), rk(q7, 0));
        for r in 1..rounds.min(14) {
            x0 = _mm_aesenc_si128(x0, rk(q0, r));
            x1 = _mm_aesenc_si128(x1, rk(q1, r));
            x2 = _mm_aesenc_si128(x2, rk(q2, r));
            x3 = _mm_aesenc_si128(x3, rk(q3, r));
            x4 = _mm_aesenc_si128(x4, rk(q4, r));
            x5 = _mm_aesenc_si128(x5, rk(q5, r));
            x6 = _mm_aesenc_si128(x6, rk(q6, r));
            x7 = _mm_aesenc_si128(x7, rk(q7, r));
        }
        let x = [
            _mm_aesenclast_si128(x0, rk(q0, rounds)),
            _mm_aesenclast_si128(x1, rk(q1, rounds)),
            _mm_aesenclast_si128(x2, rk(q2, rounds)),
            _mm_aesenclast_si128(x3, rk(q3, rounds)),
            _mm_aesenclast_si128(x4, rk(q4, rounds)),
            _mm_aesenclast_si128(x5, rk(q5, rounds)),
            _mm_aesenclast_si128(x6, rk(q6, rounds)),
            _mm_aesenclast_si128(x7, rk(q7, rounds)),
        ];
        for (b, v) in bc.iter_mut().zip(x) {
            store(b, v);
        }
    }
}
