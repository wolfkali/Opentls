//! Portable constant-time AES core (FIPS 197), "bitsliced" representation:
//! 4 blocks (64 bytes) are processed in parallel in 8 64-bit words, word
//! `q[j]` holding bit `j` of each of the 64 bytes.
//!
//! - Index of a byte within a plane: `16 × block + i`, with `i = 4 × column
//!   + row` (FIPS 197 order).
//! - `SubBytes`: Boyar–Peralta boolean circuit (113 gates), no
//!   data-dependent memory access.
//! - `ShiftRows` / `MixColumns`: rotations and masks on the planes.
//!
//! No table is indexed by a secret value.
//!
//! Implementation choices (§1.7): **fixslicing** (Adomnicai–Peyrin,
//! TCHES 2021) on 4 blocks in 8 64-bit words, S-box via the Boyar–Peralta
//! circuit (2012). Compared to classic bitslicing (BearSSL `aes_ct64`, kept
//! here as a bit-for-bit test reference): ShiftRows removed from the rounds,
//! MixColumns via word rotations, decryption keys computed on demand (gain
//! measured by `examples/aes_speed`). Rejected (measured): 8 blocks as two
//! side-by-side fixsliced states (`[u64; 2]` words) — the compiler does not
//! vectorize this code to SSE2 (scalar instructions and stack spills), no
//! gain; the gain requires intrinsics or `core::simd` (unstable). Rejected:
//! T-tables (OpenSSL portable C, BoringSSL `aes_nohw`), vulnerable to cache
//! attacks. Constant time checked statistically (`examples/ct_audit`).
//!
//! Validation: tests `fixslice_matches_reference_bit_for_bit`,
//! `sbox_is_exhaustively_correct`,
//! `planes_roundtrip_and_linear_layers_invert`, `fixslice_layout_roundtrip`,
//! `fast_key_helpers_match_generic_paths`; `tests/aes_modes.rs`.

use crate::util::SliceExt;
/// Transpose of an 8×8 bit matrix (byte `r` = row `r`, bit `c` = column
/// `c`). Involution.
#[inline(always)]
const fn transpose8(mut x: u64) -> u64 {
    let mut t = (x ^ (x >> 7)) & 0x00aa_00aa_00aa_00aa;
    x ^= t ^ (t << 7);
    t = (x ^ (x >> 14)) & 0x0000_cccc_0000_cccc;
    x ^= t ^ (t << 14);
    t = (x ^ (x >> 28)) & 0x0000_0000_f0f0_f0f0;
    x ^= t ^ (t << 28);
    x
}

/// 64 bytes → 8 bit planes.
#[inline]
pub(crate) fn to_planes(bytes: &[u8; 64]) -> [u64; 8] {
    let mut q = [0u64; 8];
    for (g, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
        let t = transpose8(u64::from_le_bytes(*chunk));
        for (j, p) in q.iter_mut().enumerate() {
            *p |= ((t >> (8 * j)) & 0xff) << (8 * g);
        }
    }
    q
}

/// 8 bit planes → 64 bytes.
#[inline]
pub(crate) fn from_planes(q: &[u64; 8], bytes: &mut [u8; 64]) {
    for (g, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut t = 0u64;
        for (j, p) in q.iter().enumerate() {
            t |= ((p >> (8 * g)) & 0xff) << (8 * j);
        }
        *chunk = transpose8(t).to_le_bytes();
    }
}

/// AES S-box applied to the 64 bytes (Boyar–Peralta circuit).
#[allow(clippy::many_single_char_names)]
#[inline]
pub(crate) fn sub_bytes(q: &mut [u64; 8]) {
    let [x7, x6, x5, x4, x3, x2, x1, x0] = *q;

    // Input linear transform.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // Non-linear part (inversion in GF(2^8)).
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // Output linear transform.
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

/// Inverse affine transform `A⁻¹` of the S-box (bits of 0x63 flipped, then
/// the inverse linear part applied).
#[inline(always)]
fn inv_affine(q: &mut [u64; 8]) {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = *q;
    let (q0, q1, q2, q3, q4, q5, q6, q7) = (!b0, !b1, b2, b3, b4, !b5, !b6, b7);
    *q = [
        q2 ^ q5 ^ q7,
        q3 ^ q6 ^ q0,
        q4 ^ q7 ^ q1,
        q5 ^ q0 ^ q2,
        q6 ^ q1 ^ q3,
        q7 ^ q2 ^ q4,
        q0 ^ q3 ^ q5,
        q1 ^ q4 ^ q6,
    ];
}

/// Inverse S-box: `S⁻¹ = A⁻¹ ∘ S ∘ A⁻¹`.
#[inline]
pub(crate) fn inv_sub_bytes(q: &mut [u64; 8]) {
    inv_affine(q);
    sub_bytes(q);
    inv_affine(q);
}

#[cfg(test)]
const ROW0: u64 = 0x1111_1111_1111_1111;

#[cfg(test)]
/// Right rotation by `s` bits within each 16-bit lane.
#[inline(always)]
const fn ror16(y: u64, s: u32) -> u64 {
    let low: u64 = (0xffff_u64 >> s) * 0x0001_0001_0001_0001;
    ((y >> s) & low) | ((y << (16 - s)) & !low)
}

#[cfg(test)]
#[inline(always)]
const fn shift_rows_plane(x: u64) -> u64 {
    (x & ROW0) | ror16(x & (ROW0 << 1), 4) | ror16(x & (ROW0 << 2), 8) | ror16(x & (ROW0 << 3), 12)
}

#[cfg(test)]
#[inline(always)]
const fn inv_shift_rows_plane(x: u64) -> u64 {
    (x & ROW0) | ror16(x & (ROW0 << 1), 12) | ror16(x & (ROW0 << 2), 8) | ror16(x & (ROW0 << 3), 4)
}

#[cfg(test)]
#[inline]
pub(crate) fn shift_rows(q: &mut [u64; 8]) {
    for p in q.iter_mut() {
        *p = shift_rows_plane(*p);
    }
}

#[cfg(test)]
#[inline]
pub(crate) fn inv_shift_rows(q: &mut [u64; 8]) {
    for p in q.iter_mut() {
        *p = inv_shift_rows_plane(*p);
    }
}

#[cfg(test)]
/// Byte of row `r + k` to row `r` (rotation within each column).
#[inline(always)]
const fn rot_rows1(x: u64) -> u64 {
    ((x >> 1) & 0x7777_7777_7777_7777) | ((x << 3) & 0x8888_8888_8888_8888)
}
#[cfg(test)]
#[inline(always)]
const fn rot_rows2(x: u64) -> u64 {
    ((x >> 2) & 0x3333_3333_3333_3333) | ((x << 2) & 0xcccc_cccc_cccc_cccc)
}
#[cfg(test)]
#[inline(always)]
const fn rot_rows3(x: u64) -> u64 {
    ((x >> 3) & 0x1111_1111_1111_1111) | ((x << 1) & 0xeeee_eeee_eeee_eeee)
}

/// Multiplication by `x` in GF(2^8) (polynomial 0x11b), on the planes.
#[inline(always)]
fn xtime(t: [u64; 8]) -> [u64; 8] {
    let [t0, t1, t2, t3, t4, t5, t6, t7] = t;
    [t7, t0 ^ t7, t1, t2 ^ t7, t3 ^ t7, t4, t5, t6]
}

#[cfg(test)]
/// `MixColumns`: `out_r = 2·(a_r ⊕ a_{r+1}) ⊕ a_{r+1} ⊕ a_{r+2} ⊕ a_{r+3}`.
#[inline]
pub(crate) fn mix_columns(q: &mut [u64; 8]) {
    let mut t = [0u64; 8];
    let mut u = [0u64; 8];
    for ((p, ti), ui) in q.iter().zip(t.iter_mut()).zip(u.iter_mut()) {
        let r1 = rot_rows1(*p);
        *ti = *p ^ r1;
        *ui = r1 ^ rot_rows2(*p) ^ rot_rows3(*p);
    }
    for ((p, x), ui) in q.iter_mut().zip(xtime(t)).zip(u) {
        *p = x ^ ui;
    }
}

#[cfg(test)]
/// `InvMixColumns` = `MixColumns ∘ (a_r ⊕ 4·(a_r ⊕ a_{r+2}))`.
#[inline]
pub(crate) fn inv_mix_columns(q: &mut [u64; 8]) {
    let mut w = [0u64; 8];
    for (p, wi) in q.iter().zip(w.iter_mut()) {
        *wi = *p ^ rot_rows2(*p);
    }
    for (p, x) in q.iter_mut().zip(xtime(xtime(w))) {
        *p ^= x;
    }
    mix_columns(q);
}

/// AddRoundKey on the fixsliced state.
#[inline(always)]
fn add_round_key(q: &mut [u64; 8], rk: &[u64; 8]) {
    for (p, k) in q.iter_mut().zip(rk) {
        *p ^= k;
    }
}

/// Encrypts 4 blocks (64 bytes) with the bitsliced round keys `rk`
/// (`rk.len()` = number of rounds + 1). Classic bitsliced version, kept as
/// the **test reference** for the fixsliced version.
#[cfg(test)]
pub(crate) fn encrypt4(rk: &[[u64; 8]], bytes: &mut [u8; 64]) {
    let mut q = to_planes(bytes);
    let Some((first, rest)) = rk.split_first() else {
        return;
    };
    let Some((last, middle)) = rest.split_last() else {
        return;
    };
    add_round_key(&mut q, first);
    for k in middle {
        sub_bytes(&mut q);
        shift_rows(&mut q);
        mix_columns(&mut q);
        add_round_key(&mut q, k);
    }
    sub_bytes(&mut q);
    shift_rows(&mut q);
    add_round_key(&mut q, last);
    from_planes(&q, bytes);
    crate::sys::zeroize(&mut q);
}

/// Decrypts 4 blocks (64 bytes), straightforward inverse cipher (FIPS 197
/// §5.3). Test reference for the fixsliced version.
#[cfg(test)]
pub(crate) fn decrypt4(rk: &[[u64; 8]], bytes: &mut [u8; 64]) {
    let mut q = to_planes(bytes);
    let Some((last, rest)) = rk.split_last() else {
        return;
    };
    let Some((first, middle)) = rest.split_first() else {
        return;
    };
    add_round_key(&mut q, last);
    for k in middle.iter().rev() {
        inv_shift_rows(&mut q);
        inv_sub_bytes(&mut q);
        add_round_key(&mut q, k);
        inv_mix_columns(&mut q);
    }
    inv_shift_rows(&mut q);
    inv_sub_bytes(&mut q);
    add_round_key(&mut q, first);
    from_planes(&q, bytes);
    crate::sys::zeroize(&mut q);
}

// ---------------------------------------------------------------------------
// Fixslicing (Adomnicai–Peyrin, "Fixslicing AES-like Ciphers", TCHES 2021)
// ---------------------------------------------------------------------------
//
// Layout: in each plane, byte (block b, column c, row r) is at bit
// `16·r + 4·c + b`. A row rotation is then a rotation of the 64-bit word,
// and ShiftRows is never computed during the rounds: after round i the
// state is `SR⁻ⁱ(real state)`, MixColumns is replaced by its conjugate
// `SR⁻ⁱ ∘ MC ∘ SRⁱ` (4 variants, step `i mod 4`) and the round keys are
// pre-permuted. A single final `SR^(N mod 4)` restores the state (SR² for
// AES-128/256, nothing for AES-192).

/// Bit exchange by "delta swap".
#[inline(always)]
const fn delta_swap(x: u64, delta: u32, mask: u64) -> u64 {
    let t = ((x >> delta) ^ x) & mask;
    x ^ t ^ (t << delta)
}

/// Swaps index fields (bits 0–1) and (bits 4–5): converts between the
/// per-block layout (`16·b + 4·c + r`) and the fixsliced layout
/// (`16·r + 4·c + b`). Involution.
#[inline(always)]
const fn swap_block_row(x: u64) -> u64 {
    let x = delta_swap(x, 15, 0x0000_aaaa_0000_aaaa);
    delta_swap(x, 30, 0x0000_0000_cccc_cccc)
}

/// Bytes → fixsliced planes.
pub(crate) fn to_fixslice(bytes: &[u8; 64]) -> [u64; 8] {
    let mut q = to_planes(bytes);
    for p in &mut q {
        *p = swap_block_row(*p);
    }
    q
}

/// Fixsliced planes → bytes.
pub(crate) fn from_fixslice(q: &[u64; 8], bytes: &mut [u8; 64]) {
    let mut t = *q;
    for p in &mut t {
        *p = swap_block_row(*p);
    }
    from_planes(&t, bytes);
    crate::sys::zeroize(&mut t);
}

/// `rot(x, R, C)`: bit (r, c) receives bit (r + R, c + C mod 4), for all
/// blocks.
#[inline(always)]
const fn rot(x: u64, rows: u32, cols: u32) -> u64 {
    let rows = rows % 4;
    let cols = cols % 4;
    if cols == 0 {
        return x.rotate_right(16 * rows);
    }
    let lo = match cols {
        1 => 0x0fff_0fff_0fff_0fff,
        2 => 0x00ff_00ff_00ff_00ff,
        _ => 0x000f_000f_000f_000f,
    };
    let d = 16 * rows + 4 * cols;
    (x.rotate_right(d) & lo) | (x.rotate_right((d + 48) % 64) & !lo)
}

/// `SR^k` on one plane: row r rotates by `k·r` columns.
#[inline(always)]
const fn shift_rows_k_plane(x: u64, k: u32) -> u64 {
    const ROW: u64 = 0xffff;
    (x & ROW)
        | (rot(x, 0, k) & (ROW << 16))
        | (rot(x, 0, 2 * k) & (ROW << 32))
        | (rot(x, 0, 3 * k) & (ROW << 48))
}

/// `SR^k` on a fixsliced state.
pub(crate) fn shift_rows_k(q: &mut [u64; 8], k: u32) {
    if !k.is_multiple_of(4) {
        for p in q.iter_mut() {
            *p = shift_rows_k_plane(*p, k);
        }
    }
}

/// Conjugated MixColumns with step `s`:
/// `out[r][c] = 2·F[r][c] ⊕ 3·F[r+1][c+s] ⊕ F[r+2][c+2s] ⊕ F[r+3][c+3s]`,
/// computed as `xtime(c) ⊕ b ⊕ rot(c, 2, 2s)` with `b = rot(F, 1, s)`,
/// `c = F ⊕ b`.
#[inline(always)]
fn mix_columns_fs(q: &mut [u64; 8], s: u32) {
    let mut b = [0u64; 8];
    let mut c = [0u64; 8];
    for ((p, bi), ci) in q.iter().zip(b.iter_mut()).zip(c.iter_mut()) {
        *bi = rot(*p, 1, s);
        *ci = *p ^ *bi;
    }
    let x = xtime(c);
    for (((p, xi), bi), ci) in q.iter_mut().zip(x).zip(b).zip(c) {
        *p = xi ^ bi ^ rot(ci, 2, 2 * s);
    }
}

/// Conjugated InvMixColumns with step `s`: `MC_s ∘ (a ⊕ 4·(a ⊕ rot(a, 2, 2s)))`.
#[inline(always)]
fn inv_mix_columns_fs(q: &mut [u64; 8], s: u32) {
    let mut w = [0u64; 8];
    for (p, wi) in q.iter().zip(w.iter_mut()) {
        *wi = *p ^ rot(*p, 2, 2 * s);
    }
    for (p, x) in q.iter_mut().zip(xtime(xtime(w))) {
        *p ^= x;
    }
    mix_columns_fs(q, s);
}

/// Encrypts 4 blocks with the fixsliced encryption round keys
/// (`rk[i] = SR⁻ⁱ(Kᵢ)`, `rk.len()` = rounds + 1).
pub(crate) fn encrypt4_fs(rk: &[[u64; 8]], bytes: &mut [u8; 64]) {
    let n = rk.len().saturating_sub(1);
    let mut q = to_fixslice(bytes);
    let Some((first, rest)) = rk.split_first() else {
        return;
    };
    let Some((last, middle)) = rest.split_last() else {
        return;
    };
    add_round_key(&mut q, first);
    for (i, k) in middle.iter().enumerate() {
        sub_bytes(&mut q);
        mix_columns_fs(&mut q, (i as u32 + 1) % 4);
        add_round_key(&mut q, k);
    }
    sub_bytes(&mut q);
    add_round_key(&mut q, last);
    shift_rows_k(&mut q, n as u32 % 4);
    from_fixslice(&q, bytes);
    crate::sys::zeroize(&mut q);
}

/// Decrypts 4 blocks with the fixsliced decryption round keys
/// (`rk[r] = SR^(N−r)(K_r)`).
pub(crate) fn decrypt4_fs(rk: &[[u64; 8]], bytes: &mut [u8; 64]) {
    let n = rk.len().saturating_sub(1);
    let mut q = to_fixslice(bytes);
    let Some((last, rest)) = rk.split_last() else {
        return;
    };
    let Some((first, middle)) = rest.split_first() else {
        return;
    };
    add_round_key(&mut q, last);
    // Rounds r = N−1 … 1: t = N − r, step s = −t mod 4.
    for (j, k) in middle.iter().rev().enumerate() {
        let t = j as u32 + 1;
        inv_sub_bytes(&mut q);
        add_round_key(&mut q, k);
        inv_mix_columns_fs(&mut q, (4 - t % 4) % 4);
    }
    inv_sub_bytes(&mut q);
    add_round_key(&mut q, first);
    shift_rows_k(&mut q, (4 - n as u32 % 4) % 4);
    from_fixslice(&q, bytes);
    crate::sys::zeroize(&mut q);
}

/// Key schedule SubWord (4 bytes), constant time: the 4 bytes are placed at
/// bits 0–3 of the planes, without a full conversion.
pub(crate) fn sub_word(w: [u8; 4]) -> [u8; 4] {
    let mut q = [0u64; 8];
    for (k, p) in q.iter_mut().enumerate() {
        for (j, &b) in w.iter().enumerate() {
            *p |= u64::from((b >> k) & 1) << j;
        }
    }
    sub_bytes(&mut q);
    let mut out = [0u8; 4];
    for (j, o) in out.iter_mut().enumerate() {
        for (k, p) in q.iter().enumerate() {
            *o |= (((p >> j) & 1) as u8) << k;
        }
    }
    crate::sys::zeroize(&mut q);
    out
}

/// Fixsliced planes of a round key (16 bytes) replicated across the 4
/// blocks. Two 8×8 transposes give, for each bit `k`, the 16-bit word `v`
/// (bit `i` = bit `k` of byte `i = 4·c + r`); bits `r, r+4, r+8, r+12` of
/// `v` are already 4 apart and go to positions `16·r + 4·c`. Finally the
/// copy across the 4 block bits.
pub(crate) fn key_planes(k: &[u8; 16]) -> [u64; 8] {
    let (lo, hi) = k.split_at_clamped(8);
    let t0 = transpose8(u64::from_le_bytes(lo.try_into().unwrap_or([0; 8])));
    let t1 = transpose8(u64::from_le_bytes(hi.try_into().unwrap_or([0; 8])));
    let mut q = [0u64; 8];
    for (j, p) in q.iter_mut().enumerate() {
        let v = ((t0 >> (8 * j)) & 0xff) | (((t1 >> (8 * j)) & 0xff) << 8);
        let mut x = (v & 0x1111)
            | (((v >> 1) & 0x1111) << 16)
            | (((v >> 2) & 0x1111) << 32)
            | (((v >> 3) & 0x1111) << 48);
        x |= x << 1;
        x |= x << 2;
        *p = x;
    }
    q
}

/// Applies the S-box (or its inverse) byte by byte, in constant time, to
/// `bytes` (≤ 64 bytes). Test reference for [`sub_word`].
#[cfg(test)]
pub(crate) fn sub_bytes_ct(bytes: &mut [u8], inverse: bool) {
    let mut buf = [0u8; 64];
    crate::util::copy_at(&mut buf, 0, bytes);
    let mut q = to_planes(&buf);
    if inverse {
        inv_sub_bytes(&mut q);
    } else {
        sub_bytes(&mut q);
    }
    from_planes(&q, &mut buf);
    crate::util::copy_at(bytes, 0, &buf);
    crate::sys::zeroize(&mut buf);
    crate::sys::zeroize(&mut q);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixsliced version and the classic bitsliced version (reference)
    /// give the same bytes, in encryption and decryption, for pseudo-random
    /// round keys and blocks (13 and 15 keys).
    #[test]
    fn fixslice_matches_reference_bit_for_bit() {
        let mut st = 0x1234_5678_9abc_def1u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for nkeys in [11usize, 13, 15] {
            for _ in 0..20 {
                // Arbitrary round keys (the key schedule is not involved: both cores are
                // compared with equal keys).
                let keys: Vec<[u8; 16]> = (0..nkeys)
                    .map(|_| core::array::from_fn(|_| rnd() as u8))
                    .collect();
                let rep = |k: &[u8; 16]| {
                    let mut b = [0u8; 64];
                    for blk in 0..4 {
                        b[16 * blk..16 * blk + 16].copy_from_slice(k);
                    }
                    b
                };
                let reference: Vec<[u64; 8]> = keys.iter().map(|k| to_planes(&rep(k))).collect();
                let n = nkeys - 1;
                let enc: Vec<[u64; 8]> = keys
                    .iter()
                    .enumerate()
                    .map(|(r, k)| {
                        let mut q = to_fixslice(&rep(k));
                        shift_rows_k(&mut q, (4 - r as u32 % 4) % 4);
                        q
                    })
                    .collect();
                let dec: Vec<[u64; 8]> = keys
                    .iter()
                    .enumerate()
                    .map(|(r, k)| {
                        let mut q = to_fixslice(&rep(k));
                        shift_rows_k(&mut q, (n - r) as u32 % 4);
                        q
                    })
                    .collect();
                let mut data: [u8; 64] = core::array::from_fn(|_| rnd() as u8);
                let mut a = data;
                encrypt4(&reference, &mut a);
                let mut b = data;
                encrypt4_fs(&enc, &mut b);
                assert_eq!(a, b, "encryption, {nkeys} keys");
                decrypt4(&reference, &mut data);
                let mut c: [u8; 64] = b;
                decrypt4_fs(&dec, &mut c);
                decrypt4(&reference, &mut b);
                assert_eq!(c, b, "decryption, {nkeys} keys");
            }
        }
    }

    #[test]
    fn fast_key_helpers_match_generic_paths() {
        for seed in 0u8..=255 {
            let w = [
                seed,
                seed.wrapping_mul(7),
                seed ^ 0x5a,
                seed.wrapping_add(99),
            ];
            let mut v = w;
            sub_bytes_ct(&mut v, false);
            assert_eq!(sub_word(w), v);
            let k: [u8; 16] =
                core::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8 * 17));
            let mut rep = [0u8; 64];
            for blk in 0..4 {
                rep[16 * blk..16 * blk + 16].copy_from_slice(&k);
            }
            assert_eq!(key_planes(&k), to_fixslice(&rep));
        }
    }

    #[test]
    fn fixslice_layout_roundtrip() {
        let bytes: [u8; 64] = core::array::from_fn(|i| (i * 37 + 11) as u8);
        let q = to_fixslice(&bytes);
        let mut back = [0u8; 64];
        from_fixslice(&q, &mut back);
        assert_eq!(bytes, back);
        for k in 0..4 {
            let mut x = q;
            shift_rows_k(&mut x, k);
            shift_rows_k(&mut x, (4 - k) % 4);
            assert_eq!(x, q);
        }
    }

    /// Slow reference: inverse in GF(2^8), then affine transform.
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        p
    }

    fn reference_sbox(x: u8) -> u8 {
        let inv = if x == 0 {
            0
        } else {
            (1..=255u8).find(|&y| gf_mul(x, y) == 1).unwrap()
        };
        let mut s = inv;
        for i in 1..=4 {
            s ^= inv.rotate_left(i);
        }
        s ^ 0x63
    }

    #[test]
    fn sbox_is_exhaustively_correct() {
        let mut all: Vec<u8> = (0..=255).collect();
        for chunk in all.chunks_mut(64) {
            sub_bytes_ct(chunk, false);
        }
        for (x, s) in (0..=255u8).zip(&all) {
            assert_eq!(*s, reference_sbox(x), "S({x:#04x})");
        }
        for chunk in all.chunks_mut(64) {
            sub_bytes_ct(chunk, true);
        }
        assert!(all.iter().copied().eq(0..=255u8), "S⁻¹(S(x)) = x");
    }

    #[test]
    fn planes_roundtrip_and_linear_layers_invert() {
        let bytes: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
        let mut q = to_planes(&bytes);
        let mut out = [0u8; 64];
        from_planes(&q, &mut out);
        assert_eq!(bytes, out);
        let orig = q;
        shift_rows(&mut q);
        inv_shift_rows(&mut q);
        assert_eq!(q, orig);
        mix_columns(&mut q);
        inv_mix_columns(&mut q);
        assert_eq!(q, orig);
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    #[test]
    #[ignore]
    fn bench_key_parts() {
        let n = 200_000;
        let t = Instant::now();
        for i in 0..n {
            black_box(sub_word(black_box([i as u8, 1, 2, 3])));
        }
        eprintln!(
            "sub_word: {:.0} ns",
            t.elapsed().as_nanos() as f64 / n as f64
        );
        let t = Instant::now();
        for i in 0..n {
            black_box(key_planes(black_box(&[i as u8; 16])));
        }
        eprintln!(
            "key_planes: {:.0} ns",
            t.elapsed().as_nanos() as f64 / n as f64
        );
        let mut q = key_planes(&[5; 16]);
        let t = Instant::now();
        for _ in 0..n {
            shift_rows_k(black_box(&mut q), 3);
        }
        eprintln!(
            "shift_rows_k: {:.0} ns",
            t.elapsed().as_nanos() as f64 / n as f64
        );
        let t = Instant::now();
        for _ in 0..n {
            let mut z = [[0u64; 8]; 15];
            crate::sys::zeroize(black_box(z.as_flattened_mut()));
        }
        eprintln!(
            "zeroize 960 B: {:.0} ns",
            t.elapsed().as_nanos() as f64 / n as f64
        );
    }
}
