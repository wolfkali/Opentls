//! `Keccak-f[1600]` on two states at once (one per 64-bit lane of each
//! register), with the Armv8.2 SHA-3 instructions (`EOR3`, `RAX1`, `XAR`,
//! `BCAX`, feature `FEAT_SHA3`), and a plain NEON fallback.
//!
//! One round in 25 + 5 + 25 + 25 instructions with SHA-3: θ column parities
//! by `EOR3` (two per column), `D[x] = C[x−1] ⊕ rotl(C[x+1], 1)` by
//! `RAX1`, ρ and π fused by `XAR` (XOR with `D` then rotation,
//! `rotl(v, r) = rotr(v, 64 − r)`), χ by `BCAX` (`a ⊕ (b ∧ ¬c)`). Without
//! SHA-3, the same round with `EOR`, `SHL` + `SRI` and `BIC` (NEON is
//! baseline on aarch64). Rotation amounts are constants: no data-dependent
//! branch or memory access (constant time).
//!
//! - [`f1600`]: one state in lane 0 (the Arm "SHA-3 extension" scheme for a
//!   single state, as in OpenSSL's `keccak1600-armv8`); lane 1 holds a zero
//!   state whose result is discarded.
//! - [`f1600_x8`]: eight interleaved states (multi-buffer layout of
//!   `arch::keccak_f1600_x8`), four passes of two states.
//!
//! The state layout is `a[x + 5y]` (FIPS 202 §3.1.2), like
//! `digest::sha3::keccak`.
//!
//! Validation: test `arch::tests::keccak_aarch64_matches_portable` (run on
//! aarch64 only; both variants); SHA-3 / SHAKE vectors through the
//! dispatcher.

use core::arch::aarch64::{
    uint64x2_t, vbcaxq_u64, vbicq_u64, vcombine_u64, vcreate_u64, vdupq_n_u64, veor3q_u64,
    veorq_u64, vgetq_lane_u64, vrax1q_u64, vshlq_n_u64, vsriq_n_u64, vxarq_u64,
};

use crate::digest::sha3::keccak::RC;

/// 24 rounds on two states with the operations given as macros.
macro_rules! rounds {
    ($a:ident) => {
        for rc in RC {
            let c0 = eor3!(eor3!($a[0], $a[5], $a[10]), $a[15], $a[20]);
            let c1 = eor3!(eor3!($a[1], $a[6], $a[11]), $a[16], $a[21]);
            let c2 = eor3!(eor3!($a[2], $a[7], $a[12]), $a[17], $a[22]);
            let c3 = eor3!(eor3!($a[3], $a[8], $a[13]), $a[18], $a[23]);
            let c4 = eor3!(eor3!($a[4], $a[9], $a[14]), $a[19], $a[24]);
            let d0 = rax1!(c4, c1);
            let d1 = rax1!(c0, c2);
            let d2 = rax1!(c1, c3);
            let d3 = rax1!(c2, c4);
            let d4 = rax1!(c3, c0);
            let b0 = veorq_u64($a[0], d0);
            let b10 = xar!($a[1], d1, 63);
            let b20 = xar!($a[2], d2, 2);
            let b5 = xar!($a[3], d3, 36);
            let b15 = xar!($a[4], d4, 37);
            let b16 = xar!($a[5], d0, 28);
            let b1 = xar!($a[6], d1, 20);
            let b11 = xar!($a[7], d2, 58);
            let b21 = xar!($a[8], d3, 9);
            let b6 = xar!($a[9], d4, 44);
            let b7 = xar!($a[10], d0, 61);
            let b17 = xar!($a[11], d1, 54);
            let b2 = xar!($a[12], d2, 21);
            let b12 = xar!($a[13], d3, 39);
            let b22 = xar!($a[14], d4, 25);
            let b23 = xar!($a[15], d0, 23);
            let b8 = xar!($a[16], d1, 19);
            let b18 = xar!($a[17], d2, 49);
            let b3 = xar!($a[18], d3, 43);
            let b13 = xar!($a[19], d4, 56);
            let b14 = xar!($a[20], d0, 46);
            let b24 = xar!($a[21], d1, 62);
            let b9 = xar!($a[22], d2, 3);
            let b19 = xar!($a[23], d3, 8);
            let b4 = xar!($a[24], d4, 50);
            $a[0] = bcax!(b0, b2, b1);
            $a[1] = bcax!(b1, b3, b2);
            $a[2] = bcax!(b2, b4, b3);
            $a[3] = bcax!(b3, b0, b4);
            $a[4] = bcax!(b4, b1, b0);
            $a[5] = bcax!(b5, b7, b6);
            $a[6] = bcax!(b6, b8, b7);
            $a[7] = bcax!(b7, b9, b8);
            $a[8] = bcax!(b8, b5, b9);
            $a[9] = bcax!(b9, b6, b5);
            $a[10] = bcax!(b10, b12, b11);
            $a[11] = bcax!(b11, b13, b12);
            $a[12] = bcax!(b12, b14, b13);
            $a[13] = bcax!(b13, b10, b14);
            $a[14] = bcax!(b14, b11, b10);
            $a[15] = bcax!(b15, b17, b16);
            $a[16] = bcax!(b16, b18, b17);
            $a[17] = bcax!(b17, b19, b18);
            $a[18] = bcax!(b18, b15, b19);
            $a[19] = bcax!(b19, b16, b15);
            $a[20] = bcax!(b20, b22, b21);
            $a[21] = bcax!(b21, b23, b22);
            $a[22] = bcax!(b22, b24, b23);
            $a[23] = bcax!(b23, b20, b24);
            $a[24] = bcax!(b24, b21, b20);
            $a[0] = veorq_u64($a[0], vdupq_n_u64(rc));
        }
    };
}

/// 24 rounds with the SHA-3 instructions.
#[target_feature(enable = "sha3")]
fn rounds_sha3(a: &mut [uint64x2_t; 25]) {
    macro_rules! eor3 {
        ($x:expr, $y:expr, $z:expr) => {
            veor3q_u64($x, $y, $z)
        };
    }
    macro_rules! rax1 {
        ($x:expr, $y:expr) => {
            vrax1q_u64($x, $y)
        };
    }
    macro_rules! xar {
        ($x:expr, $y:expr, $r:literal) => {
            vxarq_u64::<$r>($x, $y)
        };
    }
    macro_rules! bcax {
        ($x:expr, $y:expr, $z:expr) => {
            vbcaxq_u64($x, $y, $z)
        };
    }
    rounds!(a);
}

/// 24 rounds in plain NEON (baseline).
#[target_feature(enable = "neon")]
fn rounds_neon(a: &mut [uint64x2_t; 25]) {
    macro_rules! eor3 {
        ($x:expr, $y:expr, $z:expr) => {
            veorq_u64(veorq_u64($x, $y), $z)
        };
    }
    macro_rules! rax1 {
        ($x:expr, $y:expr) => {{
            let y = $y;
            veorq_u64($x, vsriq_n_u64::<63>(vshlq_n_u64::<1>(y), y))
        }};
    }
    macro_rules! xar {
        ($x:expr, $y:expr, $r:literal) => {{
            let t = veorq_u64($x, $y);
            vsriq_n_u64::<$r>(vshlq_n_u64::<{ 64 - $r }>(t), t)
        }};
    }
    macro_rules! bcax {
        ($x:expr, $y:expr, $z:expr) => {
            veorq_u64($x, vbicq_u64($y, $z))
        };
    }
    rounds!(a);
}

/// Runs the permutation on the two states of `a`.
#[inline]
#[target_feature(enable = "neon")]
fn permute(a: &mut [uint64x2_t; 25], sha3: bool) {
    if sha3 && super::has_sha3() {
        // SAFETY: FEAT_SHA3 detected on the current CPU just above.
        unsafe { rounds_sha3(a) }
    } else {
        rounds_neon(a);
    }
}

/// `Keccak-f[1600]` on one state (lane 0). `sha3`: use the SHA-3 instructions
/// if the CPU has them (plain NEON otherwise).
#[target_feature(enable = "neon")]
pub(crate) fn f1600(st: &mut [u64; 25], sha3: bool) {
    let mut a: [uint64x2_t; 25] = st.map(|w| vcombine_u64(vcreate_u64(w), vcreate_u64(0)));
    permute(&mut a, sha3);
    for (w, v) in st.iter_mut().zip(a) {
        *w = vgetq_lane_u64::<0>(v);
    }
}

/// Eight `Keccak-f[1600]` permutations (`st[j][i]` = word `j` of state `i`),
/// four passes of two states.
#[target_feature(enable = "neon")]
pub(crate) fn f1600_x8(st: &mut [[u64; 8]; 25], sha3: bool) {
    for pass in 0..4 {
        let at = 2 * pass;
        let mut a: [uint64x2_t; 25] = st.each_ref().map(|row| {
            let lo = row.get(at).copied().unwrap_or(0);
            let hi = row.get(at + 1).copied().unwrap_or(0);
            vcombine_u64(vcreate_u64(lo), vcreate_u64(hi))
        });
        permute(&mut a, sha3);
        for (row, v) in st.iter_mut().zip(a) {
            if let Some(x) = row.get_mut(at) {
                *x = vgetq_lane_u64::<0>(v);
            }
            if let Some(x) = row.get_mut(at + 1) {
                *x = vgetq_lane_u64::<1>(v);
            }
        }
    }
}
