//! ML-KEM NTT and inverse NTT (FIPS 203, algorithms 9 and 10) in AVX-512BW:
//! 32 16-bit coefficients per register, **same formulas** as the portable
//! version (`pqc::mlkem::ntt`, `inv_ntt`) — Seiler's "high halves" Montgomery
//! product (`hi(a·b) − hi(t·q)`, `t = a·b·q⁻¹ mod 2¹⁶`, with precomputed
//! `ζ·q⁻¹ mod 2¹⁶`: same `t`), 16-bit Barrett reduction, same final
//! reductions — hence a bit-identical result.
//!
//! - Levels `len ≥ 32`: low and high halves of a block in whole registers,
//!   root broadcast.
//! - Levels `len ∈ {16, 8, 4, 2}`: in packets of 64 coefficients (two
//!   registers), low and high elements of the 32 butterflies gathered by
//!   `VPERMT2W`, per-lane roots read from tables computed at compile time,
//!   put back by two `VPERMT2W`.
//!
//! Branch-free 16-bit arithmetic with no data-dependent access: constant
//! time.
//!
//! Validation: `pqc::mlkem::tests::ntt_hw_matches_portable`.

use core::arch::x86_64::{
    __m512i, _mm512_add_epi16, _mm512_loadu_si512, _mm512_mulhi_epi16, _mm512_mullo_epi16,
    _mm512_permutex2var_epi16, _mm512_set1_epi16, _mm512_srai_epi16, _mm512_storeu_si512,
    _mm512_sub_epi16,
};

use crate::pqc::mlkem::{QINV, ZETAS};

/// `q`.
const Q: i16 = 3329;
/// `⌊(2²⁶ + q/2)/q⌋` (Barrett).
const V: i16 = (((1 << 26) + Q as i32 / 2) / Q as i32) as i16;
/// `2³²/128 mod q` (final factor of the inverse NTT).
const F: i16 = 1441;

/// Loads 32 16-bit words.
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn load(w: &[i16; 32]) -> __m512i {
    // SAFETY: `w` points to 64 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm512_loadu_si512(w.as_ptr().cast()) }
}

/// Stores 32 16-bit words.
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn store(w: &mut [i16; 32], v: __m512i) {
    // SAFETY: `w` points to 64 writable bytes, exclusive access;
    // `storeu` needs no alignment.
    unsafe { _mm512_storeu_si512(w.as_mut_ptr().cast(), v) }
}

/// Diffusion.
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn bc(x: i16) -> __m512i {
    _mm512_set1_epi16(x)
}

/// `b·ζ·2⁻¹⁶ mod q` (`zq = ζ·q⁻¹ mod 2¹⁶`), like `fqmul(ζ, b)`.
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn fqmul(b: __m512i, z: __m512i, zq: __m512i) -> __m512i {
    let t = _mm512_mullo_epi16(b, zq);
    _mm512_sub_epi16(_mm512_mulhi_epi16(b, z), _mm512_mulhi_epi16(t, bc(Q)))
}

/// Barrett to the centered representative, like `barrett`.
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn barrett(a: __m512i) -> __m512i {
    let t = _mm512_srai_epi16::<10>(_mm512_add_epi16(_mm512_mulhi_epi16(a, bc(V)), bc(1 << 9)));
    _mm512_sub_epi16(a, _mm512_mullo_epi16(t, bc(Q)))
}

/// Forward butterfly: `t = ζ·b ; (a + t, a − t)`.
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn fwd(a: __m512i, b: __m512i, z: __m512i, zq: __m512i) -> (__m512i, __m512i) {
    let t = fqmul(b, z, zq);
    (_mm512_add_epi16(a, t), _mm512_sub_epi16(a, t))
}

/// Inverse butterfly: `(barrett(a + b), ζ·(b − a))`.
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn inv(a: __m512i, b: __m512i, z: __m512i, zq: __m512i) -> (__m512i, __m512i) {
    (
        barrett(_mm512_add_epi16(a, b)),
        fqmul(_mm512_sub_epi16(b, a), z, zq),
    )
}

/// `ζ·q⁻¹ mod 2¹⁶`.
const fn zq(z: i16) -> i16 {
    z.wrapping_mul(QINV)
}

/// Tables for level `L < 32` (64-coefficient packets): gather (lane `k` of
/// the lows ← coefficient `2L·⌊k/L⌋ + k mod L`, highs: `+ L`), put-back, and
/// per-lane roots of the 4 packets, forward (`ZETAS[128/L + 32c/L + ⌊k/L⌋]`)
/// and inverse (`ZETAS[256/L − 1 − 32c/L − ⌊k/L⌋]`), with their `ζ·q⁻¹`.
struct Lvl<const L: usize>;

impl<const L: usize> Lvl<L> {
    /// `[bas, hauts, remise x, remise y]`.
    #[allow(clippy::indexing_slicing)]
    const IDX: [[i16; 32]; 4] = {
        let mut t = [[0i16; 32]; 4];
        let mut k = 0;
        while k < 32 {
            t[0][k] = (2 * L * (k / L) + k % L) as i16;
            t[1][k] = (2 * L * (k / L) + k % L + L) as i16;
            let mut h = 0;
            while h < 2 {
                let j = 32 * h + k;
                let (blk, r) = (j / (2 * L), j % (2 * L));
                t[2 + h][k] = if r < L {
                    (L * blk + r) as i16
                } else {
                    (32 + L * blk + r - L) as i16
                };
                h += 1;
            }
            k += 1;
        }
        t
    };

    /// `[packet][ζ, ζ·q⁻¹, inverse ζ, inverse ζ·q⁻¹]`.
    #[allow(clippy::indexing_slicing)]
    const Z: [[[i16; 32]; 4]; 4] = {
        let mut t = [[[0i16; 32]; 4]; 4];
        let mut c = 0;
        while c < 4 {
            let mut k = 0;
            while k < 32 {
                let f = ZETAS[128 / L + 32 * c / L + k / L];
                let i = ZETAS[256 / L - 1 - 32 * c / L - k / L];
                t[c][0][k] = f;
                t[c][1][k] = zq(f);
                t[c][2][k] = i;
                t[c][3][k] = zq(i);
                k += 1;
            }
            c += 1;
        }
        t
    };
}

/// One level `L < 32`, forward or inverse.
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn small<const L: usize>(regs: &mut [[i16; 32]], inverse: bool) {
    let [lo, hi, bx, by] = Lvl::<L>::IDX;
    let (lo, hi, bx, by) = (load(&lo), load(&hi), load(&bx), load(&by));
    let (pairs, _) = regs.as_chunks_mut::<2>();
    for (pair, zt) in pairs.iter_mut().zip(Lvl::<L>::Z.iter()) {
        let [rx, ry] = pair;
        let (x, y) = (load(rx), load(ry));
        let a = _mm512_permutex2var_epi16(x, lo, y);
        let b = _mm512_permutex2var_epi16(x, hi, y);
        let [zf, zfq, zi, ziq] = zt;
        let (a2, b2) = if inverse {
            inv(a, b, load(zi), load(ziq))
        } else {
            fwd(a, b, load(zf), load(zfq))
        };
        store(rx, _mm512_permutex2var_epi16(a2, bx, b2));
        store(ry, _mm512_permutex2var_epi16(a2, by, b2));
    }
}

/// One level `len ≥ 32` (root `ZETAS[m]` of block `blk`).
#[inline]
#[target_feature(enable = "avx512f,avx512bw")]
fn large(regs: &mut [[i16; 32]], len: usize, inverse: bool) {
    let per = len / 32;
    for blk in 0..128 / len {
        let m = if inverse {
            256 / len - 1 - blk
        } else {
            128 / len + blk
        };
        let z = ZETAS.get(m).copied().unwrap_or(0);
        let (zv, zqv) = (bc(z), bc(zq(z)));
        for j in 0..per {
            let (ia, ib) = (2 * per * blk + j, 2 * per * blk + per + j);
            let (Some(a), Some(b)) = (regs.get(ia).copied(), regs.get(ib).copied()) else {
                continue;
            };
            let (a2, b2) = if inverse {
                inv(load(&a), load(&b), zv, zqv)
            } else {
                fwd(load(&a), load(&b), zv, zqv)
            };
            if let Some(r) = regs.get_mut(ia) {
                store(r, a2);
            }
            if let Some(r) = regs.get_mut(ib) {
                store(r, b2);
            }
        }
    }
}

/// Forward NTT (like `pqc::mlkem::ntt`), reduced output (Barrett).
#[target_feature(enable = "avx512f,avx512bw")]
pub(crate) fn ntt(f: &mut [i16; 256]) {
    let (regs, _) = f.as_chunks_mut::<32>();
    large(regs, 128, false);
    large(regs, 64, false);
    large(regs, 32, false);
    small::<16>(regs, false);
    small::<8>(regs, false);
    small::<4>(regs, false);
    small::<2>(regs, false);
    for r in regs.iter_mut() {
        store(r, barrett(load(r)));
    }
}

/// Inverse NTT (like `pqc::mlkem::inv_ntt`, `2¹⁶` factor included).
#[target_feature(enable = "avx512f,avx512bw")]
pub(crate) fn inv_ntt(f: &mut [i16; 256]) {
    let (regs, _) = f.as_chunks_mut::<32>();
    small::<2>(regs, true);
    small::<4>(regs, true);
    small::<8>(regs, true);
    small::<16>(regs, true);
    large(regs, 32, true);
    large(regs, 64, true);
    large(regs, 128, true);
    let (fv, fq) = (bc(F), bc(zq(F)));
    for r in regs.iter_mut() {
        store(r, fqmul(load(r), fv, fq));
    }
}
