//! Ed25519 Edwards formulas in **4-lane AVX-512 IFMA**: the four extended
//! coordinates `(X, Y, Z, T)` of a point occupy the four lanes of a vector,
//! and each step of the Hisil–Wong–Carter–Dawson formulas (2008, §3.1 and
//! §3.3, 4-processor "parallel" version) does its four products as one vector
//! product. Same approach as the curve25519-dalek AVX2 / IFMA backend
//! (H. de Valence, 2018).
//!
//! - addition with a "cached" point `[Y₂ − X₂, Y₂ + X₂, 2Z₂, 2d·T₂]`:
//!   `[A, B, D, C] = [Y₁ − X₁, Y₁ + X₁, Z₁, T₁] ⊙ cached`, then
//!   `[E, F, G, H] = [B − A, D − C, D + C, B + A]` and
//!   `[X₃, Y₃, Z₃, T₃] = [E, G, F, E] ⊙ [F, H, G, H]`: **2 vector products**
//!   instead of 8 products (add-2008-hwcd-3, complete);
//! - a Niels point `(y + x, y − x, 2dxy)` (fixed table) is stored as a cached
//!   point with `Z₂ = 1`, i.e. `[y − x, y + x, 2, 2dxy]`: the product `Z₁·2`
//!   comes free in its lane;
//! - doubling: `[A, B, Z², S] = [X, Y, Z, X + Y]^⊙2`, `H = A + B`,
//!   `G = A − B`, `E = H − S`, `F = 2Z² + G`, then the same final product
//!   (dbl-2008-hwcd): **2 vector products** instead of 4 products and
//!   4 squares.
//!
//! Results are the same points (same formulas, same projective
//! representatives up to reduction) as the portable arithmetic: encodings are
//! byte-for-byte identical.
//!
//! Field: primitives from `arch::x86_64::x25519_ifma` (5 limbs of 51 bits, one
//! bit of headroom, parallel carries; every product input has limbs `< 2⁵²`,
//! every output goes through a carry pass again).
//!
//! Constant time: `k·B` (`mul_base`) has no branch or memory access depending
//! on the scalar (each table row read in full through masks, negation by mask,
//! masks passed through `black_box`); Straus (`straus`) is **variable time**,
//! reserved for public data (verification).
//!
//! Validation: `curve25519::tests::edwards_ifma_matches_portable`.

use core::arch::x86_64::{
    __m256i, _mm256_and_si256, _mm256_loadu_si256, _mm256_setr_epi64x, _mm256_setzero_si256,
    _mm256_storeu_si256, _mm256_xor_si256,
};

use super::x25519_ifma::{Fe4, add, bc, blend, bytes, limbs, mul, perm, sub};

/// 4-lane point or table entry, limb by limb: `v[i][j]` is limb `i` (51 bits)
/// of lane `j`.
pub(crate) type Lanes = [[u64; 4]; 5];

/// Lanes of a vector of four elements (32 little-endian bytes, values
/// `< 2²⁵⁵`).
pub(crate) fn lanes_of(cols: &[[u8; 32]; 4]) -> Lanes {
    let l = cols.each_ref().map(limbs);
    core::array::from_fn(|i| {
        core::array::from_fn(|j| l.get(j).and_then(|c| c.get(i)).copied().unwrap_or(0))
    })
}

/// Lane `j` as 32 bytes (congruent value `< 2²⁵⁵`).
pub(crate) fn lane_bytes(v: &Lanes, j: usize) -> [u8; 32] {
    bytes(v.map(|l| l.get(j).copied().unwrap_or(0)))
}

/// Load.
#[inline]
#[target_feature(enable = "avx2")]
fn load(v: &Lanes) -> Fe4 {
    // SAFETY: each `[u64; 4]` points to 32 readable bytes; `loadu`
    // needs no alignment.
    v.each_ref()
        .map(|l| unsafe { _mm256_loadu_si256(l.as_ptr().cast()) })
}

/// Store.
#[inline]
#[target_feature(enable = "avx2")]
fn store(f: &Fe4) -> Lanes {
    let mut out = [[0u64; 4]; 5];
    for (o, v) in out.iter_mut().zip(f) {
        // SAFETY: `o` points to 32 writable bytes; `storeu` needs no
        // alignment.
        unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast(), *v) };
    }
    out
}

/// `a` if `m` is zero, `b` if `m` is all ones (lane by lane).
#[inline]
#[target_feature(enable = "avx2")]
fn select(a: &Fe4, b: &Fe4, m: __m256i) -> Fe4 {
    let mut z = *a;
    for (x, y) in z.iter_mut().zip(b) {
        *x = _mm256_xor_si256(*x, _mm256_and_si256(_mm256_xor_si256(*x, *y), m));
    }
    z
}

/// `[Y − X, Y + X, Z, T]` of a point `[X, Y, Z, T]`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn diff_sum(p: &Fe4) -> Fe4 {
    let s = perm::<0b11_10_00_01>(p); // [Y, X, Z, T]
    let d = sub(&s, p); // lane 0: Y − X
    let a = add(p, &s); // lane 1: X + Y
    blend::<0b1111_0000>(&blend::<0b0000_1100>(&d, &a), p)
}

/// Shared final product: `[X₃, Y₃, Z₃, T₃] = [E·F, G·H, F·G, E·H]` from
/// vectors in which `E`, `F`, `G`, `H` are broadcast.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn finish(pe: &Fe4, pf: &Fe4, pg: &Fe4, ph: &Fe4) -> Fe4 {
    let l = blend::<0b0011_0000>(&blend::<0b0000_1100>(pe, pg), pf); // [E, G, F, E]
    let r = blend::<0b0011_0000>(&blend::<0b1100_1100>(pf, ph), pg); // [F, H, G, H]
    mul(&l, &r)
}

/// `p + q`, `q` cached `[Y₂ − X₂, Y₂ + X₂, 2Z₂, 2d·T₂]` (complete).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn add_cached(p: &Fe4, q: &Fe4) -> Fe4 {
    let m = mul(&diff_sum(p), q); // [A, B, D, C]
    let u = perm::<0b10_11_00_01>(&m); // [B, A, C, D]
    let sa = add(&m, &u); // [H, H, G, G]
    let sd = sub(&u, &m); // [E, ·, ·, F]
    finish(
        &perm::<0b00_00_00_00>(&sd),
        &perm::<0b11_11_11_11>(&sd),
        &perm::<0b10_10_10_10>(&sa),
        &perm::<0b00_00_00_00>(&sa),
    )
}

/// `2p` (dbl-2008-hwcd).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn double(p: &Fe4) -> Fe4 {
    // [X, Y, Z, X + Y].
    let s = add(&perm::<0b00_10_01_00>(p), &perm::<0b01_10_01_00>(p));
    let v = blend::<0b1100_0000>(p, &s);
    let sq = mul(&v, &v); // [A, B, Z², S]
    let q = perm::<0b11_10_00_01>(&sq); // [B, A, Z², S]
    let sa = add(&sq, &q); // [H, ·, 2Z², ·]
    let sd = sub(&sq, &q); // [G, ·, ·, ·]
    let a = perm::<0b00_00_10_00>(&sa); // [H, 2Z², ·, ·]
    let b = blend::<0b0000_1100>(&perm::<0b11_11_11_11>(&sq), &perm::<0b00_00_00_00>(&sd)); // [S, G, ·, ·]
    let e = sub(&a, &b); // lane 0: E = H − S
    let f = add(&a, &b); // lane 1: F = 2Z² + G
    finish(
        &perm::<0b00_00_00_00>(&e),
        &perm::<0b01_01_01_01>(&f),
        &perm::<0b00_00_00_00>(&sd),
        &perm::<0b00_00_00_00>(&sa),
    )
}

/// Negates a cached point if `m` is all ones: swaps lanes 0 and 1, negates
/// lane 3.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn cond_neg_cached(e: &Fe4, m: __m256i) -> Fe4 {
    let sw = perm::<0b11_10_00_01>(e);
    let n = sub(&[_mm256_setzero_si256(); 5], e);
    select(e, &blend::<0b1100_0000>(&sw, &n), m)
}

/// Point `[x, y, z, t]` in which only limb 0 of each lane is nonzero.
#[inline]
#[target_feature(enable = "avx2")]
fn small(x: i64, y: i64, z: i64, t: i64) -> Fe4 {
    let zero = _mm256_setzero_si256();
    [_mm256_setr_epi64x(x, y, z, t), zero, zero, zero, zero]
}

/// All-ones mask if `a == b` (small integers), branch-free.
#[inline]
fn eq_mask(a: u64, b: u64) -> u64 {
    let x = a ^ b;
    ((x | x.wrapping_neg()) >> 63 ^ 1).wrapping_neg()
}

/// Constant-time `k·B` from the fixed table: `digits[i] = (|digit|, sign
/// mask)` of the Booth recoding (row `i`), `btab[i][j − 1]` = `j·32ⁱ·B` as a
/// cached point; starts from the masked identity `(0 : λ : λ : 0)`.
/// Returns `[X, Y, Z, T]` (to be wiped by the caller).
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
pub(crate) fn mul_base(btab: &[[Lanes; 16]], digits: &[(u64, u64)], lambda: &[u64; 5]) -> Lanes {
    let mut acc: Fe4 = core::array::from_fn(|i| {
        let l = lambda.get(i).copied().unwrap_or(0) as i64;
        _mm256_setr_epi64x(0, l, l, 0)
    });
    // Cached identity: [1, 1, 2, 0].
    let neutral = small(1, 1, 2, 0);
    for (row, &(mag, sign)) in btab.iter().zip(digits) {
        let mut e = neutral;
        for (j, ent) in (1u64..).zip(row.iter()) {
            let m = bc(core::hint::black_box(eq_mask(j, mag)));
            e = select(&e, &load(ent), m);
        }
        e = cond_neg_cached(&e, bc(core::hint::black_box(sign)));
        acc = add_cached(&acc, &e);
    }
    store(&acc)
}

/// **Variable-time** `[S]B − [k]P` (public data): NAF digits `ds` of `S`
/// (table `vtab` of odd multiples `(2j + 1)·B`, cached points with `Z = 1`)
/// and `dk` of `k` (odd multiples of `−P` computed here); `p` =
/// `[X, Y, Z, T]`; `k2` = constants `[1, 1, 2, 2d]` of the cached form.
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
pub(crate) fn straus(vtab: &[Lanes], k2: &Lanes, p: &Lanes, ds: &[i8], dk: &[i8]) -> Lanes {
    let k2 = load(k2);
    let p = load(p);
    // −P = [−X, Y, Z, −T].
    let n = sub(&[_mm256_setzero_si256(); 5], &p);
    let np = blend::<0b1100_0011>(&p, &n);
    let cached = |q: &Fe4| mul(&diff_sum(q), &k2);
    let np2 = cached(&double(&np));
    let mut ptab = [np; 8];
    let mut cur = np;
    for slot in &mut ptab {
        *slot = cached(&cur);
        cur = add_cached(&cur, &np2);
    }
    let all = bc(u64::MAX);
    let mut acc = small(0, 1, 1, 0);
    for i in (0..ds.len().max(dk.len())).rev() {
        acc = double(&acc);
        let u = ds.get(i).copied().unwrap_or(0);
        if u != 0
            && let Some(t) = vtab.get(usize::from(u.unsigned_abs() / 2))
        {
            let t = load(t);
            acc = add_cached(&acc, &if u < 0 { cond_neg_cached(&t, all) } else { t });
        }
        let v = dk.get(i).copied().unwrap_or(0);
        if v != 0
            && let Some(t) = ptab.get(usize::from(v.unsigned_abs() / 2))
        {
            acc = add_cached(&acc, &if v < 0 { cond_neg_cached(t, all) } else { *t });
        }
    }
    store(&acc)
}
