//! P-256 variable-point multiplication in **4-lane AVX-512 IFMA**
//! (`VPMADD52LUQ` / `VPMADD52HUQ` on `ymm`): the independent products of the
//! Jacobian doubling and addition formulas are computed together, one per
//! lane. Same approach as `x25519_ifma` and `ed25519_ifma`; the window
//! algorithm and the proof that no exceptional case reaches [`add`] are those
//! of `ec::point` (module documentation).
//!
//! # Formulas
//!
//! The accumulator is `(X : Y : Z : W)` with `W = −3Z⁴` ("modified Jacobian",
//! Cohen–Miyaji–Ono 1998), which brings a doubling down to **three** dependent
//! vector products instead of four:
//!
//! - doubling (4M + 4S): `[X², Y² = B, YZ]`, `α = 3X² + W`, `Z₃ = 2YZ`;
//!   `[α² = E, B² = D, XB = C]`, `X₃ = E − 8C`;
//!   `[α(12C − E), D·W]`, `Y₃ = α(4C − X₃) − 8D`, `W₃ = 16·D·W`. No
//!   exceptional case for a finite point (prime order, so `Y ≠ 0`);
//! - addition with an entry `(X₂, Y₂, Z₂, Z₂², Z₂³)`: five vector products,
//!   `W₃ = −3Z₃⁴` included. **Incomplete**: finite `P ≠ ±Q` only.
//!
//! # Representation and bounds
//!
//! `GF(p)` in Montgomery form for `R = 2²⁶⁰`, five 52-bit limbs, one register
//! per limb. `VPMADD52*` reads only the low 52 bits of its operands, and 5·52
//! bits leave no spare bit per limb, so **every product input is normalised**:
//! limbs in `[0, 2⁵²)`, value in `[0, 2.01·p)`.
//!
//! - [`mul`]: columns `lo₅₂(aᵢbⱼ)`, `hi₅₂(aᵢbⱼ)`, then five Montgomery rounds.
//!   `p ≡ −1 mod 2⁵²`, so the round factor is `m = t mod 2⁵²`, and
//!   `m·p + t = m·2⁹⁶ + m·2³⁶·2¹⁵⁶ + m·(2⁴⁸ − 2¹⁶)·2²⁰⁸ + (t − m)`. The
//!   result is below `(2.01²·p/2²⁶⁰ + 1)·p < 1.26·p`; its limbs are columns
//!   `< 2⁵⁷`, **not normalised**;
//! - additions, subtractions and multiplications by small constants work limb
//!   by limb on signed 64-bit words, without carries: at most
//!   `16·2⁵⁷ = 2⁶¹` in absolute value;
//! - [`norm`]: for signed limbs `|tᵢ| < 2⁶²` of a value `V` (possibly
//!   negative), subtracts `q·p` with `q = ⌊t₄/2⁴⁸⌋`, adds `p` and propagates the
//!   carries. `V − q·p = (t₄ mod 2⁴⁸)·2²⁰⁸ + q·(2²²⁴ − 2¹⁹² − 2⁹⁶ + 1)
//!   + Σ_{i<4} tᵢ2⁵²ⁱ`, i.e. `[0, 2²⁵⁶)` plus terms below `2²³⁹` in absolute
//!   value: after adding `p` the value is in `(0, 2.01·p)`;
//! - [`carry`]: carries only, for a product output (non-negative limbs, value
//!   `< 1.26·p`).
//!
//! Constant time: no branch and no address depends on the scalar or on the
//! coordinates; table entries are all read; selections that depend on the
//! scalar are bitwise operations on vector masks opaque to the optimiser,
//! never mask registers (see [`select`]). Mask registers and lane masks
//! elsewhere are compile-time constants.
//!
//! Validation: `ec::point::tests::jacobian_multiplications_match_complete`,
//! tests of this module (product and normalisation against `ec::field`,
//! extreme limbs), `examples/ct_audit` (section `ec`).

use core::arch::x86_64::{
    __m256i, _mm256_add_epi64, _mm256_and_si256, _mm256_loadu_si256, _mm256_madd52hi_epu64,
    _mm256_madd52lo_epu64, _mm256_mask_add_epi64, _mm256_mask_blend_epi64,
    _mm256_mask_permutex_epi64, _mm256_mask_sub_epi64, _mm256_maskz_permutex_epi64,
    _mm256_maskz_slli_epi64, _mm256_permutex_epi64, _mm256_set1_epi64x, _mm256_setr_epi64x,
    _mm256_setzero_si256, _mm256_slli_epi64, _mm256_sllv_epi64, _mm256_srai_epi64,
    _mm256_srli_epi64, _mm256_storeu_si256, _mm256_sub_epi64, _mm256_xor_si256, _mm512_and_si512,
    _mm512_castsi512_si256, _mm512_extracti64x4_epi64, _mm512_loadu_si512, _mm512_or_si512,
    _mm512_set1_epi64, _mm512_setzero_si512,
};

use crate::secret::WipedCell;

/// 52-bit mask.
const M52: u64 = (1 << 52) - 1;
/// `p` in 52-bit limbs.
const P: [u64; 5] = [M52, (1 << 44) - 1, 0, 1 << 36, (1 << 48) - (1 << 16)];
/// `2²⁶⁴ mod p`: Montgomery form `2²⁵⁶` → `2²⁶⁰` by one product.
const C_IN: [u64; 5] = [0x100, 0, M52, 0xf_efff_ffff_ffff, 0xff_ffff];
/// `2²⁵⁶ mod p`: Montgomery form `2²⁶⁰` → `2²⁵⁶` by one product.
const C_OUT: [u64; 5] = [1, 0xf_f000_0000_0000, M52, 0xf_ffef_ffff_ffff, 0xffff];

/// 4-lane element: limb `i` of each of the 4 values.
type Fe4 = [__m256i; 5];

/// Coordinate in the form of `ec::field` (4 words, `R = 2²⁵⁶`, `< p`).
pub(crate) type Words = [u64; 4];

/// Broadcast.
#[inline]
#[target_feature(enable = "avx2")]
fn bc(x: u64) -> __m256i {
    _mm256_set1_epi64x(x as i64)
}

/// Limb by limb combination of two elements.
#[inline(always)]
fn zip(a: &Fe4, b: &Fe4, mut f: impl FnMut(__m256i, __m256i) -> __m256i) -> Fe4 {
    let mut o = *a;
    for (x, y) in o.iter_mut().zip(b) {
        *x = f(*x, *y);
    }
    o
}

/// `acc + Σ lo₅₂(a[i]·b[j])` (or `hi₅₂`) over the listed `(i, j)`.
macro_rules! dot {
    ($op:ident, $acc:expr, $a:ident, $b:ident; $($i:literal $j:literal),*) => {{
        let mut t = $acc;
        $(t = $op(t, $a[$i], $b[$j]);)*
        t
    }};
}

/// Lane-wise Montgomery product `a·b·2⁻²⁶⁰` (normalised inputs); columns
/// `< 2⁵⁷`, value `< 1.26·p` (module documentation).
///
/// Column by column, low halves, high halves and reduction terms in three
/// separate chains: the round factors, which form the critical path, only wait
/// for their own column.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn mul(a: &Fe4, b: &Fe4) -> Fe4 {
    use {_mm256_madd52hi_epu64 as hi, _mm256_madd52lo_epu64 as lo};
    let z = _mm256_setzero_si256();
    let m52 = bc(M52);
    let (c44, c36, p4) = (bc(1 << 44), bc(P[3]), bc(P[4]));
    let add = |x, y| _mm256_add_epi64(x, y);
    // Contribution of round i to column i + 1, from the whole column t (its low
    // 52 bits are the round factor m): t >> 52 and the low part of m·2⁴⁴.
    let next = |t| {
        add(
            _mm256_srli_epi64::<52>(t),
            _mm256_and_si256(_mm256_slli_epi64::<44>(t), m52),
        )
    };

    let t0 = dot!(lo, z, a, b; 0 0);
    let l1 = dot!(lo, z, a, b; 0 1, 1 0);
    let h1 = dot!(hi, z, a, b; 0 0);
    let t1 = add(add(l1, h1), next(t0));
    let l2 = dot!(lo, z, a, b; 0 2, 1 1, 2 0);
    let h2 = dot!(hi, z, a, b; 0 1, 1 0);
    let t2 = add(add(hi(l2, t0, c44), h2), next(t1));
    let l3 = dot!(lo, z, a, b; 0 3, 1 2, 2 1, 3 0);
    let h3 = dot!(hi, z, a, b; 0 2, 1 1, 2 0);
    let r3 = hi(lo(z, t0, c36), t1, c44);
    let t3 = add(add(add(l3, h3), r3), next(t2));
    let l4 = dot!(lo, z, a, b; 0 4, 1 3, 2 2, 3 1, 4 0);
    let h4 = dot!(hi, z, a, b; 0 3, 1 2, 2 1, 3 0);
    let r4 = hi(lo(lo(hi(z, t0, c36), t0, p4), t1, c36), t2, c44);
    let t4 = add(add(add(l4, h4), r4), next(t3));

    let l5 = dot!(lo, z, a, b; 1 4, 2 3, 3 2, 4 1);
    let h5 = dot!(hi, z, a, b; 0 4, 1 3, 2 2, 3 1, 4 0);
    let r5 = hi(lo(lo(hi(hi(z, t0, p4), t1, c36), t1, p4), t2, c36), t3, c44);
    let l6 = dot!(lo, z, a, b; 2 4, 3 3, 4 2);
    let h6 = dot!(hi, z, a, b; 1 4, 2 3, 3 2, 4 1);
    let r6 = hi(lo(lo(hi(hi(z, t1, p4), t2, c36), t2, p4), t3, c36), t4, c44);
    let l7 = dot!(lo, z, a, b; 3 4, 4 3);
    let h7 = dot!(hi, z, a, b; 2 4, 3 3, 4 2);
    let r7 = lo(lo(hi(hi(z, t2, p4), t3, c36), t3, p4), t4, c36);
    let l8 = dot!(lo, z, a, b; 4 4);
    let h8 = dot!(hi, z, a, b; 3 4, 4 3);
    let r8 = lo(hi(hi(l8, t3, p4), t4, c36), t4, p4);
    let h9 = dot!(hi, z, a, b; 4 4);
    [
        add(add(add(l5, h5), r5), next(t4)),
        add(add(l6, h6), r6),
        add(add(l7, h7), r7),
        add(h8, r8),
        hi(h9, t4, p4),
    ]
}

/// Sequential carries (signed limbs, non-negative value `< 2²⁶⁰`): limbs in
/// `[0, 2⁵²)`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn carry(t: &Fe4) -> Fe4 {
    let m = bc(M52);
    let [t0, t1, t2, t3, t4] = *t;
    let t1 = _mm256_add_epi64(t1, _mm256_srai_epi64::<52>(t0));
    let t2 = _mm256_add_epi64(t2, _mm256_srai_epi64::<52>(t1));
    let t3 = _mm256_add_epi64(t3, _mm256_srai_epi64::<52>(t2));
    let t4 = _mm256_add_epi64(t4, _mm256_srai_epi64::<52>(t3));
    [
        _mm256_and_si256(t0, m),
        _mm256_and_si256(t1, m),
        _mm256_and_si256(t2, m),
        _mm256_and_si256(t3, m),
        t4,
    ]
}

/// Normalisation of signed limbs (`|tᵢ| < 2⁶²`, value of any sign): limbs in
/// `[0, 2⁵²)`, congruent value in `(0, 2.01·p)` (module documentation).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn norm(t: &Fe4) -> Fe4 {
    let [t0, t1, t2, t3, t4] = *t;
    let q = _mm256_srai_epi64::<48>(t4);
    let add = |x, y| _mm256_add_epi64(x, y);
    let sub = |x, y| _mm256_sub_epi64(x, y);
    carry(&[
        add(add(t0, bc(P[0])), q),
        sub(add(t1, bc(P[1])), _mm256_slli_epi64::<44>(q)),
        t2,
        sub(add(t3, bc(P[3])), _mm256_slli_epi64::<36>(q)),
        add(
            add(_mm256_and_si256(t4, bc((1 << 48) - 1)), bc(P[4])),
            _mm256_slli_epi64::<16>(q),
        ),
    ])
}

/// Lanes chosen by `IMM` (`VPERMQ` format).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn perm<const IMM: i32>(a: &Fe4) -> Fe4 {
    a.map(|x| _mm256_permutex_epi64::<IMM>(x))
}

/// Lanes of `perm::<IMM>(a)` where `K` has a bit set, zero elsewhere.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn permz<const IMM: i32, const K: u8>(a: &Fe4) -> Fe4 {
    a.map(|x| _mm256_maskz_permutex_epi64::<IMM>(K, x))
}

/// `a`, except lanes with a bit set in `K`, taken from `perm::<IMM>(b)`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn merge<const IMM: i32, const K: u8>(a: &Fe4, b: &Fe4) -> Fe4 {
    zip(a, b, |x, y| _mm256_mask_permutex_epi64::<IMM>(x, K, y))
}

/// `a`, except lanes with a bit set in `k`, taken from `b`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn blend(a: &Fe4, b: &Fe4, k: u8) -> Fe4 {
    zip(a, b, |x, y| _mm256_mask_blend_epi64(k, x, y))
}

/// Doubling of a finite point `[X, Y, Z, W = −3Z⁴]` (normalised).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn double(s: &Fe4) -> Fe4 {
    // [X², B = Y², YZ, 0].
    let u = mul(&permz::<0b00_01_01_00, 0b0111>(s), s);
    // [α = 3X² + W, B, Z₃ = 2YZ, W].
    let w = permz::<0b11_11_11_11, 0b1001>(s);
    let sh = _mm256_setr_epi64x(1, 0, 1, 0);
    let v = norm(&zip(&u, &w, |x, w| {
        let w = _mm256_mask_add_epi64(w, 0b0001, w, x);
        _mm256_add_epi64(_mm256_sllv_epi64(x, sh), w)
    }));
    // [E = α², D = B², C = XB, ·].
    let u = mul(
        &merge::<0b00_00_00_00, 0b0100>(&v, s),
        &perm::<0b01_01_01_00>(&v),
    );
    // [H = 12C − E, D, X₃ = E − 8C, ·].
    let n = norm(&u.map(|x| {
        let e = _mm256_permutex_epi64::<0>(x);
        let c4 = _mm256_slli_epi64::<2>(_mm256_permutex_epi64::<0b10_10_10_10>(x));
        let x3 = _mm256_sub_epi64(e, _mm256_add_epi64(c4, c4));
        let r = _mm256_mask_sub_epi64(x3, 0b0001, c4, x3);
        _mm256_mask_blend_epi64(0b0010, r, x)
    }));
    // [F = α·H, G = D·W, ·, ·].
    let u = mul(
        &blend(&v, &n, 0b0010),
        &merge::<0b11_11_11_11, 0b0010>(&n, &v),
    );
    // [·, Y₃ = F − 8D, ·, W₃ = 16G], then X₃ and Z₃, already normalised.
    let sh = _mm256_setr_epi64x(0, 0, 0, 4);
    let r = norm(&zip(&u, &n, |x, n| {
        let x = _mm256_maskz_permutex_epi64::<0b01_00_00_00>(0b1010, x);
        _mm256_sub_epi64(
            _mm256_sllv_epi64(x, sh),
            _mm256_maskz_slli_epi64::<3>(0b0010, n),
        )
    }));
    blend(&merge::<0b10_10_10_10, 0b0001>(&r, &n), &v, 0b0100)
}

/// `n` doublings.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn double_n(s: &Fe4, n: usize) -> Fe4 {
    let mut s = *s;
    for _ in 0..n {
        s = double(&s);
    }
    s
}

/// Table entry: limb `i` of `[Z², Z³, Z, W, X, Y, 0, 0]` (`W = −3Z⁴`).
#[derive(Clone, Copy, Default)]
#[repr(C, align(64))]
struct Entry([[u64; 8]; 5]);

/// Entry split into `[Z², Z³, Z, W]` and `[X, Y, 0, 0]`.
type Halves = (Fe4, Fe4);

/// Addition of finite points `P = [X₁, Y₁, Z₁, W₁]` and `Q` (halves of an
/// entry, `Y₂` negated if `neg` is all ones), `P ≠ ±Q` (module
/// documentation).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn add(s: &Fe4, q: &Halves, neg: __m256i) -> Fe4 {
    let (e1, e2) = q;
    // [U₁ = X₁Z₂², S₁ = Y₁Z₂³, Z₁Z₂, Z₁²].
    let z1 = perm::<0b10_10_01_00>(s);
    let a = carry(&mul(&z1, &blend(e1, &z1, 0b1000)));
    // [U₂ = X₂Z₁², Z₁³, 0, 0].
    let u = mul(
        &merge::<0b10_10_10_10, 0b0010>(e2, s),
        &perm::<0b11_11_11_11>(&a),
    );
    // [H = U₂ − U₁, Z₁³, H].
    let b = norm(&zip(&u, &a, |x, a| _mm256_mask_sub_epi64(x, 0b0001, x, a)));
    let b = merge::<0, 0b0100>(&b, &b);
    // [H², Y₂Z₁³, Z₃ = Z₁Z₂H, ·].
    let r = blend(&blend(&b, e2, 0b0010), &a, 0b0100);
    let u = mul(&b, &r);
    // [H², R = ±Y₂Z₁³ − S₁, Z₃, ·].
    let c = norm(&zip(&u, &a, |x, a| {
        let y = _mm256_sub_epi64(_mm256_xor_si256(x, neg), neg);
        _mm256_mask_sub_epi64(x, 0b0010, y, a)
    }));
    // [J = H³, R², Z₃², V = U₁H²].
    let u = mul(
        &merge::<0b00_00_00_00, 0b1000>(&merge::<0, 0b0001>(&c, &b), &a),
        &merge::<0b00_00_00_00, 0b1000>(&c, &c),
    );
    // [J, X₃ = R² − J − 2V, Z₃², T = V − X₃].
    let d = norm(&u.map(|x| {
        let v = _mm256_permutex_epi64::<0b11_11_11_11>(x);
        let r2 = _mm256_permutex_epi64::<0b01_01_01_01>(x);
        let j = _mm256_permutex_epi64::<0>(x);
        let x3 = _mm256_sub_epi64(_mm256_sub_epi64(r2, j), _mm256_add_epi64(v, v));
        let t = _mm256_mask_sub_epi64(x3, 0b1000, v, x3);
        _mm256_mask_blend_epi64(0b0101, t, x)
    }));
    // [S₁J, 0, Z₃⁴, R·T].
    let l = merge::<0b01_01_01_01, 0b1000>(&merge::<0b01_01_01_01, 0b0001>(&d, &a), &c);
    let u = mul(&l, &d);
    // [·, Y₃ = R·T − S₁J, ·, W₃ = −3Z₃⁴], then X₃ and Z₃.
    let r = norm(&u.map(|x| {
        let hi = _mm256_maskz_permutex_epi64::<0b00_00_11_00>(0b0010, x);
        let lo = _mm256_maskz_permutex_epi64::<0b10_00_00_00>(0b1010, x);
        let r = _mm256_sub_epi64(hi, lo);
        _mm256_sub_epi64(r, _mm256_maskz_slli_epi64::<1>(0b1000, lo))
    }));
    blend(&merge::<0b01_01_01_01, 0b0001>(&r, &d), &c, 0b0100)
}

/// `[X, Y, Z, W]` of a table entry.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn state(q: &Halves) -> Fe4 {
    blend(&q.0, &q.1, 0b0011)
}

/// Halves of the entry for `[X, Y, Z, W]`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn halves(s: &Fe4) -> Halves {
    let z = perm::<0b10_10_10_10>(s);
    let zz = carry(&mul(&z, &z));
    let zzz = carry(&mul(&zz, &z));
    (
        blend(&blend(s, &zz, 0b0001), &zzz, 0b0010),
        s.map(|x| _mm256_maskz_permutex_epi64::<0b00_00_01_00>(0b0011, x)),
    )
}

/// Load of 4 words.
#[inline]
#[target_feature(enable = "avx2")]
fn load(w: &[u64; 4]) -> __m256i {
    // SAFETY: `w` points to 32 readable bytes; `loadu` needs no alignment.
    unsafe { _mm256_loadu_si256(w.as_ptr().cast()) }
}

/// Lanes of an element, limb by limb.
#[inline]
#[target_feature(enable = "avx2")]
fn store(f: &Fe4) -> [[u64; 4]; 5] {
    let mut out = [[0u64; 4]; 5];
    for (o, v) in out.iter_mut().zip(f) {
        // SAFETY: `o` points to 32 writable bytes, exclusively borrowed;
        // `storeu` needs no alignment.
        unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast(), *v) };
    }
    out
}

/// Halves → stored entry.
#[inline]
#[target_feature(enable = "avx2")]
fn store_entry(q: &Halves) -> Entry {
    let (a, b) = (WipedCell(store(&q.0)), WipedCell(store(&q.1)));
    let mut e = Entry::default();
    for ((o, a), b) in e.0.iter_mut().zip(&a.0).zip(&b.0) {
        let [o0, o1, o2, o3, o4, o5, o6, o7] = o;
        [*o0, *o1, *o2, *o3] = *a;
        [*o4, *o5, *o6, *o7] = *b;
    }
    e
}

/// Entry `idx` (1-based) of the table, all-zero if `idx = 0`: every entry is
/// read, the wanted one is kept by `AND` / `OR` with an opaque vector mask.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn lookup(table: &[Entry; 16], idx: u64) -> Halves {
    let mut acc = [_mm512_setzero_si512(); 5];
    for (j, e) in (1u64..).zip(table) {
        let m = _mm512_set1_epi64(zero_mask(j ^ idx) as i64);
        for (a, w) in acc.iter_mut().zip(&e.0) {
            // SAFETY: `w` points to 64 readable bytes; `loadu` needs no
            // alignment.
            let v = unsafe { _mm512_loadu_si512(w.as_ptr().cast()) };
            *a = _mm512_or_si512(*a, _mm512_and_si512(v, m));
        }
    }
    (
        acc.map(|x| _mm512_castsi512_si256(x)),
        acc.map(|x| _mm512_extracti64x4_epi64::<1>(x)),
    )
}

/// All ones if `x = 0`, zero otherwise, opaque to the optimiser.
#[inline(always)]
fn zero_mask(x: u64) -> u64 {
    crate::arch::opaque_u64(!crate::bigint::mask_nonzero(x))
}

/// `a` if `m` is zero, `b` if `m` is all ones, `m` depending on a secret:
/// bitwise operations only. A mask register is **not** used here: LLVM
/// folds such a selection into a masked store, whose forwarding to the next
/// load takes a time that depends on the mask (detected by
/// `ec::point::ct_probes`).
#[inline]
#[target_feature(enable = "avx2")]
fn select(a: &Fe4, b: &Fe4, m: __m256i) -> Fe4 {
    zip(a, b, |x, y| {
        _mm256_xor_si256(x, _mm256_and_si256(_mm256_xor_si256(x, y), m))
    })
}

/// Four coordinates (`R = 2²⁵⁶`, `< p`) → lanes (`R = 2²⁶⁰`), normalised.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn enter(w: &[Words; 4]) -> Fe4 {
    let mut l = WipedCell([[0u64; 4]; 5]);
    for (j, &[w0, w1, w2, w3]) in w.iter().enumerate() {
        let limbs = [
            w0 & M52,
            ((w0 >> 52) | (w1 << 12)) & M52,
            ((w1 >> 40) | (w2 << 24)) & M52,
            ((w2 >> 28) | (w3 << 36)) & M52,
            w3 >> 16,
        ];
        for (row, x) in l.0.iter_mut().zip(limbs) {
            if let Some(o) = row.get_mut(j) {
                *o = x;
            }
        }
    }
    let v = l.0.each_ref().map(|r| load(r));
    carry(&mul(&v, &C_IN.map(|x| bc(x))))
}

/// Lanes (`R = 2²⁶⁰`, normalised) → coordinates (`R = 2²⁵⁶`, `< p`).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn leave(f: &Fe4) -> [Words; 4] {
    use crate::bigint::{adc, sbb};
    let l = WipedCell(store(&carry(&mul(f, &C_OUT.map(|x| bc(x))))));
    let [l0, l1, l2, l3, l4] = l.0;
    core::array::from_fn(|j| {
        let g = |r: &[u64; 4]| r.get(j).copied().unwrap_or(0);
        let (l0, l1, l2, l3, l4) = (g(&l0), g(&l1), g(&l2), g(&l3), g(&l4));
        // Value < 1.26·p < 2²⁵⁷: one masked subtraction of p.
        let x = [
            l0 | (l1 << 52),
            (l1 >> 12) | (l2 << 40),
            (l2 >> 24) | (l3 << 28),
            (l3 >> 36) | (l4 << 16),
        ];
        let p = [u64::MAX, 0xffff_ffff, 0, 0xffff_ffff_0000_0001];
        let mut d = [0u64; 4];
        let mut bw = 0;
        for ((o, x), p) in d.iter_mut().zip(x).zip(p) {
            (*o, bw) = sbb(x, p, bw);
        }
        (_, bw) = sbb(l4 >> 48, 0, bw);
        // Borrow: x < p, p is added back.
        let m = crate::arch::opaque_u64(bw.wrapping_neg());
        let mut c = 0;
        for (o, p) in d.iter_mut().zip(p) {
            (*o, c) = adc(*o, p & m, c);
        }
        d
    })
}

/// All windows but the last of the Booth multiplication of `ec::point`
/// (width 5, table `P … 16P` read in full, zero digits by masked selection).
///
/// `base`: finite Jacobian point `[X, Y, Z]`; `digits`: pairs (`|digit|`, sign
/// mask) from the least significant window; the top digit is non-zero and
/// positive, and no addition of windows `1 …` is exceptional (proof in
/// `ec::point`). Returns the accumulator `[X, Y, Z]` multiplied by 32 before
/// the last addition and the entry `[X, Y, Z, Z³]` of the last digit, its sign
/// **not** applied (all-zero for a zero digit).
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
pub(crate) fn mul_windows(base: &[Words; 3], digits: &[(u64, u64)]) -> ([Words; 3], [Words; 4]) {
    let zero = _mm256_setzero_si256();
    let [x, y, z] = *base;
    // W = −3Z⁴ of the base point.
    let s = enter(&[x, y, z, z]);
    let zz = carry(&mul(&s, &s));
    let z4 = mul(&zz, &zz);
    let w = norm(&z4.map(|x| _mm256_sub_epi64(_mm256_sub_epi64(zero, x), _mm256_add_epi64(x, x))));
    let p1 = halves(&blend(&s, &w, 0b1000));

    let mut table = WipedCell([Entry::default(); 16]);
    let mut prev = p1;
    for j in 0..16usize {
        // (j + 1)·P: doubling of (j + 1)/2·P for even multiples, j·P + P
        // otherwise (2 ≤ j ≤ 14: never exceptional).
        if j % 2 == 1 {
            if let Some(h) = table.0.get(j / 2) {
                prev = halves(&double_n(&state(&load_entry(h)), 1));
            }
        } else if j > 0 {
            prev = halves(&add(&state(&prev), &p1, zero));
        }
        if let Some(t) = table.0.get_mut(j) {
            *t = store_entry(&prev);
        }
    }

    let mut rest = digits.iter().rev();
    let (top, _) = rest.next().copied().unwrap_or((1, 0));
    let mut acc = state(&lookup(&table.0, top));
    let mut last = (acc, acc);
    let n = rest.len();
    for (i, &(mag, sign)) in rest.enumerate() {
        acc = double_n(&acc, 5);
        let e = lookup(&table.0, mag);
        // `i` and `n` are public.
        if i + 1 == n {
            last = e;
        } else {
            let r = add(&acc, &e, bc(sign));
            // Zero digit: the sum is meaningless, `acc` is kept.
            acc = select(&r, &acc, bc(zero_mask(mag)));
        }
    }
    let a = WipedCell(leave(&acc));
    let [x, y, z, _] = a.0;
    // [X, Y, Z, Z³].
    let e = blend(&last.0, &last.1, 0b0011);
    let q = WipedCell(leave(&merge::<0b01_01_01_01, 0b1000>(&e, &last.0)));
    ([x, y, z], q.0)
}

/// Stored entry → halves.
#[inline]
#[target_feature(enable = "avx2")]
fn load_entry(e: &Entry) -> Halves {
    let half = |lo: bool| {
        e.0.each_ref().map(|r| {
            let [a, b, c, d, e, f, g, h] = *r;
            load(&if lo { [a, b, c, d] } else { [e, f, g, h] })
        })
    };
    (half(true), half(false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::field::Field;

    /// `p` in 64-bit words.
    const PW: Words = [u64::MAX, 0xffff_ffff, 0, 0xffff_ffff_0000_0001];

    /// Four pseudo-random or extreme reduced values.
    fn values(st: &mut u64, round: usize) -> [Words; 4] {
        core::array::from_fn(|j| match (round + j) % 7 {
            0 => [0; 4],
            1 => [PW[0] - 1, PW[1], PW[2], PW[3]],
            2 => [1, 0, 0, 0],
            _ => {
                let mut w = core::array::from_fn(|_| {
                    *st ^= *st << 13;
                    *st ^= *st >> 7;
                    *st ^= *st << 17;
                    *st
                });
                w[3] >>= 1;
                w
            }
        })
    }

    /// Checks the bounds of a normalised element and returns its lanes.
    #[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
    fn checked(f: &Fe4) -> [Words; 4] {
        for (i, l) in store(f).iter().enumerate() {
            for x in l {
                // Value < 2.01·p: top limb below 2.01·2⁴⁸.
                assert!(*x < if i == 4 { 0x2_0300_0000_0000 } else { 1 << 52 });
            }
        }
        leave(f)
    }

    /// Conversions, product (operands up to `2.01·p`), `norm` of signed
    /// extreme limbs, against `ec::field`.
    #[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
    fn field_ops() {
        let f = Field::new(PW);
        let mut st = 0x1122_3344_5566_7788u64;
        for round in 0..20_000 {
            let (a, b) = (values(&mut st, round), values(&mut st, round / 7));
            let (va, vb) = (enter(&a), enter(&b));
            assert_eq!(checked(&va), a);
            // Same values through `norm`: representatives above p.
            let (na, nb) = (norm(&va), norm(&vb));
            assert_eq!(checked(&na), a);
            let want: [Words; 4] = core::array::from_fn(|j| f.mul(&a[j], &b[j]));
            for (x, y) in [(&va, &vb), (&na, &vb), (&na, &nb)] {
                assert_eq!(checked(&carry(&mul(x, y))), want);
            }
            // −(a·b) and 16·(a·b) from unnormalised columns.
            let z = _mm256_setzero_si256();
            let ab = mul(&na, &nb);
            let neg = norm(&ab.map(|x| _mm256_sub_epi64(z, x)));
            assert_eq!(checked(&neg), want.map(|w| f.neg(&w)));
            let x16 = norm(&ab.map(|x| _mm256_slli_epi64::<4>(x)));
            let by16 = want.map(|w| (0..4).fold(w, |t, _| f.add(&t, &t)));
            assert_eq!(checked(&x16), by16);
        }
    }

    /// `norm` on every sign pattern of limbs of magnitude `2⁶² − 1`.
    #[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
    fn norm_extremes() {
        let f = Field::new(PW);
        let m = (1i64 << 62) - 1;
        for pat in 0..3usize.pow(5) {
            let mut c = pat;
            let limbs: [i64; 5] = core::array::from_fn(|_| {
                let d = c % 3;
                c /= 3;
                [-m, 0, m][d]
            });
            // Σ tᵢ·2⁵²ⁱ by Horner, in the Montgomery domain of `Field`.
            let big = f.enter(&[m as u64, 0, 0, 0]);
            let mut want = [0u64; 4];
            for l in limbs.iter().rev() {
                for _ in 0..52 {
                    want = f.add(&want, &want);
                }
                want = match l.signum() {
                    1 => f.add(&want, &big),
                    -1 => f.sub(&want, &big),
                    _ => want,
                };
            }
            let v = norm(&limbs.map(|x| bc(x as u64)));
            // `leave` takes R = 2²⁶⁰ to R = 2²⁵⁶: value·2⁻⁴.
            let mut got = checked(&v)[0];
            for _ in 0..4 {
                got = f.add(&got, &got);
            }
            assert_eq!(f.enter(&got), want, "{limbs:?}");
        }
    }

    #[test]
    fn field_operations_match_reference() {
        if !crate::arch::ed25519_ifma_available() {
            return;
        }
        // SAFETY: AVX-512F, VL and IFMA (hence AVX2) detected above.
        unsafe { field_ops() };
        // SAFETY: idem.
        unsafe { norm_extremes() };
    }
}
