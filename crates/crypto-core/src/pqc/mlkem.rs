//! ML-KEM (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024.
//!
//! Implementation choices (§1.7): FIPS 203 algorithms 3–21 with
//! the arithmetic of the Kyber reference (PQClean, mlkem-native):
//! - signed 16-bit coefficients, products by **Montgomery reduction**
//!   in "high halves" form (Seiler 2018) and 16-bit **Barrett**,
//!   **deferred** reductions in the NTT (bounds in the section
//!   "Arithmetic and NTT"); only 16-bit operations without
//!   division: constant time, and loops vectorised to SSE2 by the
//!   compiler (`pmullw`/`pmulhw`), without architecture-specific
//!   code;
//! - incomplete 7-level NTT (ζ = 17, tables in Montgomery form
//!   computed at compile time); the inverse NTT absorbs the 2⁻¹⁶ factor
//!   of the base products;
//! - binomial sampling by bit counting within a word (`cbd2`,
//!   `cbd3`);
//! - vectors and matrix in **fixed arrays** (`[[Poly; 4]; 4]`), with no
//!   allocation on the encapsulation/decapsulation path; secret
//!   vectors wiped on `Drop` (`SecretVec`); `dk_pke` written directly
//!   into the protected key;
//! - decapsulation with **constant-time implicit rejection** (masked
//!   selection between `K'` and `K̄`), input checks of §7.2/§7.3 (modulus
//!   check of the encapsulation key, `H(ek)` hash of the
//!   decapsulation key).
//!
//! Rejected (measured): 2- or 4-way interleaved Keccak to generate `Â`.
//! In portable Rust (SSE2), the vector form costs more per permutation
//! than the scalar row form (emulated 64-bit rotations); the gain
//! requires AVX2 (phase 2, `arch/`).
//!
//! Validation: tests `ntt_round_trip_and_tables`, `encaps_decaps_round_trip`;
//! `tests/pqc_mlkem.rs` (`mlkem_matches_openssl`,
//! `encaps_key_modulus_check`).

use crate::Error;
use crate::digest::{Sha3_256, Sha3_512, Shake256};
use crate::secret::{SecretArray, SecretBytes, Wiped};
use crate::util::SliceExt;

/// Degree of the polynomials (FIPS 203 §2.4).
const N: usize = 256;
/// Modulus `q = 3329`.
const Q: u32 = 3329;
/// `q` as signed 16-bit.
const QI: i16 = 3329;

/// Polynomial of `R_q` (256 signed coefficients; bounds: see
/// "Arithmetic and NTT").
type Poly = [i16; N];

/// Parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlKemParams {
    /// ML-KEM-512 (category 1).
    MlKem512,
    /// ML-KEM-768 (category 3).
    MlKem768,
    /// ML-KEM-1024 (category 5).
    MlKem1024,
}

impl MlKemParams {
    /// Module rank `k` (FIPS 203 table 2).
    const fn k(self) -> usize {
        match self {
            Self::MlKem512 => 2,
            Self::MlKem768 => 3,
            Self::MlKem1024 => 4,
        }
    }
    /// `η₁` (FIPS 203 table 2).
    const fn eta1(self) -> usize {
        match self {
            Self::MlKem512 => 3,
            _ => 2,
        }
    }
    /// `d_u` (compression of `u`).
    const fn du(self) -> u32 {
        match self {
            Self::MlKem1024 => 11,
            _ => 10,
        }
    }
    /// `d_v` (compression of `v`).
    const fn dv(self) -> u32 {
        match self {
            Self::MlKem1024 => 5,
            _ => 4,
        }
    }

    /// OpenSSL name (`ML-KEM-768`…).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    /// Encapsulation key size (bytes).
    #[must_use]
    pub const fn ek_len(self) -> usize {
        384 * self.k() + 32
    }

    /// Decapsulation key size (bytes).
    #[must_use]
    pub const fn dk_len(self) -> usize {
        768 * self.k() + 96
    }

    /// Ciphertext size (bytes).
    #[must_use]
    pub const fn ct_len(self) -> usize {
        32 * (self.du() as usize * self.k() + self.dv() as usize)
    }
}

// ---------------------------------------------------------------------------
// Arithmetic and NTT
// ---------------------------------------------------------------------------
//
// Representation (Kyber reference implementation, Seiler 2018 "Faster
// AVX2 optimized NTT multiplication for Ring-LWE lattice cryptography"):
// signed 16-bit coefficients, products by Montgomery reduction
// (`R = 2¹⁶`), NTT sums **without reduction** (bounds below),
// Barrett reduction to the centred representative at checkpoints.
// Bounds (`|x|`): NTT input < q; after 7 levels < 8q = 26 632 <
// 2¹⁵; `fqmul` output < q as soon as `|a·b| < q·2¹⁵`; accumulation of
// `k ≤ 4` base products < 8q. Everything is constant time (no
// division, no branch on the coefficients).

/// 7-bit reversal (order of the NTT roots, FIPS 203 §4.3).
const fn bitrev7(x: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 7 {
        r |= ((x >> i) & 1) << (6 - i);
        i += 1;
    }
    r
}

/// `17^e mod q`, evaluated at compile time.
const fn pow17(e: usize) -> u32 {
    let mut r: u32 = 1;
    let mut i = 0;
    while i < e {
        r = r * 17 % Q;
        i += 1;
    }
    r
}

/// `x·2¹⁶ mod q` (Montgomery form), centred representative `(−q/2, q/2]`.
const fn mont_centered(x: u32) -> i16 {
    let m = (x << 16) % Q;
    if m > Q / 2 { m as i16 - QI } else { m as i16 }
}

/// `ζ^BitRev7(i)·2¹⁶ mod q` (NTT roots, Montgomery form).
#[allow(clippy::indexing_slicing)]
pub(crate) const ZETAS: [i16; 128] = {
    let mut z = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        z[i] = mont_centered(pow17(bitrev7(i)));
        i += 1;
    }
    z
};

/// `ζ^(2·BitRev7(i) + 1)·2¹⁶ mod q` (base product, Montgomery form).
#[allow(clippy::indexing_slicing)]
pub(crate) const GAMMAS: [i16; 128] = {
    let mut g = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        g[i] = mont_centered(pow17(2 * bitrev7(i) + 1));
        i += 1;
    }
    g
};

/// `q⁻¹ mod 2¹⁶` (signed).
pub(crate) const QINV: i16 = -3327;

/// Montgomery reduction: `a·2⁻¹⁶ mod q`, output `|r| < q` for
/// `|a| < q·2¹⁵` (test reference for [`fqmul`]).
#[cfg(test)]
fn mont_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV);
    (a.wrapping_sub(i32::from(t) * i32::from(QI)) >> 16) as i16
}

/// Signed high half of the 16 × 16-bit product (`pmulhw` in SSE2).
#[inline(always)]
fn mulhi(a: i16, b: i16) -> i16 {
    ((i32::from(a) * i32::from(b)) >> 16) as i16
}

/// `a·b·2⁻¹⁶ mod q` (`|a·b| < q·2¹⁵`), output `|r| < q`.
///
/// "High halves" form of Montgomery reduction (Seiler 2018):
/// `a·b − t·q ≡ 0 mod 2¹⁶` with `t = (a·b)·q⁻¹ mod 2¹⁶`, hence
/// `(a·b − t·q)/2¹⁶ = hi(a·b) − hi(t·q)` exactly. Only 16-bit
/// operations, which the compiler vectorises to SSE2 (`pmullw`,
/// `pmulhw`) in the NTT loops; same result as the 32-bit Montgomery
/// reduction (`mont_reduce`, test `ntt_round_trip_and_tables`).
#[inline(always)]
fn fqmul(a: i16, b: i16) -> i16 {
    let t = a.wrapping_mul(b).wrapping_mul(QINV);
    mulhi(a, b).wrapping_sub(mulhi(t, QI))
}

/// Barrett reduction to the centred representative `[−(q−1)/2, (q−1)/2]`.
///
/// `⌊(v·a + 2²⁵)/2²⁶⌋ = ⌊(⌊v·a/2¹⁶⌋ + 2⁹)/2¹⁰⌋` (nested integer
/// divisions): 16-bit operations only, vectorisable.
#[inline(always)]
fn barrett(a: i16) -> i16 {
    /// `⌊(2²⁶ + q/2)/q⌋`.
    const V: i16 = (((1 << 26) + QI as i32 / 2) / QI as i32) as i16;
    let t = mulhi(a, V).wrapping_add(1 << 9) >> 10;
    a.wrapping_sub(t.wrapping_mul(QI))
}

/// Canonical representative `[0, q)` of a value `|a| < q` (sign mask).
#[inline(always)]
fn canon(a: i16) -> u16 {
    a.wrapping_add((a >> 15) & QI) as u16
}

/// Barrett reduction of all coefficients.
fn poly_reduce(f: &mut Poly) {
    for x in f.iter_mut() {
        *x = barrett(*x);
    }
}

/// NTT (algorithm 9), in place; reduced output (Barrett).
fn ntt(f: &mut Poly) {
    if !crate::arch::mlkem_ntt_hw(f, false) {
        ntt_portable(f);
    }
}

/// Portable NTT (reference for the AVX-512 and NEON paths,
/// `arch::x86_64::mlkem_ntt`, `arch::aarch64::mlkem_ntt`).
fn ntt_portable(f: &mut Poly) {
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        for blk in f.chunks_exact_mut(2 * len) {
            let zeta = ZETAS.get(i).copied().unwrap_or(0);
            i += 1;
            let (lo, hi) = blk.split_at_mut_clamped(len);
            for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = fqmul(zeta, *b);
                *b = a.wrapping_sub(t);
                *a = a.wrapping_add(t);
            }
        }
        len /= 2;
    }
    poly_reduce(f);
}

/// Inverse NTT (algorithm 10), in place, **multiplied by 2¹⁶**: it
/// compensates the `2⁻¹⁶` factor of the base products that precede it.
/// Input `|x| ≤ q/2` (reduced), output `|x| < q`.
fn inv_ntt(f: &mut Poly) {
    if !crate::arch::mlkem_ntt_hw(f, true) {
        inv_ntt_portable(f);
    }
}

/// Portable inverse NTT (reference for the AVX-512 and NEON paths).
fn inv_ntt_portable(f: &mut Poly) {
    /// `2³²/128 mod q`: `128⁻¹` factor and Montgomery conversion.
    const F: i16 = 1441;
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        for blk in f.chunks_exact_mut(2 * len) {
            let zeta = ZETAS.get(i).copied().unwrap_or(0);
            i -= 1;
            let (lo, hi) = blk.split_at_mut_clamped(len);
            for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = *a;
                *a = barrett(t.wrapping_add(*b));
                *b = fqmul(zeta, b.wrapping_sub(t));
            }
        }
        len *= 2;
    }
    for x in f.iter_mut() {
        *x = fqmul(*x, F);
    }
}

/// Product in the NTT domain (algorithms 11–12), **without reduction**:
/// `acc += f ∘ g · 2⁻¹⁶` (each term < 2q).
fn basemul_acc(acc: &mut Poly, f: &Poly, g: &Poly) {
    for (i, ((a, fp), gp)) in acc
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(f.as_chunks::<2>().0)
        .zip(g.as_chunks::<2>().0)
        .enumerate()
    {
        let gamma = GAMMAS.get(i).copied().unwrap_or(0);
        let c0 = fqmul(fqmul(fp[1], gp[1]), gamma).wrapping_add(fqmul(fp[0], gp[0]));
        let c1 = fqmul(fp[0], gp[1]).wrapping_add(fqmul(fp[1], gp[0]));
        a[0] = a[0].wrapping_add(c0);
        a[1] = a[1].wrapping_add(c1);
    }
}

/// `Σⱼ f[j] ∘ g[j]` (k terms), reduced; `2⁻¹⁶` factor.
fn inner_product(f: &[Poly], g: &[Poly]) -> Poly {
    if let Some(r) = crate::arch::mlkem_inner_hw(f, g) {
        return r;
    }
    inner_product_portable(f, g)
}

/// Portable inner product (reference for the NEON path).
fn inner_product_portable(f: &[Poly], g: &[Poly]) -> Poly {
    let mut acc = [0i16; N];
    for (fj, gj) in f.iter().zip(g) {
        basemul_acc(&mut acc, fj, gj);
    }
    poly_reduce(&mut acc);
    acc
}

/// `a ← a + b` without reduction (bounds are the caller's responsibility).
fn poly_add(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = x.wrapping_add(*y);
    }
}

// ---------------------------------------------------------------------------
// Sampling
// ---------------------------------------------------------------------------

/// SampleNTT (algorithm 7): rejection on SHAKE128(ρ ‖ j ‖ i). The data
/// is public (derived from ρ); output in `[0, q)`.
#[cfg(test)]
fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut x = crate::digest::Shake128::new();
    x.update(rho);
    x.update(&[j, i]);
    let mut reader = x.finalize_xof();
    sample_ntt_from(|b| reader.read(b))
}

/// SampleNTT rejection on a SHAKE128 stream read block by block (`read`).
fn sample_ntt_from(mut read: impl FnMut(&mut [u8; 168])) -> Poly {
    let mut a = [0i16; N];
    let mut n = 0;
    let mut buf = [0u8; 168];
    while n < N {
        read(&mut buf);
        for c in buf.as_chunks::<3>().0 {
            let d1 = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
            let d2 = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
            for d in [d1, d2] {
                if u32::from(d) < Q && n < N {
                    if let Some(slot) = a.get_mut(n) {
                        *slot = d as i16;
                    }
                    n += 1;
                }
            }
        }
    }
    a
}

/// PRF_η(s, b) then SamplePolyCBD_η (algorithm 8), by parallel bit
/// counting within a word (Kyber reference, `cbd2`/`cbd3`): output
/// centred in `[−η, η]`, branch-free.
#[cfg(test)]
fn sample_cbd(s: &[u8; 32], b: u8, eta: usize) -> Poly {
    let mut buf = Wiped::new([0u8; 192]);
    let mut h = Shake256::new();
    h.update(s);
    h.update(&[b]);
    h.finalize_xof_into(buf.0.get_mut(..64 * eta).unwrap_or(&mut []));
    cbd(&buf.0, eta)
}

/// PRF_η(s, bᵢ) then SamplePolyCBD_η for each `(bᵢ, ηᵢ)` of `jobs` (at
/// most 8): the SHAKE256(s ‖ bᵢ) XOFs in **one batch** (8-way Keccak,
/// `digest::sha3::shake_batch`, 2 blocks of 136 bytes ≥ 64·η), same
/// bytes as separate XOFs. Seeds and streams (secret) wiped.
fn sample_cbd_batch(s: &[u8; 32], jobs: &[(u8, usize)], out: &mut [Poly]) {
    let mut seeds = Wiped::new([0u8; 33 * 8]);
    for ((b, _), sd) in jobs.iter().zip(seeds.0.as_chunks_mut::<33>().0.iter_mut()) {
        crate::util::copy_at(sd, 0, s);
        sd[32] = *b;
    }
    let refs: Vec<&[u8]> = seeds
        .0
        .as_chunks::<33>()
        .0
        .iter()
        .take(jobs.len())
        .map(|sd| sd.as_slice())
        .collect();
    let mut buf = Wiped::new([0u8; 192]);
    for ((x, (_, eta)), o) in crate::digest::sha3::shake_batch::<136>(&refs, 2)
        .iter_mut()
        .zip(jobs)
        .zip(out.iter_mut())
    {
        x.read(buf.0.get_mut(..64 * eta).unwrap_or(&mut []));
        *o = cbd(&buf.0, *eta);
    }
}

/// SamplePolyCBD_η (algorithm 8) of the first `64·η` bytes of `buf`.
fn cbd(buf: &[u8; 192], eta: usize) -> Poly {
    let buf = Wiped::new(*buf);
    let mut f = [0i16; N];
    if eta == 2 {
        // 4 bytes → 8 coefficients; x = b₄ᵢ + b₄ᵢ₊₁, y = b₄ᵢ₊₂ + b₄ᵢ₊₃.
        for (c, out) in buf
            .0
            .as_chunks::<4>()
            .0
            .iter()
            .zip(f.as_chunks_mut::<8>().0)
        {
            let t = u32::from_le_bytes(*c);
            let d = (t & 0x5555_5555) + ((t >> 1) & 0x5555_5555);
            for (j, o) in out.iter_mut().enumerate() {
                let x = ((d >> (4 * j)) & 3) as i16;
                let y = ((d >> (4 * j + 2)) & 3) as i16;
                *o = x - y;
            }
        }
    } else {
        // 3 bytes → 4 coefficients of 6 bits.
        for (c, out) in buf
            .0
            .as_chunks::<3>()
            .0
            .iter()
            .zip(f.as_chunks_mut::<4>().0)
        {
            let t = u32::from(c[0]) | (u32::from(c[1]) << 8) | (u32::from(c[2]) << 16);
            let d = (t & 0x0024_9249) + ((t >> 1) & 0x0024_9249) + ((t >> 2) & 0x0024_9249);
            for (j, o) in out.iter_mut().enumerate() {
                let x = ((d >> (6 * j)) & 7) as i16;
                let y = ((d >> (6 * j + 3)) & 7) as i16;
                *o = x - y;
            }
        }
    }
    f
}

// ---------------------------------------------------------------------------
// Encodings and compression
// ---------------------------------------------------------------------------

/// ByteEncode_d (algorithm 5) of values in `[0, 2^d)` (or `[0, q)`, d = 12).
fn byte_encode(f: &[u16; N], d: u32, out: &mut [u8]) {
    let mut acc = 0u64;
    let mut nbits = 0u32;
    let mut o = out.iter_mut();
    for &c in f {
        acc |= u64::from(c) << nbits;
        nbits += d;
        while nbits >= 8 {
            if let Some(b) = o.next() {
                *b = acc as u8;
            }
            acc >>= 8;
            nbits -= 8;
        }
    }
}

/// ByteEncode₁₂ of a reduced polynomial (`|x| < q`).
fn encode12(f: &Poly, out: &mut [u8]) {
    byte_encode(&f.map(canon), 12, out);
}

/// ByteDecode_d (algorithm 6); for d = 12, values reduced modulo q
/// (masked subtraction).
fn byte_decode(b: &[u8], d: u32) -> [u16; N] {
    let mut f = [0u16; N];
    let mut acc = 0u64;
    let mut nbits = 0u32;
    let mut bytes = b.iter();
    let mask = (1u64 << d) - 1;
    for c in f.iter_mut() {
        while nbits < d {
            acc |= u64::from(bytes.next().copied().unwrap_or(0)) << nbits;
            nbits += 8;
        }
        let v = (acc & mask) as u32;
        acc >>= d;
        nbits -= d;
        *c = if d == 12 {
            let r = v.wrapping_sub(Q);
            (r.wrapping_add((r >> 31).wrapping_neg() & Q)) as u16
        } else {
            v as u16
        };
    }
    f
}

/// ByteDecode₁₂ into a polynomial (`[0, q)`).
fn decode12(b: &[u8]) -> Poly {
    byte_decode(b, 12).map(|x| x as i16)
}

/// Compress_d: `⌈(2^d/q)·x⌋ mod 2^d` (`x` reduced, `|x| < q`).
#[inline(always)]
fn compress(x: i16, d: u32) -> u16 {
    let v = ((u32::from(canon(x)) << d) + Q / 2) / Q;
    (v & ((1 << d) - 1)) as u16
}

/// Decompress_d: `⌈(q/2^d)·y⌋`.
#[inline(always)]
fn decompress(y: u16, d: u32) -> i16 {
    ((u32::from(y) * Q + (1 << (d - 1))) >> d) as i16
}

// ---------------------------------------------------------------------------
// Internal K-PKE and ML-KEM
// ---------------------------------------------------------------------------

/// Vector of `k ≤ 4` polynomials (fixed array, no allocation).
type PolyVec = [Poly; 4];

/// Matrix `Â` (`a[i][j]`, `k × k` used).
type Matrix = [PolyVec; 4];

/// **Secret** polynomial vector (ŝ, ê, y, e₁…), wiped on `Drop`.
struct SecretVec(PolyVec);

impl SecretVec {
    /// Zero vector.
    fn zeroed() -> Self {
        Self([[0; N]; 4])
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        crate::sys::zeroize(self.0.as_flattened_mut());
    }
}

/// 8 secret polynomials (outputs of a CBD batch), wiped on `Drop`.
struct SecretVec8([Poly; 8]);

impl SecretVec8 {
    /// Zero vector.
    fn zeroed() -> Self {
        Self([[0; N]; 8])
    }
}

impl Drop for SecretVec8 {
    fn drop(&mut self) {
        crate::sys::zeroize(self.0.as_flattened_mut());
    }
}

/// Matrix Â (k × k): `a[i][j] = SampleNTT(ρ ‖ j ‖ i)`. The k² SHAKE128
/// XOFs are computed in batches of 8 (`digest::sha3::shake_batch`,
/// 8-way Keccak), 3 blocks ahead (504 bytes; ≈ 474 on average
/// suffice), any remainder through the continued sponge: same bytes
/// as separate XOFs.
fn gen_matrix(rho: &[u8; 32], k: usize) -> Box<Matrix> {
    let mut a = Box::new([[[0i16; N]; 4]; 4]);
    let seeds: Vec<[u8; 34]> = (0..k * k)
        .map(|t| {
            let mut s = [0u8; 34];
            crate::util::copy_at(&mut s, 0, rho);
            s[32] = (t % k) as u8;
            s[33] = (t / k) as u8;
            s
        })
        .collect();
    let refs: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
    let mut readers = crate::digest::sha3::shake_batch::<168>(&refs, 3).into_iter();
    for row in a.iter_mut().take(k) {
        for aij in row.iter_mut().take(k) {
            if let Some(mut r) = readers.next() {
                *aij = sample_ntt_from(|b| r.read(b));
            }
        }
    }
    a
}

/// Expanded form of an encapsulation key, computed **once** at
/// key creation (FIPS 203 §3.3 allows this precomputation; OpenSSL does
/// the same): matrix `Â`, decoded vector `t̂` and `H(ek)`. Public
/// data; saves ~45 Keccak permutations on each encapsulation.
#[derive(Clone)]
struct Expanded {
    /// `Â`, `a[i][j]`.
    a: Box<Matrix>,
    /// Decoded `t̂` (`[0, q)`).
    t: PolyVec,
    /// `H(ek)`.
    h: [u8; 32],
}

impl Expanded {
    /// Expands `ek` (size already checked), reusing `Â` if provided.
    fn new(p: MlKemParams, ek: &[u8], a: Option<Box<Matrix>>) -> Self {
        let k = p.k();
        let mut t = [[0i16; N]; 4];
        for (i, ti) in t.iter_mut().enumerate().take(k) {
            *ti = decode12(ek.get(384 * i..384 * (i + 1)).unwrap_or(&[]));
        }
        let a = a.unwrap_or_else(|| {
            let mut rho = [0u8; 32];
            rho.copy_clamped(ek.get(384 * k..).unwrap_or(&[0; 32]));
            gen_matrix(&rho, k)
        });
        Self {
            a,
            t,
            h: Sha3_256::digest(ek),
        }
    }
}

/// K-PKE.KeyGen (algorithm 13); writes `dk_pke` (384·k bytes) into
/// `dk` — directly into the protected decapsulation key, without an
/// intermediate container — and returns (ek, Â).
fn kpke_keygen(p: MlKemParams, d: &[u8; 32], dk: &mut [u8]) -> (Vec<u8>, Box<Matrix>) {
    let k = p.k();
    let mut gin = Wiped::new([0u8; 33]);
    gin.0[..32].copy_clamped(d);
    gin.0[32] = k as u8;
    let g = Wiped::new(Sha3_512::digest(&gin.0));
    let mut rho = [0u8; 32];
    rho.copy_clamped(&g.0[..32]);
    let mut sigma = Wiped::new([0u8; 32]);
    sigma.0.copy_clamped(&g.0[32..]);
    let a = gen_matrix(&rho, k);
    let mut s = SecretVec::zeroed();
    let mut e = SecretVec::zeroed();
    let jobs: Vec<(u8, usize)> = (0..2 * k as u8).map(|b| (b, p.eta1())).collect();
    let mut se = SecretVec8::zeroed();
    sample_cbd_batch(&sigma.0, &jobs, &mut se.0);
    for (x, src) in
        s.0.iter_mut()
            .take(k)
            .chain(e.0.iter_mut().take(k))
            .zip(se.0.iter())
    {
        *x = *src;
        ntt(x);
    }
    let mut ek = vec![0u8; p.ek_len()];
    for i in 0..k {
        let row = a.get(i).map_or(&[][..], |r| r.get(..k).unwrap_or(&[]));
        let mut t = inner_product(row, s.0.get(..k).unwrap_or(&[]));
        // Compensates the 2⁻¹⁶ factor of the base products: ×2³² mod q.
        for x in t.iter_mut() {
            *x = fqmul(*x, 1353);
        }
        if let Some(ei) = e.0.get(i) {
            poly_add(&mut t, ei);
        }
        poly_reduce(&mut t);
        encode12(&t, ek.get_mut(384 * i..384 * (i + 1)).unwrap_or(&mut []));
        if let Some(si) = s.0.get(i) {
            encode12(si, dk.get_mut(384 * i..384 * (i + 1)).unwrap_or(&mut []));
        }
    }
    if let Some(tail) = ek.get_mut(384 * k..) {
        tail.copy_clamped(&rho);
    }
    (ek, a)
}

/// K-PKE.Encrypt (algorithm 14), on the expanded key.
fn kpke_encrypt(p: MlKemParams, x: &Expanded, m: &[u8; 32], r: &[u8; 32]) -> Vec<u8> {
    let k = p.k();
    let mut y = SecretVec::zeroed();
    let mut e1 = SecretVec::zeroed();
    let mut e2 = SecretVec::zeroed();
    // y (η₁), e₁ and e₂ (η₂ = 2): 2k + 1 ≤ 9 XOFs; batches of at most 8.
    let jobs: Vec<(u8, usize)> = (0..=2 * k as u8)
        .map(|b| (b, if usize::from(b) < k { p.eta1() } else { 2 }))
        .collect();
    let mut all = SecretVec8::zeroed();
    let (first, rest) = jobs.split_at(jobs.len().min(8));
    sample_cbd_batch(r, first, &mut all.0);
    if let Some((b, eta)) = rest.first() {
        // k = 4: ninth XOF alone.
        let mut one = SecretVec8::zeroed();
        sample_cbd_batch(r, &[(*b, *eta)], &mut one.0);
        e2.0[0] = one.0[0];
    } else if let Some(src) = all.0.get(2 * k) {
        e2.0[0] = *src;
    }
    for (dst, src) in y.0.iter_mut().take(k).zip(all.0.iter()) {
        *dst = *src;
        ntt(dst);
    }
    for (dst, src) in e1.0.iter_mut().take(k).zip(all.0.iter().skip(k)) {
        *dst = *src;
    }
    let y = y.0.get(..k).unwrap_or(&[]);
    let (du, dv) = (p.du(), p.dv());
    let mut c = vec![0u8; p.ct_len()];
    let ulen = 32 * du as usize;
    // Column i of Â (Âᵀ·y): a[j][i] for j < k.
    let mut col = [[0i16; N]; 4];
    let mut u = SecretVec::zeroed();
    for i in 0..k {
        for (cj, row) in col.iter_mut().zip(x.a.iter()).take(k) {
            *cj = row.get(i).copied().unwrap_or([0; N]);
        }
        let ui = &mut u.0[0];
        *ui = inner_product(col.get(..k).unwrap_or(&[]), y);
        inv_ntt(ui);
        if let Some(e) = e1.0.get(i) {
            poly_add(ui, e);
        }
        poly_reduce(ui);
        byte_encode(
            &ui.map(|v| compress(v, du)),
            du,
            c.get_mut(ulen * i..ulen * (i + 1)).unwrap_or(&mut []),
        );
    }
    let v = &mut u.0[1];
    *v = inner_product(x.t.get(..k).unwrap_or(&[]), y);
    inv_ntt(v);
    poly_add(v, &e2.0[0]);
    let mu = byte_decode(m, 1).map(|b| decompress(b, 1));
    poly_add(v, &mu);
    poly_reduce(v);
    byte_encode(
        &v.map(|t| compress(t, dv)),
        dv,
        c.get_mut(ulen * k..).unwrap_or(&mut []),
    );
    c
}

/// K-PKE.Decrypt (algorithm 15).
fn kpke_decrypt(p: MlKemParams, dk_pke: &[u8], c: &[u8]) -> [u8; 32] {
    let k = p.k();
    let (du, dv) = (p.du(), p.dv());
    let ulen = 32 * du as usize;
    let mut w = SecretVec::zeroed();
    let mut s = SecretVec::zeroed();
    let mut u = [[0i16; N]; 4];
    for i in 0..k {
        if let Some(ui) = u.get_mut(i) {
            *ui = byte_decode(c.get(ulen * i..ulen * (i + 1)).unwrap_or(&[]), du)
                .map(|x| decompress(x, du));
            ntt(ui);
        }
        if let Some(si) = s.0.get_mut(i) {
            *si = decode12(dk_pke.get(384 * i..384 * (i + 1)).unwrap_or(&[]));
        }
    }
    w.0[1] = inner_product(s.0.get(..k).unwrap_or(&[]), u.get(..k).unwrap_or(&[]));
    inv_ntt(&mut w.0[1]);
    w.0[0] = byte_decode(c.get(ulen * k..).unwrap_or(&[]), dv).map(|x| decompress(x, dv));
    let [w0, w1, ..] = &mut w.0;
    for (x, y) in w0.iter_mut().zip(w1.iter()) {
        *x = barrett(x.wrapping_sub(*y));
    }
    let bits = w0.map(|x| compress(x, 1));
    let mut m = [0u8; 32];
    byte_encode(&bits, 1, &mut m);
    m
}

/// Modulus check of `ek` (FIPS 203 §7.2): identical re-encoding.
fn ek_is_valid(p: MlKemParams, ek: &[u8]) -> bool {
    let k = p.k();
    ek.len() == p.ek_len()
        && (0..k).all(|i| {
            let chunk = ek.get(384 * i..384 * (i + 1)).unwrap_or(&[]);
            let mut re = [0u8; 384];
            byte_encode(&byte_decode(chunk, 12), 12, &mut re);
            re.as_slice() == chunk
        })
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Encapsulation key (public).
#[derive(Clone)]
pub struct MlKemEncapsKey {
    /// Parameter set.
    params: MlKemParams,
    /// Encoded encapsulation key (validated, FIPS 203 §7.2).
    ek: Vec<u8>,
    /// Expanded form (precomputation).
    exp: Expanded,
}

impl PartialEq for MlKemEncapsKey {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params && self.ek == other.ek
    }
}

impl Eq for MlKemEncapsKey {}

impl MlKemEncapsKey {
    /// Imports an encapsulation key and applies the modulus check
    /// of FIPS 203 §7.2.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the size or the modulus is incorrect.
    pub fn from_bytes(params: MlKemParams, ek: &[u8]) -> Result<Self, Error> {
        if !ek_is_valid(params, ek) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            params,
            ek: ek.to_vec(),
            exp: Expanded::new(params, ek, None),
        })
    }

    /// Key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.ek
    }

    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> MlKemParams {
        self.params
    }

    /// Encapsulation (algorithm 20) with fresh randomness `m`; returns
    /// (ciphertext, 32-byte shared secret).
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SecretArray<32>), Error> {
        crate::selftest::gate(crate::selftest::Family::MlKem)?;
        let mut m = SecretArray::<32>::zeroed();
        crate::rand::priv_bytes(m.expose_secret_mut())?;
        Ok(self.encaps_internal(m.expose_secret()))
    }

    /// Deterministic encapsulation (`ML-KEM.Encaps_internal`, OpenSSL's
    /// `ikme` parameter). **Not a production API**: hidden from the
    /// documentation, kept public only for the validation tests (ACVP-style
    /// vectors, differential oracles); a reused `m` reuses the shared secret.
    /// Goes through the ML-KEM self-test gate like [`Self::encapsulate`].
    ///
    /// # Errors
    ///
    /// [`Error::SelfTestFailed`] (module error state).
    #[doc(hidden)]
    pub fn encapsulate_deterministic(
        &self,
        m: &[u8; 32],
    ) -> Result<(Vec<u8>, SecretArray<32>), Error> {
        crate::selftest::gate(crate::selftest::Family::MlKem)?;
        Ok(self.encaps_internal(m))
    }

    /// `ML-KEM.Encaps_internal` (FIPS 203 algorithm 17), without gate.
    pub(crate) fn encaps_internal(&self, m: &[u8; 32]) -> (Vec<u8>, SecretArray<32>) {
        // Stack wiped on exit (all paths), the frame of the closure included.
        crate::secret::scrubbed::<{ crate::secret::SCRUB_LARGE }, _>(|| {
            let mut gin = Wiped::new([0u8; 64]);
            gin.0[..32].copy_clamped(m);
            gin.0[32..].copy_clamped(&self.exp.h);
            let g = Wiped::new(Sha3_512::digest(&gin.0));
            let mut key = SecretArray::<32>::zeroed();
            key.expose_secret_mut().copy_clamped(&g.0[..32]);
            let mut r = Wiped::new([0u8; 32]);
            r.0.copy_clamped(&g.0[32..]);
            let c = kpke_encrypt(self.params, &self.exp, m, &r.0);
            (c, key)
        })
    }
}

impl core::fmt::Debug for MlKemEncapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlKemEncapsKey({})", self.params.name())
    }
}

/// Decapsulation key (secret), with its seed `(d, z)` if known.
pub struct MlKemDecapsKey {
    /// Parameter set.
    params: MlKemParams,
    /// Encoded decapsulation key, in protected memory.
    dk: SecretBytes,
    /// Seed `d ‖ z` if the key was derived from it.
    seed: Option<SecretArray<64>>,
    /// Expanded form of `ek` (public), for re-encapsulation.
    exp: Expanded,
}

impl MlKemDecapsKey {
    /// Generates a key pair (random seed `d ‖ z`).
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate(params: MlKemParams) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::MlKem)?;
        let mut seed = SecretArray::<64>::zeroed();
        crate::rand::priv_bytes(seed.expose_secret_mut())?;
        let key = Self::from_seed(params, seed.expose_secret());
        if crate::selftest::full_pct() {
            // PCT (FIPS 203 §7.1, IG 10.3.A): encapsulation then decapsulation.
            let (ct, ss) = key.encaps_key().encapsulate()?;
            let back = key.decapsulate(&ct)?;
            crate::selftest::pct(crate::ct::eq(back.expose_secret(), ss.expose_secret()))?;
        }
        Ok(key)
    }

    /// Deterministic derivation from the seed `d ‖ z` (64 bytes), like
    /// `ML-KEM.KeyGen_internal` and OpenSSL's `seed` parameter.
    #[must_use]
    pub fn from_seed(params: MlKemParams, seed: &[u8; 64]) -> Self {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        let mut d = Wiped::new([0u8; 32]);
        d.0.copy_clamped(&seed[..32]);
        let mut dk = SecretBytes::zeroed(params.dk_len());
        let k = params.k();
        let (ek, a) = kpke_keygen(
            params,
            &d.0,
            dk.expose_secret_mut().get_mut(..384 * k).unwrap_or(&mut []),
        );
        let exp = Expanded::new(params, &ek, Some(a));
        let h = exp.h;
        {
            let out = dk.expose_secret_mut();
            out.get_mut(384 * k..768 * k + 32)
                .unwrap_or(&mut [])
                .copy_clamped(&ek);
            out.get_mut(768 * k + 32..768 * k + 64)
                .unwrap_or(&mut [])
                .copy_clamped(&h);
            out.get_mut(768 * k + 64..)
                .unwrap_or(&mut [])
                .copy_clamped(&seed[32..]);
        }
        Self {
            params,
            dk,
            seed: Some(SecretArray::new(*seed)),
            exp,
        }
    }

    /// Imports an expanded decapsulation key and applies the hash
    /// check of FIPS 203 §7.3 (stored `H(ek)` = recomputed).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the size or the hash is incorrect.
    pub fn from_bytes(params: MlKemParams, dk: &[u8]) -> Result<Self, Error> {
        let k = params.k();
        if dk.len() != params.dk_len() {
            return Err(Error::InvalidInput);
        }
        let ek = dk.get(384 * k..768 * k + 32).unwrap_or(&[]);
        let h = dk.get(768 * k + 32..768 * k + 64).unwrap_or(&[]);
        if !crate::ct::eq(&Sha3_256::digest(ek), h) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            params,
            dk: SecretBytes::from_slice(dk),
            seed: None,
            exp: Expanded::new(params, ek, None),
        })
    }

    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> MlKemParams {
        self.params
    }

    /// Associated encapsulation key.
    #[must_use]
    pub fn encaps_key(&self) -> MlKemEncapsKey {
        let k = self.params.k();
        MlKemEncapsKey {
            params: self.params,
            ek: self
                .dk
                .expose_secret()
                .get(384 * k..768 * k + 32)
                .unwrap_or(&[])
                .to_vec(),
            exp: self.exp.clone(),
        }
    }

    /// Expanded decapsulation key (secret).
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        self.dk.duplicate()
    }

    /// Seed `d ‖ z` if the key was derived from it.
    #[must_use]
    pub fn seed(&self) -> Option<SecretArray<64>> {
        self.seed.as_ref().map(SecretArray::duplicate)
    }

    /// Decapsulation (algorithm 21) with implicit rejection: an invalid ciphertext
    /// yields a pseudo-random secret `J(z ‖ c)`, without error.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the ciphertext does not have the right size.
    pub fn decapsulate(&self, c: &[u8]) -> Result<SecretArray<32>, Error> {
        // Stack wiped on exit (all paths), the frame of the closure included.
        crate::secret::scrubbed::<{ crate::secret::SCRUB_LARGE }, _>(|| {
            crate::selftest::gate(crate::selftest::Family::MlKem)?;
            let p = self.params;
            let k = p.k();
            if c.len() != p.ct_len() {
                return Err(Error::InvalidLength);
            }
            let dk = self.dk.expose_secret();
            let dk_pke = dk.get(..384 * k).unwrap_or(&[]);
            let h = dk.get(768 * k + 32..768 * k + 64).unwrap_or(&[]);
            let z = dk.get(768 * k + 64..).unwrap_or(&[]);
            let m = Wiped::new(kpke_decrypt(p, dk_pke, c));
            let mut gin = Wiped::new([0u8; 64]);
            gin.0[..32].copy_clamped(&m.0);
            gin.0[32..].copy_clamped(h);
            let g = Wiped::new(Sha3_512::digest(&gin.0));
            let mut r = Wiped::new([0u8; 32]);
            r.0.copy_clamped(&g.0[32..]);
            // K̄ = J(z ‖ c)
            let mut kbar = Wiped::new([0u8; 32]);
            let mut j = Shake256::new();
            j.update(z);
            j.update(c);
            j.finalize_xof_into(&mut kbar.0);
            let c2 = kpke_encrypt(p, &self.exp, &m.0, &r.0);
            let same = crate::ct::eq(&c2, c);
            let mask = 0u8.wrapping_sub(u8::from(same));
            let mut key = SecretArray::<32>::zeroed();
            for ((o, &a), &b) in key
                .expose_secret_mut()
                .iter_mut()
                .zip(&g.0[..32])
                .zip(&kbar.0)
            {
                *o = (a & mask) | (b & !mask);
            }
            Ok(key)
        })
    }
}

impl core::fmt::Debug for MlKemDecapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlKemDecapsKey({}, ..)", self.params.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hardware NTT and inverse NTT (AVX-512BW if available)
    /// identical bit for bit to the portable ones: random inputs in the
    /// domain of each caller (`|x| ≤ q` forward, reduced for the
    /// inverse), extremes, round trips.
    /// After a decapsulation, the stack holds no word of the shared secret,
    /// of the decapsulation key nor of the implicit rejection value `z`.
    #[test]
    fn decapsulation_leaves_no_secret_on_the_stack() {
        for ps in [MlKemParams::MlKem768, MlKemParams::MlKem1024] {
            let k = MlKemDecapsKey::generate(ps).unwrap();
            let (c, _) = k.encaps_key().encapsulate().unwrap();
            let left = crate::sys::stack_probe::residue(|| {
                assert!(k.decapsulate(&c).is_ok());
            });
            let bytes = |b: &[u8]| {
                let w = b.as_chunks::<8>().0;
                w.iter()
                    .filter(|w| left.contains(&u64::from_le_bytes(**w)))
                    .count()
            };
            let ss = k.decapsulate(&c).unwrap();
            let dk = k.to_bytes();
            let dk = dk.expose_secret();
            assert_eq!(
                [
                    bytes(ss.expose_secret()),
                    bytes(&dk[..384 * ps.k()]),
                    bytes(&dk[dk.len() - 32..])
                ],
                [0; 3],
                "{ps:?}: words of the shared secret, s, z left on the stack"
            );
        }
    }

    #[test]
    fn ntt_hw_matches_portable() {
        let mut x = 0x1357_9bdf_2468_ace0u64;
        let mut rnd = move |m: i16| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            ((x % (2 * m as u64 + 1)) as i16) - m
        };
        let mut cases: Vec<Poly> = vec![[0; N], [QI; N], [-QI; N], [QI / 2; N]];
        for _ in 0..400 {
            cases.push(core::array::from_fn(|_| rnd(QI)));
        }
        for c in &cases {
            let (mut a, mut b) = (*c, *c);
            ntt(&mut a);
            ntt_portable(&mut b);
            assert_eq!(a, b, "NTT");
            let mut r = *c;
            poly_reduce(&mut r);
            let (mut a, mut b) = (r, r);
            inv_ntt(&mut a);
            inv_ntt_portable(&mut b);
            assert_eq!(a, b, "inverse NTT");
        }
    }

    /// Extremes of the input domain `[−b, b]`: constant, alternating (with
    /// every period of the NTT levels) and single non-zero coefficients.
    fn extremes(b: i16) -> Vec<Poly> {
        let mut v: Vec<Poly> = vec![[b; N], [-b; N]];
        for l in 0..8 {
            v.push(core::array::from_fn(
                |i| {
                    if (i >> l) & 1 == 0 { b } else { -b }
                },
            ));
            v.push(core::array::from_fn(
                |i| {
                    if (i >> l) & 1 == 0 { -b } else { b }
                },
            ));
        }
        for i in 0..N {
            for x in [1, b, -b] {
                v.push(core::array::from_fn(|j| if i == j { x } else { 0 }));
            }
        }
        v
    }

    /// Hardware NTT and inverse NTT identical to the portable ones on the
    /// extremes of their domains, and round trip. On aarch64, the NEON kernels
    /// must be the ones that run.
    #[test]
    fn ntt_hw_extremes() {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        assert!(crate::arch::mlkem_ntt_hw(&mut [0; N], false));
        for c in extremes(QI) {
            let (mut a, mut b) = (c, c);
            ntt(&mut a);
            ntt_portable(&mut b);
            assert_eq!(a, b, "NTT");
            inv_ntt(&mut a);
            for (x, y) in c.iter().zip(&a) {
                assert_eq!(barrett(fqmul(*y, 1)), barrett(*x), "round trip");
            }
        }
        for c in extremes((QI - 1) / 2) {
            let (mut a, mut b) = (c, c);
            inv_ntt(&mut a);
            inv_ntt_portable(&mut b);
            assert_eq!(a, b, "inverse NTT");
        }
    }

    /// Hardware inner product identical to the portable one: 0 to 4 terms,
    /// random operands `|x| < q` and extremes.
    #[test]
    fn inner_hw_matches_portable() {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        assert!(crate::arch::mlkem_inner_hw(&[[0; N]], &[[0; N]]).is_some());
        let mut x = 0x0bad_cafe_1234_5678u64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % (2 * u64::from(Q) - 1)) as i16 - (QI - 1)
        };
        let ext = extremes(QI - 1);
        for k in 0..=4usize {
            for _ in 0..200 {
                let f: Vec<Poly> = (0..k).map(|_| core::array::from_fn(|_| rnd())).collect();
                let g: Vec<Poly> = (0..k).map(|_| core::array::from_fn(|_| rnd())).collect();
                assert_eq!(inner_product(&f, &g), inner_product_portable(&f, &g));
            }
            for a in ext.iter().take(18) {
                for b in &ext {
                    let (f, g) = (vec![*a; k], vec![*b; k]);
                    assert_eq!(inner_product(&f, &g), inner_product_portable(&f, &g));
                }
            }
        }
    }

    /// Batched CBD ≡ separate PRF + CBD (η = 2 and 3, 1 to 8 jobs).
    #[test]
    fn cbd_batch_matches_single() {
        let seed: [u8; 32] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        for n in 1..=8usize {
            for eta in [2usize, 3] {
                let jobs: Vec<(u8, usize)> = (0..n as u8)
                    .map(|b| (b * 3 + 1, if b % 2 == 0 { eta } else { 2 }))
                    .collect();
                let mut out = [[0i16; N]; 8];
                sample_cbd_batch(&seed, &jobs, &mut out);
                for ((b, e), o) in jobs.iter().zip(&out) {
                    assert_eq!(*o, sample_cbd(&seed, *b, *e));
                }
            }
        }
    }

    #[test]
    fn ntt_round_trip_and_tables() {
        // Values of the `zetas` table of the Kyber reference (Montgomery).
        assert_eq!(&ZETAS[..4], &[-1044, -758, -359, -1517]);
        assert_eq!(GAMMAS[0], mont_centered(17));
        // NTT then inverse NTT: identity up to the 2¹⁶ factor.
        let f: Poly = core::array::from_fn(|i| (i * 13 % 3329) as i16 - 1664);
        let mut g = f;
        ntt(&mut g);
        inv_ntt(&mut g);
        for (a, b) in f.iter().zip(&g) {
            assert_eq!(canon(barrett(fqmul(*b, 1))), canon(barrett(*a)));
        }
        // Montgomery and Barrett against exact arithmetic.
        for a in (-26_632i32..=26_632).step_by(7) {
            let r = barrett(a as i16);
            assert!(r.abs() <= 1664);
            assert_eq!(i32::from(canon(r)), a.rem_euclid(3329));
            for b in [-1664i32, -1, 0, 1, 1353, 1664, 3328] {
                let r = i32::from(fqmul(a as i16, b as i16));
                assert_eq!(r, i32::from(mont_reduce(a * b)));
                assert!(r.abs() < 3329);
                assert_eq!((r * 65536 - a * b).rem_euclid(3329), 0);
            }
        }
    }

    #[test]
    fn encaps_decaps_round_trip() {
        for p in [
            MlKemParams::MlKem512,
            MlKemParams::MlKem768,
            MlKemParams::MlKem1024,
        ] {
            let dk = MlKemDecapsKey::generate(p).unwrap();
            let ek = dk.encaps_key();
            assert_eq!(ek.as_bytes().len(), p.ek_len());
            let (c, k1) = ek.encapsulate().unwrap();
            assert_eq!(c.len(), p.ct_len());
            let k2 = dk.decapsulate(&c).unwrap();
            assert_eq!(k1.expose_secret(), k2.expose_secret());
            let mut bad = c.clone();
            bad[5] ^= 1;
            let k3 = dk.decapsulate(&bad).unwrap();
            assert_ne!(k1.expose_secret(), k3.expose_secret());
        }
    }
}

#[cfg(test)]
mod batch_matrix_tests {
    use super::*;

    /// Matrix Â from batched XOFs identical to element-by-element SampleNTT.
    #[test]
    fn batched_matrix_matches_scalar() {
        for k in [2usize, 3, 4] {
            let rho: [u8; 32] = core::array::from_fn(|i| (i * 31 + k) as u8);
            let a = gen_matrix(&rho, k);
            for (i, row) in a.iter().enumerate().take(k) {
                for (j, aij) in row.iter().enumerate().take(k) {
                    assert_eq!(
                        aij,
                        &sample_ntt(&rho, j as u8, i as u8),
                        "k = {k}, ({i}, {j})"
                    );
                }
            }
        }
    }
}

/// Mathematical verification of ML-KEM arithmetic: proofs by
/// exhaustion over finite domains, interval propagation for the
/// bounds (no 16-bit overflow), equality with the definitions
/// of FIPS 203 (NTT, product in `R_q`, Compress / Decompress).
///
/// These tests are not machine-checked proofs (no Kani and no
/// proof assistant): they are executable demonstrations, in which
/// each lemma covers **all** inputs of its domain, and in which
/// the NTT bounds are obtained by composing these lemmas.
/// `proof_fqmul_full_domain` (2³² pairs) is ignored by default: it is
/// run in release by `scripts/verify-math.sh`.
#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::needless_range_loop
)]
mod proofs {
    use super::*;

    /// `x mod q` in `[0, q)`.
    fn m(x: i64) -> i64 {
        x.rem_euclid(i64::from(Q))
    }

    /// `b^e mod q` (naive exponentiation, independent of `pow17`).
    fn pw(b: i64, e: u64) -> i64 {
        (0..e).fold(1, |acc, _| m(acc * b))
    }

    /// `2⁻¹⁶ mod q`.
    fn r_inv() -> i64 {
        (1..i64::from(Q)).find(|x| m(x * 65_536) == 1).unwrap()
    }

    /// Lemma B: for every signed 16-bit `a`, `barrett(a) ≡ a` and
    /// `|barrett(a)| ≤ (q−1)/2`.
    #[test]
    fn proof_barrett_all_i16() {
        for a in i16::MIN..=i16::MAX {
            let r = barrett(a);
            assert!(r.unsigned_abs() <= 1664, "a = {a}");
            assert_eq!(m(i64::from(r)), m(i64::from(a)), "a = {a}");
        }
    }

    /// Lemma C: for every `|a| < q`, `canon(a) ∈ [0, q)` and `≡ a`.
    #[test]
    fn proof_canon() {
        for a in -(QI - 1)..QI {
            let r = canon(a);
            assert!(u32::from(r) < Q);
            assert_eq!(i64::from(r), m(i64::from(a)));
        }
    }

    /// Checks `fqmul(a, b) ≡ a·b·2⁻¹⁶` and `|fqmul(a, b)| < q`.
    fn check_fqmul(a: i16, b: i16, rinv: i64) {
        let r = fqmul(a, b);
        assert!(r.unsigned_abs() < 3329, "a = {a}, b = {b}");
        assert_eq!(
            m(i64::from(r)),
            m(i64::from(a) * i64::from(b) * rinv),
            "a = {a}, b = {b}"
        );
    }

    /// Lemma M (constants): for every constant `b` of the NTT, the inverse
    /// NTT and the base product (`ZETAS`, `GAMMAS`, `F` = 1441), and
    /// for **every** 16-bit `a`, `fqmul(a, b) ≡ a·b·2⁻¹⁶` and
    /// `|fqmul(a, b)| < q` (`|a·b| ≤ 2¹⁵·(q−1)/2 < q·2¹⁵`).
    #[test]
    fn proof_fqmul_constants_all_i16() {
        let rinv = r_inv();
        let mut consts: Vec<i16> = ZETAS.iter().chain(GAMMAS.iter()).copied().collect();
        consts.push(1441);
        consts.sort_unstable();
        consts.dedup();
        for &b in &consts {
            assert!(b.unsigned_abs() <= 1664, "non-centred constant: {b}");
            for a in i16::MIN..=i16::MAX {
                check_fqmul(a, b, rinv);
            }
        }
    }

    /// Lemma M (general, sample): `fqmul` correct for every 16-bit `a`
    /// and `b` values covering the extremes of `|a·b| < q·2¹⁵`.
    #[test]
    fn proof_fqmul_sampled() {
        let rinv = r_inv();
        for b in [
            -3328i16, -3327, -2000, -1665, -1, 0, 1, 2, 1665, 2000, 3327, 3328,
        ] {
            for a in i16::MIN..=i16::MAX {
                if (i64::from(a) * i64::from(b)).abs() < 3329 * 32_768 {
                    check_fqmul(a, b, rinv);
                }
            }
        }
    }

    /// Lemma M (full domain): the 2³² pairs `(a, b)` with
    /// `|a·b| < q·2¹⁵`. Release only (`scripts/verify-math.sh`).
    #[test]
    #[ignore = "2³² pairs: release, scripts/verify-math.sh"]
    fn proof_fqmul_full_domain() {
        let rinv = r_inv();
        for b in i16::MIN..=i16::MAX {
            for a in i16::MIN..=i16::MAX {
                if (i64::from(a) * i64::from(b)).abs() < 3329 * 32_768 {
                    check_fqmul(a, b, rinv);
                }
            }
        }
    }

    /// Compress / Decompress (FIPS 203 eq. 4.7–4.8): equality with
    /// exact rational rounding for every `x ∈ [0, q)` (under both its
    /// signed representatives) and every `y ∈ [0, 2^d)`, and error bound
    /// `|Decompress(Compress(x)) − x| mod± q ≤ ⌈q/2^(d+1)⌋`.
    #[test]
    fn proof_compress_decompress() {
        let q = i64::from(Q);
        for d in [1u32, 4, 5, 10, 11] {
            let two_d = 1i64 << d;
            // ⌈q/2^(d+1)⌋ (round to nearest, FIPS 203 §4.2.1).
            let bound = (q + two_d).div_euclid(2 * two_d);
            for x in 0..q {
                // ⌈(2^d/q)·x⌋ mod 2^d = ⌊(2^(d+1)·x + q)/(2q)⌋ mod 2^d.
                let want = (2 * two_d * x + q).div_euclid(2 * q).rem_euclid(two_d);
                for xs in [x, x - q] {
                    if xs.abs() < q {
                        assert_eq!(i64::from(compress(xs as i16, d)), want, "d = {d}, x = {xs}");
                    }
                }
                let back = i64::from(decompress(want as u16, d));
                let mut err = m(back - x);
                if err > q / 2 {
                    err -= q;
                }
                assert!(
                    err.abs() <= bound,
                    "d = {d}, x = {x}, error {err} > {bound}"
                );
            }
            for y in 0..two_d {
                // ⌈(q/2^d)·y⌋ = ⌊(2·q·y + 2^d)/2^(d+1)⌋.
                let want = (2 * q * y + two_d).div_euclid(2 * two_d);
                assert_eq!(i64::from(decompress(y as u16, d)), want, "d = {d}, y = {y}");
            }
        }
    }

    /// Tables and constants: 17 is a primitive 256th root of
    /// unity (`17¹²⁸ ≡ −1`), `ZETAS[i] ≡ 17^BitRev7(i)·2¹⁶`,
    /// `GAMMAS[i] ≡ 17^(2·BitRev7(i)+1)·2¹⁶` (recomputed independently),
    /// `q·QINV ≡ 1 mod 2¹⁶`, `F = 1441 ≡ 2³²/128`, Barrett constant.
    #[test]
    fn proof_tables_and_constants() {
        assert_eq!(pw(17, 128), i64::from(Q) - 1);
        assert_ne!(pw(17, 64), 1);
        for i in 0..128usize {
            let br = (0..7).fold(0usize, |r, b| r | (((i >> b) & 1) << (6 - b)));
            assert_eq!(
                m(i64::from(ZETAS[i])),
                m(pw(17, br as u64) * 65_536),
                "zeta {i}"
            );
            assert_eq!(
                m(i64::from(GAMMAS[i])),
                m(pw(17, 2 * br as u64 + 1) * 65_536),
                "gamma {i}"
            );
        }
        assert_eq!((i32::from(QI) * i32::from(QINV)).rem_euclid(65_536), 1);
        assert_eq!(m(1441 * 128), m(pw(2, 32)));
        assert_eq!((((1i64 << 26) + 1664) / 3329), 20_159);
    }

    /// Bounds of the NTT, the inverse NTT and the base product by
    /// interval propagation, with lemmas B and M: no intermediate
    /// value exceeds `2¹⁵ − 1` (no overflow of the 16-bit `wrapping_*`
    /// operations), and every call to `fqmul`
    /// satisfies `|a·b| < q·2¹⁵`.
    #[test]
    fn proof_ntt_bounds() {
        const LIM: i64 = i16::MAX as i64;
        let q = i64::from(Q);
        let fq = |a: i64, b: i64| {
            assert!(a * b < q * 32_768, "fqmul out of domain: {a}·{b}");
            q - 1 // lemma M: |fqmul| < q
        };
        let zmax = 1664; // |ζ| ≤ (q−1)/2 (checked by proof_fqmul_constants)
        // Forward NTT: input |x| ≤ q (callers' domain).
        let mut b = [q; N];
        let mut len = 128;
        while len >= 2 {
            for blk in b.chunks_exact_mut(2 * len) {
                let (lo, hi) = blk.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    let t = fq(zmax, *y);
                    let nx = *x + t;
                    let ny = *x + t;
                    assert!(nx <= LIM && ny <= LIM, "NTT: {nx}");
                    *x = nx;
                    *y = ny;
                }
            }
            len /= 2;
        }
        assert!(b.iter().all(|&x| x <= 8 * q)); // < 8q = 26 632, then Barrett
        // Inverse NTT: reduced input |x| ≤ (q−1)/2.
        let mut b = [1664i64; N];
        let mut len = 2;
        while len <= 128 {
            for blk in b.chunks_exact_mut(2 * len) {
                let (lo, hi) = blk.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    let sum = *x + *y;
                    let diff = *y + *x;
                    assert!(sum <= LIM && diff <= LIM, "inverse NTT: {sum}");
                    *x = 1664; // lemma B
                    *y = fq(zmax, diff);
                }
            }
            len *= 2;
        }
        for x in &b {
            fq(*x, 1441);
        }
        // Base product and accumulation (k ≤ 4): canonical operands
        // (decoded, < q) or reduced; c0 = fqmul(fqmul(f1, g1), γ) +
        // fqmul(f0, g0) < 2q per term, hence < 8q after 4 terms.
        let c = q - 1;
        let t0 = fq(fq(c, c), zmax) + fq(c, c);
        let t1 = fq(c, c) + fq(c, c);
        assert!(4 * t0 <= LIM && 4 * t1 <= LIM);
    }

    /// Naive multiplication in `Z_q[X]/(X²⁵⁶ + 1)`.
    fn negacyclic(f: &[i64; N], g: &[i64; N]) -> [i64; N] {
        let mut r = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let p = f[i] * g[j];
                if i + j < N {
                    r[i + j] = m(r[i + j] + p);
                } else {
                    r[i + j - N] = m(r[i + j - N] - p);
                }
            }
        }
        r
    }

    /// Test polynomials: random, extremes (`±(q−1)/2`, alternating `±q`,
    /// monomials).
    fn samples() -> Vec<Poly> {
        let mut v = Vec::new();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..6 {
            v.push(core::array::from_fn(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x % 3329) as i16 - 1664
            }));
        }
        v.push([1664; N]);
        v.push([-1664; N]);
        v.push(core::array::from_fn(|i| if i % 2 == 0 { QI } else { -QI }));
        v.push(core::array::from_fn(|i| if i == 255 { 1 } else { 0 }));
        v
    }

    /// NTT = FIPS 203 definition (§4.3): `f̂[2i] + f̂[2i+1]·X` is the
    /// remainder of `f` modulo `X² − ζ^(2·BitRev7(i)+1)`, i.e.
    /// `f̂[2i+b] = Σⱼ f[2j+b]·γᵢʲ` with `γᵢ = ζ^(2·BitRev7(i)+1)`.
    #[test]
    fn proof_ntt_is_definition() {
        for f in samples() {
            let mut g = f;
            ntt_portable(&mut g);
            for i in 0..128usize {
                let br = (0..7).fold(0usize, |r, b| r | (((i >> b) & 1) << (6 - b)));
                let gamma = pw(17, 2 * br as u64 + 1);
                for b in 0..2 {
                    let mut acc = 0i64;
                    let mut gp = 1i64;
                    for j in 0..128 {
                        acc = m(acc + i64::from(f[2 * j + b]) * gp);
                        gp = m(gp * gamma);
                    }
                    assert_eq!(m(i64::from(g[2 * i + b])), acc, "coefficient {}", 2 * i + b);
                }
            }
        }
    }

    /// Product: `NTT⁻¹(NTT(f) ∘ NTT(g)) = f·g` in `R_q` (the `2⁻¹⁶`
    /// factor of the base product is compensated by the inverse NTT).
    #[test]
    fn proof_product_is_negacyclic() {
        let s = samples();
        for (f, g) in s.iter().zip(s.iter().rev()) {
            let want = negacyclic(&f.map(i64::from), &g.map(i64::from));
            let (mut fh, mut gh) = (*f, *g);
            ntt_portable(&mut fh);
            ntt_portable(&mut gh);
            let mut h = inner_product(core::slice::from_ref(&fh), core::slice::from_ref(&gh));
            inv_ntt_portable(&mut h);
            for i in 0..N {
                assert_eq!(m(i64::from(h[i])), want[i], "coefficient {i}");
                assert!(h[i].unsigned_abs() < 3329);
            }
        }
    }
}

/// Constant-time audit (dudect) of computations on secret data, with
/// fixed public parameters: key generation cannot be
/// audited end to end by "fixed / random seed", because the seed
/// also fixes `ρ` (public), on which the rejection time of `Â`
/// legitimately depends. Each step on secrets is therefore audited: CBD (η = 2 and 3), NTT and
/// inverse NTT, base product, encoding and decoding of `s`,
/// message (de)compression, K-PKE decryption (fixed or random
/// key). Ignored by default: `scripts/ct-audit.sh` (release).
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod ct_probes {
    use super::*;
    use crate::testkit::{Rng, assert_constant_time};
    use std::hint::black_box;

    /// Reduced polynomial: fixed (class 0, arbitrary non-zero values)
    /// or random (class 1).
    fn poly(c: u8, r: &mut Rng) -> Poly {
        core::array::from_fn(|i| {
            if c == 0 {
                ((i * 37) % 3329) as i16 - 1664
            } else {
                (r.next() % 3329) as i16 - 1664
            }
        })
    }

    #[test]
    #[ignore = "dudect: scripts/ct-audit.sh"]
    fn ct_mlkem_secret_paths() {
        for eta in [2usize, 3] {
            assert_constant_time(
                &format!("ML-KEM CBD η = {eta}"),
                100_000,
                4,
                |c, r| {
                    let mut b = [0x5au8; 192];
                    if c == 1 {
                        b.iter_mut().for_each(|x| *x = r.next() as u8);
                    }
                    b
                },
                |b| {
                    black_box(cbd(b, eta));
                },
            );
        }
        assert_constant_time("ML-KEM NTT", 100_000, 4, poly, |f| {
            let mut g = *f;
            ntt(&mut g);
            black_box(g);
        });
        assert_constant_time("ML-KEM inverse NTT", 100_000, 4, poly, |f| {
            let mut g = *f;
            inv_ntt(&mut g);
            black_box(g);
        });
        let fixed = poly(1, &mut Rng(42));
        assert_constant_time(
            "ML-KEM base product (fixed / random s)",
            100_000,
            4,
            poly,
            |f| {
                black_box(inner_product(
                    core::slice::from_ref(f),
                    core::slice::from_ref(&fixed),
                ));
            },
        );
        assert_constant_time("ML-KEM 12-bit encoding of s", 100_000, 4, poly, |f| {
            let mut out = [0u8; 384];
            encode12(f, &mut out);
            black_box(out);
        });
        assert_constant_time(
            "ML-KEM 12-bit decoding of s",
            100_000,
            4,
            |c, r| {
                let mut out = [0u8; 384];
                encode12(&poly(c, r), &mut out);
                out
            },
            |b| {
                black_box(decode12(b));
            },
        );
        assert_constant_time(
            "ML-KEM message: Decompress₁ then Compress₁",
            100_000,
            4,
            |c, r| {
                let mut m = [0xa5u8; 32];
                if c == 1 {
                    m.iter_mut().for_each(|x| *x = r.next() as u8);
                }
                m
            },
            |m| {
                let bits = byte_decode(m, 1);
                let f = bits.map(|x| decompress(x, 1));
                let back = f.map(|x| compress(x, 1));
                let mut out = [0u8; 32];
                byte_encode(&back, 1, &mut out);
                black_box(out);
            },
        );
        // K-PKE decryption: fixed ciphertext, fixed / random secret key.
        let p = MlKemParams::MlKem768;
        let c = vec![0x3cu8; p.ct_len()];
        assert_constant_time(
            "ML-KEM-768 K-PKE.Decrypt (fixed / random key)",
            20_000,
            1,
            |cl, r| {
                let mut dk = vec![0u8; 384 * p.k()];
                for i in 0..p.k() {
                    encode12(
                        &poly(cl, r).map(|x| x.rem_euclid(3329)),
                        &mut dk[384 * i..384 * (i + 1)],
                    );
                }
                dk
            },
            |dk| {
                black_box(kpke_decrypt(p, dk, &c));
            },
        );
    }
}
