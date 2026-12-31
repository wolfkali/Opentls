//! ML-DSA (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87 ("pure", with
//! context, randomized or deterministic signing).
//!
//! Implementation choices (§1.7): direct transcription of FIPS 204
//! (algorithms 1–8 and 22–49), coefficients in `[0, q)` as `u32` at the
//! boundaries; full 8-level NTT (ζ = 1753, compile-time tables):
//! - products by the roots via **Shoup multiplication** (precomputed
//!   quotient `⌊ζ·2³²/q⌋`, two products, no division);
//! - **deferred reductions** (Harvey's lazy butterflies: `[0, 17q)` in the
//!   forward NTT, `[0, 2q)` in the inverse, one final reduction);
//! - matrix-vector products accumulated on 64 bits, one reduction per
//!   coefficient; other products via `% q` (constant: multiplications);
//! - `Â`, `NTT(t₁·2ᵈ)` and `tr` computed once per public key; `ŝ₁, ŝ₂, t̂₀`
//!   once per private key, in protected memory; allocation-free rejection
//!   loop, secret-derived vectors wiped on `Drop`.
//!
//! Everything is constant time with respect to secrets. The signing
//! rejection loops only reveal abandoned attempts (like the reference
//! implementation). References: FIPS 204, Dilithium reference (PQClean),
//! mldsa-native, Harvey 2014 ("Faster arithmetic for number-theoretic
//! transforms").
//!
//! Validation: test `ntt_round_trip_and_sizes`; `tests/pqc_mldsa.rs`
//! (`mldsa_matches_openssl`: identical keys, deterministic signatures and
//! verifications; `mldsa_rejects_tampering`).
//! OpenSSL options: internal interface (`message-encoding:0`) and external μ
//! (`mu:1`) (tests `mldsa_raw_and_external_mu_match_openssl`).

use crate::Error;
use crate::digest::Shake256;
use crate::secret::{SecretArray, SecretBytes, Wiped};
use crate::util::SliceExt;

/// Polynomial degree (FIPS 204 §4).
const N: usize = 256;
/// Module `q = 2²³ − 2¹³ + 1`.
const Q: u32 = 8_380_417;
/// Bits dropped from `t` (`d`, FIPS 204 table 1).
const D: u32 = 13;

/// Polynomial of `R_q` (256 coefficients in `[0, q)`).
type Poly = [u32; N];

/// Parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlDsaParams {
    /// ML-DSA-44 (category 2).
    MlDsa44,
    /// ML-DSA-65 (category 3).
    MlDsa65,
    /// ML-DSA-87 (category 5).
    MlDsa87,
}

/// Numeric parameters of an ML-DSA set (FIPS 204 table 1).
struct P {
    /// Rows of matrix `A`.
    k: usize,
    /// Columns of matrix `A`.
    l: usize,
    /// Bound `η` of the secret coefficients.
    eta: u32,
    /// Weight `τ` of the challenge `c`.
    tau: usize,
    /// Collision strength `λ` (size of `c̃` = λ/4 bytes).
    lambda: usize,
    /// Bound `γ₁` of the mask `y`.
    gamma1: u32,
    /// Decomposition step `γ₂`.
    gamma2: u32,
    /// Maximum number `ω` of hint bits.
    omega: usize,
}

impl MlDsaParams {
    /// Set parameters.
    const fn p(self) -> P {
        match self {
            Self::MlDsa44 => P {
                k: 4,
                l: 4,
                eta: 2,
                tau: 39,
                lambda: 128,
                gamma1: 1 << 17,
                gamma2: (Q - 1) / 88,
                omega: 80,
            },
            Self::MlDsa65 => P {
                k: 6,
                l: 5,
                eta: 4,
                tau: 49,
                lambda: 192,
                gamma1: 1 << 19,
                gamma2: (Q - 1) / 32,
                omega: 55,
            },
            Self::MlDsa87 => P {
                k: 8,
                l: 7,
                eta: 2,
                tau: 60,
                lambda: 256,
                gamma1: 1 << 19,
                gamma2: (Q - 1) / 32,
                omega: 75,
            },
        }
    }

    /// OpenSSL name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Bits per coefficient of `s₁, s₂` (FIPS 204 §7.2).
    const fn eta_bits(self) -> u32 {
        if self.p().eta == 2 { 3 } else { 4 }
    }

    /// Bits per coefficient of `z`.
    const fn z_bits(self) -> u32 {
        if self.p().gamma1 == 1 << 17 { 18 } else { 20 }
    }

    /// Bits per coefficient of `w₁`.
    const fn w1_bits(self) -> u32 {
        if self.p().gamma2 == (Q - 1) / 88 {
            6
        } else {
            4
        }
    }

    /// Public key size.
    #[must_use]
    pub const fn pk_len(self) -> usize {
        32 + 320 * self.p().k
    }

    /// Expanded private key size.
    #[must_use]
    pub const fn sk_len(self) -> usize {
        let p = self.p();
        let e = self.eta_bits() as usize;
        128 + 32 * e * (p.k + p.l) + 416 * p.k
    }

    /// Signature size.
    #[must_use]
    pub const fn sig_len(self) -> usize {
        let p = self.p();
        p.lambda / 4 + 32 * self.z_bits() as usize * p.l + p.omega + p.k
    }
}

// ---------------------------------------------------------------------------
// Arithmetic, NTT
// ---------------------------------------------------------------------------

/// 8-bit reversal (NTT root order, FIPS 204 §7.5).
const fn bitrev8(x: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 8 {
        r |= ((x >> i) & 1) << (7 - i);
        i += 1;
    }
    r
}

/// `b^e mod q`, evaluated at compile time (root table).
const fn powmod(b: u64, mut e: usize) -> u64 {
    let mut r = 1u64;
    let mut x = b;
    while e > 0 {
        if e & 1 == 1 {
            r = r * x % Q as u64;
        }
        x = x * x % Q as u64;
        e >>= 1;
    }
    r
}

/// NTT roots `ζ^bitrev8(k)`, computed at compile time (`ζ = 1753`).
#[allow(clippy::indexing_slicing)]
pub(crate) const ZETAS: [u32; 256] = {
    let mut z = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        z[i] = powmod(1753, bitrev8(i)) as u32;
        i += 1;
    }
    z
};

/// `⌊ζ·2³²/q⌋` for each root (Shoup multiplication).
#[allow(clippy::indexing_slicing)]
pub(crate) const ZETAS_SHOUP: [u32; 256] = {
    let mut z = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        z[i] = ((ZETAS[i] as u64) << 32).div_euclid(Q as u64) as u32;
        i += 1;
    }
    z
};

/// `(−ζ mod q, ⌊(−ζ mod q)·2³²/q⌋)` for the inverse NTT.
#[allow(clippy::indexing_slicing)]
const NEG_ZETAS: [(u32, u32); 256] = {
    let mut z = [(0u32, 0u32); 256];
    let mut i = 0;
    while i < 256 {
        let v = Q - ZETAS[i];
        z[i] = (v, ((v as u64) << 32).div_euclid(Q as u64) as u32);
        i += 1;
    }
    z
};

/// `−ζ mod q` only (vector inverse NTT).
#[allow(clippy::indexing_slicing)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) const NEG_Z: [u32; 256] = {
    let mut z = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        z[i] = NEG_ZETAS[i].0;
        i += 1;
    }
    z
};

/// `⌊(−ζ mod q)·2³²/q⌋` only (vector inverse NTT).
#[allow(clippy::indexing_slicing)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) const NEG_ZS: [u32; 256] = {
    let mut z = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        z[i] = NEG_ZETAS[i].1;
        i += 1;
    }
    z
};

/// `a·b mod q` (64-bit division reduction, public or secret inputs: no
/// branch; division by the constant `q` compiles to a multiplication).
#[inline(always)]
fn mulq(a: u32, b: u32) -> u32 {
    (u64::from(a) * u64::from(b) % u64::from(Q)) as u32
}

/// `a·ζ mod q` for a constant `ζ < q` with precomputed quotient
/// `zs = ⌊ζ·2³²/q⌋` (Shoup multiplication, Harvey 2014): the estimated
/// quotient `⌊a·zs/2³²⌋` is exact to within 1, giving a remainder in
/// `[0, 2q)` brought down by a masked subtraction. Two products, no
/// division; constant time. Requires `a < 2³²`.
#[inline(always)]
fn mul_shoup(a: u32, z: u32, zs: u32) -> u32 {
    let qhat = ((u64::from(a) * u64::from(zs)) >> 32) as u32;
    let r = a.wrapping_mul(z).wrapping_sub(qhat.wrapping_mul(Q));
    csubq(r)
}

/// `x − q` if `x ≥ q` (`x < 2q`), via sign mask.
#[inline(always)]
fn csubq(x: u32) -> u32 {
    let d = x.wrapping_sub(Q);
    d.wrapping_add(((d as i32) >> 31) as u32 & Q)
}

/// `a + b mod q` (`a, b < q`) via masked conditional subtraction.
#[inline(always)]
fn addq(a: u32, b: u32) -> u32 {
    csubq(a + b)
}

/// `a − b mod q` (`a, b < q`) via masked conditional addition.
#[inline(always)]
fn subq(a: u32, b: u32) -> u32 {
    let d = a.wrapping_sub(b);
    d.wrapping_add(((d as i32) >> 31) as u32 & Q)
}

/// `a·ζ mod q` up to a multiple of `q`: Shoup remainder in `[0, 2q)`
/// without the final subtraction (Harvey 2014 lazy butterflies).
#[inline(always)]
fn mul_shoup_lazy(a: u32, z: u32, zs: u32) -> u32 {
    let qhat = ((u64::from(a) * u64::from(zs)) >> 32) as u32;
    a.wrapping_mul(z).wrapping_sub(qhat.wrapping_mul(Q))
}

/// NTT (FIPS 204 algorithm 41), in place, with **deferred reductions**
/// (Harvey 2014): each butterfly `(a, b) ↦ (a + t, a + 2q − t)` with
/// `t = b·ζ ∈ [0, 2q)` (Shoup without final subtraction); values grow by at
/// most `2q` per level, i.e. `< 17q < 2²⁸` after 8 levels (Shoup only
/// requires `b < 2³²`). A single final reduction into `[0, q)`.
fn ntt(w: &mut Poly) {
    if !crate::arch::mldsa_ntt_hw(w, false) {
        ntt_portable(w);
    }
}

/// Portable NTT (reference for the vector paths, `arch::x86_64::mldsa_ntt`,
/// `arch::aarch64::mldsa_ntt`).
fn ntt_portable(w: &mut Poly) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        for blk in w.chunks_exact_mut(2 * len) {
            m += 1;
            let z = ZETAS.get(m).copied().unwrap_or(1);
            let zs = ZETAS_SHOUP.get(m).copied().unwrap_or(0);
            let (lo, hi) = blk.split_at_mut_clamped(len);
            for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = mul_shoup_lazy(*b, z, zs);
                *b = *a + 2 * Q - t;
                *a += t;
            }
        }
        len /= 2;
    }
    for x in w.iter_mut() {
        *x %= Q;
    }
}

/// Inverse NTT (FIPS 204 algorithm 42), factor `256⁻¹` included, with
/// deferred reductions: `a` is brought into `[0, 2q)` by a masked
/// subtraction at each butterfly, `b = (a − b + 2q)·ζ` by lazy Shoup
/// (`[0, 2q)`); full reduction at the final product by `256⁻¹`.
fn inv_ntt(w: &mut Poly) {
    if !crate::arch::mldsa_ntt_hw(w, true) {
        inv_ntt_portable(w);
    }
}

/// Portable inverse NTT (reference for the vector paths).
fn inv_ntt_portable(w: &mut Poly) {
    /// `256⁻¹ mod q`.
    const F: u32 = 8_347_681;
    /// `⌊F·2³²/q⌋`.
    const FS: u32 = (((F as u64) << 32) / Q as u64) as u32;
    let mut m = 256;
    let mut len = 1;
    while len < 256 {
        for blk in w.chunks_exact_mut(2 * len) {
            m -= 1;
            let (z, zs) = NEG_ZETAS.get(m).copied().unwrap_or((1, 0));
            let (lo, hi) = blk.split_at_mut_clamped(len);
            for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
                // a, b ∈ [0, 2q).
                let t = *a;
                *a = csub2q(t + *b);
                *b = mul_shoup_lazy(t + 2 * Q - *b, z, zs);
            }
        }
        len *= 2;
    }
    for x in w.iter_mut() {
        *x = mul_shoup(*x, F, FS);
    }
}

/// `x − 2q` if `x ≥ 2q` (`x < 4q`), via sign mask.
#[inline(always)]
fn csub2q(x: u32) -> u32 {
    let d = x.wrapping_sub(2 * Q);
    d.wrapping_add(((d as i32) >> 31) as u32 & (2 * Q))
}

/// Coefficient-wise product in the NTT domain.
fn pointwise(a: &Poly, b: &Poly) -> Poly {
    if let Some(r) =
        crate::arch::mldsa_products_hw(core::slice::from_ref(a), core::slice::from_ref(b))
    {
        return r;
    }
    pointwise_portable(a, b)
}

/// Portable pointwise product (reference).
fn pointwise_portable(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|i| {
        mulq(
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        )
    })
}

/// `a ← a + b`.
fn add_into(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = addq(*x, *y);
    }
}

/// Centered representative `r mod± q` (signed value), for `r < q`.
///
/// **Branch-free**: applied during signing to the coefficients of
/// `z = y + c·s₁` and `c·t₀`, whose sign must not leak, even for a rejected
/// candidate (Dilithium reference implementation, `poly_chknorm`). Mask `−1`
/// if `r > (q − 1)/2`, protected by `black_box` (LLVM may turn a masked
/// select into a branch). Equality with the definition for all `r < q`:
/// `proofs::proof_centered`.
#[inline(always)]
fn centered(r: u32) -> i64 {
    let r = i64::from(r);
    let mask = core::hint::black_box((i64::from((Q - 1) / 2) - r) >> 63);
    r - (mask & i64::from(Q))
}

/// `‖w‖∞` (centered representatives).
fn inf_norm(w: &Poly) -> u32 {
    w.iter()
        .map(|&x| centered(x).unsigned_abs() as u32)
        .max()
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Sampling
// ---------------------------------------------------------------------------

/// RejNTTPoly (algorithm 30) over SHAKE128(ρ ‖ s ‖ r).
#[cfg(test)]
fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8) -> Poly {
    let mut x = crate::digest::Shake128::new();
    x.update(rho);
    x.update(&[s, r]);
    let mut rd = x.finalize_xof();
    rej_ntt_poly_from(|b| rd.read(b))
}

/// RejNTTPoly rejection over a SHAKE128 stream read block by block (`read`):
/// literal FIPS 204 form, reference for [`rej_ntt_step`].
#[cfg(test)]
fn rej_ntt_poly_from(mut read: impl FnMut(&mut [u8; 168])) -> Poly {
    let mut a = [0u32; N];
    let mut n = 0;
    let mut buf = [0u8; 168];
    while n < N {
        read(&mut buf);
        for c in buf.as_chunks::<3>().0 {
            let v = u32::from(c[0]) | (u32::from(c[1]) << 8) | (u32::from(c[2] & 0x7f) << 16);
            if v < Q && n < N {
                if let Some(slot) = a.get_mut(n) {
                    *slot = v;
                }
                n += 1;
            }
        }
    }
    a
}

/// RejNTTPoly (algorithm 30) step: consumes one SHAKE128 block, appending
/// the accepted coefficients to `a[*n..]`; returns `true` while the
/// polynomial is incomplete. Branch-free on the candidate (the slot is
/// always written, the count advances by the acceptance bit; a rejected
/// value is overwritten by the next candidate): same coefficients as the
/// literal form.
fn rej_ntt_step(a: &mut Poly, n: &mut usize, block: &[u8; 168]) -> bool {
    for c in block.as_chunks::<3>().0 {
        if *n >= N {
            break;
        }
        let v = u32::from(c[0]) | (u32::from(c[1]) << 8) | (u32::from(c[2] & 0x7f) << 16);
        if let Some(slot) = a.get_mut(*n) {
            *slot = v;
        }
        *n += (v.wrapping_sub(Q) >> 31) as usize;
    }
    *n < N
}

/// RejBoundedPoly (algorithm 31) step: consumes one SHAKE256 block (two
/// nibbles per byte, low first), appending the accepted coefficients
/// `η − (b mod 5)` (η = 2, `b < 15`) or `η − b` (η = 4, `b < 9`), modulo
/// `q`, to `a[*n..]`; returns `true` while the polynomial is incomplete.
/// **Branch-free on the nibble** (`s₁`, `s₂` are secret): the value and the
/// acceptance bit are computed arithmetically (`b mod 5` by multiplication,
/// canonical representative by a masked addition of `q`), the slot is
/// always written and the count advances by the acceptance bit. Same
/// coefficients as the literal form.
fn rej_bounded_step(a: &mut Poly, n: &mut usize, block: &[u8; 136], eta: u32) -> bool {
    let (limit, two) = if eta == 2 {
        (15u32, true)
    } else {
        (9u32, false)
    };
    for &z in block {
        for b in [u32::from(z & 0x0f), u32::from(z >> 4)] {
            if *n >= N {
                return false;
            }
            // b mod 5 for b < 16: ⌊b·205 / 1024⌋ = ⌊b / 5⌋ (exact for b < 1024).
            let r = if two { b - 5 * ((b * 205) >> 10) } else { b };
            let t = eta as i32 - r as i32;
            let v = (t + ((t >> 31) & Q as i32)) as u32;
            if let Some(slot) = a.get_mut(*n) {
                *slot = v;
            }
            *n += (b.wrapping_sub(limit) >> 31) as usize;
        }
    }
    *n < N
}

/// `s₁ ‖ s₂`: RejBoundedPoly(ρ', r) for `r < n`, the `n` SHAKE256 XOFs
/// squeezed 8 per permutation (`digest::sha3::shake_batch_until`, 8-way
/// Keccak), block by block until every polynomial is complete: same bytes
/// as separate XOFs. Seeds wiped; the caller wipes the result.
fn rej_bounded_batch(rho: &[u8; 64], n: usize, eta: u32) -> Vec<Poly> {
    let mut seeds = Wiped::new([0u8; 66 * 2 * MAXV]);
    for (r, sd) in seeds
        .0
        .as_chunks_mut::<66>()
        .0
        .iter_mut()
        .enumerate()
        .take(n)
    {
        crate::util::copy_at(sd, 0, rho);
        crate::util::copy_at(sd, 64, &(r as u16).to_le_bytes());
    }
    let refs: Vec<&[u8]> = seeds
        .0
        .as_chunks::<66>()
        .0
        .iter()
        .take(n)
        .map(|sd| sd.as_slice())
        .collect();
    let mut out = vec![[0u32; N]; n];
    let mut fill = [0usize; 2 * MAXV];
    crate::digest::sha3::shake_batch_until::<136>(&refs, |i, block| {
        match (out.get_mut(i), fill.get_mut(i)) {
            (Some(a), Some(c)) => rej_bounded_step(a, c, block, eta),
            _ => false,
        }
    });
    out
}

/// RejBoundedPoly (algorithm 31) over a SHAKE256(ρ' ‖ r₁₆) stream read
/// block by block: literal FIPS 204 form, reference for
/// [`rej_bounded_step`].
#[cfg(test)]
fn rej_bounded_from(mut read: impl FnMut(&mut [u8; 136]), eta: u32) -> Poly {
    let mut a = [0u32; N];
    let mut n = 0;
    let mut buf = [0u8; 136];
    while n < N {
        read(&mut buf);
        for &z in &buf {
            for b in [u32::from(z & 0x0f), u32::from(z >> 4)] {
                let v = if eta == 2 && b < 15 {
                    Some((Q + 2 - b % 5) % Q)
                } else if eta == 4 && b < 9 {
                    Some((Q + 4 - b) % Q)
                } else {
                    None
                };
                if let Some(v) = v
                    && n < N
                {
                    if let Some(slot) = a.get_mut(n) {
                        *slot = v;
                    }
                    n += 1;
                }
            }
        }
    }
    a
}

/// SampleInBall (algorithm 29).
fn sample_in_ball(seed: &[u8], tau: usize) -> Poly {
    let mut x = Shake256::new();
    x.update(seed);
    let mut rd = x.finalize_xof();
    sample_in_ball_from(|b| rd.read(b), tau)
}

/// SampleInBall on an already positioned SHAKE256 stream `read`.
fn sample_in_ball_from(mut read: impl FnMut(&mut [u8]), tau: usize) -> Poly {
    let mut signs = [0u8; 8];
    read(&mut signs);
    let mut h = u64::from_le_bytes(signs);
    let mut c = [0u32; N];
    for i in N - tau..N {
        let mut j = [0u8; 1];
        loop {
            read(&mut j);
            if usize::from(j[0]) <= i {
                break;
            }
        }
        let ji = usize::from(j[0]);
        let cj = c.get(ji).copied().unwrap_or(0);
        if let Some(ci) = c.get_mut(i) {
            *ci = cj;
        }
        if let Some(cj) = c.get_mut(ji) {
            *cj = if h & 1 == 1 { Q - 1 } else { 1 };
        }
        h >>= 1;
    }
    c
}

/// ExpandA: `Â[r][s] = RejNTTPoly(ρ ‖ s ‖ r)`, stored row-major
/// (`a[r·l + s]`).
/// The k·l SHAKE128 XOFs are squeezed 8 per permutation
/// (`digest::sha3::shake_batch_until`, 8-way Keccak) and sampled block by
/// block, without intermediate buffers, until every polynomial is complete:
/// same bytes as separate XOFs.
fn expand_a(rho: &[u8; 32], k: usize, l: usize) -> Vec<Poly> {
    let seeds: Vec<[u8; 34]> = (0..k * l)
        .map(|t| {
            let mut sd = [0u8; 34];
            crate::util::copy_at(&mut sd, 0, rho);
            sd[32] = (t % l) as u8;
            sd[33] = (t / l) as u8;
            sd
        })
        .collect();
    let refs: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
    let mut out = vec![[0u32; N]; k * l];
    let mut fill = vec![0usize; k * l];
    crate::digest::sha3::shake_batch_until::<168>(&refs, |i, block| {
        match (out.get_mut(i), fill.get_mut(i)) {
            (Some(a), Some(c)) => rej_ntt_step(a, c, block),
            _ => false,
        }
    });
    out
}

/// Maximum number of polynomials in a vector (`k ≤ 8`, `l ≤ 7`).
const MAXV: usize = 8;

/// Fixed-size polynomial vector (no allocation), **wiped on `Drop`**: used
/// for the secret or secret-derived signing vectors (`y`, `ŷ`, `w`, `z`,
/// `cs₂`, `ct₀`).
struct Vecs([Poly; MAXV]);

impl Vecs {
    /// Zero vector.
    fn zeroed() -> Self {
        Self([[0; N]; MAXV])
    }
    /// The first `n` polynomials.
    fn get(&self, n: usize) -> &[Poly] {
        self.0.get(..n).unwrap_or(&[])
    }
}

impl Drop for Vecs {
    fn drop(&mut self) {
        crate::sys::zeroize(self.0.as_flattened_mut());
    }
}

/// `Σⱼ row[j] ∘ v[j]` in the NTT domain with **deferred reduction**: the
/// products (`< q² < 2⁴⁶`) accumulate on 64 bits (at most 8 terms,
/// `< 2⁴⁹`) and each coefficient is reduced only once. The accumulator is
/// wiped (it may derive from secrets).
fn inner(row: &[Poly], v: &[Poly]) -> Poly {
    let n = row.len().min(v.len());
    if let (Some(r), Some(w)) = (row.get(..n), v.get(..n))
        && let Some(out) = crate::arch::mldsa_products_hw(r, w)
    {
        return out;
    }
    inner_portable(row, v)
}

/// Portable dot product (reference).
fn inner_portable(row: &[Poly], v: &[Poly]) -> Poly {
    let mut acc = [0u64; N];
    for (a, b) in row.iter().zip(v) {
        for ((s, &x), &y) in acc.iter_mut().zip(a).zip(b) {
            *s += u64::from(x) * u64::from(y);
        }
    }
    let out = acc.map(|s| (s % u64::from(Q)) as u32);
    crate::sys::zeroize(&mut acc);
    out
}

/// Expanded form of a public key, computed **once** per key (FIPS 204
/// §3.6.3 allows this precomputation): `Â`, `NTT(t₁·2ᵈ)` and `tr = H(pk)`.
/// Public data.
struct PubExp {
    /// `Â` row-major.
    a: Vec<Poly>,
    /// `NTT(t₁·2ᵈ)`.
    t1d: Vec<Poly>,
    /// `tr = SHAKE256(pk, 64)`.
    tr: [u8; 64],
}

impl PubExp {
    /// Expands `pk` (size checked by the caller).
    fn new(ps: MlDsaParams, pk: &[u8]) -> Self {
        let p = ps.p();
        let mut rho = [0u8; 32];
        rho.copy_clamped(pk.get(..32).unwrap_or(&[0; 32]));
        let t1d = t1d_from_pk(ps, pk);
        let mut tr = [0u8; 64];
        shake256(&[pk], &mut tr);
        Self {
            a: expand_a(&rho, p.k, p.l),
            t1d,
            tr,
        }
    }
}

/// `NTT(t₁·2ᵈ)` from `pk = ρ ‖ t₁`.
fn t1d_from_pk(ps: MlDsaParams, pk: &[u8]) -> Vec<Poly> {
    (0..ps.p().k)
        .map(|i| {
            let t = unpack(pk.get(32 + 320 * i..32 + 320 * (i + 1)).unwrap_or(&[]), 10);
            let mut t2d = t.map(|x| mulq(x, 1 << D));
            ntt(&mut t2d);
            t2d
        })
        .collect()
}

/// Secret vectors in NTT form (`ŝ₁`, `ŝ₂`, `t̂₀`), computed once per key and
/// kept in **protected memory** (locked, wiped on `Drop`).
struct SecNtt {
    /// `l + 2k` consecutive polynomials.
    buf: crate::sys::locked::LockedBuf<u32>,
    /// `l`.
    l: usize,
    /// `k`.
    k: usize,
}

impl SecNtt {
    /// Decodes `sk` and converts its vectors to NTT form.
    fn new(ps: MlDsaParams, skb: &[u8]) -> Self {
        Self::from_sk(ps, &sk_decode(ps, skb))
    }

    /// Converts the vectors of `sk` to NTT form.
    fn from_sk(ps: MlDsaParams, sk: &Sk) -> Self {
        let p = ps.p();
        let mut buf = crate::sys::locked::LockedBuf::zeroed((p.l + 2 * p.k) * N);
        for (dst, src) in buf
            .as_mut_slice()
            .as_chunks_mut::<N>()
            .0
            .iter_mut()
            .zip(sk.s1.iter().chain(&sk.s2).chain(&sk.t0))
        {
            *dst = *src;
            ntt(dst);
        }
        Self {
            buf,
            l: p.l,
            k: p.k,
        }
    }
    /// Polynomials `[from, from + n)`.
    fn polys(&self, from: usize, n: usize) -> &[Poly] {
        self.buf
            .as_slice()
            .as_chunks::<N>()
            .0
            .get(from..from + n)
            .unwrap_or(&[])
    }
    /// `ŝ₁`.
    fn s1(&self) -> &[Poly] {
        self.polys(0, self.l)
    }
    /// `ŝ₂`.
    fn s2(&self) -> &[Poly] {
        self.polys(self.l, self.k)
    }
    /// `t̂₀`.
    fn t0(&self) -> &[Poly] {
        self.polys(self.l + self.k, self.k)
    }
}

// ---------------------------------------------------------------------------
// Encodings
// ---------------------------------------------------------------------------

/// SimpleBitPack (FIPS 204 algorithm 16): `bits` bits per value
/// (`bits ≤ 32`, values `< 2^bits`). Output by 32-bit words (the
/// accumulator never exceeds `31 + bits < 64` bits), then the remaining
/// whole bytes: same bytes as the byte-by-byte form
/// (`pack_matches_bytewise`). The flushes depend only on `bits`.
fn pack(vals: impl Iterator<Item = u32>, bits: u32, out: &mut [u8]) {
    let mut acc = 0u64;
    let mut n = 0u32;
    let mut at = 0usize;
    for v in vals {
        acc |= u64::from(v) << n;
        n += bits;
        if n >= 32 {
            crate::util::copy_at(out, at, &(acc as u32).to_le_bytes());
            at += 4;
            acc >>= 32;
            n -= 32;
        }
    }
    while n >= 8 {
        if let Some(b) = out.get_mut(at) {
            *b = acc as u8;
        }
        at += 1;
        acc >>= 8;
        n -= 8;
    }
}

/// SimpleBitUnpack (FIPS 204 algorithm 18).
fn unpack(b: &[u8], bits: u32) -> [u32; N] {
    // Coefficient i: bits [i·bits, (i+1)·bits); one 8-byte read at byte
    // ⌊i·bits/8⌋ suffices (shift ≤ 7, bits ≤ 23). End of buffer: missing bytes
    // read as zero, like the byte-by-byte read.
    let mask = (1u64 << bits) - 1;
    core::array::from_fn(|i| {
        let bit = i * bits as usize;
        let at = bit / 8;
        let w = match b.get(at..at + 8) {
            Some(c) => {
                let mut w = [0u8; 8];
                w.copy_from_slice(c);
                u64::from_le_bytes(w)
            }
            None => {
                let mut w = [0u8; 8];
                crate::util::copy_at(&mut w, 0, b.get(at..).unwrap_or(&[]));
                u64::from_le_bytes(w)
            }
        };
        ((w >> (bit % 8)) & mask) as u32
    })
}

/// BitPack(w, a, b): coefficients `b − w` (w ∈ [−a, b]).
fn bitpack(w: &Poly, b: u32, bits: u32, out: &mut [u8]) {
    pack(w.iter().map(|&x| subq(b, x)), bits, out);
}

/// BitUnpack (FIPS 204 algorithm 19): values in `[−a, b]`.
fn bitunpack(src: &[u8], b: u32, bits: u32) -> Poly {
    unpack(src, bits).map(|v| subq(b, v % Q))
}

// ---------------------------------------------------------------------------
// Rounding and hints
// ---------------------------------------------------------------------------

/// Power2Round: (r1, r0) with r0 ∈ (−2^(d−1), 2^(d−1)], `r₀` returned
/// modulo `q`, for `r < q`.
///
/// **No branch or division** (`t₀` is part of the secret key):
/// `r₁ = ⌊(r + 2^(d−1) − 1)/2^d⌋`, `r₀ = r − r₁·2^d`, then masked addition
/// of `q` if `r₀ < 0` (Dilithium reference implementation). Equality with
/// the FIPS 204 definition for all `r < q`: `proofs::proof_power2round`.
fn power2round(r: u32) -> (u32, u32) {
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    let r0 = r as i32 - (r1 << D) as i32;
    let neg = core::hint::black_box(r0 >> 31);
    (r1, (r0 + (neg & Q as i32)) as u32)
}

/// Decompose (FIPS 204 algorithm 36): `(r₁, r₀)` with signed `r₀`, for
/// `r < q`. **No division or branch on `r`** (the values decomposed during
/// signing, `w = A·y` and `w − c·s₂`, derive from secrets): quotient via
/// multiply and shift, then masked correction, like the Dilithium reference
/// implementation (`decompose`, Bai et al.). `γ₂` is a public parameter,
/// hence the branch on it is allowed. Equality with the FIPS 204 definition
/// checked for all `r < q` and both values of `γ₂`
/// (`tests::decompose_matches_fips204`).
fn decompose(r: u32, gamma2: u32) -> (u32, i64) {
    // ⌈r / 128⌉ < 2¹⁶, then ⌊·/(2γ₂/128)⌉ via multiply and shift.
    let mut a1 = (r + 127) >> 7;
    if gamma2 == (Q - 1) / 32 {
        // 2γ₂ = 523 776 = 1 023·512: r₁ ∈ [0, 15], 16 ↦ 0 (case r − r₀ = q − 1).
        a1 = ((a1 * 1025 + (1 << 21)) >> 22) & 15;
    } else {
        // 2γ₂ = 190 464: r₁ ∈ [0, 43], 44 ↦ 0 (case r − r₀ = q − 1).
        a1 = (a1 * 11275 + (1 << 23)) >> 24;
        a1 ^= (((43i32 - a1 as i32) >> 31) as u32) & a1;
    }
    let mut a0 = r as i32 - (a1 * 2 * gamma2) as i32;
    // r₀ > (q − 1)/2 (only if r₁ was brought back to 0): r₀ − q.
    a0 -= ((((Q - 1) / 2) as i32 - a0) >> 31) & Q as i32;
    (a1, i64::from(a0))
}

/// HighBits (FIPS 204 algorithm 37).
fn high_bits(r: u32, gamma2: u32) -> u32 {
    decompose(r, gamma2).0
}

/// LowBits (FIPS 204 algorithm 38).
fn low_bits(r: u32, gamma2: u32) -> i64 {
    decompose(r, gamma2).1
}

/// UseHint (FIPS 204 algorithm 40).
fn use_hint(h: bool, r: u32, gamma2: u32) -> u32 {
    let m = (Q - 1) / (2 * gamma2);
    let (r1, r0) = decompose(r, gamma2);
    match (h, r0 > 0) {
        (true, true) => (r1 + 1) % m,
        (true, false) => (r1 + m - 1) % m,
        _ => r1,
    }
}

// ---------------------------------------------------------------------------
// Internal algorithms
// ---------------------------------------------------------------------------

/// SHAKE256 of the concatenation of `parts`.
fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof_into(out);
}

/// Decoded private key (secrets wiped on `Drop`).
struct Sk {
    /// Public seed `ρ`.
    rho: [u8; 32],
    /// Signing key `K` (secret).
    key: [u8; 32],
    /// `tr = H(pk)`.
    tr: [u8; 64],
    /// Secret vector `s₁`.
    s1: Vec<Poly>,
    /// Secret vector `s₂`.
    s2: Vec<Poly>,
    /// Low part `t₀` of `t`.
    t0: Vec<Poly>,
}

impl Drop for Sk {
    fn drop(&mut self) {
        crate::sys::zeroize(&mut self.key);
        for p in self
            .s1
            .iter_mut()
            .chain(self.s2.iter_mut())
            .chain(self.t0.iter_mut())
        {
            crate::sys::zeroize(p);
        }
    }
}

/// ML-DSA.KeyGen_internal (algorithm 6); returns (pk, sk).
/// Also returns the expanded forms (`Â`, `tr`, `ŝ₁, ŝ₂, t̂₀`), which seed the
/// key's caches: the consistency test (IG 10.3.A) and later signatures do
/// not recompute them.
fn keygen(ps: MlDsaParams, xi: &[u8; 32]) -> (Vec<u8>, SecretBytes, PubExp, SecNtt) {
    let p = ps.p();
    let mut seed = Wiped::new([0u8; 128]);
    shake256(&[xi, &[p.k as u8, p.l as u8]], &mut seed.0);
    let mut rho = [0u8; 32];
    rho.copy_clamped(&seed.0[..32]);
    let mut rho_p = Wiped::new([0u8; 64]);
    rho_p.0.copy_clamped(&seed.0[32..96]);
    let mut key = Wiped::new([0u8; 32]);
    key.0.copy_clamped(&seed.0[96..]);
    let a = expand_a(&rho, p.k, p.l);
    // Explicit copies, then wiping of the (secret) intermediate.
    let mut both = rej_bounded_batch(&rho_p.0, p.l + p.k, p.eta);
    let s1: Vec<Poly> = both.get(..p.l).unwrap_or(&[]).to_vec();
    let s2: Vec<Poly> = both.get(p.l..).unwrap_or(&[]).to_vec();
    crate::sys::zeroize(both.as_flattened_mut());
    let (pk, t0) = public_from_secret(ps, &rho, &a, &s1, &s2);
    let mut tr = [0u8; 64];
    shake256(&[&pk], &mut tr);
    let sk = Sk {
        rho,
        key: key.0,
        tr,
        s1,
        s2,
        t0,
    };
    let out = sk_encode(ps, &sk);
    let sn = SecNtt::from_sk(ps, &sk);
    let exp = PubExp {
        t1d: t1d_from_pk(ps, &pk),
        a,
        tr,
    };
    (pk, out, exp, sn)
}

/// Core of KeyGen_internal (algorithm 6, lines 5 to 9): `t = A·s₁ + s₂`,
/// split into `(t₁, t₀)`; returns the encoded `pk = ρ ‖ t₁` and `t₀`.
/// Shared by generation and by expanded-key import, which thus recomputes
/// `t₀` and `tr` to check consistency.
fn public_from_secret(
    ps: MlDsaParams,
    rho: &[u8; 32],
    a: &[Poly],
    s1: &[Poly],
    s2: &[Poly],
) -> (Vec<u8>, Vec<Poly>) {
    // ŝ₁ is secret: vector wiped before returning.
    let mut s1h: Vec<Poly> = s1
        .iter()
        .map(|s| {
            let mut x = *s;
            ntt(&mut x);
            x
        })
        .collect();
    let p = ps.p();
    let mut pk = vec![0u8; ps.pk_len()];
    pk.get_mut(..32).unwrap_or(&mut []).copy_clamped(rho);
    let mut t0 = Vec::with_capacity(p.k);
    for (i, row) in a.chunks_exact(p.l).enumerate() {
        let mut t = inner(row, &s1h);
        inv_ntt(&mut t);
        if let Some(s) = s2.get(i) {
            add_into(&mut t, s);
        }
        let mut t1 = [0u32; N];
        let mut t0i = [0u32; N];
        for ((x, a1), a0) in t.iter().zip(t1.iter_mut()).zip(t0i.iter_mut()) {
            (*a1, *a0) = power2round(*x);
        }
        pack(
            t1.iter().copied(),
            10,
            pk.get_mut(32 + 320 * i..32 + 320 * (i + 1))
                .unwrap_or(&mut []),
        );
        t0.push(t0i);
    }
    for x in &mut s1h {
        crate::sys::zeroize(x);
    }
    (pk, t0)
}

/// True if all coefficients are in `[−η, η]` (mod q), without branching on
/// their value: skDecode check required when importing an expanded key (an
/// out-of-range coefficient would re-encode identically and pass the
/// consistency check).
fn eta_in_range(polys: &[Poly], eta: u32) -> bool {
    let mut bad = 0u32;
    for c in polys.iter().flatten() {
        // Bit 31: c > η, then c < q − η (coefficients < 2²³).
        let above = eta.wrapping_sub(*c) >> 31;
        let below = c.wrapping_sub(Q - eta) >> 31;
        bad |= above & below;
    }
    core::hint::black_box(bad) == 0
}

/// skEncode (FIPS 204 algorithm 24), into a secret buffer.
fn sk_encode(ps: MlDsaParams, sk: &Sk) -> SecretBytes {
    let p = ps.p();
    let eb = ps.eta_bits();
    let mut out = SecretBytes::zeroed(ps.sk_len());
    let o = out.expose_secret_mut();
    o.get_mut(..32).unwrap_or(&mut []).copy_clamped(&sk.rho);
    o.get_mut(32..64).unwrap_or(&mut []).copy_clamped(&sk.key);
    o.get_mut(64..128).unwrap_or(&mut []).copy_clamped(&sk.tr);
    let step = 32 * eb as usize;
    let mut at = 128;
    for s in sk.s1.iter().chain(&sk.s2) {
        bitpack(s, p.eta, eb, o.get_mut(at..at + step).unwrap_or(&mut []));
        at += step;
    }
    for t in &sk.t0 {
        bitpack(
            t,
            1 << (D - 1),
            13,
            o.get_mut(at..at + 416).unwrap_or(&mut []),
        );
        at += 416;
    }
    out
}

/// skDecode (FIPS 204 algorithm 25); length checked by the caller.
fn sk_decode(ps: MlDsaParams, b: &[u8]) -> Sk {
    let p = ps.p();
    let eb = ps.eta_bits();
    let mut rho = [0u8; 32];
    let mut key = [0u8; 32];
    let mut tr = [0u8; 64];
    rho.copy_clamped(b.get(..32).unwrap_or(&[0; 32]));
    key.copy_clamped(b.get(32..64).unwrap_or(&[0; 32]));
    tr.copy_clamped(b.get(64..128).unwrap_or(&[0; 64]));
    let step = 32 * eb as usize;
    let mut at = 128;
    let mut take = |len: usize| {
        let s = b.get(at..at + len).unwrap_or(&[]);
        at += len;
        s
    };
    let s1 = (0..p.l).map(|_| bitunpack(take(step), p.eta, eb)).collect();
    let s2 = (0..p.k).map(|_| bitunpack(take(step), p.eta, eb)).collect();
    let t0 = (0..p.k)
        .map(|_| bitunpack(take(416), 1 << (D - 1), 13))
        .collect();
    Sk {
        rho,
        key,
        tr,
        s1,
        s2,
        t0,
    }
}

/// w1Encode (FIPS 204 algorithm 28).
fn w1_encode(ps: MlDsaParams, w1: &[Poly]) -> Vec<u8> {
    let bits = ps.w1_bits();
    let step = 32 * bits as usize;
    let mut out = vec![0u8; step * w1.len()];
    for (i, w) in w1.iter().enumerate() {
        pack(
            w.iter().copied(),
            bits,
            out.get_mut(step * i..step * (i + 1)).unwrap_or(&mut []),
        );
    }
    out
}

/// What is signed: `M'` (formatted or raw), or a caller-supplied μ.
#[derive(Clone, Copy)]
enum Input<'a> {
    /// `M'` in pieces; μ = SHAKE256(tr ‖ M', 64).
    MPrime(&'a [&'a [u8]]),
    /// External μ (OpenSSL `mu` parameter, FIPS 204 §6.2 note).
    Mu(&'a [u8; 64]),
}

/// μ = SHAKE256(tr ‖ M', 64), or external μ.
fn compute_mu(tr: &[u8], input: Input<'_>) -> [u8; 64] {
    let mut mu = [0u8; 64];
    match input {
        Input::MPrime(m) => {
            let mut parts: Vec<&[u8]> = vec![tr];
            parts.extend_from_slice(m);
            shake256(&parts, &mut mu);
        }
        Input::Mu(m) => mu = *m,
    }
    mu
}

/// ML-DSA.Sign_internal (algorithm 7) on an already formatted `M'` or on μ,
/// with the key's expanded form (public `Â`, protected `ŝ₁, ŝ₂, t̂₀`): the
/// rejection loop works on fixed arrays, with no per-attempt allocation, and
/// wipes its secret-derived vectors.
fn sign_internal(
    ps: MlDsaParams,
    skb: &[u8],
    sn: &SecNtt,
    a: &[Poly],
    input: Input<'_>,
    rnd: &[u8; 32],
) -> Vec<u8> {
    // Stack wiped on exit, the frame of `sign_core` included: the compiler
    // leaves parts of `c·s₁` and `c·s₂` there (seen on aarch64).
    crate::secret::scrubbed::<{ crate::secret::SCRUB_SIGN }, _>(|| {
        sign_core(ps, skb, sn, a, input, rnd)
    })
}

/// [`sign_internal`] without the final stack wipe.
fn sign_core(
    ps: MlDsaParams,
    skb: &[u8],
    sn: &SecNtt,
    a: &[Poly],
    input: Input<'_>,
    rnd: &[u8; 32],
) -> Vec<u8> {
    let p = ps.p();
    let (k, l) = (p.k, p.l);
    let mut key = Wiped::new([0u8; 32]);
    key.0.copy_clamped(skb.get(32..64).unwrap_or(&[0; 32]));
    let tr = skb.get(64..128).unwrap_or(&[]);
    let mu = compute_mu(tr, input);
    let mut rho2 = Wiped::new([0u8; 64]);
    shake256(&[&key.0, rnd, &mu], &mut rho2.0);
    let zbits = ps.z_bits();
    let ctilde_len = p.lambda / 4;
    let beta = (p.tau as u32) * p.eta;
    let (mut y, mut yh, mut w, mut z) = (
        Vecs::zeroed(),
        Vecs::zeroed(),
        Vecs::zeroed(),
        Vecs::zeroed(),
    );
    let (mut cs2, mut ct0) = (Vecs::zeroed(), Vecs::zeroed());
    let mut w1 = [[0u32; N]; MAXV];
    let mut buf = Wiped::new([0u8; 640]);
    let mut kappa: u16 = 0;
    loop {
        // y = ExpandMask(ρ'', κ): the l SHAKE256(ρ'' ‖ κ + r) XOFs in one batch
        // (8-way Keccak), same bytes as separate XOFs.
        let len = 32 * zbits as usize;
        let mut seeds = Wiped::new([0u8; 66 * MAXV]);
        for (r, sd) in seeds
            .0
            .as_chunks_mut::<66>()
            .0
            .iter_mut()
            .enumerate()
            .take(l)
        {
            crate::util::copy_at(sd, 0, &rho2.0);
            crate::util::copy_at(sd, 64, &(kappa.wrapping_add(r as u16)).to_le_bytes());
        }
        let refs: Vec<&[u8]> = seeds
            .0
            .as_chunks::<66>()
            .0
            .iter()
            .take(l)
            .map(|sd| sd.as_slice())
            .collect();
        let mut xofs = crate::digest::sha3::shake_batch::<136>(&refs, len.div_ceil(136));
        for ((yi, yhi), x) in y.0.iter_mut().zip(yh.0.iter_mut()).zip(xofs.iter_mut()) {
            let b = buf.0.get_mut(..len).unwrap_or(&mut []);
            x.read(b);
            *yi = bitunpack(b, p.gamma1, zbits);
            *yhi = *yi;
            ntt(yhi);
        }
        drop(xofs);
        drop(refs);
        drop(seeds);
        kappa = kappa.wrapping_add(l as u16);
        for ((wi, w1i), row) in
            w.0.iter_mut()
                .zip(w1.iter_mut())
                .zip(a.chunks_exact(l))
                .take(k)
        {
            *wi = inner(row, yh.get(l));
            inv_ntt(wi);
            *w1i = wi.map(|x| high_bits(x, p.gamma2));
        }
        let mut ctilde = vec![0u8; ctilde_len];
        shake256(
            &[&mu, &w1_encode(ps, w1.get(..k).unwrap_or(&[]))],
            &mut ctilde,
        );
        let mut ch = sample_in_ball(&ctilde, p.tau);
        ntt(&mut ch);
        let mul_inv = |v: &Poly| {
            let mut r = pointwise(&ch, v);
            inv_ntt(&mut r);
            r
        };
        // z = y + c·s₁; check ‖z‖∞.
        for ((zi, yi), s) in z.0.iter_mut().zip(y.0.iter()).zip(sn.s1()) {
            *zi = *yi;
            add_into(zi, &mul_inv(s));
        }
        if z.get(l).iter().any(|zi| inf_norm(zi) >= p.gamma1 - beta) {
            continue;
        }
        // r₀ = LowBits(w − c·s₂); w − c·s₂ replaces c·s₂ in place.
        for ((ci, wi), s) in cs2.0.iter_mut().zip(w.0.iter()).zip(sn.s2()) {
            let c = mul_inv(s);
            for ((o, &x), &t) in ci.iter_mut().zip(wi).zip(&c) {
                *o = subq(x, t);
            }
        }
        let r0_ok = cs2.get(k).iter().all(|wi| {
            wi.iter()
                .all(|&x| low_bits(x, p.gamma2).unsigned_abs() < u64::from(p.gamma2 - beta))
        });
        if !r0_ok {
            continue;
        }
        for (ci, t) in ct0.0.iter_mut().zip(sn.t0()) {
            *ci = mul_inv(t);
        }
        if ct0.get(k).iter().any(|c| inf_norm(c) >= p.gamma2) {
            continue;
        }
        // h = MakeHint(−ct0, w − cs2 + ct0): positions in a fixed array.
        let mut hint_pos = [0u8; 96]; // ω ≤ 80 (ML-DSA-44)
        let mut hint_end = [0u8; MAXV];
        let mut count = 0usize;
        let mut too_many = false;
        for ((wm, c), end) in cs2.get(k).iter().zip(ct0.get(k)).zip(hint_end.iter_mut()) {
            for (j, (&x, &t)) in wm.iter().zip(c).enumerate() {
                let r = addq(x, t);
                let neg_t = subq(0, t);
                if high_bits(r, p.gamma2) != high_bits(addq(r, neg_t), p.gamma2) {
                    match hint_pos.get_mut(count) {
                        Some(slot) if count < p.omega => *slot = j as u8,
                        _ => too_many = true,
                    }
                    count += 1;
                }
            }
            *end = count.min(255) as u8;
        }
        if too_many || count > p.omega {
            continue;
        }
        // sigEncode
        let mut sig = vec![0u8; ps.sig_len()];
        sig.get_mut(..ctilde_len)
            .unwrap_or(&mut [])
            .copy_clamped(&ctilde);
        let zstep = 32 * zbits as usize;
        for (i, zi) in z.get(l).iter().enumerate() {
            let at = ctilde_len + zstep * i;
            bitpack(
                zi,
                p.gamma1,
                zbits,
                sig.get_mut(at..at + zstep).unwrap_or(&mut []),
            );
        }
        let hint_at = ctilde_len + zstep * l;
        crate::util::copy_at(&mut sig, hint_at, hint_pos.get(..count).unwrap_or(&[]));
        crate::util::copy_at(
            &mut sig,
            hint_at + p.omega,
            hint_end.get(..k).unwrap_or(&[]),
        );
        return sig;
    }
}

/// Signature decoded for verification: `c̃`, `z`, `h` (sigDecode and
/// HintBitUnpack with their format checks, and the norm bound on `z`, of
/// algorithm 8); `None` if any check fails.
struct ParsedSig<'a> {
    /// Commitment hash `c̃`.
    ctilde: &'a [u8],
    /// Response `z` (`l` polynomials).
    z: Vec<Poly>,
    /// Hint `h` (`k` polynomials).
    h: Vec<[bool; N]>,
}

/// Decodes and checks `sig` (see [`ParsedSig`]).
fn parse_sig(ps: MlDsaParams, sig: &[u8]) -> Option<ParsedSig<'_>> {
    let p = ps.p();
    if sig.len() != ps.sig_len() {
        return None;
    }
    let ctilde_len = p.lambda / 4;
    let zbits = ps.z_bits();
    let zstep = 32 * zbits as usize;
    let ctilde = sig.get(..ctilde_len)?;
    let z: Vec<Poly> = (0..p.l)
        .map(|i| {
            let at = ctilde_len + zstep * i;
            bitunpack(sig.get(at..at + zstep).unwrap_or(&[]), p.gamma1, zbits)
        })
        .collect();
    // HintBitUnpack (algorithm 21), with its format checks.
    let hb = sig.get(ctilde_len + zstep * p.l..).unwrap_or(&[]);
    let mut h = vec![[false; N]; p.k];
    let mut index = 0usize;
    for (i, hi) in h.iter_mut().enumerate() {
        let end = usize::from(hb.get(p.omega + i).copied().unwrap_or(0));
        if end < index || end > p.omega {
            return None;
        }
        let first = index;
        while index < end {
            let pos = usize::from(hb.get(index).copied().unwrap_or(0));
            if index > first && usize::from(hb.get(index - 1).copied().unwrap_or(0)) >= pos {
                return None;
            }
            if let Some(slot) = hi.get_mut(pos) {
                *slot = true;
            }
            index += 1;
        }
    }
    if hb.iter().take(p.omega).skip(index).any(|&b| b != 0) {
        return None;
    }
    let beta = (p.tau as u32) * p.eta;
    if z.iter().any(|zi| inf_norm(zi) >= p.gamma1 - beta) {
        return None;
    }
    Some(ParsedSig { ctilde, z, h })
}

/// `w1Encode(UseHint(h, Â·ẑ − ĉ·t̂₁·2ᵈ))` (algorithm 8, steps 9–12) for the
/// challenge `c` (normal form).
fn w1_prime(ps: MlDsaParams, x: &PubExp, c: &Poly, sg: &ParsedSig<'_>) -> Vec<u8> {
    let p = ps.p();
    let mut ch = *c;
    ntt(&mut ch);
    let mut zh = [[0u32; N]; MAXV];
    for (d, s) in zh.iter_mut().zip(&sg.z) {
        *d = *s;
        ntt(d);
    }
    let mut w1 = [[0u32; N]; MAXV];
    for (((w, row), t), hi) in w1
        .iter_mut()
        .zip(x.a.chunks_exact(p.l))
        .zip(&x.t1d)
        .zip(&sg.h)
    {
        let mut acc = inner(row, zh.get(..p.l).unwrap_or(&[]));
        let ct = pointwise(&ch, t);
        for (a, c) in acc.iter_mut().zip(&ct) {
            *a = subq(*a, *c);
        }
        inv_ntt(&mut acc);
        *w = core::array::from_fn(|j| {
            use_hint(
                hi.get(j).copied().unwrap_or(false),
                acc.get(j).copied().unwrap_or(0),
                p.gamma2,
            )
        });
    }
    w1_encode(ps, w1.get(..p.k).unwrap_or(&[]))
}

/// ML-DSA.Verify_internal (algorithm 8).
fn verify_internal(ps: MlDsaParams, x: &PubExp, input: Input<'_>, sig: &[u8]) -> bool {
    let Some(sg) = parse_sig(ps, sig) else {
        return false;
    };
    let mu = compute_mu(&x.tr, input);
    let c = sample_in_ball(sg.ctilde, ps.p().tau);
    let w1 = w1_prime(ps, x, &c, &sg);
    let mut c2 = vec![0u8; sg.ctilde.len()];
    shake256(&[&mu, &w1], &mut c2);
    crate::ct::eq(&c2, sg.ctilde)
}

/// One item of [`mldsa_verify_batch`]: public key, message, signature
/// ("pure" ML-DSA, empty context).
pub type MlDsaBatchItem<'a> = (&'a MlDsaPublicKey, &'a [u8], &'a [u8]);

/// Verifies a batch of "pure" ML-DSA signatures with an empty context
/// (any mix of ML-DSA-44 / 65 / 87) and returns one verdict per item, in
/// order: exactly the result of [`MlDsaPublicKey::verify`]`(msg, &[], sig)`
/// for each item (`docs/specs/decisions.md` §1.38). The computation is the
/// same as one-by-one verification, regrouped across items:
///
/// - each distinct key (by parameter set and encoding, whatever the key
///   object) is expanded once (`Â`, `NTT(t₁·2ᵈ)`, `tr`) and shared by its
///   items;
/// - μ = SHAKE256(tr ‖ M′), the SampleInBall streams and the final
///   SHAKE256(μ ‖ w1Encode(w′₁)) are computed 8 items per permutation
///   (`arch::keccak_f1600_x8`, AVX-512 if available), messages grouped by
///   length;
/// - the NTT part (`Â·ẑ − ĉ·t̂₁·2ᵈ`, UseHint) stays per item.
///
/// Public data only. An empty batch gives an empty vector.
///
/// ```
/// use crypto_core::pqc::{MlDsaParams, MlDsaPrivateKey, mldsa_verify_batch};
///
/// let k = MlDsaPrivateKey::from_seed(MlDsaParams::MlDsa44, &[1; 32]);
/// let sig = k.sign(b"m", &[], true)?;
/// let items = [(k.public_key(), &b"m"[..], sig.as_slice()), (k.public_key(), &b"x"[..], sig.as_slice())];
/// assert_eq!(mldsa_verify_batch(&items)?, [true, false]);
/// # Ok::<(), crypto_core::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::SelfTestFailed`] if the ML-DSA self-test failed (no verdict).
pub fn mldsa_verify_batch(items: &[MlDsaBatchItem<'_>]) -> Result<Vec<bool>, Error> {
    crate::selftest::gate(crate::selftest::Family::MlDsa)?;
    let mut out = vec![false; items.len()];
    // One expansion per distinct key.
    let mut cache: std::collections::HashMap<(MlDsaParams, &[u8]), &PubExp> =
        std::collections::HashMap::new();
    let mut exps: Vec<&PubExp> = Vec::with_capacity(items.len());
    for &(key, _, _) in items {
        exps.push(
            *cache
                .entry((key.params, key.pk.as_slice()))
                .or_insert_with(|| key.expanded()),
        );
    }
    // Groups of 8 items, decoded group by group (one 8-way permutation per
    // block, small working set).
    let mut live: Vec<(usize, &PubExp, ParsedSig<'_>)> = Vec::with_capacity(8);
    let mut next = 0usize;
    while next < items.len() {
        live.clear();
        while live.len() < 8 && next < items.len() {
            if let (Some(&(key, _, sig)), Some(&x)) = (items.get(next), exps.get(next))
                && let Some(sg) = parse_sig(key.params, sig)
            {
                live.push((next, x, sg));
            }
            next += 1;
        }
        let group = live.as_slice();
        // μ = SHAKE256(tr ‖ 0 ‖ 0 ‖ M).
        let hdr = [0u8, 0u8];
        let mu_parts: Vec<[&[u8]; 3]> = group
            .iter()
            .map(|(i, x, _)| {
                let msg = items.get(*i).map_or(&[][..], |it| it.1);
                [&x.tr[..], &hdr[..], msg]
            })
            .collect();
        let refs: Vec<&[&[u8]]> = mu_parts.iter().map(|p| p.as_slice()).collect();
        let mut mus = [[0u8; 64]; 8];
        crate::digest::sha3::shake_many::<136, 64>(&refs, &mut mus);
        // SampleInBall streams (first block batched).
        let seeds: Vec<&[u8]> = group.iter().map(|(_, _, sg)| sg.ctilde).collect();
        let mut xofs = crate::digest::sha3::shake_batch::<136>(&seeds, 1);
        let w1s: Vec<Vec<u8>> = group
            .iter()
            .zip(xofs.iter_mut())
            .map(|((i, x, sg), xof)| {
                let ps = items.get(*i).map_or(MlDsaParams::MlDsa44, |it| it.0.params);
                let c = sample_in_ball_from(|b| xof.read(b), ps.p().tau);
                w1_prime(ps, x, &c, sg)
            })
            .collect();
        // c̃′ = SHAKE256(μ ‖ w1Encode(w′₁)).
        let c_parts: Vec<[&[u8]; 2]> = mus
            .iter()
            .zip(&w1s)
            .map(|(m, w)| [&m[..], w.as_slice()])
            .collect();
        let refs: Vec<&[&[u8]]> = c_parts.iter().map(|p| p.as_slice()).collect();
        let mut c2 = [[0u8; 64]; 8];
        crate::digest::sha3::shake_many::<136, 64>(&refs, &mut c2);
        for ((i, _, sg), c) in group.iter().zip(&c2) {
            if let Some(o) = out.get_mut(*i) {
                *o = crate::ct::eq(c.get(..sg.ctilde.len()).unwrap_or(&[]), sg.ctilde);
            }
        }
    }
    Ok(out)
}

/// `M' = 0 ‖ |ctx| ‖ ctx ‖ M` ("pure" ML-DSA, algorithm 2).
fn m_prime_header(ctx: &[u8]) -> Result<[u8; 2], Error> {
    Ok([
        0,
        u8::try_from(ctx.len()).map_err(|_| Error::InvalidLength)?,
    ])
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// ML-DSA public key.
#[derive(Clone)]
pub struct MlDsaPublicKey {
    /// Parameter set.
    params: MlDsaParams,
    /// Encoded public key (pkEncode).
    pk: Vec<u8>,
    /// Expanded form, computed on first use.
    exp: std::sync::Arc<std::sync::OnceLock<PubExp>>,
}

impl PartialEq for MlDsaPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params && self.pk == other.pk
    }
}

impl Eq for MlDsaPublicKey {}

impl MlDsaPublicKey {
    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> MlDsaParams {
        self.params
    }

    /// Imports an encoded public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the size is wrong.
    pub fn from_bytes(params: MlDsaParams, pk: &[u8]) -> Result<Self, Error> {
        if pk.len() != params.pk_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Self::new(params, pk.to_vec()))
    }

    /// Key whose size is already checked.
    fn new(params: MlDsaParams, pk: Vec<u8>) -> Self {
        Self {
            params,
            pk,
            exp: std::sync::Arc::default(),
        }
    }

    /// Expanded form (computed once, lock-free afterwards).
    fn expanded(&self) -> &PubExp {
        self.exp.get_or_init(|| PubExp::new(self.params, &self.pk))
    }

    /// Key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.pk
    }

    /// Verifies a "pure" ML-DSA signature with context (≤ 255 bytes).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        let hdr = m_prime_header(ctx).map_err(|_| Error::VerificationFailed)?;
        self.verify_input(Input::MPrime(&[&hdr, ctx, msg]), sig)
    }

    /// Verifies on the internal interface (OpenSSL `message-encoding = 0`):
    /// `msg` is `M'` as is, without context prefix.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify_raw(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_input(Input::MPrime(&[msg]), sig)
    }

    /// Verifies on an external μ (OpenSSL `mu` parameter).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify_mu(&self, mu: &[u8; 64], sig: &[u8]) -> Result<(), Error> {
        self.verify_input(Input::Mu(mu), sig)
    }

    /// μ = SHAKE256(SHAKE256(pk, 64) ‖ M', 64) with `M'` = message formatted
    /// with the context (FIPS 204 algorithm 2): computed by the caller for
    /// [`MlDsaPrivateKey::sign_mu`] / [`Self::verify_mu`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the context exceeds 255 bytes.
    pub fn external_mu(&self, msg: &[u8], ctx: &[u8]) -> Result<[u8; 64], Error> {
        let hdr = m_prime_header(ctx)?;
        Ok(compute_mu(
            &self.expanded().tr,
            Input::MPrime(&[&hdr, ctx, msg]),
        ))
    }

    /// Shared verification.
    fn verify_input(&self, input: Input<'_>, sig: &[u8]) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::MlDsa)?;
        if verify_internal(self.params, self.expanded(), input, sig) {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    }
}

impl core::fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlDsaPublicKey({})", self.params.name())
    }
}

/// ML-DSA private key (expanded), with its seed `ξ` if known.
pub struct MlDsaPrivateKey {
    /// Parameter set.
    params: MlDsaParams,
    /// Encoded private key (skEncode), in protected memory.
    sk: SecretBytes,
    /// Seed `ξ` if the key was derived from it (export in OpenSSL format).
    seed: Option<SecretArray<32>>,
    /// Matching public key.
    public: MlDsaPublicKey,
    /// `ŝ₁, ŝ₂, t̂₀` in NTT form (protected memory), computed at the first
    /// signature.
    ntt: std::sync::OnceLock<SecNtt>,
}

impl MlDsaPrivateKey {
    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> MlDsaParams {
        self.params
    }

    /// Generates a key (random seed).
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate(params: MlDsaParams) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::MlDsa)?;
        let mut xi = SecretArray::<32>::zeroed();
        crate::rand::priv_bytes(xi.expose_secret_mut())?;
        let key = Self::from_seed(params, xi.expose_secret());
        // PCT (IG 10.3.A): sign, then verify.
        let sig = key.sign(crate::selftest::PCT_MSG, &[], false)?;
        crate::selftest::pct(
            key.public_key()
                .verify(crate::selftest::PCT_MSG, &[], &sig)
                .is_ok(),
        )?;
        Ok(key)
    }

    /// Deterministic derivation from `ξ` (OpenSSL `seed` parameter).
    #[must_use]
    pub fn from_seed(params: MlDsaParams, xi: &[u8; 32]) -> Self {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        let (pk, sk, exp, sn) = keygen(params, xi);
        let public = MlDsaPublicKey::new(params, pk);
        // Caches seeded with the KeyGen values (identical to those `PubExp::new`
        // and `SecNtt::new` would recompute).
        let _ = public.exp.set(exp);
        Self {
            params,
            sk,
            seed: Some(SecretArray::new(*xi)),
            public,
            ntt: std::sync::OnceLock::from(sn),
        }
    }

    /// Imports an expanded private key (skEncode, RFC 9881 "expandedKey"
    /// format) and checks its consistency like OpenSSL: coefficients of `s₁`,
    /// `s₂` in `[−η, η]`, then `t = A·s₁ + s₂` recomputed, `t₀` and
    /// `tr = H(pk)` identical to the key's (constant-time comparison of the
    /// full encoding). The public key is derived.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong size; [`Error::InvalidInput`] if the
    /// key is inconsistent.
    pub fn from_bytes(params: MlDsaParams, sk: &[u8]) -> Result<Self, Error> {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        if sk.len() != params.sk_len() {
            return Err(Error::InvalidLength);
        }
        let p = params.p();
        let mut dec = sk_decode(params, sk);
        let ranges = eta_in_range(&dec.s1, p.eta) & eta_in_range(&dec.s2, p.eta);
        if !ranges {
            return Err(Error::InvalidInput);
        }
        let a = expand_a(&dec.rho, p.k, p.l);
        let (pk, t0) = public_from_secret(params, &dec.rho, &a, &dec.s1, &dec.s2);
        let mut tr = [0u8; 64];
        shake256(&[&pk], &mut tr);
        let rebuilt = Sk {
            rho: dec.rho,
            key: dec.key,
            tr,
            s1: core::mem::take(&mut dec.s1),
            s2: core::mem::take(&mut dec.s2),
            t0,
        };
        let enc = sk_encode(params, &rebuilt);
        if !enc.ct_eq(sk) {
            return Err(Error::InvalidInput);
        }
        // Caches seeded with the values just computed for the consistency
        // check (`Â`, `tr`, secret NTT forms), as in `from_seed`: the
        // first signature and verification do not expand them again.
        let exp = PubExp {
            t1d: t1d_from_pk(params, &pk),
            a,
            tr,
        };
        let sn = SecNtt::from_sk(params, &rebuilt);
        let public = MlDsaPublicKey::new(params, pk);
        let _ = public.exp.set(exp);
        Ok(Self {
            params,
            sk: enc,
            seed: None,
            public,
            ntt: std::sync::OnceLock::from(sn),
        })
    }

    /// Public key.
    #[must_use]
    pub fn public_key(&self) -> &MlDsaPublicKey {
        &self.public
    }

    /// Expanded private key (secret).
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        self.sk.duplicate()
    }

    /// Seed `ξ` if known.
    #[must_use]
    pub fn seed(&self) -> Option<SecretArray<32>> {
        self.seed.as_ref().map(SecretArray::duplicate)
    }

    /// Signs `msg` (pure ML-DSA, context ≤ 255 bytes). `deterministic` uses
    /// `rnd = 0³²` (FIPS 204 deterministic variant, OpenSSL `deterministic`
    /// parameter); otherwise `rnd` is random ("hedged").
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the context exceeds 255 bytes.
    pub fn sign(&self, msg: &[u8], ctx: &[u8], deterministic: bool) -> Result<Vec<u8>, Error> {
        let hdr = m_prime_header(ctx)?;
        self.sign_input(Input::MPrime(&[&hdr, ctx, msg]), deterministic)
    }

    /// Signs on the internal interface (OpenSSL `message-encoding = 0`): `msg`
    /// is `M'` as is, without context prefix.
    ///
    /// # Errors
    ///
    /// Random generator errors (non-deterministic signing).
    pub fn sign_raw(&self, msg: &[u8], deterministic: bool) -> Result<Vec<u8>, Error> {
        self.sign_input(Input::MPrime(&[msg]), deterministic)
    }

    /// Signs an external μ (OpenSSL `mu` parameter), computed by
    /// [`MlDsaPublicKey::external_mu`].
    ///
    /// # Errors
    ///
    /// Random generator errors (non-deterministic signing).
    pub fn sign_mu(&self, mu: &[u8; 64], deterministic: bool) -> Result<Vec<u8>, Error> {
        self.sign_input(Input::Mu(mu), deterministic)
    }

    /// Shared signing (`rnd` zero if deterministic, FIPS 204 algorithm 2).
    fn sign_input(&self, input: Input<'_>, deterministic: bool) -> Result<Vec<u8>, Error> {
        // Also covers private key decoding (`SecNtt::new`).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        crate::selftest::gate(crate::selftest::Family::MlDsa)?;
        let mut rnd = SecretArray::<32>::zeroed();
        if !deterministic {
            crate::rand::priv_bytes(rnd.expose_secret_mut())?;
        }
        let skb = self.sk.expose_secret();
        let sn = self.ntt.get_or_init(|| SecNtt::new(self.params, skb));
        Ok(sign_internal(
            self.params,
            skb,
            sn,
            &self.public.expanded().a,
            input,
            rnd.expose_secret(),
        ))
    }
}

impl core::fmt::Debug for MlDsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlDsaPrivateKey({}, ..)", self.params.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After key generation, the stack holds none of: the seed `ξ`, `K`, `ŝ₁`,
    /// `ŝ₂`.
    #[test]
    fn key_generation_leaves_no_secret_on_the_stack() {
        let xi: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x4d) ^ 0x91);
        for ps in [MlDsaParams::MlDsa44, MlDsaParams::MlDsa87] {
            let left = crate::sys::stack_probe::residue(|| {
                drop(MlDsaPrivateKey::from_seed(ps, &xi));
            });
            let k = MlDsaPrivateKey::from_seed(ps, &xi);
            let sn = k.ntt.get().unwrap();
            let polys = |v: &[Poly]| {
                v.iter()
                    .flat_map(|p| p.as_chunks::<2>().0)
                    .map(|&[a, b]| u64::from(a) | (u64::from(b) << 32))
                    .filter(|w| *w >> 32 > 0xffff && *w & 0xffff_ffff > 0xffff)
                    .filter(|w| left.contains(w))
                    .count()
            };
            let bytes = |b: &[u8]| {
                let w = b.as_chunks::<8>().0;
                w.iter()
                    .filter(|w| left.contains(&u64::from_le_bytes(**w)))
                    .count()
            };
            assert_eq!(
                [
                    bytes(&xi),
                    bytes(&k.sk.expose_secret()[32..64]),
                    polys(sn.s1()),
                    polys(sn.s2())
                ],
                [0; 4],
                "{ps:?}: words of xi, K, s1, s2 left on the stack"
            );
        }
    }

    /// After a signature, the stack holds none of: the mask `y` (which gives
    /// `s₁` once `z` is public), `c·s₁`, `c·s₂`, `ŝ₁`, `ŝ₂`, the key `K`.
    #[test]
    fn signing_leaves_no_secret_on_the_stack() {
        for ps in [
            MlDsaParams::MlDsa44,
            MlDsaParams::MlDsa65,
            MlDsaParams::MlDsa87,
        ] {
            let k = MlDsaPrivateKey::from_seed(ps, &[0x37; 32]);
            let sig = k.sign(b"message", b"", true).unwrap();
            let left = crate::sys::stack_probe::residue(|| {
                assert!(k.sign(b"message", b"", true).is_ok());
            });
            let parsed = parse_sig(ps, &sig).unwrap();
            let mut ch = sample_in_ball(parsed.ctilde, ps.p().tau);
            ntt(&mut ch);
            let sn = k.ntt.get().unwrap();
            let mul = |v: &Poly| {
                let mut r = pointwise(&ch, v);
                inv_ntt(&mut r);
                r
            };
            let cs1: Vec<Poly> = sn.s1().iter().map(mul).collect();
            let cs2: Vec<Poly> = sn.s2().iter().map(mul).collect();
            let y: Vec<Poly> = (parsed.z.iter().zip(&cs1))
                .map(|(z, c)| core::array::from_fn(|i| subq(z[i], c[i])))
                .collect();
            let count = |v: &[Poly]| {
                v.iter()
                    .flat_map(|p| p.as_chunks::<2>().0)
                    .map(|&[a, b]| u64::from(a) | (u64::from(b) << 32))
                    // Words of two small values can occur by chance.
                    .filter(|w| *w >> 32 > 0xffff && *w & 0xffff_ffff > 0xffff)
                    .filter(|w| left.contains(w))
                    .count()
            };
            let key = k.sk.expose_secret()[32..64].as_chunks::<8>().0;
            let keys = key
                .iter()
                .filter(|w| left.contains(&u64::from_le_bytes(**w)))
                .count();
            assert_eq!(
                [
                    count(&y),
                    count(&cs1),
                    count(&cs2),
                    count(sn.s1()),
                    count(sn.s2()),
                    keys
                ],
                [0; 6],
                "{ps:?}: words of y, cs1, cs2, s1, s2, K left on the stack"
            );
        }
    }

    #[test]
    fn ntt_round_trip_and_sizes() {
        assert_eq!(ZETAS[0], 1);
        assert_eq!(ZETAS[1], 4_808_194);
        let mut f: Poly = core::array::from_fn(|i| (i as u32 * 7919) % Q);
        let orig = f;
        ntt(&mut f);
        inv_ntt(&mut f);
        assert_eq!(f, orig);
        assert_eq!(MlDsaParams::MlDsa44.pk_len(), 1312);
        assert_eq!(MlDsaParams::MlDsa44.sk_len(), 2560);
        assert_eq!(MlDsaParams::MlDsa44.sig_len(), 2420);
        assert_eq!(MlDsaParams::MlDsa65.sk_len(), 4032);
        assert_eq!(MlDsaParams::MlDsa65.sig_len(), 3309);
        assert_eq!(MlDsaParams::MlDsa87.pk_len(), 2592);
        assert_eq!(MlDsaParams::MlDsa87.sig_len(), 4627);
    }

    /// Hardware NTT-domain products identical to the portable ones: 1 to 8
    /// terms, random coefficients `< q` and extremes (`q − 1`).
    #[test]
    fn products_hw_match_portable() {
        let mut x = 0xfeed_beef_dead_c0deu64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % u64::from(Q)) as u32
        };
        for n in 1..=8usize {
            for t in 0..40 {
                let polys = |rnd: &mut dyn FnMut() -> u32| -> Vec<Poly> {
                    (0..n)
                        .map(|_| core::array::from_fn(|_| if t == 0 { Q - 1 } else { rnd() }))
                        .collect()
                };
                let a = polys(&mut rnd);
                let b = polys(&mut rnd);
                assert_eq!(inner(&a, &b), inner_portable(&a, &b), "n = {n}");
                assert_eq!(pointwise(&a[0], &b[0]), pointwise_portable(&a[0], &b[0]));
            }
        }
    }

    /// Division-free decomposition equals the FIPS 204 definition (algorithm
    /// 36: `r₀ = r mod± 2γ₂`, case `r − r₀ = q − 1`) for all `r < q` and both
    /// values of `γ₂`.
    #[test]
    fn decompose_matches_fips204() {
        let reference = |r: u32, gamma2: u32| -> (u32, i64) {
            let a = 2 * i64::from(gamma2);
            let mut r0 = i64::from(r) % a;
            if r0 > a / 2 {
                r0 -= a;
            }
            if i64::from(r) - r0 == i64::from(Q) - 1 {
                (0, r0 - 1)
            } else {
                (((i64::from(r) - r0) / a) as u32, r0)
            }
        };
        for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
            for r in 0..Q {
                assert_eq!(
                    decompose(r, gamma2),
                    reference(r, gamma2),
                    "r = {r}, γ₂ = {gamma2}"
                );
            }
        }
    }

    /// Hardware NTT and inverse NTT (AVX-512 if available) identical bit for
    /// bit to the portable versions: random coefficients in the input domain
    /// (`< q` forward, `< 2q` inverse), extreme values (0, `q − 1`, `2q − 1`)
    /// and round trips.
    #[test]
    fn ntt_hw_matches_portable() {
        let mut x = 0x0123_4567_89ab_cdefu64;
        let mut rnd = move |m: u32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % u64::from(m)) as u32
        };
        let mut cases: Vec<Poly> = vec![[0; N], [Q - 1; N], core::array::from_fn(|i| i as u32)];
        for _ in 0..300 {
            cases.push(core::array::from_fn(|_| rnd(Q)));
        }
        for c in &cases {
            let (mut a, mut b) = (*c, *c);
            ntt(&mut a);
            ntt_portable(&mut b);
            assert_eq!(a, b, "NTT");
            let mut r = a;
            inv_ntt(&mut r);
            assert_eq!(r, *c, "round trip");
        }
        let mut inv_cases: Vec<Poly> = vec![[2 * Q - 1; N], [Q; N]];
        for _ in 0..300 {
            inv_cases.push(core::array::from_fn(|_| rnd(2 * Q)));
        }
        for c in &inv_cases {
            let (mut a, mut b) = (*c, *c);
            inv_ntt(&mut a);
            inv_ntt_portable(&mut b);
            assert_eq!(a, b, "inverse NTT");
        }
    }

    /// Hardware NTT, inverse NTT and products identical to the portable ones
    /// on the extremes of their domains (constant, alternating with every
    /// period of the NTT levels, single non-zero coefficients), and round
    /// trip. On aarch64, the NEON kernels must be the ones that run.
    #[test]
    fn ntt_hw_extremes() {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            assert!(crate::arch::mldsa_ntt_hw(&mut [0; N], false));
            assert!(crate::arch::mldsa_products_hw(&[[0; N]], &[[0; N]]).is_some());
        }
        let extremes = |b: u32| -> Vec<Poly> {
            let mut v: Vec<Poly> = vec![[0; N], [b; N]];
            for l in 0..8 {
                v.push(core::array::from_fn(|i| ((i >> l) & 1) as u32 * b));
                v.push(core::array::from_fn(|i| (!(i >> l) & 1) as u32 * b));
            }
            for i in 0..N {
                for x in [1, b] {
                    v.push(core::array::from_fn(|j| if i == j { x } else { 0 }));
                }
            }
            v
        };
        let ext = extremes(Q - 1);
        for c in &ext {
            let (mut a, mut b) = (*c, *c);
            ntt(&mut a);
            ntt_portable(&mut b);
            assert_eq!(a, b, "NTT");
            inv_ntt(&mut a);
            assert_eq!(a, *c, "round trip");
        }
        for c in extremes(2 * Q - 1) {
            let (mut a, mut b) = (c, c);
            inv_ntt(&mut a);
            inv_ntt_portable(&mut b);
            assert_eq!(a, b, "inverse NTT");
        }
        for n in 0..=8usize {
            for a in ext.iter().take(18) {
                for b in ext.iter().take(18) {
                    let (f, g) = (vec![*a; n], vec![*b; n]);
                    assert_eq!(inner(&f, &g), inner_portable(&f, &g), "n = {n}");
                }
            }
        }
    }

    /// AVX2 kernels (fallback without AVX-512) identical to the portable
    /// versions: forward and inverse NTT (same cases as
    /// `ntt_hw_matches_portable`) and products of 1 to 8 terms (without AVX2:
    /// nothing to compare).
    #[test]
    fn ntt_avx2_matches_portable() {
        let mut x = 0x5a5a_0102_0304_0506u64;
        let mut rnd = move |m: u32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % u64::from(m)) as u32
        };
        let mut cases: Vec<Poly> = vec![[0; N], [Q - 1; N], core::array::from_fn(|i| i as u32)];
        for _ in 0..300 {
            cases.push(core::array::from_fn(|_| rnd(Q)));
        }
        for c in &cases {
            let (mut a, mut b) = (*c, *c);
            if !crate::arch::mldsa_ntt_avx2(&mut a, false) {
                return;
            }
            ntt_portable(&mut b);
            assert_eq!(a, b, "NTT AVX2");
            let mut r = a;
            assert!(crate::arch::mldsa_ntt_avx2(&mut r, true));
            assert_eq!(r, *c, "round trip AVX2");
        }
        let mut inv_cases: Vec<Poly> = vec![[2 * Q - 1; N], [Q; N]];
        for _ in 0..300 {
            inv_cases.push(core::array::from_fn(|_| rnd(2 * Q)));
        }
        for c in &inv_cases {
            let (mut a, mut b) = (*c, *c);
            assert!(crate::arch::mldsa_ntt_avx2(&mut a, true));
            inv_ntt_portable(&mut b);
            assert_eq!(a, b, "inverse NTT AVX2");
        }
        for n in 1..=8usize {
            for t in 0..40 {
                let polys = |rnd: &mut dyn FnMut(u32) -> u32| -> Vec<Poly> {
                    (0..n)
                        .map(|_| core::array::from_fn(|_| if t == 0 { Q - 1 } else { rnd(Q) }))
                        .collect()
                };
                let a = polys(&mut rnd);
                let b = polys(&mut rnd);
                assert_eq!(
                    crate::arch::mldsa_products_avx2(&a, &b),
                    Some(inner_portable(&a, &b)),
                    "products AVX2, n = {n}"
                );
            }
        }
    }

    /// Expanded-key import: round trip, then rejection of an inconsistent key
    /// (`tr`, `t₀`) or an out-of-range coefficient of `s₁`.
    #[test]
    fn expanded_key_import_checks_consistency() {
        for ps in [
            MlDsaParams::MlDsa44,
            MlDsaParams::MlDsa65,
            MlDsaParams::MlDsa87,
        ] {
            let key = MlDsaPrivateKey::from_seed(ps, &[7u8; 32]);
            let sk = key.to_bytes();
            let back = MlDsaPrivateKey::from_bytes(ps, sk.expose_secret()).unwrap();
            assert!(back.to_bytes().ct_eq(sk.expose_secret()));
            assert_eq!(back.public_key().as_bytes(), key.public_key().as_bytes());
            assert!(back.seed().is_none());
            let sig = back.sign(b"m", b"", true).unwrap();
            assert!(key.public_key().verify(b"m", b"", &sig).is_ok());

            let len = sk.len();
            // tr (byte 64), t₀ (last byte), s₁ (first coefficient).
            for at in [64, len - 1] {
                let mut bad = sk.expose_secret().to_vec();
                bad[at] ^= 1;
                assert!(MlDsaPrivateKey::from_bytes(ps, &bad).is_err(), "{at}");
            }
            let mut bad = sk.expose_secret().to_vec();
            // First coefficient of s₁ = 7 (> 2η) on 3 or 4 bits.
            bad[128] |= if ps.p().eta == 2 { 0x07 } else { 0x0F };
            assert_eq!(
                MlDsaPrivateKey::from_bytes(ps, &bad).err(),
                Some(Error::InvalidInput)
            );
            assert_eq!(
                MlDsaPrivateKey::from_bytes(ps, &bad[1..]).err(),
                Some(Error::InvalidLength)
            );
        }
    }
}

#[cfg(test)]
mod batch_matrix_tests {
    use super::*;

    /// Caches seeded by `from_bytes` (`Â`, `t̂₁`, `tr`, secret NTT forms)
    /// are those a lazy computation gives: same deterministic signature as
    /// the key derived from the seed, accepted by a freshly parsed public
    /// key (whose expansion is computed lazily).
    #[test]
    fn imported_key_caches_match_lazy_expansion() {
        for p in [
            MlDsaParams::MlDsa44,
            MlDsaParams::MlDsa65,
            MlDsaParams::MlDsa87,
        ] {
            let k = MlDsaPrivateKey::from_seed(p, &[5u8; 32]);
            let i = MlDsaPrivateKey::from_bytes(p, k.to_bytes().expose_secret()).unwrap();
            let sig = i.sign(b"m", b"ctx", true).unwrap();
            assert_eq!(sig, k.sign(b"m", b"ctx", true).unwrap());
            i.public_key().verify(b"m", b"ctx", &sig).unwrap();
            let fresh = MlDsaPublicKey::from_bytes(p, i.public_key().as_bytes()).unwrap();
            fresh.verify(b"m", b"ctx", &sig).unwrap();
        }
    }

    /// `s₁ ‖ s₂` via the batched, branch-free sampler identical to
    /// element-by-element literal RejBoundedPoly (η = 2 and 4, 1 to 17
    /// polynomials, 40 seeds: both acceptance paths and second blocks).
    #[test]
    fn batched_rej_bounded_matches_scalar() {
        for eta in [2u32, 4] {
            for seed in 0..40u8 {
                let rho: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ seed);
                for n in [1usize, 8, 11, 15] {
                    let got = rej_bounded_batch(&rho, n, eta);
                    for (r, g) in got.iter().enumerate() {
                        let mut x = Shake256::new();
                        x.update(&rho);
                        x.update(&(r as u16).to_le_bytes());
                        let mut rd = x.finalize_xof();
                        let want = rej_bounded_from(|b| rd.read(b), eta);
                        assert_eq!(*g, want, "eta {eta}, seed {seed}, r {r}");
                    }
                }
            }
        }
    }

    /// Branch-free RejNTTPoly step on adversarial blocks (candidates
    /// `q − 1`, `q`, `2²³ − 1`, high bit set) identical to the literal form.
    #[test]
    fn rej_ntt_step_matches_literal_on_edge_values() {
        let cands = [Q - 1, Q, Q + 1, (1 << 23) - 1, 0, 1];
        for s in 0..64usize {
            let mut stream = Vec::new();
            for j in 0..2000usize {
                let v = cands[(j * 7 + s) % cands.len()] | (((j + s) as u32 & 1) << 23);
                stream.extend_from_slice(&v.to_le_bytes()[..3]);
            }
            let mut pos = 0;
            let want = rej_ntt_poly_from(|b| {
                b.copy_from_slice(&stream[pos..pos + 168]);
                pos += 168;
            });
            let (mut a, mut n, mut pos) = ([0u32; N], 0usize, 0usize);
            while rej_ntt_step(&mut a, &mut n, stream[pos..pos + 168].try_into().unwrap()) {
                pos += 168;
            }
            assert_eq!(a, want, "{s}");
        }
    }

    /// Word-wise SimpleBitPack identical to the byte-by-byte form, for every
    /// width used by ML-DSA (and odd lengths).
    #[test]
    fn pack_matches_bytewise() {
        fn bytewise(vals: &[u32], bits: u32, out: &mut [u8]) {
            let (mut acc, mut n, mut o) = (0u64, 0u32, out.iter_mut());
            for &v in vals {
                acc |= u64::from(v) << n;
                n += bits;
                while n >= 8 {
                    if let Some(b) = o.next() {
                        *b = acc as u8;
                    }
                    acc >>= 8;
                    n -= 8;
                }
            }
        }
        let mut x = 0x1234_5678u32;
        for bits in [3u32, 4, 6, 10, 13, 18, 20] {
            for count in [N, 8, 7, 1] {
                let vals: Vec<u32> = (0..count)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 17;
                        x ^= x << 5;
                        x & ((1 << bits) - 1)
                    })
                    .collect();
                let len = (count * bits as usize).div_ceil(8);
                let (mut a, mut b) = (vec![0u8; len], vec![0u8; len]);
                pack(vals.iter().copied(), bits, &mut a);
                bytewise(&vals, bits, &mut b);
                assert_eq!(a, b, "{bits} bits, {count} values");
            }
        }
    }

    /// ExpandA via batched XOFs identical to element-by-element RejNTTPoly.
    #[test]
    fn batched_expand_a_matches_scalar() {
        for (k, l) in [(4usize, 4usize), (6, 5), (8, 7)] {
            let rho: [u8; 32] = core::array::from_fn(|i| (i * 17 + k + l) as u8);
            let a = expand_a(&rho, k, l);
            for r in 0..k {
                for s in 0..l {
                    assert_eq!(
                        a[r * l + s],
                        rej_ntt_poly(&rho, s as u8, r as u8),
                        "({r}, {s})"
                    );
                }
            }
        }
    }
}

/// Mathematical verification of the ML-DSA arithmetic: exhaustive proofs on
/// finite domains, Shoup's lemma (Harvey 2014) shown from its hypotheses,
/// interval propagation for the NTT's deferred reductions (never exceeding
/// 2³²), equality with the FIPS 204 definitions (NTT, product in `R_q`,
/// Power2Round, centered representative). Executable demonstrations, not
/// machine-checked proofs; `proof_mul_shoup_full_domain` runs in release
/// via `scripts/verify-math.sh`.
#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::needless_range_loop
)]
mod proofs {
    use super::*;

    /// `x mod q` in `[0, q)`.
    fn m(x: i128) -> i128 {
        x.rem_euclid(i128::from(Q))
    }

    /// `b^e mod q` (square-and-multiply on `i128`, independent of `powmod`).
    fn pw(b: i128, mut e: u64) -> i128 {
        let (mut r, mut x) = (1i128, m(b));
        while e > 0 {
            if e & 1 == 1 {
                r = m(r * x);
            }
            x = m(x * x);
            e >>= 1;
        }
        r
    }

    /// Masked conditional subtractions and additions: `csubq` on `[0, 2q)`,
    /// `csub2q` on `[0, 4q)`, `subq` on any difference `a − b ∈ (−q, q)` (the
    /// result depends only on `a − b`), `addq` on any sum in `[0, 2q)`.
    #[test]
    fn proof_conditional_reductions() {
        for x in 0..2 * Q {
            assert_eq!(csubq(x), x % Q);
            assert_eq!(addq(x / 2, x - x / 2), x % Q);
        }
        for x in 0..4 * Q {
            assert_eq!(csub2q(x), x % (2 * Q));
        }
        for d in -(Q as i64 - 1)..Q as i64 {
            let (a, b) = if d >= 0 {
                (d as u32, 0)
            } else {
                (0, (-d) as u32)
            };
            assert_eq!(i128::from(subq(a, b)), m(i128::from(d)));
        }
    }

    /// Shoup's lemma: for `z < q < 2³¹` and `zs = ⌊z·2³²/q⌋`, every `a < 2³²`
    /// gives `a·z − ⌊a·zs/2³²⌋·q ∈ [0, 2q)`. Proof: with `z·2³² = zs·q + e`,
    /// `0 ≤ e < q`, we have `a·zs/2³² = a·z/q − a·e/(q·2³²)` and
    /// `0 ≤ a·e/(q·2³²) < 1`, so the estimated quotient is `⌊a·z/q⌋` or
    /// `⌊a·z/q⌋ − 1`. The true remainder is `< 2q < 2³²`: computing modulo 2³²
    /// (`wrapping_*`) is exact.
    /// The test checks the hypotheses for **each** constant used (roots,
    /// negated roots, `256⁻¹`), then the conclusion on the extremes and a sample
    /// for each constant.
    #[test]
    fn proof_mul_shoup_lemma() {
        let qq = u64::from(Q);
        assert!(qq < 1 << 31);
        let f: u32 = 8_347_681;
        let mut consts: Vec<(u32, u32)> = ZETAS.iter().copied().zip(ZETAS_SHOUP).collect();
        consts.extend(NEG_ZETAS.iter().copied());
        consts.push((f, (((u64::from(f)) << 32) / qq) as u32));
        let mut x: u64 = 0x0123_4567_89ab_cdef;
        for &(z, zs) in &consts {
            assert!(u64::from(z) < qq);
            assert_eq!(u64::from(zs), (u64::from(z) << 32) / qq, "zs of {z}");
            let check = |a: u32| {
                let r = mul_shoup_lazy(a, z, zs);
                assert!(r < 2 * Q, "a = {a}, z = {z}");
                assert_eq!(
                    i128::from(r) % i128::from(Q),
                    m(i128::from(a) * i128::from(z))
                );
                assert_eq!(mul_shoup(a, z, zs), r % Q);
            };
            for a in [0, 1, Q - 1, Q, 2 * Q - 1, 17 * Q, u32::MAX - 1, u32::MAX] {
                check(a);
            }
            for _ in 0..2000 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                check(x as u32);
            }
        }
    }

    /// Shoup's lemma on **all** `a < 2³²` for the largest and smallest root and
    /// for `256⁻¹`. Release only.
    #[test]
    #[ignore = "3 × 2³² products: release, scripts/verify-math.sh"]
    fn proof_mul_shoup_full_domain() {
        let qq = u64::from(Q);
        let zmax = ZETAS.iter().copied().max().unwrap();
        let zmin = ZETAS.iter().copied().filter(|&z| z > 1).min().unwrap();
        for z in [zmax, zmin, 8_347_681] {
            let zs = ((u64::from(z) << 32) / qq) as u32;
            for a in 0..=u32::MAX {
                let r = mul_shoup_lazy(a, z, zs);
                assert!(r < 2 * Q && u64::from(r) % qq == u64::from(a) * u64::from(z) % qq);
            }
        }
    }

    /// Roots: 1753 is a primitive 512th root of unity (`1753²⁵⁶ ≡ −1`),
    /// `ZETAS[i] = 1753^BitRev8(i)`, `256·F ≡ 1`.
    #[test]
    fn proof_roots() {
        assert_eq!(pw(1753, 256), i128::from(Q) - 1);
        assert_ne!(pw(1753, 128), 1);
        for i in 0..256usize {
            let br = (0..8).fold(0usize, |r, b| r | (((i >> b) & 1) << (7 - b)));
            assert_eq!(i128::from(ZETAS[i]), pw(1753, br as u64), "zeta {i}");
            assert_eq!(i128::from(NEG_Z[i]), m(-pw(1753, br as u64)));
        }
        assert_eq!(m(256 * 8_347_681), 1);
    }

    /// NTT deferred reductions (interval propagation with Shoup's lemma):
    /// forward, input `< q`, each level adds at most `2q`, i.e. `< 17q < 2³²`
    /// after 8 levels, and every Shoup operand stays `< 2³²`; inverse,
    /// `a, b ∈ [0, 2q)` at each level, sums `< 4q` (domain of `csub2q`), Shoup
    /// operand `< 4q`.
    #[test]
    fn proof_ntt_bounds() {
        let q = u64::from(Q);
        let lim = u64::from(u32::MAX);
        let mut b = [q - 1; N];
        let mut len = 128;
        while len >= 1 {
            for blk in b.chunks_exact_mut(2 * len) {
                let (lo, hi) = blk.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    assert!(*y <= lim); // Shoup operand
                    let t = 2 * q - 1; // lazy remainder < 2q
                    let (nx, ny) = (*x + t, *x + 2 * q); // b = a + 2q − t
                    assert!(nx <= lim && ny <= lim);
                    (*x, *y) = (nx, ny);
                }
            }
            len /= 2;
        }
        assert!(b.iter().all(|&x| x < 17 * q && x <= lim));
        let mut b = [2 * q - 1; N];
        let mut len = 1;
        while len < 256 {
            for blk in b.chunks_exact_mut(2 * len) {
                let (lo, hi) = blk.split_at_mut(len);
                for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                    assert!(*x + *y < 4 * q); // domain of csub2q
                    assert!(*x + 2 * q <= lim); // Shoup operand (a + 2q − b)
                    (*x, *y) = (2 * q - 1, 2 * q - 1);
                }
            }
            len *= 2;
        }
    }

    /// Test polynomials: random and extreme.
    fn samples() -> Vec<Poly> {
        let mut v = Vec::new();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..4 {
            v.push(core::array::from_fn(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x % u64::from(Q)) as u32
            }));
        }
        v.push([Q - 1; N]);
        v.push(core::array::from_fn(|i| if i == 255 { 1 } else { 0 }));
        v
    }

    /// NTT = FIPS 204 definition (§7.5):
    /// `ŵ[i] = Σⱼ w[j]·ζ^((2·BitRev8(i)+1)·j)`.
    #[test]
    fn proof_ntt_is_definition() {
        for w in samples() {
            let mut g = w;
            ntt_portable(&mut g);
            for i in 0..N {
                let br = (0..8).fold(0u64, |r, b| r | ((((i >> b) & 1) as u64) << (7 - b)));
                let root = pw(1753, 2 * br + 1);
                let (mut acc, mut rp) = (0i128, 1i128);
                for &c in &w {
                    acc = m(acc + i128::from(c) * rp);
                    rp = m(rp * root);
                }
                assert_eq!(i128::from(g[i]), acc, "coefficient {i}");
            }
        }
    }

    /// Product: `NTT⁻¹(NTT(a) ∘ NTT(b)) = a·b` in `Z_q[X]/(X²⁵⁶ + 1)`.
    #[test]
    fn proof_product_is_negacyclic() {
        let s = samples();
        for (a, b) in s.iter().zip(s.iter().rev()) {
            let mut want = [0i128; N];
            for i in 0..N {
                for j in 0..N {
                    let p = i128::from(a[i]) * i128::from(b[j]);
                    let k = (i + j) % N;
                    want[k] = m(want[k] + if i + j < N { p } else { -p });
                }
            }
            let (mut ah, mut bh) = (*a, *b);
            ntt_portable(&mut ah);
            ntt_portable(&mut bh);
            let mut c = pointwise_portable(&ah, &bh);
            inv_ntt_portable(&mut c);
            for i in 0..N {
                assert_eq!(i128::from(c[i]), want[i], "coefficient {i}");
            }
        }
    }

    /// Power2Round (FIPS 204 algorithm 35) for all `r < q`:
    /// `r₀ = r mod± 2^d`, `r₁ = (r − r₀)/2^d`, `r₀` returned modulo `q`.
    #[test]
    fn proof_power2round() {
        let two_d = 1i64 << D;
        for r in 0..Q {
            let mut r0 = i64::from(r).rem_euclid(two_d);
            if r0 > two_d / 2 {
                r0 -= two_d;
            }
            let r1 = (i64::from(r) - r0) / two_d;
            assert_eq!(
                power2round(r),
                (r1 as u32, (r0 + i64::from(Q)) as u32 % Q),
                "r = {r}"
            );
        }
    }

    /// Centered representative and norm: `centered(r) = r mod± q` for all
    /// `r < q`; `inf_norm` is the maximum of the absolute values.
    #[test]
    fn proof_centered() {
        let q = i64::from(Q);
        for r in 0..Q {
            let want = if i64::from(r) > (q - 1) / 2 {
                i64::from(r) - q
            } else {
                i64::from(r)
            };
            assert_eq!(centered(r), want, "r = {r}");
        }
        let mut w = [0u32; N];
        w[7] = Q - 5;
        w[9] = 3;
        assert_eq!(inf_norm(&w), 5);
    }
}

/// Constant-time audit (dudect) of the computations on secret or
/// secret-derived data, with fixed public parameters (same reason as
/// ML-KEM: the seed also fixes the public `ρ`): Power2Round (secret `t₀`),
/// centered representative and norm (`z`, `c·t₀` during signing, sign must
/// not leak), Decompose / LowBits (`w − c·s₂`), product `c·s₁` via NTT,
/// secret key decoding and the `[−η, η]` check. Ignored by default:
/// `scripts/ct-audit.sh` (release).
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod ct_probes {
    use super::*;
    use crate::testkit::{Rng, assert_constant_time};
    use std::hint::black_box;

    /// Polynomial in `[0, q)`: fixed (class 0) or random (class 1).
    fn poly(c: u8, r: &mut Rng) -> Poly {
        core::array::from_fn(|i| {
            if c == 0 {
                (i as u32 * 7919 + 12345) % Q
            } else {
                (r.next() % u64::from(Q)) as u32
            }
        })
    }

    #[test]
    #[ignore = "dudect: scripts/ct-audit.sh"]
    fn ct_mldsa_secret_paths() {
        assert_constant_time("ML-DSA Power2Round (t)", 100_000, 4, poly, |f| {
            black_box(f.map(power2round));
        });
        assert_constant_time(
            "ML-DSA ‖·‖∞ (centred representative)",
            100_000,
            4,
            poly,
            |f| {
                black_box(inf_norm(f));
            },
        );
        for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
            assert_constant_time(
                &format!("ML-DSA Decompose, γ₂ = {gamma2}"),
                100_000,
                4,
                poly,
                |f| {
                    black_box(f.map(|x| decompose(x, gamma2)));
                },
            );
        }
        let c = poly(1, &mut Rng(7));
        let mut ch = c;
        ntt(&mut ch);
        assert_constant_time(
            "ML-DSA c·s₁ (NTT, product, inverse NTT)",
            50_000,
            2,
            poly,
            |s| {
                let mut sh = *s;
                ntt(&mut sh);
                let mut r = pointwise(&ch, &sh);
                inv_ntt(&mut r);
                black_box(r);
            },
        );
        // RejBoundedPoly step (s₁, s₂ sampling): one block, the high nibble
        // of each byte rejected (≤ 136 coefficients, the polynomial never
        // completes inside the block: the stopping point, which only reveals
        // how many bytes were consumed, is not what is measured); class 0 has
        // a fixed low nibble, class 1 a random one (accepted or rejected,
        // every residue mod 5).
        for eta in [2u32, 4] {
            assert_constant_time(
                &format!("ML-DSA RejBoundedPoly step, η = {eta}"),
                100_000,
                4,
                |cl, r| {
                    let mut b = [0xf2u8; 136];
                    if cl == 1 {
                        b.iter_mut()
                            .for_each(|x| *x = 0xf0 | (r.next() as u8 & 0x0f));
                    }
                    b
                },
                |b| {
                    let (mut a, mut n) = ([0u32; N], 0usize);
                    black_box(rej_bounded_step(&mut a, &mut n, b, eta));
                    black_box((a, n));
                },
            );
        }
        let ps = MlDsaParams::MlDsa65;
        assert_constant_time(
            "ML-DSA-65 skDecode and [−η, η] check",
            20_000,
            1,
            |cl, r| {
                let mut b = vec![0x24u8; ps.sk_len()];
                if cl == 1 {
                    b.iter_mut().for_each(|x| *x = r.next() as u8);
                }
                b
            },
            |b| {
                let sk = sk_decode(ps, b);
                black_box(eta_in_range(&sk.s1, ps.p().eta));
            },
        );
    }
}
