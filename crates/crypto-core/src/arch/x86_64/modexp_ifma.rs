//! Modular exponentiation with **AVX-512 IFMA**, radix 2⁵², for 1,024-,
//! 1,536-, 2,048-, 3,072- and 4,096-bit moduli (CRT halves of
//! RSA-2048/3072/4096, verifications, Miller-Rabin tests during key
//! generation).
//!
//! # Multiplication
//!
//! Word-by-word "almost Montgomery multiplication" (AMM), `R = 2^(52·L)`
//! (Gueron and Krasnov, "Accelerating Big Integer Arithmetic Using Intel IFMA
//! Extensions", ARITH 2016; same scheme as OpenSSL's `rsaz-2k-avx512`). The
//! `L` 52-bit limbs fill up to 10 512-bit registers. For each limb `bᵢ`:
//!
//! 1. `t₀ = T₀ + lo₅₂(a₀·bᵢ)` **in scalar** (lane 0 of `T` and an independent
//!    `IMUL`), `m = t₀·k₀ mod 2⁵²` (`k₀ = −n⁻¹ mod 2⁵²`);
//! 2. `T += lo₅₂(A·bᵢ) + lo₅₂(N·m)` (`VPMADD52LUQ`): `T₀ ≡ 0 mod 2⁵²`;
//!    in parallel, `H = hi₅₂(A·bᵢ) + hi₅₂(N·m)` (`VPMADD52HUQ`) plus the
//!    carry `(t₀ + lo₅₂(n₀·m)) >> 52` in lane 0, in a separate accumulator;
//! 3. shift down by one lane (`VALIGNQ`), then `T += H` (weights shifted by
//!    one lane, hence aligned).
//!
//! A limb's critical path shrinks to `T₀ → m → N·m → shift → add H`; the
//! product `A·bᵢ` and the high parts are no longer on it (measured in batch
//! 11: 1,024-bit exponentiation 245 → 194 µs). Same sums in another order
//! (integers < 2⁶⁴, no overflow), hence the same values.
//!
//! Lanes stay in redundant form (< 2⁶¹: at most 4·L ≤ 320 52-bit terms)
//! during the multiplication and are normalized at the end, vectorized and in
//! constant time (two carry passes, then carry lookahead on masks for the last
//! carries, see [`normalize`]). Since `4n < R` (`52·L ≥ bits(n) + 2`), inputs
//! `< 2n` give an output `< 2n`: no conditional subtraction between
//! multiplications; the only reduction happens at output (masked comparison
//! and subtraction).
//!
//! # Exponentiation
//!
//! Same algorithm as `bigint::Monty::pow`: fixed window (4 or 5 bits depending
//! on the public exponent length), table read **in full** at each window and
//! selection by masks. Two independent exponentiations (CRT) can run in the
//! same loop (`N = 2`): the latency chain of one AMM (`T₀ → m → N·m`) is
//! overlapped by the other. No branch or address depends on a secret value;
//! loops depend only on lengths.
//!
//! Validation: `bigint::tests::ifma_pow_matches_portable`; RSA differential
//! tests against OpenSSL (`tests/rsa_oracles.rs`).

use core::arch::x86_64::{
    __m512i, _mm_cvtsi64_si128, _mm_cvtsi128_si64, _mm512_add_epi64, _mm512_alignr_epi64,
    _mm512_and_si512, _mm512_castsi512_si128, _mm512_cmpeq_epu64_mask, _mm512_cmpgt_epu64_mask,
    _mm512_loadu_si512, _mm512_madd52hi_epu64, _mm512_madd52lo_epu64, _mm512_mask_add_epi64,
    _mm512_set1_epi64, _mm512_setzero_si512, _mm512_srli_epi64, _mm512_storeu_si512,
    _mm512_zextsi128_si512,
};

use crate::arch::ModexpJob as Job;
use crate::bigint::{bit, mask_nonzero, sbb};
use crate::sys::zeroize;

/// 52-bit mask.
const MASK52: u64 = (1 << 52) - 1;

/// Integer in radix 2⁵² over `W = 8·Z` lanes (lanes beyond `L` are zero).
type Limbs<const W: usize> = [u64; W];

/// Conversion base 2⁶⁴ → 2⁵².
fn to52<const W: usize>(x: &[u64]) -> Limbs<W> {
    let word = |i: usize| x.get(i).copied().unwrap_or(0);
    core::array::from_fn(|i| {
        let (w, s) = ((52 * i) / 64, (52 * i) % 64);
        let lo = word(w) >> s;
        let hi = if s > 12 { word(w + 1) << (64 - s) } else { 0 };
        (lo | hi) & MASK52
    })
}

/// Conversion from radix 2⁵² (normalized) to 2⁶⁴, over `out.len()` limbs.
fn from52<const W: usize>(x: &Limbs<W>, out: &mut [u64]) {
    out.fill(0);
    for (i, &v) in x.iter().enumerate() {
        let (w, s) = ((52 * i) / 64, (52 * i) % 64);
        if let Some(o) = out.get_mut(w) {
            *o |= v << s;
        }
        if s > 12
            && let Some(o) = out.get_mut(w + 1)
        {
            *o |= v >> (64 - s);
        }
    }
}

/// Loads 8 lanes.
#[inline]
#[target_feature(enable = "avx512f")]
fn load8(q: &[u64; 8]) -> __m512i {
    // SAFETY: `q` points to 64 readable bytes; `loadu` needs no
    // alignment.
    unsafe { _mm512_loadu_si512(q.as_ptr().cast()) }
}

/// Stores 8 lanes.
#[inline]
#[target_feature(enable = "avx512f")]
fn store8(q: &mut [u64; 8], v: __m512i) {
    // SAFETY: `q` points to 64 writable bytes, exclusive access;
    // `storeu` needs no alignment.
    unsafe { _mm512_storeu_si512(q.as_mut_ptr().cast(), v) }
}

/// The first `Z` registers of an integer.
#[inline]
#[target_feature(enable = "avx512f")]
fn regs<const Z: usize, const W: usize>(x: &Limbs<W>) -> [__m512i; Z] {
    let (c, _) = x.as_chunks::<8>();
    core::array::from_fn(|z| {
        c.get(z)
            .map_or_else(|| _mm512_setzero_si512(), |q| load8(q))
    })
}

/// AMM of `N` independent instances: `a·b·R⁻¹` (`< 2n` for `a, b < 2n`),
/// output normalized to 52 bits per lane.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn amm<const Z: usize, const W: usize, const N: usize, const L: usize>(
    a: &[Limbs<W>; N],
    b: &[Limbs<W>; N],
    n: &[[__m512i; Z]; N],
    n0: &[u64; N],
    k0: &[u64; N],
) -> [Limbs<W>; N] {
    let zero = _mm512_setzero_si512();
    let av: [[__m512i; Z]; N] = a.each_ref().map(|x| regs::<Z, W>(x));
    let mut t = [[zero; Z]; N];
    let a0: [u64; N] = a.each_ref().map(|x| x.first().copied().unwrap_or(0));
    for i in 0..L {
        for (((((ts, avs), bs), nv), (n0s, k0s)), a0s) in t
            .iter_mut()
            .zip(&av)
            .zip(b)
            .zip(n)
            .zip(n0.iter().zip(k0))
            .zip(&a0)
        {
            let bs_i = bs.get(i).copied().unwrap_or(0);
            let bi = _mm512_set1_epi64(bs_i as i64);
            // m in scalar: lane 0 of T + lo₅₂(a₀·bᵢ), without waiting
            // for the vector product (same value as lane 0 of
            // T + lo₅₂(A·bᵢ)).
            let t0 = ts
                .first()
                .map_or(0, |v| _mm_cvtsi128_si64(_mm512_castsi512_si128(*v)) as u64)
                + (a0s.wrapping_mul(bs_i) & MASK52);
            let m = t0.wrapping_mul(*k0s) & MASK52;
            let mv = _mm512_set1_epi64(m as i64);
            let carry = (t0 + (n0s.wrapping_mul(m) & MASK52)) >> 52;
            let cv = _mm512_zextsi128_si512(_mm_cvtsi64_si128(carry as i64));
            // High parts and carry accumulated separately (off the
            // critical path), added at once after the shift; `Z` extra
            // registers per instance.
            let mut h = [zero; Z];
            for ((x, y), w) in h.iter_mut().zip(avs).zip(nv) {
                *x = _mm512_madd52hi_epu64(_mm512_madd52hi_epu64(*x, *y, bi), *w, mv);
            }
            if let Some(x) = h.first_mut() {
                *x = _mm512_add_epi64(*x, cv);
            }
            for ((x, y), w) in ts.iter_mut().zip(avs).zip(nv) {
                *x = _mm512_madd52lo_epu64(_mm512_madd52lo_epu64(*x, *y, bi), *w, mv);
            }
            for z in 0..Z {
                let hi = ts.get(z + 1).copied().unwrap_or(zero);
                if let Some(x) = ts.get_mut(z) {
                    *x = _mm512_alignr_epi64::<1>(hi, *x);
                }
            }
            for (x, y) in ts.iter_mut().zip(h) {
                *x = _mm512_add_epi64(*x, y);
            }
        }
    }
    t.map(|ts| {
        let ts = normalize(ts);
        let mut out = [0u64; W];
        let (c, _) = out.as_chunks_mut::<8>();
        for (q, v) in c.iter_mut().zip(ts) {
            store8(q, v);
        }
        out
    })
}

/// Constant-time vector normalization of the lanes (< 2⁶¹) into 52-bit limbs
/// (technique of OpenSSL's `rsaz-2k-avx512`):
///
/// 1. two passes of "carry = lane >> 52, shifted up by one lane (`VALIGNQ`)
///    and added": lanes become ≤ 2⁵²;
/// 2. the last carries (0 or 1) propagate by **carry lookahead on masks**:
///    `G` = lanes equal to 2⁵² (generate a carry), `P` = lanes equal to
///    2⁵² − 1 (propagate it); the lanes to increment are
///    `((G ≪ 1) + P) ⊕ P`, one 128-bit integer addition instead of a chain of
///    `L` dependent carries.
///
/// The result (< 2n < 2^(52·L)) produces no carry beyond the last lane.
#[inline]
#[target_feature(enable = "avx512f")]
fn normalize<const Z: usize>(mut t: [__m512i; Z]) -> [__m512i; Z] {
    let mask = _mm512_set1_epi64(MASK52 as i64);
    let zero = _mm512_setzero_si512();
    for _ in 0..2 {
        let c: [__m512i; Z] = t.map(|v| _mm512_srli_epi64::<52>(v));
        let mut below = zero;
        for (v, cz) in t.iter_mut().zip(c) {
            // [carry of lane 7 of the previous register, lanes 0..6].
            let up = _mm512_alignr_epi64::<7>(cz, below);
            *v = _mm512_add_epi64(_mm512_and_si512(*v, mask), up);
            below = cz;
        }
    }
    let mut g: u128 = 0;
    let mut p: u128 = 0;
    for (z, v) in t.iter().enumerate() {
        g |= u128::from(_mm512_cmpgt_epu64_mask(*v, mask)) << (8 * z);
        p |= u128::from(_mm512_cmpeq_epu64_mask(*v, mask)) << (8 * z);
    }
    let inc = (g << 1).wrapping_add(p) ^ p;
    let one = _mm512_set1_epi64(1);
    for (z, v) in t.iter_mut().enumerate() {
        let k = (inc >> (8 * z)) as u8;
        *v = _mm512_and_si512(_mm512_mask_add_epi64(*v, k, *v, one), mask);
    }
    t
}

/// Index of window `win` (width `w`) of the exponent.
#[inline]
fn window(exp: &[u64], w: usize, win: usize) -> u64 {
    (0..w).fold(0u64, |v, k| v | (bit(exp, w * win + k) << k))
}

/// `N` exponentiations with the same modulus length (`L` lanes, `Z`
/// registers) and exponent length.
#[target_feature(enable = "avx512f,avx512ifma")]
fn pow_n<const Z: usize, const W: usize, const N: usize, const L: usize>(jobs: &mut [Job<'_>; N]) {
    let bits = jobs.first().map_or(0, |j| j.exp.len() * 64);
    let w = if bits > 512 { 5 } else { 4 };
    let entries = 1usize << w;
    let n52: [Limbs<W>; N] = jobs.each_ref().map(|j| to52(j.n));
    let nv: [[__m512i; Z]; N] = n52.each_ref().map(|x| regs::<Z, W>(x));
    let n0: [u64; N] = n52.map(|x| x.first().copied().unwrap_or(1));
    // k₀ = −n⁻¹ mod 2⁵² (Newton on 64 bits, then reduction).
    let k0: [u64; N] = n0.map(|v| {
        let mut x = v;
        for _ in 0..5 {
            x = x.wrapping_mul(2u64.wrapping_sub(v.wrapping_mul(x)));
        }
        x.wrapping_neg() & MASK52
    });
    let mut one = [[0u64; W]; N];
    for o in &mut one {
        if let Some(x) = o.first_mut() {
            *x = 1;
        }
    }
    let mut rr: [Limbs<W>; N] = jobs.each_ref().map(|j| to52(j.rr));
    let mut base: [Limbs<W>; N] = jobs.each_ref().map(|j| to52(j.base));
    // base·R and R (Montgomery forms, < 2n).
    let mut bm = amm::<Z, W, N, L>(&base, &rr, &nv, &n0, &k0);
    let r1 = amm::<Z, W, N, L>(&rr, &one, &nv, &n0, &k0);
    let mut table = vec![[[0u64; W]; N]; entries];
    let mut prev = r1;
    for slot in &mut table {
        *slot = prev;
        prev = amm::<Z, W, N, L>(&prev, &bm, &nv, &n0, &k0);
    }
    let mut acc = r1;
    let mut entry = [[0u64; W]; N];
    for win in (0..bits.div_ceil(w)).rev() {
        if win + 1 != bits.div_ceil(w) {
            for _ in 0..w {
                acc = amm::<Z, W, N, L>(&acc, &acc, &nv, &n0, &k0);
            }
        }
        // Constant-time selection: every entry is read.
        let idx: [u64; N] = jobs.each_ref().map(|j| window(j.exp, w, win));
        entry = [[0u64; W]; N];
        for (k, t) in table.iter().enumerate() {
            for ((e, x), i) in entry.iter_mut().zip(t).zip(&idx) {
                let m = !mask_nonzero(k as u64 ^ i);
                for (ev, xv) in e.iter_mut().zip(x) {
                    *ev |= xv & m;
                }
            }
        }
        acc = amm::<Z, W, N, L>(&acc, &entry, &nv, &n0, &k0);
    }
    // Conversion out of Montgomery form (result ≤ n), then masked canonical
    // reduction.
    let mut res = amm::<Z, W, N, L>(&acc, &one, &nv, &n0, &k0);
    for (j, r) in jobs.iter_mut().zip(&res) {
        from52(r, j.out);
        let mut t = j.out.to_vec();
        let mut borrow = 0;
        for (ti, &ni) in t.iter_mut().zip(j.n) {
            (*ti, borrow) = sbb(*ti, ni, borrow);
        }
        // borrow = 0 ⇔ out ≥ n: keep out − n.
        let keep = mask_nonzero(borrow ^ 1);
        for (o, ti) in j.out.iter_mut().zip(&t) {
            *o ^= (*o ^ ti) & keep;
        }
        zeroize(&mut t);
    }
    for x in [&mut rr, &mut base, &mut bm, &mut acc, &mut entry, &mut res] {
        zeroize(x.as_flattened_mut());
    }
    for t in &mut table {
        zeroize(t.as_flattened_mut());
    }
}

/// Exponentiation with a **public** exponent (variable time in the exponent
/// only: left-to-right square-and-multiply), one instance.
#[target_feature(enable = "avx512f,avx512ifma")]
fn pow_vartime_z<const Z: usize, const W: usize, const L: usize>(job: &mut Job<'_>) {
    let n52: [Limbs<W>; 1] = [to52(job.n)];
    let nv = n52.each_ref().map(|x| regs::<Z, W>(x));
    let n0 = n52.map(|x| x.first().copied().unwrap_or(1));
    let k0 = n0.map(|v| {
        let mut x = v;
        for _ in 0..5 {
            x = x.wrapping_mul(2u64.wrapping_sub(v.wrapping_mul(x)));
        }
        x.wrapping_neg() & MASK52
    });
    let mut one = [[0u64; W]];
    if let Some(x) = one.first_mut().and_then(|o| o.first_mut()) {
        *x = 1;
    }
    let rr = [to52(job.rr)];
    let base = [to52(job.base)];
    let bm = amm::<Z, W, 1, L>(&base, &rr, &nv, &n0, &k0);
    let bits = crate::bigint::bit_len_vartime(job.exp);
    let mut acc = amm::<Z, W, 1, L>(&rr, &one, &nv, &n0, &k0);
    for i in (0..bits).rev() {
        acc = amm::<Z, W, 1, L>(&acc, &acc, &nv, &n0, &k0);
        if bit(job.exp, i) == 1 {
            acc = amm::<Z, W, 1, L>(&acc, &bm, &nv, &n0, &k0);
        }
    }
    let res = amm::<Z, W, 1, L>(&acc, &one, &nv, &n0, &k0);
    if let Some(r) = res.first() {
        from52(r, job.out);
    }
    let mut t = job.out.to_vec();
    let mut borrow = 0;
    for (ti, &ni) in t.iter_mut().zip(job.n) {
        (*ti, borrow) = sbb(*ti, ni, borrow);
    }
    let keep = mask_nonzero(borrow ^ 1);
    for (o, ti) in job.out.iter_mut().zip(&t) {
        *o ^= (*o ^ ti) & keep;
    }
}

/// Public-exponent exponentiation via the hardware path; `false` if the
/// length is not supported.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn pow_vartime(job: &mut Job<'_>) -> bool {
    match lanes_for(job.n.len()) {
        Some(20) => pow_vartime_z::<3, 24, 20>(job),
        Some(30) => pow_vartime_z::<4, 32, 30>(job),
        Some(40) => pow_vartime_z::<5, 40, 40>(job),
        Some(60) => pow_vartime_z::<8, 64, 60>(job),
        Some(80) => pow_vartime_z::<10, 80, 80>(job),
        _ => return false,
    }
    true
}

/// Number of radix-2⁵² lanes for a modulus of `len` 64-bit limbs, if that
/// modulus is supported (16, 24 or 32 limbs).
pub(crate) fn lanes_for(len: usize) -> Option<usize> {
    match len {
        16 => Some(20),
        24 => Some(30),
        32 => Some(40),
        48 => Some(60),
        64 => Some(80),
        _ => None,
    }
}

/// Runs one or two exponentiations of the same length; returns `false`
/// (doing nothing) if the combination is not supported.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn pow(jobs: &mut [Job<'_>]) -> bool {
    let Some(first) = jobs.first() else {
        return false;
    };
    let len = first.n.len();
    let elen = first.exp.len();
    if jobs.iter().any(|j| j.n.len() != len || j.exp.len() != elen) {
        return false;
    }
    let Some(l52) = lanes_for(len) else {
        return false;
    };
    macro_rules! go {
        ($z:literal, $w:literal, $l:literal) => {
            match jobs {
                [a] => pow_n::<$z, $w, 1, $l>(core::array::from_mut(a)),
                [a, b] => {
                    // Two interleaved instances: the jobs are moved into an
                    // array (the references stay the caller's).
                    let mut pair = [
                        Job {
                            n: a.n,
                            rr: a.rr,
                            base: a.base,
                            exp: a.exp,
                            out: &mut *a.out,
                        },
                        Job {
                            n: b.n,
                            rr: b.rr,
                            base: b.base,
                            exp: b.exp,
                            out: &mut *b.out,
                        },
                    ];
                    pow_n::<$z, $w, 2, $l>(&mut pair)
                }
                _ => return false,
            }
        };
    }
    match l52 {
        20 => go!(3, 24, 20),
        30 => go!(4, 32, 30),
        40 => go!(5, 40, 40),
        60 => go!(8, 64, 60),
        _ => go!(10, 80, 80),
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scalar reference normalization (carry chain).
    fn reference(x: &[u64; 80]) -> [u64; 80] {
        let mut out = *x;
        let mut carry = 0u64;
        for v in &mut out {
            let t = *v + carry;
            *v = t & MASK52;
            carry = t >> 52;
        }
        out
    }

    /// [`normalize`] matches the scalar carry chain, including on long runs of
    /// lanes equal to 2⁵² − 1 (mask propagation across several registers) and
    /// lanes close to 2⁶¹.
    #[test]
    #[allow(clippy::indexing_slicing)]
    fn normalize_matches_scalar_carries() {
        if !(std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512ifma"))
        {
            return;
        }
        let mut st = 0x1357_9bdf_2468_ace0u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for case in 0..400 {
            let mut x = [0u64; 80];
            for (i, v) in x.iter_mut().enumerate().take(79) {
                *v = match case % 4 {
                    0 => rnd() >> 3, // < 2⁶¹
                    1 => MASK52,     // full propagation
                    2 => {
                        if i % 9 == 0 {
                            rnd() >> 3
                        } else {
                            MASK52
                        }
                    }
                    _ => rnd() & MASK52,
                };
            }
            if case % 4 == 1 {
                x[0] = MASK52 + 1 + (rnd() & 0xff);
            }
            let want = reference(&x);
            let (c, _) = x.as_chunks::<8>();
            let regs: [__m512i; 10] = core::array::from_fn(|z| {
                // SAFETY: AVX-512F detected above; `c[z]` points to 64
                // readable bytes.
                unsafe { load8(&c[z]) }
            });
            // SAFETY: AVX-512F detected above.
            let out = unsafe { normalize(regs) };
            let mut got = [0u64; 80];
            let (g, _) = got.as_chunks_mut::<8>();
            for (q, v) in g.iter_mut().zip(out) {
                // SAFETY: AVX-512F detected above.
                unsafe { store8(q, v) };
            }
            // The last lane may keep an outgoing carry: only the first
            // 79 lanes are compared, plus the value of the last one.
            assert_eq!(got[..79], want[..79], "case {case}");
            assert_eq!(got[79] & MASK52, want[79], "case {case}");
        }
    }
}
