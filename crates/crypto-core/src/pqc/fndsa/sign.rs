//! Signing (`sign.c` of the reference, "dynamic tree" variant used by
//! the NIST API): Gram matrix of the basis `B = [[g, −f], [G, −F]]`,
//! fast Fourier sampling (ffSampling) with the LDL tree recomputed on the
//! fly, constant-time discrete Gaussian sampler.
//!
//! Constant time: every computation on the key and on the sampled values
//! uses integer-emulated floating point ([`super::fpr`]); the base sampler
//! scans its whole table; `BerExp` uses the FACCT polynomial. The rejection
//! loops (sampler, short-vector test) only reveal the number of attempts,
//! whose distribution is independent of the secret (Falcon specification
//! §2.5.2 and Howe et al., "Isochronous Gaussian sampling", 2020); the
//! byte-wise comparison of `BerExp` stops at the first differing byte,
//! like the reference (one more byte with probability 2⁻⁸).

use super::fft::{
    fft, ifft, mv, poly_add, poly_ldl_fft, poly_merge_fft, poly_mul_fft, poly_muladj_fft,
    poly_mulconst, poly_mulselfadj_fft, poly_neg, poly_split_fft, poly_sub,
};
use super::fpr::{self, Fpr};
use super::prng::Prng;
use super::vrfy::is_short_half;
use super::{rd, wr};
use crate::digest::XofReader;
use crate::sys::zeroize;

/// Reverse cumulative distribution of the half-Gaussian of standard
/// deviation `σ₀ = 1.8205`, 72-bit precision in three 24-bit limbs.
const DIST: [u32; 54] = [
    10_745_844, 3_068_844, 3_741_698, 5_559_083, 1_580_863, 8_248_194, 2_260_429, 13_669_192,
    2_736_639, 708_981, 4_421_575, 10_046_180, 169_348, 7_122_675, 4_136_815, 30_538, 13_063_405,
    7_650_655, 4_132, 14_505_003, 7_826_148, 417, 16_768_101, 11_363_290, 31, 8_444_042, 8_086_568,
    1, 12_844_466, 265_321, 0, 1_232_676, 13_644_283, 0, 38_047, 9_111_839, 0, 870, 6_138_264, 0,
    14, 12_545_723, 0, 0, 3_104_126, 0, 0, 28_824, 0, 0, 198, 0, 0, 1,
];

/// Half-Gaussian base sampler (`gaussian0_sampler`): the whole table is
/// compared, without branch or secret-dependent index.
pub(super) fn gaussian0(p: &mut Prng) -> i32 {
    let lo = p.get_u64();
    let hi = p.get_u8();
    let v0 = (lo as u32) & 0x00FF_FFFF;
    let v1 = ((lo >> 24) as u32) & 0x00FF_FFFF;
    let v2 = ((lo >> 48) as u32) | (hi << 16);
    let mut z = 0i32;
    for w in DIST.chunks_exact(3) {
        let (w2, w1, w0) = (rd(w, 0), rd(w, 1), rd(w, 2));
        let mut cc = v0.wrapping_sub(w0) >> 31;
        cc = v1.wrapping_sub(w1).wrapping_sub(cc) >> 31;
        cc = v2.wrapping_sub(w2).wrapping_sub(cc) >> 31;
        z += cc as i32;
    }
    z
}

/// Bernoulli bit of probability `ccs·exp(−x)`, `x ≥ 0` (`BerExp`).
fn ber_exp(p: &mut Prng, x: Fpr, ccs: Fpr) -> u32 {
    let s = fpr::trunc(fpr::mul(x, fpr::INV_LOG2)) as i32;
    let r = fpr::sub(x, fpr::mul(fpr::of(i64::from(s)), fpr::LOG2));
    let mut sw = s as u32;
    sw ^= (sw ^ 63) & (63u32.wrapping_sub(sw) >> 31).wrapping_neg();
    let s = sw;
    let z = ((fpr::expm_p63(r, ccs) << 1).wrapping_sub(1)) >> s;
    let mut i = 64u32;
    let mut w;
    loop {
        i -= 8;
        w = p.get_u8().wrapping_sub(((z >> i) as u32) & 0xFF);
        if w != 0 || i == 0 {
            break;
        }
    }
    w >> 31
}

/// Discrete Gaussian sampler over `ℤ`, centre `mu`, standard deviation
/// `1/isigma` (`sampler`).
pub(super) struct Sampler {
    /// ChaCha20 PRNG.
    pub(super) p: Prng,
    /// `σ_min` of the parameter set.
    pub(super) sigma_min: Fpr,
}

impl Sampler {
    /// One sample.
    pub(super) fn sample(&mut self, mu: Fpr, isigma: Fpr) -> i32 {
        let s = fpr::floor(mu) as i32;
        let r = fpr::sub(mu, fpr::of(i64::from(s)));
        let dss = fpr::half(fpr::sqr(isigma));
        let ccs = fpr::mul(isigma, self.sigma_min);
        loop {
            let z0 = gaussian0(&mut self.p);
            let b = (self.p.get_u8() & 1) as i32;
            let z = b + ((b << 1) - 1) * z0;
            let mut x = fpr::mul(fpr::sqr(fpr::sub(fpr::of(i64::from(z)), r)), dss);
            x = fpr::sub(
                x,
                fpr::mul(fpr::of(i64::from(z0 * z0)), fpr::INV_2SQRSIGMA0),
            );
            if ber_exp(&mut self.p, x, ccs) != 0 {
                return s + z;
            }
        }
    }
}

/// Fast Fourier sampling with the LDL tree computed on the fly
/// (`ffSampling_fft_dyntree`). All operands live in `t`, designated by
/// offset; the target `(t0, t1)` is replaced by the sample, the Gram
/// matrix `(g00, g01, g11)` is destroyed, `tmp` needs `4·2^logn` values.
#[allow(clippy::too_many_arguments)]
pub(super) fn ff_sampling(
    sp: &mut Sampler,
    t: &mut [Fpr],
    t0: usize,
    t1: usize,
    g00: usize,
    g01: usize,
    g11: usize,
    orig_logn: u32,
    logn: u32,
    tmp: usize,
) {
    if logn == 0 {
        let leaf = fpr::mul(
            fpr::sqrt(rd(t, g00)),
            rd(&fpr::INV_SIGMA, orig_logn as usize),
        );
        let v = sp.sample(rd(t, t0), leaf);
        wr(t, t0, fpr::of(i64::from(v)));
        let v = sp.sample(rd(t, t1), leaf);
        wr(t, t1, fpr::of(i64::from(v)));
        return;
    }
    let n = 1usize << logn;
    let hn = n >> 1;

    poly_ldl_fft(t, g00, g01, g11, logn);

    poly_split_fft(t, tmp, tmp + hn, g00, logn);
    mv(t, g00, tmp, n);
    poly_split_fft(t, tmp, tmp + hn, g11, logn);
    mv(t, g11, tmp, n);
    mv(t, tmp, g01, n);
    mv(t, g01, g00, hn);
    mv(t, g01 + hn, g11, hn);

    let z1 = tmp + n;
    poly_split_fft(t, z1, z1 + hn, t1, logn);
    ff_sampling(
        sp,
        t,
        z1,
        z1 + hn,
        g11,
        g11 + hn,
        g01 + hn,
        orig_logn,
        logn - 1,
        z1 + n,
    );
    poly_merge_fft(t, tmp + (n << 1), z1, z1 + hn, logn);

    mv(t, z1, t1, n);
    poly_sub(t, z1, tmp + (n << 1), logn);
    mv(t, t1, tmp + (n << 1), n);
    poly_mul_fft(t, tmp, z1, logn);
    poly_add(t, t0, tmp, logn);

    let z0 = tmp;
    poly_split_fft(t, z0, z0 + hn, t0, logn);
    ff_sampling(
        sp,
        t,
        z0,
        z0 + hn,
        g00,
        g00 + hn,
        g01,
        orig_logn,
        logn - 1,
        z0 + n,
    );
    poly_merge_fft(t, t0, z0, z0 + hn, logn);
}

/// Loads `B = [[g, −f], [G, −F]]` in FFT form at offsets 0, n, 2n, 3n of
/// `t` (`b00 = g`, `b01 = −f`, `b10 = G`, `b11 = −F`).
fn load_basis(t: &mut [Fpr], f: &[i8], g: &[i8], ff: &[i8], gg: &[i8], logn: u32) {
    let n = 1usize << logn;
    let (b00, b01, b10, b11) = (0, n, 2 * n, 3 * n);
    for (off, src) in [(b01, f), (b00, g), (b11, ff), (b10, gg)] {
        for (u, &v) in src.iter().enumerate() {
            wr(t, off + u, fpr::of(i64::from(v)));
        }
    }
    fft(t, b01, logn);
    fft(t, b00, logn);
    fft(t, b11, logn);
    fft(t, b10, logn);
    poly_neg(t, b01, logn);
    poly_neg(t, b11, logn);
}

/// One signing attempt (`do_sign_dyn`): `Some(s₂)` if `(s₁, s₂)` is short
/// enough. `t` holds `9·2^logn` values.
#[allow(clippy::too_many_arguments)]
pub(super) fn do_sign_dyn(
    sp: &mut Sampler,
    f: &[i8],
    g: &[i8],
    ff: &[i8],
    gg: &[i8],
    hm: &[u16],
    logn: u32,
    t: &mut [Fpr],
) -> Option<Vec<i16>> {
    let n = 1usize << logn;
    let (b00, b01, b10, b11) = (0, n, 2 * n, 3 * n);
    load_basis(t, f, g, ff, gg, logn);

    // Gram matrix, written over B (b01 and b11 kept for the target).
    let (t0, t1) = (b11 + n, b11 + 2 * n);
    mv(t, t0, b01, n);
    poly_mulselfadj_fft(t, t0, logn);
    mv(t, t1, b00, n);
    poly_muladj_fft(t, t1, b10, logn);
    poly_mulselfadj_fft(t, b00, logn);
    poly_add(t, b00, t0, logn);
    mv(t, t0, b01, n);
    poly_muladj_fft(t, b01, b11, logn);
    poly_add(t, b01, t1, logn);
    poly_mulselfadj_fft(t, b10, logn);
    mv(t, t1, b11, n);
    poly_mulselfadj_fft(t, t1, logn);
    poly_add(t, b10, t1, logn);

    // Layout: g00 g01 g11 b11 b01 t0 t1.
    let (g00, g01, g11) = (b00, b01, b10);
    // Saved copy of b01 (b01 itself now holds g01).
    let b01s = t0;
    let t0 = b01s + n;
    let t1 = t0 + n;

    for (u, &h) in hm.iter().enumerate() {
        wr(t, t0 + u, fpr::of(i64::from(h)));
    }
    fft(t, t0, logn);
    let ni = fpr::INVERSE_OF_Q;
    mv(t, t1, t0, n);
    poly_mul_fft(t, t1, b01s, logn);
    poly_mulconst(t, t1, fpr::neg(ni), logn);
    poly_mul_fft(t, t0, b11, logn);
    poly_mulconst(t, t0, ni, logn);

    // Layout: g00 g01 g11 t0 t1.
    mv(t, b11, t0, 2 * n);
    let t0 = g11 + n;
    let t1 = t0 + n;

    ff_sampling(sp, t, t0, t1, g00, g01, g11, logn, logn, t1 + n);

    // Layout: b00 b01 b10 b11 t0 t1 (basis recomputed).
    mv(t, b11 + n, t0, 2 * n);
    let t0 = b11 + n;
    let t1 = t0 + n;
    load_basis(t, f, g, ff, gg, logn);
    let tx = t1 + n;
    let ty = tx + n;

    mv(t, tx, t0, n);
    mv(t, ty, t1, n);
    poly_mul_fft(t, tx, b00, logn);
    poly_mul_fft(t, ty, b10, logn);
    poly_add(t, tx, ty, logn);
    mv(t, ty, t0, n);
    poly_mul_fft(t, ty, b01, logn);
    mv(t, t0, tx, n);
    poly_mul_fft(t, t1, b11, logn);
    poly_add(t, t1, ty, logn);
    ifft(t, t0, logn);
    ifft(t, t1, logn);

    let mut s1 = vec![0i16; n];
    let mut s2 = vec![0i16; n];
    let (mut sqn, mut ng) = (0u32, 0u32);
    for (u, (s, &h)) in s1.iter_mut().zip(hm).enumerate() {
        let z = i32::from(h) - fpr::rint(rd(t, t0 + u)) as i32;
        sqn = sqn.wrapping_add(z.wrapping_mul(z) as u32);
        ng |= sqn;
        *s = z as i16;
    }
    sqn |= (ng >> 31).wrapping_neg();
    for (u, s) in s2.iter_mut().enumerate() {
        *s = (fpr::rint(rd(t, t1 + u)) as i32).wrapping_neg() as i16;
    }
    let ok = is_short_half(sqn, &s2, logn);
    zeroize(&mut s1);
    if ok {
        Some(s2)
    } else {
        zeroize(&mut s2);
        None
    }
}

/// Signature of the hashed message `hm` (`sign_dyn`): new PRNG seeded from
/// `rng` at each attempt, until the vector is short enough. Returns `s₂`.
#[allow(clippy::too_many_arguments)]
pub(super) fn sign_dyn(
    rng: &mut XofReader<136>,
    f: &[i8],
    g: &[i8],
    ff: &[i8],
    gg: &[i8],
    hm: &[u16],
    logn: u32,
) -> Vec<i16> {
    let n = 1usize << logn;
    let mut t = crate::secret::WipedVec::<Fpr, 1>(vec![[0u64; 1]; 9 * n]);
    loop {
        let mut sp = Sampler {
            p: Prng::new(rng),
            sigma_min: rd(&fpr::SIGMA_MIN, logn as usize),
        };
        let buf = t.0.as_flattened_mut();
        if let Some(s2) = do_sign_dyn(&mut sp, f, g, ff, gg, hm, logn, buf) {
            return s2;
        }
    }
}
