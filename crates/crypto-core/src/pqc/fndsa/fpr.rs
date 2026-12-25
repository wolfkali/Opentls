//! Integer-emulated IEEE-754 binary64 arithmetic ("FPEMU", `fpr.h` /
//! `fpr.c` of the Falcon reference implementation).
//!
//! An [`Fpr`] is the bit pattern of a binary64 value. Every operation is
//! written with integer instructions only, without data-dependent branch,
//! memory index or division: hardware floating point is not used because
//! its latency depends on operands on some CPUs (subnormals, early-out
//! multipliers and dividers). Rounding is round-to-nearest-even, so
//! results are bit-identical to an IEEE-754 FPU on the values Falcon
//! handles (no infinities, NaNs or subnormals: subnormal results are
//! flushed to zero, as in the reference). `fpr_div` and `fpr_sqrt` are
//! bit-by-bit restoring loops with a fixed iteration count.
//!
//! All arithmetic is wrapping, as the C code relies on modular unsigned
//! arithmetic.

/// Bit pattern of a binary64 value.
pub(super) type Fpr = u64;

/// Logical right shift by `n` (0..=63) without a variable shift count
/// above 31 (`fpr_ursh`).
#[inline]
fn ursh(mut x: u64, n: i32) -> u64 {
    x ^= (x ^ (x >> 32)) & u64::from((n >> 5) as u32).wrapping_neg();
    x >> (n & 31)
}

/// Arithmetic right shift by `n` (0..=63) (`fpr_irsh`).
#[inline]
fn irsh(mut x: i64, n: i32) -> i64 {
    x ^= (x ^ (x >> 32)) & i64::from(n >> 5).wrapping_neg();
    x >> (n & 31)
}

/// Left shift by `n` (0..=63) (`fpr_ulsh`).
#[inline]
fn ulsh(mut x: u64, n: i32) -> u64 {
    x ^= (x ^ (x << 32)) & u64::from((n >> 5) as u32).wrapping_neg();
    x << (n & 31)
}

/// Builds a value from sign `s` (0 or 1), exponent `e` and a mantissa `m`
/// in `[2⁵⁴, 2⁵⁵)` (or zero) whose lowest bit is "sticky"; rounds to
/// nearest-even (`FPR`).
#[inline]
fn make(s: i32, mut e: i32, mut m: u64) -> Fpr {
    e = e.wrapping_add(1076);
    let t = (e as u32) >> 31;
    m &= u64::from(t).wrapping_sub(1);
    let t = (m >> 54) as u32;
    e &= (t as i32).wrapping_neg();
    let mut x = ((((s as u32) as u64) << 63) | (m >> 2)).wrapping_add(u64::from(e as u32) << 52);
    let f = (m as u32) & 7;
    x = x.wrapping_add(u64::from((0xC8u32 >> f) & 1));
    x
}

/// Normalises `m` so that its top bit is set, adjusting `e`
/// (`FPR_NORM64`); `e` is decreased by 63 first.
#[inline]
fn norm64(m: &mut u64, e: &mut i32) {
    *e = e.wrapping_sub(63);
    for sh in [32u32, 16, 8, 4, 2] {
        let mut nt = (*m >> (64 - sh)) as u32;
        nt = (nt | nt.wrapping_neg()) >> 31;
        *m ^= (*m ^ (*m << sh)) & u64::from(nt).wrapping_sub(1);
        *e = e.wrapping_add((nt << sh.trailing_zeros()) as i32);
    }
    let nt = (*m >> 63) as u32;
    *m ^= (*m ^ (*m << 1)) & u64::from(nt).wrapping_sub(1);
    *e = e.wrapping_add(nt as i32);
}

/// `i · 2^sc` (`fpr_scaled`).
pub(super) fn scaled(mut i: i64, sc: i32) -> Fpr {
    let s = ((i as u64) >> 63) as i32;
    i ^= i64::from(s).wrapping_neg();
    i = i.wrapping_add(i64::from(s));
    let mut m = i as u64;
    let mut e = 9i32.wrapping_add(sc);
    norm64(&mut m, &mut e);
    m |= u64::from((m as u32 & 0x1FF).wrapping_add(0x1FF));
    m >>= 9;
    let t = ((i | i.wrapping_neg()) as u64 >> 63) as u32;
    m &= u64::from(t).wrapping_neg();
    e &= (t as i32).wrapping_neg();
    make(s, e, m)
}

/// Conversion from an integer (`fpr_of`).
#[inline]
pub(super) fn of(i: i64) -> Fpr {
    scaled(i, 0)
}

/// `q = 12289`.
pub(super) const Q: Fpr = 4_667_981_563_525_332_992;
/// `1/q`.
pub(super) const INVERSE_OF_Q: Fpr = 4_545_632_735_260_551_042;
/// `1/(2·σ₀²)`, `σ₀ = 1.8205`.
pub(super) const INV_2SQRSIGMA0: Fpr = 4_594_603_506_513_722_306;
/// `1/σ` by `logn` (index 0 unused).
pub(super) const INV_SIGMA: [Fpr; 11] = [
    0,
    4_574_611_497_772_390_042,
    4_574_501_679_055_810_265,
    4_574_396_282_908_341_804,
    4_574_245_855_758_572_086,
    4_574_103_865_040_221_165,
    4_573_969_550_563_515_544,
    4_573_842_244_705_920_822,
    4_573_721_358_406_441_454,
    4_573_606_369_665_796_042,
    4_573_496_814_039_276_259,
];
/// `σ_min` by `logn` (index 0 unused).
pub(super) const SIGMA_MIN: [Fpr; 11] = [
    0,
    4_607_707_126_469_777_035,
    4_607_777_455_861_499_430,
    4_607_846_828_256_951_418,
    4_607_949_175_006_100_261,
    4_608_049_571_757_433_526,
    4_608_148_125_896_792_003,
    4_608_244_935_301_382_692,
    4_608_340_089_478_362_016,
    4_608_433_670_533_905_013,
    4_608_525_754_002_622_308,
];
/// `ln 2`.
pub(super) const LOG2: Fpr = 4_604_418_534_313_441_775;
/// `1/ln 2`.
pub(super) const INV_LOG2: Fpr = 4_609_176_140_021_203_710;
/// Bound on the Gram-Schmidt norm at key generation (`1.17²·q`).
pub(super) const BNORM_MAX: Fpr = 4_670_353_323_383_631_276;
/// `0`.
pub(super) const ZERO: Fpr = 0;
/// `1`.
pub(super) const ONE: Fpr = 4_607_182_418_800_017_408;
/// `2`.
pub(super) const TWO: Fpr = 4_611_686_018_427_387_904;
/// `0.5`.
pub(super) const ONEHALF: Fpr = 4_602_678_819_172_646_912;
/// `2³¹`.
pub(super) const PTWO31: Fpr = 4_746_794_007_248_502_784;
/// `2³¹ − 1`.
pub(super) const PTWO31M1: Fpr = 4_746_794_007_244_308_480;
/// `−(2³¹ − 1)`.
pub(super) const MTWO31M1: Fpr = 13_970_166_044_099_084_288;
/// `2⁶³ − 1` (rounded: `2⁶³`).
pub(super) const PTWO63M1: Fpr = 4_890_909_195_324_358_656;
/// `−(2⁶³ − 1)` (rounded).
pub(super) const MTWO63M1: Fpr = 14_114_281_232_179_134_464;
/// `2⁶³`.
pub(super) const PTWO63: Fpr = 4_890_909_195_324_358_656;
/// `2^(1−logn)` by `logn` (`fpr_p2_tab`, inverse-FFT scaling).
pub(super) const P2_TAB: [Fpr; 11] = [
    4_611_686_018_427_387_904,
    4_607_182_418_800_017_408,
    4_602_678_819_172_646_912,
    4_598_175_219_545_276_416,
    4_593_671_619_917_905_920,
    4_589_168_020_290_535_424,
    4_584_664_420_663_164_928,
    4_580_160_821_035_794_432,
    4_575_657_221_408_423_936,
    4_571_153_621_781_053_440,
    4_566_650_022_153_682_944,
];

/// Rounding to the nearest integer, ties to even (`fpr_rint`); the value
/// must lie in `(−2⁶³, 2⁶³)`.
pub(super) fn rint(x: Fpr) -> i64 {
    let mut m = ((x << 10) | (1u64 << 62)) & ((1u64 << 63) - 1);
    let mut e = 1085i32.wrapping_sub(((x >> 52) as i32) & 0x7FF);
    m &= u64::from((e.wrapping_sub(64) as u32) >> 31).wrapping_neg();
    e &= 63;
    let d = ulsh(m, 63 - e);
    let dd = (d as u32) | (((d >> 32) as u32) & 0x1FFF_FFFF);
    let f = ((d >> 61) as u32) | ((dd | dd.wrapping_neg()) >> 31);
    m = ursh(m, e).wrapping_add(u64::from((0xC8u32 >> f) & 1));
    let s = (x >> 63) as u32;
    ((m as i64) ^ i64::from(s).wrapping_neg()).wrapping_add(i64::from(s))
}

/// Rounding towards −∞ (`fpr_floor`).
pub(super) fn floor(x: Fpr) -> i64 {
    let e = ((x >> 52) as i32) & 0x7FF;
    let t = x >> 63;
    let mut xi = (((x << 10) | (1u64 << 62)) & ((1u64 << 63) - 1)) as i64;
    xi = (xi ^ (t as i64).wrapping_neg()).wrapping_add(t as i64);
    let cc = 1085i32.wrapping_sub(e);
    xi = irsh(xi, cc & 63);
    xi ^= (xi ^ (t as i64).wrapping_neg())
        & i64::from(((63i32.wrapping_sub(cc)) as u32 >> 31) as i32).wrapping_neg();
    xi
}

/// Rounding towards zero (`fpr_trunc`).
pub(super) fn trunc(x: Fpr) -> i64 {
    let e = ((x >> 52) as i32) & 0x7FF;
    let mut xu = ((x << 10) | (1u64 << 62)) & ((1u64 << 63) - 1);
    let cc = 1085i32.wrapping_sub(e);
    xu = ursh(xu, cc & 63);
    xu &= u64::from((cc.wrapping_sub(64) as u32) >> 31).wrapping_neg();
    let t = x >> 63;
    xu = (xu ^ t.wrapping_neg()).wrapping_add(t);
    xu as i64
}

/// Addition (`fpr_add`).
pub(super) fn add(mut x: Fpr, mut y: Fpr) -> Fpr {
    let mut m: u64 = (1u64 << 63) - 1;
    let za = (x & m).wrapping_sub(y & m);
    let cs = ((za >> 63) as u32)
        | (1u32.wrapping_sub((za.wrapping_neg() >> 63) as u32) & ((x >> 63) as u32));
    m = (x ^ y) & u64::from(cs).wrapping_neg();
    x ^= m;
    y ^= m;

    let mut ex = (x >> 52) as i32;
    let sx = ex >> 11;
    ex &= 0x7FF;
    m = u64::from((ex.wrapping_add(0x7FF) >> 11) as u32) << 52;
    let mut xu = ((x & ((1u64 << 52) - 1)) | m) << 3;
    ex = ex.wrapping_sub(1078);
    let mut ey = (y >> 52) as i32;
    let sy = ey >> 11;
    ey &= 0x7FF;
    m = u64::from((ey.wrapping_add(0x7FF) >> 11) as u32) << 52;
    let mut yu = ((y & ((1u64 << 52) - 1)) | m) << 3;
    ey = ey.wrapping_sub(1078);

    let mut cc = ex.wrapping_sub(ey);
    yu &= u64::from((cc.wrapping_sub(60) as u32) >> 31).wrapping_neg();
    cc &= 63;

    m = ulsh(1, cc).wrapping_sub(1);
    yu |= (yu & m).wrapping_add(m);
    yu = ursh(yu, cc);

    xu = xu.wrapping_add(yu.wrapping_sub((yu << 1) & u64::from((sx ^ sy) as u32).wrapping_neg()));

    norm64(&mut xu, &mut ex);
    xu |= u64::from((xu as u32 & 0x1FF).wrapping_add(0x1FF));
    xu >>= 9;
    ex = ex.wrapping_add(9);
    make(sx, ex, xu)
}

/// Subtraction (`fpr_sub`).
#[inline]
pub(super) fn sub(x: Fpr, y: Fpr) -> Fpr {
    add(x, y ^ (1u64 << 63))
}

/// Negation (`fpr_neg`).
#[inline]
pub(super) fn neg(x: Fpr) -> Fpr {
    x ^ (1u64 << 63)
}

/// Halving (`fpr_half`).
#[inline]
pub(super) fn half(mut x: Fpr) -> Fpr {
    x = x.wrapping_sub(1u64 << 52);
    let t = ((((x >> 52) as u32) & 0x7FF).wrapping_add(1)) >> 11;
    x & u64::from(t).wrapping_sub(1)
}

/// Multiplication (`fpr_mul`).
pub(super) fn mul(x: Fpr, y: Fpr) -> Fpr {
    let xu = (x & ((1u64 << 52) - 1)) | (1u64 << 52);
    let yu = (y & ((1u64 << 52) - 1)) | (1u64 << 52);

    let x0 = (xu as u32) & 0x01FF_FFFF;
    let x1 = (xu >> 25) as u32;
    let y0 = (yu as u32) & 0x01FF_FFFF;
    let y1 = (yu >> 25) as u32;
    let mut w = u64::from(x0) * u64::from(y0);
    let z0 = (w as u32) & 0x01FF_FFFF;
    let mut z1 = (w >> 25) as u32;
    w = u64::from(x0) * u64::from(y1);
    z1 = z1.wrapping_add((w as u32) & 0x01FF_FFFF);
    let mut z2 = (w >> 25) as u32;
    w = u64::from(x1) * u64::from(y0);
    z1 = z1.wrapping_add((w as u32) & 0x01FF_FFFF);
    z2 = z2.wrapping_add((w >> 25) as u32);
    let mut zu = u64::from(x1) * u64::from(y1);
    z2 = z2.wrapping_add(z1 >> 25);
    z1 &= 0x01FF_FFFF;
    zu = zu.wrapping_add(u64::from(z2));

    zu |= u64::from(((z0 | z1).wrapping_add(0x01FF_FFFF)) >> 25);

    let zv = (zu >> 1) | (zu & 1);
    let w = zu >> 55;
    zu ^= (zu ^ zv) & w.wrapping_neg();

    let ex = ((x >> 52) & 0x7FF) as i32;
    let ey = ((y >> 52) & 0x7FF) as i32;
    let e = ex + ey - 2100 + w as i32;

    let s = ((x ^ y) >> 63) as i32;

    let d = ((ex + 0x7FF) & (ey + 0x7FF)) >> 11;
    zu &= u64::from(d as u32).wrapping_neg();
    make(s, e, zu)
}

/// Squaring (`fpr_sqr`).
#[inline]
pub(super) fn sqr(x: Fpr) -> Fpr {
    mul(x, x)
}

/// Division (`fpr_div`): fixed 55-iteration restoring division.
pub(super) fn div(x: Fpr, y: Fpr) -> Fpr {
    let mut xu = (x & ((1u64 << 52) - 1)) | (1u64 << 52);
    let yu = (y & ((1u64 << 52) - 1)) | (1u64 << 52);

    let mut q = 0u64;
    for _ in 0..55 {
        let b = (xu.wrapping_sub(yu) >> 63).wrapping_sub(1);
        xu = xu.wrapping_sub(b & yu);
        q |= b & 1;
        xu <<= 1;
        q <<= 1;
    }
    q |= (xu | xu.wrapping_neg()) >> 63;

    let q2 = (q >> 1) | (q & 1);
    let w = q >> 55;
    q ^= (q ^ q2) & w.wrapping_neg();

    let ex = ((x >> 52) & 0x7FF) as i32;
    let ey = ((y >> 52) & 0x7FF) as i32;
    let mut e = ex - ey - 55 + w as i32;

    let mut s = ((x ^ y) >> 63) as i32;

    let d = (ex + 0x7FF) >> 11;
    s &= d;
    e &= d.wrapping_neg();
    q &= u64::from(d as u32).wrapping_neg();
    make(s, e, q)
}

/// Inverse (`fpr_inv`).
#[inline]
pub(super) fn inv(x: Fpr) -> Fpr {
    div(ONE, x)
}

/// Square root of a non-negative value (`fpr_sqrt`): fixed 54-iteration
/// bit-by-bit loop.
pub(super) fn sqrt(x: Fpr) -> Fpr {
    let mut xu = (x & ((1u64 << 52) - 1)) | (1u64 << 52);
    let ex = ((x >> 52) & 0x7FF) as i32;
    let mut e = ex - 1023;

    xu = xu.wrapping_add(xu & u64::from((e & 1) as u32).wrapping_neg());
    e >>= 1;
    xu <<= 1;

    let mut q = 0u64;
    let mut s = 0u64;
    let mut r = 1u64 << 53;
    for _ in 0..54 {
        let t = s.wrapping_add(r);
        let b = (xu.wrapping_sub(t) >> 63).wrapping_sub(1);
        s = s.wrapping_add((r << 1) & b);
        xu = xu.wrapping_sub(t & b);
        q = q.wrapping_add(r & b);
        xu <<= 1;
        r >>= 1;
    }

    q <<= 1;
    q |= (xu | xu.wrapping_neg()) >> 63;
    e -= 54;
    q &= u64::from(((ex + 0x7FF) >> 11) as u32).wrapping_neg();
    make(0, e, q)
}

/// `x < y` as 0 / 1 (`fpr_lt`), without branch.
#[inline]
pub(super) fn lt(x: Fpr, y: Fpr) -> i32 {
    let (sx, sy) = (x as i64, y as i64);
    let cc0 = i32::from(sx < sy);
    let cc1 = i32::from(sx > sy);
    cc0 ^ ((cc0 ^ cc1) & (((x & y) >> 63) as i32))
}

/// High 64 bits of the 64 × 64 product, computed by 32-bit halves as in
/// the reference (`fpr_expm_p63` inner step).
#[inline]
fn mulhi(z: u64, y: u64) -> u64 {
    let (z0, z1) = (z & 0xFFFF_FFFF, z >> 32);
    let (y0, y1) = (y & 0xFFFF_FFFF, y >> 32);
    let a = (z0 * y1).wrapping_add((z0 * y0) >> 32);
    let b = z1 * y0;
    let mut c = (a >> 32).wrapping_add(b >> 32);
    c = c.wrapping_add(((a & 0xFFFF_FFFF) + (b & 0xFFFF_FFFF)) >> 32);
    c.wrapping_add(z1 * y1)
}

/// `2⁶³ · ccs · exp(−x)` for `0 ≤ x < ln 2` (`fpr_expm_p63`): fixed
/// polynomial approximation (FACCT), integer only.
pub(super) fn expm_p63(x: Fpr, ccs: Fpr) -> u64 {
    const C: [u64; 13] = [
        0x0000_0004_7411_83A3,
        0x0000_0036_548C_FC06,
        0x0000_024F_DCBF_140A,
        0x0000_171D_939D_E045,
        0x0000_D00C_F58F_6F84,
        0x0006_8068_1CF7_96E3,
        0x002D_82D8_305B_0FEA,
        0x0111_1111_0E06_6FD0,
        0x0555_5555_5507_0F00,
        0x1555_5555_5581_FF00,
        0x4000_0000_0002_B400,
        0x7FFF_FFFF_FFFF_4800,
        0x8000_0000_0000_0000,
    ];
    let mut y = C[0];
    let z = (trunc(mul(x, PTWO63)) as u64) << 1;
    for &c in C.iter().skip(1) {
        y = c.wrapping_sub(mulhi(z, y));
    }
    let z = (trunc(mul(ccs, PTWO63)) as u64) << 1;
    mulhi(z, y)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bit-exact agreement with the hardware FPU on ordinary values.
    #[test]
    fn matches_ieee754() {
        let vals = [
            0.0f64,
            1.0,
            -1.0,
            0.5,
            3.25,
            -7.125,
            12289.0,
            1e-3,
            -2.5e7,
            1.8205,
            123_456.789,
            -0.333_333_333_333,
            6.02e23,
            1.0 / 3.0,
        ];
        for &a in &vals {
            for &b in &vals {
                let (x, y) = (a.to_bits(), b.to_bits());
                let s = add(x, y);
                // Signed zero aside, the emulation normalises zero to +0.
                if a + b != 0.0 {
                    assert_eq!(s, (a + b).to_bits(), "{a} + {b}");
                }
                if a * b != 0.0 {
                    assert_eq!(mul(x, y), (a * b).to_bits(), "{a} * {b}");
                }
                if b != 0.0 && a != 0.0 {
                    assert_eq!(div(x, y), (a / b).to_bits(), "{a} / {b}");
                }
                assert_eq!(lt(x, y) == 1, a < b, "{a} < {b}");
            }
            if a > 0.0 {
                assert_eq!(sqrt(a.to_bits()), a.sqrt().to_bits(), "sqrt {a}");
            }
            if a.abs() < 9e18 {
                assert_eq!(rint(a.to_bits()), a.round_ties_even() as i64, "rint {a}");
                assert_eq!(floor(a.to_bits()), a.floor() as i64, "floor {a}");
                assert_eq!(trunc(a.to_bits()), a.trunc() as i64, "trunc {a}");
            }
        }
        for i in [
            0i64,
            1,
            -1,
            12289,
            -12289,
            1 << 40,
            -(1 << 52) - 3,
            i64::MAX / 3,
        ] {
            assert_eq!(of(i), (i as f64).to_bits(), "of {i}");
        }
        assert_eq!(half(3.0f64.to_bits()), 1.5f64.to_bits());
        assert_eq!(half(0), 0);
        assert_eq!(Q, 12289.0f64.to_bits());
        assert_eq!(ONE, 1.0f64.to_bits());
    }
}
