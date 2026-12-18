//! Estimated security strength of an RSA / FFC modulus (SP 800-56B rev. 2
//! appendix D, FIPS 140 IG 7.5), exact port of
//! `ossl_ifc_ffc_compute_security_bits` (identical fixed-point arithmetic,
//! hence the same rounding).
//!
//! Validation: test `canonical_and_formula_values` (OpenSSL values for 1024 to
//! 15360 bits).

/// Fixed-point scale (2¹⁸), OpenSSL's.
const SCALE: u64 = 1 << 18;
/// Cube-root scale (`SCALE^(2/3)`).
const CBRT_SCALE: u64 = 1 << (2 * 18 / 3);
/// `ln 2` in fixed point (OpenSSL constant).
const LOG_2: u64 = 0x02c5c8;
/// `log₂ e` in fixed point (OpenSSL constant).
const LOG_E: u64 = 0x05c551;
/// 1.923 in fixed point (SP 800-56B r2 appendix D).
const C1_923: u64 = 0x07b126;
/// 4.690 in fixed point (SP 800-56B r2 appendix D).
const C4_690: u64 = 0x12c28f;

/// Fixed-point product (18 fractional bits), like
/// `ossl_ifc_ffc_compute_security_bits`.
fn mul2(a: u64, b: u64) -> u64 {
    a.wrapping_mul(b) / SCALE
}

/// Integer cube root (OpenSSL's method, for identical rounding).
fn icbrt64(mut x: u64) -> u64 {
    let mut r: u64 = 0;
    let mut s: i32 = 63;
    while s >= 0 {
        r <<= 1;
        let b = 3u64.wrapping_mul(r).wrapping_mul(r + 1).wrapping_add(1);
        if (x >> s) >= b {
            x = x.wrapping_sub(b << s);
            r += 1;
        }
        s -= 3;
    }
    r * CBRT_SCALE
}

/// Fixed-point `ln`, OpenSSL's approximation reproduced exactly (the rounding
/// of `security_bits` is observable).
fn ilog_e(mut v: u64) -> u32 {
    let mut r: u64 = 0;
    while v >= 2 * SCALE {
        v >>= 1;
        r += SCALE;
    }
    let mut i = SCALE / 2;
    while i != 0 {
        v = mul2(v, v);
        if v >= 2 * SCALE {
            v >>= 1;
            r += i;
        }
        i /= 2;
    }
    ((r & 0xffff_ffff) * SCALE / LOG_E) as u32
}

/// Security strength (bits) of an `n`-bit modulus, like OpenSSL
/// (`EVP_PKEY_get_security_bits` for RSA and DH).
#[must_use]
pub(crate) fn ifc_ffc_security_bits(n: usize) -> u16 {
    match n {
        2048 => return 112,
        3072 => return 128,
        4096 => return 152,
        6144 => return 176,
        7680 => return 192,
        8192 => return 200,
        15360 => return 256,
        _ => {}
    }
    if n >= 687_737 {
        return 1200;
    }
    if n < 8 {
        return 0;
    }
    let cap: u16 = if n <= 7680 {
        192
    } else if n <= 15360 {
        256
    } else {
        1200
    };
    let x = n as u64 * LOG_2;
    let lx = u64::from(ilog_e(x));
    let y = ((mul2(C1_923, icbrt64(mul2(mul2(x, lx), lx))).wrapping_sub(C4_690)) / LOG_2) as u16;
    let y = (y.wrapping_add(4)) & !7;
    y.min(cap)
}

#[cfg(test)]
mod tests {
    use super::ifc_ffc_security_bits as s;

    #[test]
    fn canonical_and_formula_values() {
        assert_eq!(s(2048), 112);
        assert_eq!(s(3072), 128);
        assert_eq!(s(1024), 80);
        assert_eq!(s(512), 56);
        assert_eq!(s(1536), 96);
        assert_eq!(s(2047), 112);
        assert_eq!(s(4), 0);
    }
}
