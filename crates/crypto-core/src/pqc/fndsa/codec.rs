//! Key and signature encodings (`codec.c` of the reference, Falcon
//! specification v1.2 §3.11). Decoders are strict: exact length, values in
//! range, minimal value `−2^(bits−1)` refused, unused trailing bits zero,
//! "−0" refused in the compressed format, so each object has exactly one
//! accepted encoding.

use super::{Q, rd, wr};

/// Packs `n` values `< q` over 14 bits each (`modq_encode`); `None` if a
/// value is out of range or `out` has the wrong size.
pub(super) fn modq_encode(out: &mut [u8], x: &[u16]) -> Option<()> {
    if x.iter().any(|&v| u32::from(v) >= Q) || out.len() != (x.len() * 14).div_ceil(8) {
        return None;
    }
    let (mut acc, mut acc_len, mut pos) = (0u32, 0u32, 0usize);
    for &v in x {
        acc = (acc << 14) | u32::from(v);
        acc_len += 14;
        while acc_len >= 8 {
            acc_len -= 8;
            wr(out, pos, (acc >> acc_len) as u8);
            pos += 1;
        }
    }
    if acc_len > 0 {
        wr(out, pos, (acc << (8 - acc_len)) as u8);
    }
    Some(())
}

/// Inverse of [`modq_encode`] (`modq_decode`): input of exactly
/// `⌈14n/8⌉` bytes, every value `< q`, padding bits zero.
pub(super) fn modq_decode(x: &mut [u16], input: &[u8]) -> Option<()> {
    if input.len() != (x.len() * 14).div_ceil(8) {
        return None;
    }
    let (mut acc, mut acc_len, mut u, mut pos) = (0u32, 0u32, 0usize, 0usize);
    while u < x.len() {
        acc = (acc << 8) | u32::from(rd(input, pos));
        pos += 1;
        acc_len += 8;
        if acc_len >= 14 {
            acc_len -= 14;
            let w = (acc >> acc_len) & 0x3FFF;
            if w >= Q {
                return None;
            }
            wr(x, u, w as u16);
            u += 1;
        }
    }
    if acc & ((1u32 << acc_len) - 1) != 0 {
        return None;
    }
    Some(())
}

/// Signed fixed-width encoding over `bits` bits (`trim_i8_encode`); `None`
/// if a value is outside `[−2^(bits−1) + 1, 2^(bits−1) − 1]` or `out` has
/// the wrong size. Runs without data-dependent branch on the values once
/// they are in range (private key encoding).
pub(super) fn trim_i8_encode(out: &mut [u8], x: &[i8], bits: u32) -> Option<()> {
    let maxv = (1i32 << (bits - 1)) - 1;
    let mut bad = 0u32;
    for &v in x {
        let v = i32::from(v);
        bad |= ((maxv - v) as u32 | (v + maxv) as u32) >> 31;
    }
    if bad != 0 || out.len() != (x.len() * bits as usize).div_ceil(8) {
        return None;
    }
    let mask = (1u32 << bits) - 1;
    let (mut acc, mut acc_len, mut pos) = (0u32, 0u32, 0usize);
    for &v in x {
        acc = (acc << bits) | (u32::from(v as u8) & mask);
        acc_len += bits;
        while acc_len >= 8 {
            acc_len -= 8;
            wr(out, pos, (acc >> acc_len) as u8);
            pos += 1;
        }
    }
    if acc_len > 0 {
        wr(out, pos, (acc << (8 - acc_len)) as u8);
    }
    Some(())
}

/// Inverse of [`trim_i8_encode`] (`trim_i8_decode`): exact length, the
/// value `−2^(bits−1)` refused, padding bits zero. The checks accumulate a
/// flag instead of returning early, so decoding a private key takes the
/// same time whatever its content.
pub(super) fn trim_i8_decode(x: &mut [i8], bits: u32, input: &[u8]) -> Option<()> {
    if input.len() != (x.len() * bits as usize).div_ceil(8) {
        return None;
    }
    let mask1 = (1u32 << bits) - 1;
    let mask2 = 1u32 << (bits - 1);
    let (mut acc, mut acc_len, mut u, mut pos, mut bad) = (0u32, 0u32, 0usize, 0usize, 0u32);
    while u < x.len() {
        acc = (acc << 8) | u32::from(rd(input, pos));
        pos += 1;
        acc_len += 8;
        while acc_len >= bits && u < x.len() {
            acc_len -= bits;
            let mut w = (acc >> acc_len) & mask1;
            w |= (w & mask2).wrapping_neg();
            // w == −mask2 ⇔ forbidden minimal value.
            let d = w ^ mask2.wrapping_neg();
            bad |= ((d | d.wrapping_neg()) >> 31) ^ 1;
            wr(x, u, w as i32 as i8);
            u += 1;
        }
    }
    bad |= u32::from(acc & ((1u32 << acc_len) - 1) != 0);
    if bad != 0 { None } else { Some(()) }
}

/// Compressed encoding of `s₂` (`comp_encode`, specification §3.11.2):
/// sign, 7 low bits, then the high part in unary. Returns the number of
/// bytes written, `None` if a value is outside `[−2047, 2047]` or `out` is
/// too small. Signatures are public: variable time is acceptable.
pub(super) fn comp_encode(out: &mut [u8], x: &[i16]) -> Option<usize> {
    if x.iter().any(|&v| !(-2047..=2047).contains(&v)) {
        return None;
    }
    let (mut acc, mut acc_len, mut v) = (0u32, 0u32, 0usize);
    for &t in x {
        acc <<= 1;
        let mut t = i32::from(t);
        if t < 0 {
            t = -t;
            acc |= 1;
        }
        let mut w = t as u32;
        acc <<= 7;
        acc |= w & 127;
        w >>= 7;
        acc_len += 8;
        acc <<= w + 1;
        acc |= 1;
        acc_len += w + 1;
        while acc_len >= 8 {
            acc_len -= 8;
            *out.get_mut(v)? = (acc >> acc_len) as u8;
            v += 1;
        }
    }
    if acc_len > 0 {
        *out.get_mut(v)? = (acc << (8 - acc_len)) as u8;
        v += 1;
    }
    Some(v)
}

/// Inverse of [`comp_encode`] (`comp_decode`): returns the number of bytes
/// consumed. Refuses values above 2047, "−0" and non-zero unused bits of
/// the last byte.
pub(super) fn comp_decode(x: &mut [i16], input: &[u8]) -> Option<usize> {
    let (mut acc, mut acc_len, mut v) = (0u32, 0u32, 0usize);
    for slot in x.iter_mut() {
        acc = (acc << 8) | u32::from(*input.get(v)?);
        v += 1;
        let b = acc >> acc_len;
        let s = b & 128;
        let mut m = b & 127;
        loop {
            if acc_len == 0 {
                acc = (acc << 8) | u32::from(*input.get(v)?);
                v += 1;
                acc_len = 8;
            }
            acc_len -= 1;
            if (acc >> acc_len) & 1 != 0 {
                break;
            }
            m += 128;
            if m > 2047 {
                return None;
            }
        }
        if s != 0 && m == 0 {
            return None;
        }
        *slot = if s != 0 { -(m as i16) } else { m as i16 };
    }
    if acc & ((1u32 << acc_len) - 1) != 0 {
        return None;
    }
    Some(v)
}
