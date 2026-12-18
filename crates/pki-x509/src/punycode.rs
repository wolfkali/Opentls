//! Punycode decoding (RFC 3492) and conversion of an A-label domain name to
//! its Unicode form (`ossl_a2ulabel`).
//!
//! Used by name constraints on internationalized addresses
//! (`SmtpUTF8Mailbox`, RFC 8398 §6) and by identity checks.
//!
//! ## Guarantees
//!
//! - Checked arithmetic: any `u32` overflow (RFC 3492 §6.4) fails decoding,
//!   without panicking.
//! - Bounded size: at most [`LABEL_MAX`] code points per label, and output
//!   limited to the requested capacity (OpenSSL's 256-byte buffer), so that
//!   hostile input cannot force an oversized allocation.
//! - Observable behaviour identical to OpenSSL 4.0 (`crypto/punycode.c`): an
//!   undecodable `xn--` label is an error, a too-long result a distinct
//!   failure (documented port, §1.7 item 4).
//!
//! Validation: module tests (RFC 3492 §7.1 vectors); `tests/verify_oracles.rs`
//! (name constraints).

/// Maximum number of code points in a label (`LABEL_BUF_SIZE`).
pub const LABEL_MAX: usize = 512;

/// Punycode parameters (RFC 3492 §5).
const BASE: u32 = 36;
/// `tmin`.
const TMIN: u32 = 1;
/// `tmax`.
const TMAX: u32 = 26;
/// `skew`.
const SKEW: u32 = 38;
/// `damp`.
const DAMP: u32 = 700;
/// `initial_bias`.
const INITIAL_BIAS: u32 = 72;
/// `initial_n`.
const INITIAL_N: u32 = 0x80;

/// Bias adaptation (RFC 3492 §6.1).
fn adapt(delta: u32, numpoints: u32, firsttime: bool) -> u32 {
    let mut delta = if firsttime { delta / DAMP } else { delta / 2 };
    delta += delta / numpoints.max(1);
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + ((BASE - TMIN + 1) * delta) / (delta + SKEW)
}

/// Value of a Punycode digit.
const fn digit(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a') as u32),
        b'0'..=b'9' => Some((c - b'0') as u32 + 26),
        _ => None,
    }
}

/// Decodes a Punycode label (without the `xn--` prefix) into code points.
///
/// Returns `None` for invalid input (digit outside the alphabet, overflow,
/// result longer than [`LABEL_MAX`] code points).
#[must_use]
pub fn decode(input: &[u8]) -> Option<Vec<u32>> {
    let mut out: Vec<u32> = Vec::new();
    // Basic code points precede the last delimiter.
    let basic = input.iter().rposition(|&c| c == b'-').unwrap_or(0);
    let mut pos = 0;
    if basic > 0 {
        if basic > LABEL_MAX {
            return None;
        }
        for &c in input.get(..basic)? {
            if !c.is_ascii() {
                return None;
            }
            out.push(u32::from(c));
        }
        pos = basic + 1;
    }
    let (mut n, mut i, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
    while pos < input.len() {
        let oldi = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            let d = digit(*input.get(pos)?)?;
            pos += 1;
            i = i.checked_add(d.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if d < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k = k.checked_add(BASE)?;
        }
        let count = u32::try_from(out.len()).ok()?.checked_add(1)?;
        bias = adapt(i - oldi, count, oldi == 0);
        n = n.checked_add(i / count)?;
        i %= count;
        if out.len() >= LABEL_MAX {
            return None;
        }
        out.insert(usize::try_from(i).ok()?, n);
        i += 1;
    }
    Some(out)
}

/// Result of [`to_unicode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ULabel {
    /// Unicode form (UTF-8).
    Ok(Vec<u8>),
    /// Result longer than the capacity (OpenSSL: returns 0).
    TooLong,
    /// Undecodable `xn--` label or invalid code point (returns -1).
    Invalid,
}

/// Converts `name` (labels separated by `.`), replacing each `xn--…` label
/// with its UTF-8 Unicode form (`ossl_a2ulabel`); `capacity` counts
/// OpenSSL's trailing `NUL`.
#[must_use]
pub fn to_unicode(name: &[u8], capacity: usize) -> ULabel {
    let mut out = Vec::new();
    for (idx, label) in name.split(|&c| c == b'.').enumerate() {
        if idx > 0 {
            out.push(b'.');
        }
        match label.strip_prefix(b"xn--") {
            None => out.extend_from_slice(label),
            Some(enc) => {
                let Some(cps) = decode(enc) else {
                    return ULabel::Invalid;
                };
                for cp in cps {
                    let Some(c) = char::from_u32(cp) else {
                        return ULabel::Invalid;
                    };
                    let mut b = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
                }
            }
        }
    }
    if out.len() >= capacity {
        return ULabel::TooLong;
    }
    ULabel::Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3492_vectors() {
        // RFC 3492 §7.1 (A) Arabic (Egyptian) and (L) Japanese mixed with ASCII.
        let a = decode(b"egbpdaj6bu4bxfgehfvwxn").unwrap();
        assert_eq!(
            a,
            [
                0x644, 0x64A, 0x647, 0x645, 0x627, 0x628, 0x62A, 0x643, 0x644, 0x645, 0x648, 0x634,
                0x639, 0x631, 0x628, 0x64A, 0x61F
            ]
        );
        let l = decode(b"3B-ww4c5e180e575a65lsy2b").unwrap();
        let s: String = l.iter().map(|&c| char::from_u32(c).unwrap()).collect();
        assert_eq!(s, "3年B組金八先生");
        assert_eq!(
            to_unicode(b"www.xn--bcher-kva.example", 256),
            ULabel::Ok("www.bücher.example".as_bytes().to_vec())
        );
        assert_eq!(to_unicode(b"xn--!", 256), ULabel::Invalid);
        assert_eq!(to_unicode(b"abc", 3), ULabel::TooLong);
        // Arithmetic overflow: rejected without panicking.
        assert!(decode(b"99999999999999999999999").is_none());
    }
}
