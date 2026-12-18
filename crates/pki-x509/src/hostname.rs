//! Peer identity checks (`X509_check_host`, `X509_check_email`,
//! `X509_check_ip`): RFC 9525.
//!
//! OpenSSL 4.0's algorithm (`crypto/x509/v3_utl.c`) ported for alternative
//! names (`subjectAltName`), with the RFC 9525 restrictions:
//!
//! - **no fallback to `commonName`** (nor to `emailAddress`): only
//!   alternative names count (RFC 9525 §6.3); OpenSSL looks at the subject
//!   when the certificate has no alternative name of the requested type;
//! - wildcard only as the **whole first label** (`*.example.com`), never
//!   partial (`f*.example.com`) nor multi-label (RFC 9525 §6.3); OpenSSL
//!   accepts partial wildcards by default.
//!
//! The rest is identical: case-insensitive ASCII comparison, a wildcard
//! covers neither an IDNA label (`xn--`) nor an empty label, reference name
//! starting with `.` (`.example.com`: any subdomain), case-insensitive
//! email domain, case-sensitive local part, `SmtpUTF8Mailbox` (RFC 8398),
//! IP addresses byte for byte.

use crate::certificate::Certificate;
use crate::general_name::GeneralName;

/// `X509_CHECK_FLAG_NO_WILDCARDS`: no wildcard.
pub const FLAG_NO_WILDCARDS: u32 = 0x2;
/// `X509_CHECK_FLAG_SINGLE_LABEL_SUBDOMAINS`: `.example.com` only covers one
/// extra label.
pub const FLAG_SINGLE_LABEL_SUBDOMAINS: u32 = 0x10;
/// OpenSSL internal flag: `.domain` reference name.
const FLAG_DOT_SUBDOMAINS: u32 = 0x8000;

/// OID `id-on-SmtpUTF8Mailbox` (1.3.6.1.5.5.7.8.9), DER content.
const SMTP_UTF8_MAILBOX: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09];

/// `skip_prefix`: for a `.domain` reference name, compares only the pattern
/// suffix of the same length.
fn skip_prefix(pattern: &[u8], subject_len: usize, flags: u32) -> &[u8] {
    if flags & FLAG_DOT_SUBDOMAINS == 0 {
        return pattern;
    }
    let mut p = pattern;
    while p.len() > subject_len {
        let Some((&c, rest)) = p.split_first() else {
            break;
        };
        if c == 0 || (flags & FLAG_SINGLE_LABEL_SUBDOMAINS != 0 && c == b'.') {
            break;
        }
        p = rest;
    }
    if p.len() == subject_len { p } else { pattern }
}

/// `equal_nocase`.
fn equal_nocase(pattern: &[u8], subject: &[u8], flags: u32) -> bool {
    let pattern = skip_prefix(pattern, subject.len(), flags);
    pattern.len() == subject.len()
        && pattern
            .iter()
            .zip(subject)
            .all(|(&l, &r)| l != 0 && l.eq_ignore_ascii_case(&r))
}

/// `equal_case`.
fn equal_case(pattern: &[u8], subject: &[u8], flags: u32) -> bool {
    skip_prefix(pattern, subject.len(), flags) == subject
}

/// `equal_email`: case-insensitive domain, case-sensitive local part.
fn equal_email(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let at = (0..a.len())
        .rev()
        .find(|&i| a.get(i) == Some(&b'@') || b.get(i) == Some(&b'@'));
    let split = match at {
        Some(i) => {
            if !equal_nocase(
                a.get(i..).unwrap_or_default(),
                b.get(i..).unwrap_or_default(),
                0,
            ) {
                return false;
            }
            if i == 0 { a.len() } else { i }
        }
        None => a.len(),
    };
    equal_case(
        a.get(..split).unwrap_or_default(),
        b.get(..split).unwrap_or_default(),
        0,
    )
}

/// Does the label start with `xn--` (IDNA)?
fn is_idna(s: &[u8]) -> bool {
    s.len() >= 4 && s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(b"xn--"))
}

/// `valid_star` restricted to RFC 9525: position of the only allowed
/// wildcard, whole first label of a pattern of at least three labels.
fn valid_star(p: &[u8]) -> Option<usize> {
    let mut star = None;
    let mut label_start = true;
    let mut hyphen = false;
    let mut idna = false;
    let mut dots = 0;
    for (i, &c) in p.iter().enumerate() {
        match c {
            b'*' => {
                let at_end = i + 1 == p.len() || p.get(i + 1) == Some(&b'.');
                // A single wildcard, in the first label, not IDNA, and
                // covering the whole label (RFC 9525: no partial wildcard).
                if star.is_some() || idna || dots > 0 || !label_start || !at_end {
                    return None;
                }
                star = Some(i);
                label_start = false;
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => {
                if label_start && is_idna(p.get(i..).unwrap_or_default()) {
                    idna = true;
                }
                hyphen = false;
                label_start = false;
            }
            b'.' => {
                if hyphen || label_start {
                    return None;
                }
                label_start = true;
                dots += 1;
            }
            b'-' => {
                if label_start {
                    return None;
                }
                hyphen = true;
            }
            _ => return None,
        }
    }
    if label_start || hyphen || dots < 2 {
        return None;
    }
    star
}

/// `wildcard_match` for a wildcard that is the whole first label.
fn wildcard_match(suffix: &[u8], subject: &[u8], flags: u32) -> bool {
    if subject.len() < suffix.len() {
        return false;
    }
    let cut = subject.len() - suffix.len();
    let (matched, tail) = subject.split_at(cut);
    if !equal_nocase(tail, suffix, flags) {
        return false;
    }
    // The wildcard covers at least one character, of a single label, no IDNA.
    if matched.is_empty() {
        return false;
    }
    if matched == b"*" {
        return true;
    }
    matched
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'-')
}

/// `equal_wildcard` (`pattern`: certificate name, `subject`: reference
/// name).
fn equal_wildcard(pattern: &[u8], subject: &[u8], flags: u32) -> bool {
    let star = if subject.len() > 1 && subject.first() == Some(&b'.') {
        None
    } else {
        valid_star(pattern)
    };
    match star {
        None => equal_nocase(pattern, subject, flags),
        Some(i) => wildcard_match(pattern.get(i + 1..).unwrap_or_default(), subject, flags),
    }
}

/// Reference DNS name (`X509_check_host`): `Some(certificate name)` if it
/// matches one of the certificate's `dNSName`s, `None` otherwise.
/// `commonName` is never consulted (RFC 9525 §6.3).
#[must_use]
pub fn check_dns(cert: &Certificate<'_>, name: &[u8], flags: u32) -> Option<String> {
    let mut flags = flags & !FLAG_DOT_SUBDOMAINS;
    if name.len() > 1 && name.first() == Some(&b'.') {
        flags |= FLAG_DOT_SUBDOMAINS;
    }
    let names = cert.subject_alt_names().ok().flatten()?;
    names.iter().find_map(|g| match g {
        GeneralName::Dns(d) if !d.is_empty() => {
            let ok = if flags & FLAG_NO_WILDCARDS != 0 {
                equal_nocase(d.as_bytes(), name, flags)
            } else {
                equal_wildcard(d.as_bytes(), name, flags)
            };
            ok.then(|| (*d).to_string())
        }
        _ => None,
    })
}

/// Reference email address (`X509_check_email`): `rfc822Name`, then
/// `SmtpUTF8Mailbox` (RFC 8398). The subject is never consulted.
#[must_use]
pub fn check_email(cert: &Certificate<'_>, email: &[u8]) -> bool {
    let Some(names) = cert.subject_alt_names().ok().flatten() else {
        return false;
    };
    let rfc822 = names.iter().any(|g| match g {
        GeneralName::Rfc822(e) if !e.is_empty() => equal_email(e.as_bytes(), email),
        _ => false,
    });
    rfc822
        || names.iter().any(|g| match g {
            GeneralName::OtherName { oid, value } if oid.as_bytes() == SMTP_UTF8_MAILBOX => {
                // UTF8String only (otherwise: name ignored).
                value.tag == formats_store::der::Tag::UTF8_STRING
                    && !value.value.is_empty()
                    && equal_email(value.value, email)
            }
            _ => false,
        })
}

/// Reference IP address (`X509_check_ip`, 4 or 16 bytes).
#[must_use]
pub fn check_ip(cert: &Certificate<'_>, ip: &[u8]) -> bool {
    let Some(names) = cert.subject_alt_names().ok().flatten() else {
        return false;
    };
    names
        .iter()
        .any(|g| matches!(g, GeneralName::Ip(a) if !a.is_empty() && *a == ip))
}

/// Decimal component of an IPv4 address (`get_ipv4_component`).
fn ipv4_component(s: &[u8]) -> Option<(u8, &[u8])> {
    let n = s.iter().take_while(|c| c.is_ascii_digit()).count();
    if n == 0 || n > 3 {
        return None;
    }
    let (digits, rest) = s.split_at(n);
    let v = digits
        .iter()
        .fold(0u32, |a, &d| a * 10 + u32::from(d - b'0'));
    Some((u8::try_from(v).ok()?, rest))
}

/// `ipv4_from_asc`.
fn ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut rest = s;
    for (i, slot) in out.iter_mut().enumerate() {
        if i > 0 {
            rest = rest.strip_prefix(b".")?;
        }
        let (v, r) = ipv4_component(rest)?;
        *slot = v;
        rest = r;
    }
    rest.is_empty().then_some(out)
}

/// `ipv6_from_asc`.
fn ipv6(s: &[u8]) -> Option<[u8; 16]> {
    let mut tmp: Vec<u8> = Vec::with_capacity(16);
    let mut zero_pos: Option<usize> = None;
    let mut zero_cnt = 0;
    let elems: Vec<&[u8]> = s.split(|&c| c == b':').collect();
    let last = elems.len().saturating_sub(1);
    for (k, e) in elems.iter().enumerate() {
        if tmp.len() == 16 {
            return None;
        }
        if e.is_empty() {
            match zero_pos {
                None => zero_pos = Some(tmp.len()),
                Some(z) if z != tmp.len() => return None,
                Some(_) => {}
            }
            zero_cnt += 1;
        } else if e.len() > 4 {
            if tmp.len() > 12 || k != last {
                return None;
            }
            tmp.extend_from_slice(&ipv4(e)?);
        } else {
            let mut v: u16 = 0;
            for &c in *e {
                v = (v << 4) | u16::from(char::from(c).to_digit(16)? as u8);
            }
            tmp.extend_from_slice(&v.to_be_bytes());
        }
    }
    let total = tmp.len();
    match zero_pos {
        None if total != 16 => return None,
        None => {}
        Some(z) => {
            if total == 16 || zero_cnt > 3 {
                return None;
            }
            let ok = match zero_cnt {
                3 => total == 0,
                2 => z == 0 || z == total,
                _ => z != 0 && z != total,
            };
            if !ok {
                return None;
            }
        }
    }
    let mut out = [0u8; 16];
    match zero_pos {
        Some(z) => {
            out.get_mut(..z)?.copy_from_slice(tmp.get(..z)?);
            let tail = tmp.get(z..)?;
            out.get_mut(16 - tail.len()..)?.copy_from_slice(tail);
        }
        None => out.copy_from_slice(tmp.get(..16)?),
    }
    Some(out)
}

/// Textual IP address (`ossl_a2i_ipadd`): 4 or 16 bytes; `None` if the form
/// is invalid.
#[must_use]
pub fn parse_ip(text: &[u8]) -> Option<Vec<u8>> {
    if text.contains(&b':') {
        ipv6(text).map(|a| a.to_vec())
    } else {
        ipv4(text).map(|a| a.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_follow_rfc9525() {
        let w = |p: &str, s: &str| equal_wildcard(p.as_bytes(), s.as_bytes(), 0);
        assert!(w("*.example.com", "www.example.com"));
        assert!(w("*.example.com", "WWW.Example.COM"));
        assert!(!w("*.example.com", "example.com"));
        assert!(!w("*.example.com", "a.b.example.com"));
        assert!(!w("*.com", "example.com"));
        assert!(!w("f*.example.com", "foo.example.com"));
        assert!(w("*.xn--bcher-kva.example", "a.xn--bcher-kva.example"));
        // Whole-label wildcard: it also covers an IDNA label (OpenSSL).
        assert!(w("*.example.com", "xn--bcher-kva.example.com"));
        assert!(!w("xn--*.example.com", "xn--a.example.com"));
        assert!(w("www.example.com", "www.example.com"));
        // `.domain`: any subdomain.
        let d = |p: &str, s: &str| equal_wildcard(p.as_bytes(), s.as_bytes(), FLAG_DOT_SUBDOMAINS);
        assert!(d("www.example.com", ".example.com"));
        assert!(d("a.b.example.com", ".example.com"));
    }

    #[test]
    fn email_and_ip() {
        assert!(equal_email(b"admin@Example.com", b"admin@example.COM"));
        assert!(!equal_email(b"Admin@example.com", b"admin@example.com"));
        assert_eq!(parse_ip(b"192.0.2.1"), Some(vec![192, 0, 2, 1]));
        assert_eq!(parse_ip(b"256.0.0.1"), None);
        assert_eq!(parse_ip(b"1.2.3"), None);
        let v6 = parse_ip(b"2001:db8::1").unwrap();
        assert_eq!(v6.len(), 16);
        assert_eq!((v6[0], v6[1], v6[15]), (0x20, 0x01, 1));
        assert_eq!(parse_ip(b"::"), Some(vec![0; 16]));
        assert_eq!(parse_ip(b"::ffff:192.0.2.1").map(|v| v[12]), Some(192));
        assert_eq!(parse_ip(b"1:::2"), None);
        assert_eq!(parse_ip(b"1::2::3"), None);
    }
}
