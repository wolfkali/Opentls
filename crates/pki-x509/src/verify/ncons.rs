//! Name constraints (RFC 5280 §4.2.1.10, §6.1.4 (g)): comparison of a
//! certificate's names with a CA's permitted and excluded subtrees.
//!
//! ## Contract (OpenSSL 4.0, `crypto/x509/v3_ncons.c`, documented port)
//!
//! - A name is only checked against subtrees of the **same type**; if there
//!   is at least one permitted subtree of its type, one of them must match,
//!   and no excluded subtree may match.
//! - Checked: the subject DN (prefix of the canonical form), the subject's
//!   `emailAddress` attributes (`IA5String` required), each
//!   `subjectAltName` name and, for an end entity without DNS in the SAN,
//!   each `CN` with the syntax of a DNS name of at least two labels.
//! - DNS: case-insensitive suffix, label boundary (`.`) required unless the
//!   constraint starts with `.`; empty constraint = everything.
//! - Email: exact `local@host` (case-sensitive local part), exact `host`, or
//!   `.domain` as a suffix.
//! - URI: host extracted like `OSSL_parse_url` (`xxx://` scheme required),
//!   then equality or `.domain` suffix.
//! - IP: address and mask of the same family (4/8 or 16/32 bytes).
//! - `SmtpUTF8Mailbox` (RFC 8398 §6): treated as an email, the constraint
//!   being converted from A-labels to U-labels.
//! - `minimum` ≠ 0 or `maximum` present: `X509_V_ERR_SUBTREE_MINMAX`;
//!   other constrained types: `X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE`.
//! - Guard against combinatorial explosion: beyond 2²⁰ comparisons,
//!   `X509_V_ERR_UNSPECIFIED`.

use formats_store::der::Tlv;
use formats_store::oid::Oid;

use crate::certificate::Certificate;
use crate::extension::{GeneralSubtree, NameConstraints};
use crate::general_name::GeneralName;
use crate::name::Name;
use crate::punycode::{self, ULabel};
use crate::verify::VerifyError;

/// `id-on-SmtpUTF8Mailbox`.
const SMTP_UTF8_MAILBOX: Oid = Oid::from_dotted("1.3.6.1.5.5.7.8.9");
/// `emailAddress`.
const EMAIL_ADDRESS: Oid = Oid::from_dotted("1.2.840.113549.1.9.1");
/// `commonName`.
const COMMON_NAME: Oid = Oid::from_dotted("2.5.4.3");
/// `NAME_CHECK_MAX`.
const NAME_CHECK_MAX: usize = 1 << 20;

/// Name to check, reduced to the useful forms.
enum Subject<'n, 'a> {
    /// Directory name (canonical form).
    Dir(Vec<u8>),
    /// Email (`rfc822Name` or `emailAddress`).
    Email(&'n [u8]),
    /// Internationalized email (`otherName` value).
    EmailEai(&'n Tlv<'a>),
    /// DNS name.
    Dns(&'n [u8]),
    /// URI.
    Uri(&'n [u8]),
    /// IP address.
    Ip(&'n [u8]),
    /// Uncheckable type (`x400Address`, `ediPartyName`, `registeredID`, other
    /// `otherName`) with its type and, for `otherName`, its OID.
    Other(u8, Option<&'n [u8]>),
}

impl Subject<'_, '_> {
    /// "Effective" type (`GEN_*`): `SmtpUTF8Mailbox` counts as email.
    const fn kind(&self) -> u8 {
        match self {
            Self::Dir(_) => 4,
            Self::Email(_) | Self::EmailEai(_) => 1,
            Self::Dns(_) => 2,
            Self::Uri(_) => 6,
            Self::Ip(_) => 7,
            Self::Other(k, _) => *k,
        }
    }
}

/// `GEN_*` type of a constraint base and, for `otherName`, its OID.
fn base_kind<'g>(g: &'g GeneralName<'_>) -> (u8, Option<&'g [u8]>) {
    match g {
        GeneralName::OtherName { oid, .. } => (0, Some(oid.as_bytes())),
        GeneralName::Rfc822(_) => (1, None),
        GeneralName::Dns(_) => (2, None),
        GeneralName::X400(_) => (3, None),
        GeneralName::Directory(_) => (4, None),
        GeneralName::EdiParty(_) => (5, None),
        GeneralName::Uri(_) => (6, None),
        GeneralName::Ip(_) => (7, None),
        GeneralName::RegisteredId(_) => (8, None),
    }
}

/// Case-insensitive ASCII comparison (`ia5ncasecmp`).
fn eq_nocase(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// `nc_dns`.
fn nc_dns(dns: &[u8], base: &[u8]) -> VerifyError {
    if base.is_empty() {
        return VerifyError::OK;
    }
    let Some(start) = dns.len().checked_sub(base.len()) else {
        return VerifyError::PERMITTED_VIOLATION;
    };
    if start > 0 && base.first() != Some(&b'.') && dns.get(start - 1) != Some(&b'.') {
        return VerifyError::PERMITTED_VIOLATION;
    }
    if dns.get(start..).is_some_and(|tail| eq_nocase(tail, base)) {
        VerifyError::OK
    } else {
        VerifyError::PERMITTED_VIOLATION
    }
}

/// `nc_email`.
fn nc_email(eml: &[u8], base: &[u8]) -> VerifyError {
    let Some(emlat) = eml.iter().rposition(|&c| c == b'@') else {
        return VerifyError::UNSUPPORTED_NAME_SYNTAX;
    };
    let baseat = base.iter().rposition(|&c| c == b'@');
    if baseat.is_none() && base.first() == Some(&b'.') {
        if eml.len() > base.len()
            && eml
                .get(eml.len() - base.len()..)
                .is_some_and(|t| eq_nocase(t, base))
        {
            return VerifyError::OK;
        }
        return VerifyError::PERMITTED_VIOLATION;
    }
    let mut base_host = base;
    if let Some(at) = baseat {
        if at != 0 {
            if at != emlat {
                return VerifyError::PERMITTED_VIOLATION;
            }
            // Case-sensitive local part (NULs are excluded by `IA5String`
            // parsing).
            if base.get(..at) != eml.get(..emlat) {
                return VerifyError::PERMITTED_VIOLATION;
            }
        }
        base_host = base.get(at + 1..).unwrap_or(&[]);
    }
    let eml_host = eml.get(emlat + 1..).unwrap_or(&[]);
    if eq_nocase(base_host, eml_host) {
        VerifyError::OK
    } else {
        VerifyError::PERMITTED_VIOLATION
    }
}

/// `nc_email_eai`: `SmtpUTF8Mailbox` (UTF8String) against an A-label email
/// constraint.
fn nc_email_eai(value: &Tlv<'_>, base: &[u8]) -> VerifyError {
    if value.tag.0 != 0x0C {
        return VerifyError::UNSUPPORTED_NAME_SYNTAX;
    }
    let eml = value.value;
    // Like `strndup`: the string stops at the first NUL.
    let eml = eml.split(|&c| c == 0).next().unwrap_or(&[]);
    let Some(emlat) = eml.iter().rposition(|&c| c == b'@') else {
        return VerifyError::UNSUPPORTED_NAME_SYNTAX;
    };
    if base.first() == Some(&b'.') {
        let ulabel = match punycode::to_unicode(base.get(1..).unwrap_or(&[]), 255) {
            ULabel::Ok(u) => [b".".as_slice(), &u].concat(),
            _ => return VerifyError::UNSPECIFIED,
        };
        if eml.len() > ulabel.len()
            && eml
                .get(eml.len() - ulabel.len()..)
                .is_some_and(|t| eq_nocase(&ulabel, t))
        {
            return VerifyError::OK;
        }
        return VerifyError::PERMITTED_VIOLATION;
    }
    let ulabel = match punycode::to_unicode(base, 256) {
        ULabel::Ok(u) => u,
        _ => return VerifyError::UNSPECIFIED,
    };
    let host = eml.get(emlat + 1..).unwrap_or(&[]);
    if eq_nocase(&ulabel, host) {
        VerifyError::OK
    } else {
        VerifyError::PERMITTED_VIOLATION
    }
}

/// Host of a URI per `OSSL_parse_url` (`None`: malformed URI or no
/// scheme).
fn uri_host(uri: &[u8]) -> Option<&[u8]> {
    let uri = uri.split(|&c| c == 0).next().unwrap_or(&[]);
    // Scheme: a letter then [A-Za-z0-9+-.]*, followed by "://".
    let mut p = 0;
    let mut has_scheme = false;
    if uri.first().is_some_and(u8::is_ascii_alphabetic) {
        let end = uri
            .iter()
            .position(|c| !(c.is_ascii_alphanumeric() || b"+-.".contains(c)))
            .unwrap_or(uri.len());
        if uri.get(end..).is_some_and(|r| r.starts_with(b"://")) {
            has_scheme = end > 0;
            p = end + 3;
        }
    }
    let rest = uri.get(p..)?;
    let auth_end = rest
        .iter()
        .position(|c| b"/?#".contains(c))
        .unwrap_or(rest.len());
    let host_start = rest
        .get(..auth_end)?
        .iter()
        .position(|&c| c == b'@')
        .map_or(0, |a| a + 1);
    let h = rest.get(host_start..)?;
    let (host, after) = if h.first() == Some(&b'[') {
        let close = h
            .get(1..auth_end.checked_sub(host_start)?)?
            .iter()
            .position(|&c| c == b']')?
            + 2;
        (h.get(..close)?, h.get(close..)?)
    } else {
        let end = h
            .iter()
            .position(|c| b":/?#".contains(c))
            .unwrap_or(h.len());
        (h.get(..end)?, h.get(end..)?)
    };
    // Port: decimal digits ≤ 65535 (`sscanf("%u")`).
    let mut tail = after;
    if let Some(port) = after.strip_prefix(b":") {
        let digits = port.iter().take_while(|c| c.is_ascii_digit()).count();
        let value: u64 = core::str::from_utf8(port.get(..digits)?)
            .ok()?
            .parse()
            .ok()?;
        if value > 65535 {
            return None;
        }
        tail = port.get(digits..)?;
    }
    if !tail.is_empty() && !b"/?#".contains(tail.first()?) {
        return None;
    }
    // No scheme: `OSSL_parse_url` succeeds but `nc_uri` rejects.
    has_scheme.then_some(host)
}

/// `nc_uri`.
fn nc_uri(uri: &[u8], base: &[u8]) -> VerifyError {
    let Some(host) = uri_host(uri) else {
        return VerifyError::UNSUPPORTED_NAME_SYNTAX;
    };
    if base.first() == Some(&b'.') {
        if host.len() > base.len()
            && host
                .get(host.len() - base.len()..)
                .is_some_and(|t| eq_nocase(t, base))
        {
            return VerifyError::OK;
        }
        return VerifyError::PERMITTED_VIOLATION;
    }
    if eq_nocase(host, base) {
        VerifyError::OK
    } else {
        VerifyError::PERMITTED_VIOLATION
    }
}

/// `nc_ip`.
fn nc_ip(ip: &[u8], base: &[u8]) -> VerifyError {
    if !matches!(ip.len(), 4 | 16) || !matches!(base.len(), 8 | 32) {
        return VerifyError::UNSUPPORTED_NAME_SYNTAX;
    }
    if ip.len() * 2 != base.len() {
        return VerifyError::PERMITTED_VIOLATION;
    }
    let (addr, mask) = base.split_at(ip.len());
    let ok = ip
        .iter()
        .zip(addr)
        .zip(mask)
        .all(|((h, b), m)| h & m == b & m);
    if ok {
        VerifyError::OK
    } else {
        VerifyError::PERMITTED_VIOLATION
    }
}

/// `nc_dn`: the base's canonical form is a prefix of the name's.
fn nc_dn(nm: &[u8], base: &Name<'_>) -> VerifyError {
    let Ok(b) = crate::display::name_canonical(base) else {
        return VerifyError::UNSPECIFIED;
    };
    if nm.starts_with(&b) {
        VerifyError::OK
    } else {
        VerifyError::PERMITTED_VIOLATION
    }
}

/// `nc_match_single`.
fn match_single(s: &Subject<'_, '_>, base: &GeneralName<'_>) -> VerifyError {
    match (s, base) {
        (Subject::EmailEai(v), GeneralName::Rfc822(b)) => nc_email_eai(v, b.as_bytes()),
        (Subject::Dir(n), GeneralName::Directory(b)) => nc_dn(n, b),
        (Subject::Dns(n), GeneralName::Dns(b)) => nc_dns(n, b.as_bytes()),
        (Subject::Email(n), GeneralName::Rfc822(b)) => nc_email(n, b.as_bytes()),
        (Subject::Uri(n), GeneralName::Uri(b)) => nc_uri(n, b.as_bytes()),
        (Subject::Ip(n), GeneralName::Ip(b)) => nc_ip(n, b),
        _ => VerifyError::UNSUPPORTED_CONSTRAINT_TYPE,
    }
}

/// `nc_minmax_valid`.
const fn minmax_valid(sub: &GeneralSubtree<'_>) -> bool {
    sub.maximum.is_none() && sub.minimum == 0
}

/// True if `sub` has the same type as `s` (and the same OID for
/// `otherName`).
fn same_type(s: &Subject<'_, '_>, sub: &GeneralSubtree<'_>) -> bool {
    let (k, oid) = base_kind(&sub.base);
    if s.kind() != k {
        return false;
    }
    match s {
        Subject::Other(0, o) => *o == oid,
        _ => true,
    }
}

/// `nc_match`.
fn nc_match(s: &Subject<'_, '_>, nc: &NameConstraints<'_>) -> VerifyError {
    let mut matched = 0;
    for sub in nc.permitted.iter().filter(|sub| same_type(s, sub)) {
        if !minmax_valid(sub) {
            return VerifyError::SUBTREE_MINMAX;
        }
        if matched == 2 {
            continue;
        }
        matched = 1;
        let r = match_single(s, &sub.base);
        if r.is_ok() {
            matched = 2;
        } else if r != VerifyError::PERMITTED_VIOLATION {
            return r;
        }
    }
    if matched == 1 {
        return VerifyError::PERMITTED_VIOLATION;
    }
    for sub in nc.excluded.iter().filter(|sub| same_type(s, sub)) {
        if !minmax_valid(sub) {
            return VerifyError::SUBTREE_MINMAX;
        }
        let r = match_single(s, &sub.base);
        if r.is_ok() {
            return VerifyError::EXCLUDED_VIOLATION;
        } else if r != VerifyError::PERMITTED_VIOLATION {
            return r;
        }
    }
    VerifyError::OK
}

/// Reduced form of an alternative name.
fn subject_of<'n, 'a>(g: &'n GeneralName<'a>) -> Subject<'n, 'a> {
    match g {
        GeneralName::OtherName { oid, value } if *oid == SMTP_UTF8_MAILBOX => {
            Subject::EmailEai(value)
        }
        GeneralName::OtherName { oid, .. } => Subject::Other(0, Some(oid.as_bytes())),
        GeneralName::Rfc822(s) => Subject::Email(s.as_bytes()),
        GeneralName::Dns(s) => Subject::Dns(s.as_bytes()),
        GeneralName::X400(_) => Subject::Other(3, None),
        GeneralName::Directory(n) => {
            Subject::Dir(crate::display::name_canonical(n).unwrap_or_default())
        }
        GeneralName::EdiParty(_) => Subject::Other(5, None),
        GeneralName::Uri(s) => Subject::Uri(s.as_bytes()),
        GeneralName::Ip(ip) => Subject::Ip(ip),
        GeneralName::RegisteredId(_) => Subject::Other(8, None),
    }
}

/// `NAME_CONSTRAINTS_check(x, nc)`.
pub(crate) fn check(
    c: &Certificate<'_>,
    subject_canon: &[u8],
    alt: &[GeneralName<'_>],
    nc: &NameConstraints<'_>,
) -> VerifyError {
    let entries = c.subject.rdns.iter().map(|r| r.attrs.len()).sum::<usize>();
    let names = entries.saturating_add(alt.len());
    let constraints = nc.permitted.len().saturating_add(nc.excluded.len());
    if names > 0 && constraints > NAME_CHECK_MAX / names {
        return VerifyError::UNSPECIFIED;
    }
    if entries > 0 {
        let r = nc_match(&Subject::Dir(subject_canon.to_vec()), nc);
        if !r.is_ok() {
            return r;
        }
        for atv in c.subject.attributes(EMAIL_ADDRESS) {
            if atv.value.tag.0 != 0x16 {
                return VerifyError::UNSUPPORTED_NAME_SYNTAX;
            }
            let r = nc_match(&Subject::Email(atv.value.value), nc);
            if !r.is_ok() {
                return r;
            }
        }
    }
    for g in alt {
        let r = nc_match(&subject_of(g), nc);
        if !r.is_ok() {
            return r;
        }
    }
    VerifyError::OK
}

/// `ASN1_STRING_to_UTF8` of an attribute value (`None`: non-text type or
/// invalid encoding).
fn to_utf8(t: &Tlv<'_>) -> Option<Vec<u8>> {
    let v = t.value;
    match t.tag.0 {
        0x0C => core::str::from_utf8(v).ok().map(|s| s.as_bytes().to_vec()),
        0x12 | 0x13 | 0x14 | 0x15 | 0x16 | 0x19 | 0x1A | 0x1B => Some(
            v.iter()
                .map(|&b| char::from(b))
                .collect::<String>()
                .into_bytes(),
        ),
        0x1E => {
            if !v.len().is_multiple_of(2) {
                return None;
            }
            let units = v
                .chunks_exact(2)
                .filter_map(|c| <[u8; 2]>::try_from(c).ok())
                .map(u16::from_be_bytes);
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
                .map(String::into_bytes)
        }
        0x1C => {
            if !v.len().is_multiple_of(4) {
                return None;
            }
            v.chunks_exact(4)
                .map(|c| {
                    <[u8; 4]>::try_from(c)
                        .ok()
                        .and_then(|b| char::from_u32(u32::from_be_bytes(b)))
                })
                .collect::<Option<String>>()
                .map(String::into_bytes)
        }
        _ => None,
    }
}

/// `cn2dnsid`: the CN value if it has the syntax of a DNS name of at least
/// two labels. `Err`: embedded NUL (`UNSUPPORTED_NAME_SYNTAX`) or failed
/// conversion (OpenSSL internal error).
fn cn2dnsid(t: &Tlv<'_>) -> Result<Option<Vec<u8>>, VerifyError> {
    let mut v = to_utf8(t).ok_or(VerifyError::OUT_OF_MEM)?;
    while v.last() == Some(&0) {
        v.pop();
    }
    if v.contains(&0) {
        return Err(VerifyError::UNSUPPORTED_NAME_SYNTAX);
    }
    let n = v.len();
    let mut isdns = false;
    for (i, &c) in v.iter().enumerate() {
        if c.is_ascii_alphanumeric() || c == b'_' {
            continue;
        }
        if i > 0 && i + 1 < n {
            if c == b'-' {
                continue;
            }
            let next = v.get(i + 1).copied();
            let prev = v.get(i - 1).copied();
            if c == b'.' && next != Some(b'.') && prev != Some(b'-') && next != Some(b'-') {
                isdns = true;
                continue;
            }
        }
        isdns = false;
        break;
    }
    Ok(isdns.then_some(v))
}

/// `NAME_CONSTRAINTS_check_CN(x, nc)`.
pub(crate) fn check_cn(c: &Certificate<'_>, nc: &NameConstraints<'_>) -> VerifyError {
    for atv in c.subject.attributes(COMMON_NAME) {
        let id = match cn2dnsid(&atv.value) {
            Ok(Some(id)) => id,
            Ok(None) => continue,
            Err(e) => return e,
        };
        let r = nc_match(&Subject::Dns(&id), nc);
        if !r.is_ok() {
            return r;
        }
    }
    VerifyError::OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matchers() {
        assert!(nc_dns(b"a.example", b"example").is_ok());
        assert!(nc_dns(b"aexample", b"example").is_err_code());
        assert!(nc_dns(b"A.EXAMPLE", b".example").is_ok());
        assert!(nc_dns(b"example", b".example").is_err_code());
        assert!(nc_email(b"u@Host.example", b"host.example").is_ok());
        assert!(nc_email(b"u@a.host.example", b".host.example").is_ok());
        assert!(nc_email(b"U@host", b"u@host").is_err_code());
        assert_eq!(
            nc_email(b"nohost", b"x"),
            VerifyError::UNSUPPORTED_NAME_SYNTAX
        );
        assert!(nc_uri(b"https://user@h.example:443/p?q#f", b"h.example").is_ok());
        assert!(nc_uri(b"ldap://[::1]/x", b"[::1]").is_ok());
        assert!(nc_uri(b"https://a.h.example/", b".h.example").is_ok());
        assert_eq!(
            nc_uri(b"h.example/p", b"h.example"),
            VerifyError::UNSUPPORTED_NAME_SYNTAX
        );
        assert!(nc_ip(&[10, 1, 2, 3], &[10, 0, 0, 0, 255, 0, 0, 0]).is_ok());
        assert!(nc_ip(&[11, 1, 2, 3], &[10, 0, 0, 0, 255, 0, 0, 0]).is_err_code());
    }

    impl VerifyError {
        /// True for a violation (tests).
        fn is_err_code(self) -> bool {
            self == VerifyError::PERMITTED_VIOLATION
        }
    }
}
