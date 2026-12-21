//! `GeneralName` / `GeneralNames` (RFC 5280 §4.2.1.6).
//!
//! ```text
//! GeneralName ::= CHOICE { otherName [0], rfc822Name [1] IA5String,
//!     dNSName [2] IA5String, x400Address [3], directoryName [4] Name,
//!     ediPartyName [5], uniformResourceIdentifier [6] IA5String,
//!     iPAddress [7] OCTET STRING, registeredID [8] OBJECT IDENTIFIER }
//! ```
//!
//! `IA5String` forms are checked (ASCII, no `NUL`: names truncated at a
//! `NUL` were used to impersonate identities, CVE-2009-2408); `iPAddress`
//! must be 4 or 16 bytes (or 8 / 32 in name constraints, mask included);
//! `x400Address` and `ediPartyName`, unused, stay raw DER.
//!
//! Validation: module tests; `tests/cert_oracles.rs`.

use formats_store::der::{Reader, Tag, Tlv};
use formats_store::oid::ObjectIdentifier;

use crate::Error;
use crate::name::Name;

/// Alternative name.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum GeneralName<'a> {
    /// `otherName`: type and value (DER under `[0] EXPLICIT`).
    OtherName {
        /// Type.
        oid: ObjectIdentifier<'a>,
        /// Value (full DER element).
        value: Tlv<'a>,
    },
    /// Email address.
    Rfc822(&'a str),
    /// DNS name.
    Dns(&'a str),
    /// `x400Address` (raw DER).
    X400(&'a [u8]),
    /// Distinguished name.
    Directory(Name<'a>),
    /// `ediPartyName` (raw DER).
    EdiParty(&'a [u8]),
    /// URI.
    Uri(&'a str),
    /// IP address (4 or 16 bytes; 8 or 32 with mask in name constraints).
    Ip(&'a [u8]),
    /// Registered identifier.
    RegisteredId(ObjectIdentifier<'a>),
}

/// Implicit `IA5String`: ASCII without `NUL`.
fn ia5(v: &[u8]) -> Result<&str, Error> {
    if !v.is_ascii() || v.contains(&0) {
        return Err(Error::InvalidName);
    }
    core::str::from_utf8(v).map_err(|_| Error::InvalidName)
}

impl<'a> GeneralName<'a> {
    /// Reads a `GeneralName`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidName`] (unknown tag, invalid content); invalid DER.
    pub fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let t = r.read_tlv()?;
        Ok(match t.tag.0 {
            0xA0 => {
                let mut s = r.enter(&t)?;
                let oid = s.oid()?;
                let mut e = s.explicit(0)?.ok_or(Error::InvalidName)?;
                let value = e.read_tlv()?;
                e.finish()?;
                s.finish()?;
                Self::OtherName { oid, value }
            }
            0x81 => Self::Rfc822(ia5(t.value)?),
            0x82 => Self::Dns(ia5(t.value)?),
            0xA3 => Self::X400(t.value),
            0xA4 => {
                let mut s = r.enter(&t)?;
                let n = Name::read(&mut s)?;
                s.finish()?;
                Self::Directory(n)
            }
            0xA5 => Self::EdiParty(t.value),
            0x86 => Self::Uri(ia5(t.value)?),
            0x87 => {
                if !matches!(t.value.len(), 4 | 8 | 16 | 32) {
                    return Err(Error::InvalidName);
                }
                Self::Ip(t.value)
            }
            0x88 => Self::RegisteredId(
                ObjectIdentifier::from_content(t.value).map_err(|_| Error::InvalidName)?,
            ),
            _ => return Err(Error::InvalidName),
        })
    }
}

impl GeneralName<'_> {
    /// DER encoding of the name (the element read by [`GeneralName::read`]).
    ///
    /// # Errors
    ///
    /// Encoding error (oversized content).
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        let (tag, content): (u8, Vec<u8>) = match self {
            Self::OtherName { oid, value } => {
                let mut c = crate::encode_tlv(Tag::OID, oid.as_bytes())?;
                c.extend_from_slice(&crate::encode_tlv(Tag::context(0, true), value.raw)?);
                (0xA0, c)
            }
            Self::Rfc822(s) => (0x81, s.as_bytes().to_vec()),
            Self::Dns(s) => (0x82, s.as_bytes().to_vec()),
            Self::X400(v) => (0xA3, v.to_vec()),
            Self::Directory(n) => (0xA4, n.raw.to_vec()),
            Self::EdiParty(v) => (0xA5, v.to_vec()),
            Self::Uri(s) => (0x86, s.as_bytes().to_vec()),
            Self::Ip(v) => (0x87, v.to_vec()),
            Self::RegisteredId(o) => (0x88, o.as_bytes().to_vec()),
        };
        crate::encode_tlv(Tag(tag), &content)
    }
}

/// Reads a `GeneralNames` (SEQUENCE SIZE (1..MAX) OF GeneralName) from its
/// full encoding.
///
/// # Errors
///
/// [`Error::InvalidName`] for an empty list or an invalid name.
pub fn parse_general_names(der: &[u8]) -> Result<Vec<GeneralName<'_>>, Error> {
    let mut r = Reader::new(der);
    let t = r.read(Tag::SEQUENCE)?;
    r.finish()?;
    names_in(&r, &t)
}

/// `GeneralNames` of a constructed element (SEQUENCE or implicit tag).
pub(crate) fn names_in<'a>(r: &Reader<'a>, t: &Tlv<'a>) -> Result<Vec<GeneralName<'a>>, Error> {
    let out = names_in_allow_empty(r, t)?;
    if out.is_empty() {
        return Err(Error::InvalidName);
    }
    Ok(out)
}

/// Like [`names_in`], but an empty list is allowed (OpenSSL's parsing, which
/// leaves enforcing `SIZE (1..MAX)` to strict verification mode,
/// `X509_V_ERR_EMPTY_SUBJECT_ALT_NAME`).
pub(crate) fn names_in_allow_empty<'a>(
    r: &Reader<'a>,
    t: &Tlv<'a>,
) -> Result<Vec<GeneralName<'a>>, Error> {
    let mut s = r.enter(t)?;
    let mut out = Vec::new();
    while !s.is_empty() {
        out.push(GeneralName::read(&mut s)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        // SEQUENCE { [2] "a.b", [7] 10.0.0.1, [1] "x@y" }
        let der = [
            0x30, 0x10, 0x82, 0x03, b'a', b'.', b'b', 0x87, 0x04, 10, 0, 0, 1, 0x81, 0x03, b'x',
            b'@', b'y',
        ];
        let n = parse_general_names(&der).unwrap();
        assert!(matches!(n[0], GeneralName::Dns("a.b")));
        assert!(matches!(n[1], GeneralName::Ip([10, 0, 0, 1])));
        assert!(matches!(n[2], GeneralName::Rfc822("x@y")));
        // NUL in a dNSName: rejected.
        assert!(parse_general_names(&[0x30, 0x05, 0x82, 0x03, b'a', 0, b'b']).is_err());
        // Empty list.
        assert!(parse_general_names(&[0x30, 0x00]).is_err());
    }

    #[test]
    fn to_der_round_trip() {
        // SEQUENCE { [0] { 1.2.3, [0] UTF8 "u" }, [2] "a.b", [6] "h:x",
        // [7] 10.0.0.1, [8] 1.2.3, [4] { Name CN=x } }
        let der = [
            0x30, 0x30, 0xA0, 0x0A, 0x06, 0x02, 0x2A, 0x03, 0xA0, 0x04, 0x0C, 0x02, b'u', b'v',
            0x82, 0x03, b'a', b'.', b'b', 0x86, 0x03, b'h', b':', b'x', 0x87, 0x04, 10, 0, 0, 1,
            0x88, 0x02, 0x2A, 0x03, 0xA4, 0x0E, 0x30, 0x0C, 0x31, 0x0A, 0x30, 0x08, 0x06, 0x03,
            0x55, 0x04, 0x03, 0x0C, 0x01, b'x',
        ];
        let names = parse_general_names(&der).unwrap();
        assert_eq!(names.len(), 6);
        let mut body = Vec::new();
        for n in &names {
            body.extend_from_slice(&n.to_der().unwrap());
        }
        assert_eq!(body.as_slice(), &der[2..]);
    }
}
