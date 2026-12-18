//! ASN.1 character strings (X.680 §41): decoding to UTF-8 and
//! encoders.
//!
//! | Type | Tag | Content | Decoding |
//! |---|---|---|---|
//! | `UTF8String` | `0x0C` | UTF-8 | valid UTF-8 required |
//! | `PrintableString` | `0x13` | ASCII | printable ASCII (see deviation) |
//! | `TeletexString` | `0x14` | T.61 | Latin-1, as in OpenSSL |
//! | `IA5String` | `0x16` | ASCII | 7-bit ASCII |
//! | `UniversalString` | `0x1C` | UCS-4 BE | valid Unicode scalars |
//! | `BMPString` | `0x1E` | UCS-2 BE | UTF-16 BE (surrogate pairs accepted) |
//!
//! ## Choices (decisions.md §1.7)
//!
//! - **Deliberate deviation** (§1.7 point 5): `PrintableString` is read
//!   as printable ASCII (0x20–0x7E) and not according to the restricted set
//!   of X.680: OpenSSL accepts `*`, `@` or `&` when reading and real
//!   certificates contain them; control characters and
//!   bytes ≥ 0x80 are, however, refused, since they enable
//!   visual spoofing of a name.
//! - `NUL` is refused in every type: it truncates names in
//!   C APIs ("null prefix" attack class, CVE-2009-2408).
//! - `TeletexString`: OpenSSL treats it as Latin-1 (`ASN1_mbstring`);
//!   reproduced.
//!
//! Public data: no constant-time requirement.
//!
//! Validation: module tests.

use super::{Encode, Primitive, Tag, Tlv, Writer, tlv_len};
use crate::{Asn1Error, Error};

/// Decodes an ASN.1 string of one of the types in the header table.
///
/// # Errors
///
/// [`Asn1Error::UnexpectedTag`] for another type;
/// [`Asn1Error::InvalidString`] for content invalid for its type;
/// [`Asn1Error::InvalidConstruction`] for a constructed form.
pub fn decode(t: &Tlv<'_>) -> Result<String, Error> {
    if t.tag.is_constructed() {
        return Err(Error::asn1(Asn1Error::InvalidConstruction, t.offset));
    }
    let bad = Error::asn1(Asn1Error::InvalidString, t.offset);
    let s = match t.tag {
        Tag::UTF8_STRING => core::str::from_utf8(t.value).map_err(|_| bad)?.to_owned(),
        Tag::PRINTABLE_STRING => {
            if !t.value.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                return Err(bad);
            }
            t.value.iter().map(|&b| char::from(b)).collect()
        }
        Tag::IA5_STRING => {
            if !t.value.is_ascii() {
                return Err(bad);
            }
            t.value.iter().map(|&b| char::from(b)).collect()
        }
        Tag::TELETEX_STRING => t.value.iter().map(|&b| char::from(b)).collect(),
        Tag::BMP_STRING => {
            if !t.value.len().is_multiple_of(2) {
                return Err(bad);
            }
            let units = t.value.chunks_exact(2).map(|c| {
                u16::from_be_bytes([
                    c.first().copied().unwrap_or(0),
                    c.get(1).copied().unwrap_or(0),
                ])
            });
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .map_err(|_| bad)?
        }
        Tag::UNIVERSAL_STRING => {
            if !t.value.len().is_multiple_of(4) {
                return Err(bad);
            }
            t.value
                .chunks_exact(4)
                .map(|c| {
                    let mut b = [0u8; 4];
                    b.copy_from_slice(c);
                    char::from_u32(u32::from_be_bytes(b)).ok_or(bad)
                })
                .collect::<Result<String, _>>()?
        }
        other => {
            return Err(Error::asn1(
                Asn1Error::UnexpectedTag {
                    expected: Tag::UTF8_STRING.0,
                    found: Some(other.0),
                },
                t.offset,
            ));
        }
    };
    if s.contains('\0') {
        return Err(bad);
    }
    Ok(s)
}

/// True if `s` can be encoded as a strict `PrintableString` (X.680
/// §41.4: letters, digits, space and `'()+,-./:=?`).
#[must_use]
pub fn is_printable(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b))
}

/// String encoded as `UTF8String` (or another type with ASCII / UTF-8
/// content given by `tag`).
#[derive(Clone, Copy, Debug)]
pub struct StringDer<'a> {
    /// Tag (`UTF8String`, `PrintableString`, `IA5String`).
    pub tag: Tag,
    /// Text.
    pub text: &'a str,
}

impl<'a> StringDer<'a> {
    /// `UTF8String`.
    #[must_use]
    pub const fn utf8(text: &'a str) -> Self {
        Self {
            tag: Tag::UTF8_STRING,
            text,
        }
    }

    /// `PrintableString` if `text` allows it, `UTF8String` otherwise (OpenSSL
    /// rule for DNs with `MBSTRING_UTF8` and the default mask).
    #[must_use]
    pub fn printable_or_utf8(text: &'a str) -> Self {
        Self {
            tag: if is_printable(text) {
                Tag::PRINTABLE_STRING
            } else {
                Tag::UTF8_STRING
            },
            text,
        }
    }
}

impl Encode for StringDer<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.text.len())
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        Primitive {
            tag: self.tag,
            content: self.text.as_bytes(),
        }
        .encode(w)
    }
}

/// Encodes `text` as `BMPString` (Basic Multilingual Plane only).
///
/// # Errors
///
/// [`Asn1Error::InvalidString`] for a character outside the BMP.
pub fn bmp_bytes(text: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for c in text.chars() {
        let u =
            u16::try_from(u32::from(c)).map_err(|_| Error::asn1(Asn1Error::InvalidString, 0))?;
        out.extend(u.to_be_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::{Reader, to_vec};
    use super::*;

    /// Decodes `tag` + content.
    fn dec(tag: u8, content: &[u8]) -> Result<String, Error> {
        let mut der = vec![tag, content.len() as u8];
        der.extend(content);
        decode(&Reader::new(&der).read_tlv().unwrap())
    }

    #[test]
    fn decoding() {
        assert_eq!(dec(0x0C, "héllo".as_bytes()).unwrap(), "héllo");
        assert_eq!(dec(0x13, b"Acme *Corp*").unwrap(), "Acme *Corp*");
        assert_eq!(dec(0x16, b"a@b.c").unwrap(), "a@b.c");
        assert_eq!(dec(0x14, &[0x63, 0xE9]).unwrap(), "cé");
        assert_eq!(dec(0x1E, &[0, 0x63, 0, 0xE9]).unwrap(), "cé");
        assert_eq!(dec(0x1E, &[0xD8, 0x3D, 0xDE, 0x00]).unwrap(), "😀");
        assert_eq!(dec(0x1C, &[0, 1, 0xF6, 0x00]).unwrap(), "😀");
        for (tag, c) in [
            (0x0C, &[0xFF][..]),
            (0x13, &[0x07]),
            (0x13, &[0xE9]),
            (0x16, &[0x80]),
            (0x1E, &[0, 0x63, 0]),
            (0x1E, &[0xD8, 0x3D]),
            (0x1C, &[0, 0x11, 0, 0]),
            (0x0C, b"a\0b"),
        ] {
            assert!(
                matches!(
                    dec(tag, c),
                    Err(Error::Asn1 {
                        kind: Asn1Error::InvalidString,
                        ..
                    })
                ),
                "{tag:#x} {c:?}"
            );
        }
        assert!(dec(0x04, b"x").is_err());
    }

    #[test]
    fn encoding() {
        assert_eq!(
            to_vec(&StringDer::printable_or_utf8("Acme")).unwrap(),
            [0x13, 4, b'A', b'c', b'm', b'e']
        );
        assert_eq!(
            to_vec(&StringDer::printable_or_utf8("a@b")).unwrap()[0],
            0x0C
        );
        assert_eq!(bmp_bytes("cé").unwrap(), [0, 0x63, 0, 0xE9]);
        assert!(bmp_bytes("😀").is_err());
    }
}
