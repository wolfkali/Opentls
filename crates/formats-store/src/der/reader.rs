//! Zero-copy DER reader: every value returned is a view
//! (`&'a [u8]`) into the caller's buffer.
//!
//! The types of this module never show their content via `Debug`
//! (only tag, position and length): the parsed buffer may
//! be a private key.
//!
//! Validation: module tests (refused encodings one by one);
//! `tests/der_oracles.rs` (tree compared with `openssl asn1parse`).

use core::fmt;

use super::Tag;
use crate::oid::ObjectIdentifier;
use crate::{Asn1Error, Error};

/// Maximum nesting depth accepted. Real structures
/// (certificate, PKCS#12) rarely exceed 10 levels.
pub const MAX_DEPTH: u8 = 32;

/// Largest element accepted (header excluded): 64 MiB. Bounds the
/// total size of any DER stream read through [`Reader`] before any
/// allocation (spec §1.1); real certificates, CRLs and PKCS#12 files
/// are orders of magnitude smaller.
pub const MAX_ELEMENT_LEN: usize = 64 << 20;

/// Largest number of elements read at one level (content of one
/// SEQUENCE / SET, or the top level): bounds the vectors that callers
/// fill per element (attributes, bags, CRL entries…) (spec §1.1).
pub const MAX_ELEMENTS: u32 = 1 << 20;

/// A TLV element read: tag, content and full encoding.
#[derive(Clone, Copy)]
pub struct Tlv<'a> {
    /// Tag.
    pub tag: Tag,
    /// Content (value bytes, without the header).
    pub value: &'a [u8],
    /// Full encoding (header + content), useful for verifying a
    /// signature over the exact form received (`tbsCertificate`).
    pub raw: &'a [u8],
    /// Position of the first header byte, from the start of the data.
    pub offset: usize,
    /// Header size (tag + length).
    pub header_len: usize,
}

impl fmt::Debug for Tlv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Tlv({:?}, offset = {}, len = {})",
            self.tag,
            self.offset,
            self.value.len()
        )
    }
}

impl<'a> Tlv<'a> {
    /// Position of the first content byte.
    #[must_use]
    pub const fn value_offset(&self) -> usize {
        self.offset.saturating_add(self.header_len)
    }

    /// ASN.1 error at the position of this element.
    const fn err(&self, kind: Asn1Error) -> Error {
        Error::asn1(kind, self.offset)
    }

    /// Requires a primitive form.
    fn primitive(&self) -> Result<&'a [u8], Error> {
        if self.tag.is_constructed() {
            return Err(self.err(Asn1Error::InvalidConstruction));
        }
        Ok(self.value)
    }

    /// Interprets an INTEGER (tag not checked: also used for
    /// implicit tagging).
    ///
    /// # Errors
    ///
    /// Empty or non-minimal INTEGER, or constructed form.
    pub fn as_integer(&self) -> Result<Integer<'a>, Error> {
        let v = self.primitive()?;
        let minimal = match v {
            [] => false,
            [0x00, b, ..] => b & 0x80 != 0,
            [0xFF, b, ..] => b & 0x80 == 0,
            _ => true,
        };
        if minimal {
            Ok(Integer(v))
        } else {
            Err(self.err(Asn1Error::InvalidInteger))
        }
    }

    /// Interprets a BIT STRING (tag not checked).
    ///
    /// # Errors
    ///
    /// Empty content, more than 7 unused bits, non-zero unused bits
    /// (DER), or constructed form.
    pub fn as_bit_string(&self) -> Result<BitString<'a>, Error> {
        let v = self.primitive()?;
        let Some((&unused, bytes)) = v.split_first() else {
            return Err(self.err(Asn1Error::InvalidBitString));
        };
        let ok = match bytes.last() {
            None => unused == 0,
            Some(&last) => unused <= 7 && last & ((1u8 << unused) - 1) == 0,
        };
        if ok {
            Ok(BitString { unused, bytes })
        } else {
            Err(self.err(Asn1Error::InvalidBitString))
        }
    }

    /// Interprets an OBJECT IDENTIFIER (tag not checked).
    ///
    /// # Errors
    ///
    /// Empty OID, non-minimal or incomplete sub-identifier.
    pub fn as_oid(&self) -> Result<ObjectIdentifier<'a>, Error> {
        let v = self.primitive()?;
        ObjectIdentifier::from_content(v).map_err(|k| self.err(k))
    }
}

/// ASN.1 two's-complement integer, already validated (non-empty, minimal).
#[derive(Clone, Copy)]
pub struct Integer<'a>(&'a [u8]);

impl fmt::Debug for Integer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Integer(len = {})", self.0.len())
    }
}

impl<'a> Integer<'a> {
    /// Content bytes (two's complement, big-endian).
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// True if the integer is strictly negative.
    #[must_use]
    pub fn is_negative(&self) -> bool {
        self.0.first().is_some_and(|b| b & 0x80 != 0)
    }

    /// Absolute value of a non-negative integer, big-endian, without
    /// the sign byte: `0` gives `[0x00]`.
    ///
    /// # Errors
    ///
    /// [`Asn1Error::NegativeInteger`] (position 0: the caller knows
    /// that of the element).
    pub fn unsigned(&self) -> Result<&'a [u8], Error> {
        if self.is_negative() {
            return Err(Error::asn1(Asn1Error::NegativeInteger, 0));
        }
        Ok(match self.0 {
            [0x00, rest @ ..] if !rest.is_empty() => rest,
            v => v,
        })
    }

    /// Value as `u64` (non-negative integer).
    ///
    /// # Errors
    ///
    /// Negative integer or greater than `u64::MAX`.
    pub fn to_u64(&self) -> Result<u64, Error> {
        let mag = self.unsigned()?;
        if mag.len() > 8 {
            return Err(Error::asn1(Asn1Error::IntegerOverflow, 0));
        }
        Ok(mag.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
    }

    /// Value as `i64`.
    ///
    /// # Errors
    ///
    /// Integer outside `i64`.
    pub fn to_i64(&self) -> Result<i64, Error> {
        if self.0.len() > 8 {
            return Err(Error::asn1(Asn1Error::IntegerOverflow, 0));
        }
        let init: i64 = if self.is_negative() { -1 } else { 0 };
        Ok(self
            .0
            .iter()
            .fold(init, |acc, &b| (acc << 8) | i64::from(b)))
    }
}

/// Validated BIT STRING (DER: zero unused bits).
#[derive(Clone, Copy)]
pub struct BitString<'a> {
    /// Number of unused bits in the last byte (0 to 7).
    unused: u8,
    /// Bit bytes (first content byte excluded).
    bytes: &'a [u8],
}

impl fmt::Debug for BitString<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BitString(len = {}, unused = {})",
            self.bytes.len(),
            self.unused
        )
    }
}

impl<'a> BitString<'a> {
    /// Number of unused bits (0 to 7).
    #[must_use]
    pub const fn unused_bits(&self) -> u8 {
        self.unused
    }

    /// Raw bytes (last byte padded with zeros).
    #[must_use]
    pub const fn raw_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Bytes if the string has a whole number of bytes (public keys,
    /// signatures), otherwise `None`.
    #[must_use]
    pub const fn as_octets(&self) -> Option<&'a [u8]> {
        if self.unused == 0 {
            Some(self.bytes)
        } else {
            None
        }
    }

    /// Bit `i` (0 = most significant bit of the first byte), `false` beyond.
    #[must_use]
    pub fn bit(&self, i: usize) -> bool {
        self.bytes
            .get(i / 8)
            .is_some_and(|b| (b >> (7 - (i % 8))) & 1 == 1)
    }
}

/// Sequential reader of DER elements.
#[derive(Clone)]
pub struct Reader<'a> {
    /// Data remaining to be read at this level.
    data: &'a [u8],
    /// Position, in the original data, of the first byte of `data`.
    base: usize,
    /// Current nesting level.
    depth: u8,
    /// Elements already read at this level.
    count: u32,
}

impl fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Reader(offset = {}, remaining = {}, depth = {})",
            self.base,
            self.data.len(),
            self.depth
        )
    }
}

impl<'a> Reader<'a> {
    /// Reader at level 0 over `data`.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            base: 0,
            depth: 0,
            count: 0,
        }
    }

    /// Current position from the start of the original data.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.base
    }

    /// True if nothing remains to be read at this level.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Bytes remaining at this level.
    #[must_use]
    pub const fn remaining(&self) -> &'a [u8] {
        self.data
    }

    /// Nesting level.
    #[must_use]
    pub const fn depth(&self) -> u8 {
        self.depth
    }

    /// ASN.1 error at the current position.
    const fn err(&self, kind: Asn1Error) -> Error {
        Error::asn1(kind, self.base)
    }

    /// Tag of the next element, without consuming it.
    #[must_use]
    pub fn peek_tag(&self) -> Option<Tag> {
        self.data.first().map(|&t| Tag(t))
    }

    /// Reads the next element, whatever it is.
    ///
    /// # Errors
    ///
    /// Invalid DER encoding of the header or truncated content.
    pub fn read_tlv(&mut self) -> Result<Tlv<'a>, Error> {
        let (&t, rest) = self
            .data
            .split_first()
            .ok_or(self.err(Asn1Error::Truncated))?;
        if self.count >= MAX_ELEMENTS {
            return Err(self.err(Asn1Error::TooManyElements));
        }
        let tag = Tag(t);
        check_tag_form(tag).map_err(|k| self.err(k))?;
        let (&l0, rest) = rest.split_first().ok_or(self.err(Asn1Error::Truncated))?;
        let (len, rest) = match l0 {
            0..=0x7F => (usize::from(l0), rest),
            0x80 => return Err(self.err(Asn1Error::IndefiniteLength)),
            0x81..=0x84 => {
                let n = usize::from(l0 & 0x7F);
                let (bytes, rest) = rest
                    .split_at_checked(n)
                    .ok_or(self.err(Asn1Error::Truncated))?;
                // Minimal long form: no leading zero, and ≥ 128.
                if bytes.first() == Some(&0) {
                    return Err(self.err(Asn1Error::NonMinimalLength));
                }
                let len = bytes
                    .iter()
                    .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
                if len < 0x80 {
                    return Err(self.err(Asn1Error::NonMinimalLength));
                }
                (len, rest)
            }
            _ => return Err(self.err(Asn1Error::LengthOverflow)),
        };
        let header_len = self.data.len() - rest.len();
        let (value, _) = rest
            .split_at_checked(len)
            .ok_or(self.err(Asn1Error::Truncated))?;
        // Truncation first (OpenSSL reports a short input the same way);
        // then the size bound, which holds whatever the caller's buffer.
        if len > MAX_ELEMENT_LEN {
            return Err(self.err(Asn1Error::LengthOverflow));
        }
        let total = header_len + len;
        let (raw, next) = self
            .data
            .split_at_checked(total)
            .ok_or(self.err(Asn1Error::Truncated))?;
        let tlv = Tlv {
            tag,
            value,
            raw,
            offset: self.base,
            header_len,
        };
        self.data = next;
        self.base = self.base.saturating_add(total);
        self.count += 1;
        Ok(tlv)
    }

    /// Reads an element with tag `expected`.
    ///
    /// # Errors
    ///
    /// Different tag, end of data, or invalid encoding.
    pub fn read(&mut self, expected: Tag) -> Result<Tlv<'a>, Error> {
        match self.peek_tag() {
            Some(t) if t == expected => self.read_tlv(),
            found => Err(self.err(Asn1Error::UnexpectedTag {
                expected: expected.0,
                found: found.map(|t| t.0),
            })),
        }
    }

    /// Reads an element with tag `tag` if it is present (`OPTIONAL` /
    /// `DEFAULT` field).
    ///
    /// # Errors
    ///
    /// Invalid encoding of the present element.
    pub fn read_optional(&mut self, tag: Tag) -> Result<Option<Tlv<'a>>, Error> {
        if self.peek_tag() == Some(tag) {
            self.read_tlv().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Reader over the content of a constructed element read at this level.
    ///
    /// # Errors
    ///
    /// Primitive element, or maximum depth reached.
    pub fn enter(&self, tlv: &Tlv<'a>) -> Result<Self, Error> {
        if !tlv.tag.is_constructed() {
            return Err(tlv.err(Asn1Error::InvalidConstruction));
        }
        if self.depth >= MAX_DEPTH {
            return Err(tlv.err(Asn1Error::TooDeep));
        }
        Ok(Self {
            data: tlv.value,
            base: tlv.value_offset(),
            depth: self.depth + 1,
            count: 0,
        })
    }

    /// Reads a SEQUENCE and returns a reader over its content.
    ///
    /// # Errors
    ///
    /// As [`Reader::read`] and [`Reader::enter`].
    pub fn sequence(&mut self) -> Result<Self, Error> {
        let tlv = self.read(Tag::SEQUENCE)?;
        self.enter(&tlv)
    }

    /// Reads a SET and returns a reader over its content (the DER order of
    /// the elements of a SET OF is not checked here: it is checked only where
    /// a signature depends on it).
    ///
    /// # Errors
    ///
    /// As [`Reader::read`] and [`Reader::enter`].
    pub fn set(&mut self) -> Result<Self, Error> {
        let tlv = self.read(Tag::SET)?;
        self.enter(&tlv)
    }

    /// Reads `[n] EXPLICIT …` if it is present and returns a reader over its
    /// content.
    ///
    /// # Errors
    ///
    /// Invalid encoding of the present element.
    pub fn explicit(&mut self, n: u8) -> Result<Option<Self>, Error> {
        match self.read_optional(Tag::context(n, true))? {
            Some(tlv) => self.enter(&tlv).map(Some),
            None => Ok(None),
        }
    }

    /// Requires the end of the data at this level.
    ///
    /// # Errors
    ///
    /// [`Asn1Error::TrailingData`].
    pub fn finish(&self) -> Result<(), Error> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(self.err(Asn1Error::TrailingData))
        }
    }

    /// Reads an INTEGER.
    ///
    /// # Errors
    ///
    /// Unexpected tag or non-minimal INTEGER.
    pub fn integer(&mut self) -> Result<Integer<'a>, Error> {
        self.read(Tag::INTEGER)?.as_integer()
    }

    /// Reads a non-negative INTEGER and returns its absolute value,
    /// big-endian, without a sign byte (`0` gives `[0x00]`).
    ///
    /// # Errors
    ///
    /// As [`Reader::integer`], or negative integer.
    pub fn uint(&mut self) -> Result<&'a [u8], Error> {
        let off = self.base;
        self.integer()?
            .unsigned()
            .map_err(|_| Error::asn1(Asn1Error::NegativeInteger, off))
    }

    /// Reads a small positive INTEGER (version, iteration count…).
    ///
    /// # Errors
    ///
    /// As [`Reader::integer`], negative integer or > `u64::MAX`.
    pub fn u64(&mut self) -> Result<u64, Error> {
        let off = self.base;
        self.integer()?.to_u64().map_err(|e| relocate(e, off))
    }

    /// Reads a BOOLEAN (DER: `0x00` or `0xFF`).
    ///
    /// # Errors
    ///
    /// Unexpected tag or non-canonical value.
    pub fn boolean(&mut self) -> Result<bool, Error> {
        let tlv = self.read(Tag::BOOLEAN)?;
        match tlv.value {
            [0x00] => Ok(false),
            [0xFF] => Ok(true),
            _ => Err(tlv.err(Asn1Error::InvalidBoolean)),
        }
    }

    /// Reads a NULL.
    ///
    /// # Errors
    ///
    /// Unexpected tag or non-empty content.
    pub fn null(&mut self) -> Result<(), Error> {
        let tlv = self.read(Tag::NULL)?;
        if tlv.value.is_empty() {
            Ok(())
        } else {
            Err(tlv.err(Asn1Error::InvalidNull))
        }
    }

    /// Reads an OBJECT IDENTIFIER.
    ///
    /// # Errors
    ///
    /// Unexpected tag or malformed OID.
    pub fn oid(&mut self) -> Result<ObjectIdentifier<'a>, Error> {
        self.read(Tag::OID)?.as_oid()
    }

    /// Reads an OCTET STRING (primitive, DER).
    ///
    /// # Errors
    ///
    /// Unexpected tag.
    pub fn octet_string(&mut self) -> Result<&'a [u8], Error> {
        Ok(self.read(Tag::OCTET_STRING)?.value)
    }

    /// Reads a BIT STRING.
    ///
    /// # Errors
    ///
    /// Unexpected tag or non-DER BIT STRING.
    pub fn bit_string(&mut self) -> Result<BitString<'a>, Error> {
        self.read(Tag::BIT_STRING)?.as_bit_string()
    }
}

/// Replaces position 0 (unknown at the value level) with `off`.
const fn relocate(e: Error, off: usize) -> Error {
    match e {
        Error::Asn1 { kind, offset: 0 } => Error::asn1(kind, off),
        other => other,
    }
}

/// Checks the form of a tag (X.690 §10.2 and §8.1.2): no long
/// form; universal types primitive or constructed according to their
/// definition (constructed strings are forbidden in DER).
fn check_tag_form(tag: Tag) -> Result<(), Asn1Error> {
    if tag.number() == 0x1F {
        return Err(Asn1Error::UnsupportedTag);
    }
    if tag.class() != super::Class::Universal {
        return Ok(());
    }
    match tag.number() {
        // End-of-contents (BER only).
        0 => Err(Asn1Error::InvalidConstruction),
        // SEQUENCE, SET: always constructed.
        16 | 17 if !tag.is_constructed() => Err(Asn1Error::InvalidConstruction),
        // EXTERNAL, EMBEDDED PDV: constructed; never used in PKIX.
        8 | 11 | 16 | 17 => Ok(()),
        // All other universal types are primitive in DER.
        _ if tag.is_constructed() => Err(Asn1Error::InvalidConstruction),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads a single element and requires the end of the data.
    fn one(data: &[u8]) -> Result<Tlv<'_>, Error> {
        let mut r = Reader::new(data);
        let t = r.read_tlv()?;
        r.finish()?;
        Ok(t)
    }

    /// Nature of the ASN.1 error returned.
    fn kind(e: Error) -> Asn1Error {
        match e {
            Error::Asn1 { kind, .. } => kind,
            _ => Asn1Error::Truncated,
        }
    }

    /// Short and long lengths, minimal.
    #[test]
    fn lengths() {
        assert_eq!(one(&[0x04, 0x00]).map(|t| t.value.len()), Ok(0));
        let mut v = vec![0x04, 0x81, 0x80];
        v.extend([0u8; 0x80]);
        let t = one(&v).map(|t| (t.value.len(), t.header_len));
        assert_eq!(t, Ok((0x80, 3)));
        let mut v = vec![0x04, 0x82, 0x01, 0x00];
        v.extend([0u8; 0x100]);
        assert_eq!(one(&v).map(|t| t.value.len()), Ok(0x100));
    }

    /// Each header defect is refused with its cause.
    #[test]
    fn header_errors() {
        let cases: &[(&[u8], Asn1Error)] = &[
            (&[], Asn1Error::Truncated),
            (&[0x04], Asn1Error::Truncated),
            (&[0x04, 0x02, 0x00], Asn1Error::Truncated),
            (&[0x30, 0x80, 0x00, 0x00], Asn1Error::IndefiniteLength),
            (
                &[0x04, 0x81, 0x05, 0, 0, 0, 0, 0],
                Asn1Error::NonMinimalLength,
            ),
            (&[0x04, 0x82, 0x00, 0x80], Asn1Error::NonMinimalLength),
            (&[0x04, 0x85, 1, 0, 0, 0, 0], Asn1Error::LengthOverflow),
            (&[0x04, 0xFF], Asn1Error::LengthOverflow),
            (&[0x1F, 0x22, 0x00], Asn1Error::UnsupportedTag),
            (&[0x10, 0x00], Asn1Error::InvalidConstruction),
            (&[0x24, 0x00], Asn1Error::InvalidConstruction),
            (&[0x00, 0x00], Asn1Error::InvalidConstruction),
            (&[0x05, 0x00, 0x05], Asn1Error::TrailingData),
        ];
        for (data, k) in cases {
            assert_eq!(one(data).map_err(kind).err(), Some(*k), "{data:02x?}");
        }
    }

    /// A huge announced length causes neither a panic nor an allocation.
    #[test]
    fn huge_length_is_truncated() {
        let e = one(&[0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]).map_err(kind);
        assert_eq!(e.err(), Some(Asn1Error::Truncated));
    }

    /// INTEGER: minimality, sign, conversions.
    #[test]
    fn integers() {
        let int = |d: &'static [u8]| Reader::new(d).integer();
        assert_eq!(int(&[2, 1, 0]).and_then(|i| i.to_u64()), Ok(0));
        assert_eq!(int(&[2, 2, 0, 0x80]).and_then(|i| i.to_u64()), Ok(128));
        assert_eq!(int(&[2, 1, 0xFF]).and_then(|i| i.to_i64()), Ok(-1));
        assert_eq!(int(&[2, 2, 0xFF, 0x7F]).and_then(|i| i.to_i64()), Ok(-129));
        assert_eq!(Reader::new(&[2, 2, 0, 0x80]).uint(), Ok(&[0x80u8][..]));
        for bad in [&[2u8, 0][..], &[2, 2, 0, 1], &[2, 2, 0xFF, 0x80]] {
            assert_eq!(
                Reader::new(bad).integer().map_err(kind).err(),
                Some(Asn1Error::InvalidInteger)
            );
        }
        assert_eq!(
            Reader::new(&[2, 1, 0x80]).uint().map_err(kind).err(),
            Some(Asn1Error::NegativeInteger)
        );
        assert_eq!(
            Reader::new(&[2, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0])
                .u64()
                .map_err(kind)
                .err(),
            Some(Asn1Error::IntegerOverflow)
        );
        let max = [2u8, 9, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(Reader::new(&max).u64(), Ok(u64::MAX));
    }

    /// BOOLEAN, NULL, BIT STRING in strict DER.
    #[test]
    fn simple_types() {
        assert_eq!(Reader::new(&[1, 1, 0xFF]).boolean(), Ok(true));
        assert_eq!(Reader::new(&[1, 1, 0]).boolean(), Ok(false));
        assert!(Reader::new(&[1, 1, 1]).boolean().is_err());
        assert_eq!(Reader::new(&[5, 0]).null(), Ok(()));
        assert!(Reader::new(&[5, 1, 0]).null().is_err());

        let bs = Reader::new(&[3, 2, 1, 0xFE]).bit_string();
        assert_eq!(
            bs.map(|b| (b.unused_bits(), b.bit(6), b.bit(7))).ok(),
            Some((1, true, false))
        );
        assert_eq!(
            Reader::new(&[3, 3, 0, 1, 2])
                .bit_string()
                .map(|b| b.as_octets())
                .ok(),
            Some(Some(&[1u8, 2][..]))
        );
        for bad in [&[3u8, 0][..], &[3, 1, 1], &[3, 2, 8, 0], &[3, 2, 1, 0x01]] {
            assert_eq!(
                Reader::new(bad).bit_string().map_err(kind).err(),
                Some(Asn1Error::InvalidBitString),
                "{bad:02x?}"
            );
        }
    }

    /// Nested sequences, optional and explicit fields, positions.
    #[test]
    fn nesting_and_offsets() {
        // SEQUENCE { [0] EXPLICIT INTEGER 2, OCTET STRING 'ab' }
        let d = [
            0x30, 0x09, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x04, 0x02, b'a', b'b',
        ];
        let mut r = Reader::new(&d);
        let mut s = r.sequence().unwrap_or_else(|_| Reader::new(&[]));
        assert_eq!(s.offset(), 2);
        let mut e = s
            .explicit(0)
            .ok()
            .flatten()
            .unwrap_or_else(|| Reader::new(&[]));
        assert_eq!(e.offset(), 4);
        assert_eq!(e.u64(), Ok(2));
        assert_eq!(e.finish(), Ok(()));
        assert!(s.explicit(1).is_ok_and(|x| x.is_none()));
        assert_eq!(s.octet_string(), Ok(&b"ab"[..]));
        assert_eq!(s.finish(), Ok(()));
        assert_eq!(r.finish(), Ok(()));

        let mut r = Reader::new(&[0x02, 0x01, 0x00]);
        let e = r.sequence().map_err(|e| match e {
            Error::Asn1 { kind, offset } => (kind, offset),
            _ => (Asn1Error::Truncated, 99),
        });
        assert_eq!(
            e.err(),
            Some((
                Asn1Error::UnexpectedTag {
                    expected: 0x30,
                    found: Some(0x02)
                },
                0
            ))
        );
    }

    /// Nesting of depth > MAX_DEPTH is refused without
    /// uncontrolled recursion.
    #[test]
    fn depth_is_bounded() {
        let n = usize::from(MAX_DEPTH) + 2;
        // n nested SEQUENCEs, the innermost empty.
        let mut d: Vec<u8> = Vec::new();
        for i in 0..n {
            let inner = 2 * (n - 1 - i);
            d.push(0x30);
            d.push(u8::try_from(inner).unwrap_or(0));
        }
        let mut r = Reader::new(&d);
        let mut res = Ok(());
        for _ in 0..n {
            match r.sequence() {
                Ok(inner) => r = inner,
                Err(e) => {
                    res = Err(kind(e));
                    break;
                }
            }
        }
        assert_eq!(res, Err(Asn1Error::TooDeep));
    }

    /// Anti-DoS: the number of elements per level and the size of an
    /// element are bounded.
    #[test]
    fn element_count_and_size_are_bounded() {
        // SET of MAX_ELEMENTS + 1 NULLs (2 bytes each): 4-byte length.
        let n = MAX_ELEMENTS as usize + 1;
        let len = 2 * n;
        let mut d = vec![0x31, 0x83];
        d.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes()[1..]);
        for _ in 0..n {
            d.extend_from_slice(&[0x05, 0x00]);
        }
        let mut r = Reader::new(&d);
        let mut set = r.set().unwrap();
        let mut res = Ok(());
        let mut read = 0usize;
        while !set.is_empty() {
            match set.null() {
                Ok(()) => read += 1,
                Err(e) => {
                    res = Err(kind(e));
                    break;
                }
            }
        }
        assert_eq!(res, Err(Asn1Error::TooManyElements));
        assert_eq!(read, MAX_ELEMENTS as usize);
        // Exactly MAX_ELEMENTS: accepted (the counter is per level).
        let mut ok = Reader::new(&d[5..5 + 2 * (n - 1)]);
        while !ok.is_empty() {
            ok.null().unwrap();
        }
        // Element above MAX_ELEMENT_LEN: refused.
        let big = u32::try_from(MAX_ELEMENT_LEN + 1).unwrap().to_be_bytes();
        let mut huge = vec![0x04, 0x84, big[0], big[1], big[2], big[3]];
        huge.resize(6 + MAX_ELEMENT_LEN + 1, 0);
        assert_eq!(
            Reader::new(&huge).read_tlv().map_err(kind).err(),
            Some(Asn1Error::LengthOverflow)
        );
    }

    /// `Debug` never shows the content.
    #[test]
    fn debug_is_redacted() {
        let d = [0x04, 0x03, 0xAA, 0xBB, 0xCC];
        let t = Reader::new(&d).read_tlv();
        let s = format!("{t:?}");
        assert!(
            !s.contains("170") && !s.to_lowercase().contains("aa"),
            "{s}"
        );
        let i = Reader::new(&[2, 2, 0x12, 0x34]).integer();
        assert_eq!(format!("{i:?}"), "Ok(Integer(len = 2))");
    }
}
