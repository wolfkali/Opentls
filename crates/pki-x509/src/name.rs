//! X.501 distinguished names (`Name`, RFC 5280 §4.1.2.4, X.520).
//!
//! ```text
//! Name ::= CHOICE { rdnSequence RDNSequence }
//! RDNSequence ::= SEQUENCE OF RelativeDistinguishedName
//! RelativeDistinguishedName ::= SET SIZE (1..MAX) OF AttributeTypeAndValue
//! AttributeTypeAndValue ::= SEQUENCE { type OBJECT IDENTIFIER, value ANY }
//! ```
//!
//! Zero-copy parsing: each value stays a DER view (tag and content), decoded
//! on demand ([`Atv::text`]). An empty RDN is rejected (`SIZE (1..MAX)`); an
//! empty name (no RDN) is allowed (empty subject of a certificate with a
//! critical `subjectAltName`, RFC 5280 §4.1.2.6).
//!
//! Building ([`NameBuilder`]): the string type of each value is chosen as
//! OpenSSL does (`tbl_standard` table and `string_mask`, see
//! [`encode_attribute_value`]), so that the produced DNs, and hence
//! `x509 -hash`, CSRs and signed certificates, are byte-identical.
//!
//! Validation: module tests; `tests/cert_oracles.rs`;
//! `tests/csr_oracles.rs` (built DNs compared with those of
//! `openssl req -subj` under each `string_mask`).

use formats_store::der::string;
use formats_store::der::{Reader, Tag, Tlv};
use formats_store::oid::{ObjectIdentifier, Oid};

use crate::Error;

/// `AttributeTypeAndValue`.
#[derive(Clone, Copy, Debug)]
pub struct Atv<'a> {
    /// Attribute type.
    pub oid: ObjectIdentifier<'a>,
    /// Value (full DER element).
    pub value: Tlv<'a>,
}

impl Atv<'_> {
    /// Text value (usual ASN.1 strings), `None` for any other type.
    #[must_use]
    pub fn text(&self) -> Option<String> {
        string::decode(&self.value).ok()
    }
}

/// `RelativeDistinguishedName` (one or more attributes).
#[derive(Clone, Debug)]
pub struct Rdn<'a> {
    /// Attributes, in encoding order.
    pub attrs: Vec<Atv<'a>>,
}

/// Distinguished name.
#[derive(Clone, Debug)]
pub struct Name<'a> {
    /// Full encoding (SEQUENCE).
    pub raw: &'a [u8],
    /// RDNs, from most general to most specific (encoding order).
    pub rdns: Vec<Rdn<'a>>,
}

impl<'a> Name<'a> {
    /// Reads a `Name` from its DER element (SEQUENCE).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidName`] (empty RDN, malformed attribute); invalid DER.
    pub fn from_tlv(r: &Reader<'a>, t: &Tlv<'a>) -> Result<Self, Error> {
        if t.tag != Tag::SEQUENCE {
            return Err(Error::InvalidName);
        }
        let mut seq = r.enter(t)?;
        let mut rdns = Vec::new();
        while !seq.is_empty() {
            let mut set = seq.set()?;
            let mut attrs = Vec::new();
            while !set.is_empty() {
                let mut atv = set.sequence()?;
                let oid = atv.oid()?;
                let value = atv.read_tlv()?;
                atv.finish().map_err(|_| Error::InvalidName)?;
                attrs.push(Atv { oid, value });
            }
            if attrs.is_empty() {
                return Err(Error::InvalidName);
            }
            rdns.push(Rdn { attrs });
        }
        Ok(Self { raw: t.raw, rdns })
    }

    /// Reads the next element of `r` as a `Name`.
    ///
    /// # Errors
    ///
    /// As [`Name::from_tlv`].
    pub fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let t = r.read_tlv()?;
        Self::from_tlv(r, &t)
    }

    /// Parses a standalone DER `Name`.
    ///
    /// # Errors
    ///
    /// As [`Name::from_tlv`]; trailing data.
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let n = Self::read(&mut r)?;
        r.finish()?;
        Ok(n)
    }

    /// True if the name contains no RDN.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rdns.is_empty()
    }

    /// Attributes of type `oid`, in order.
    pub fn attributes<'s>(&'s self, oid: Oid) -> impl Iterator<Item = &'s Atv<'a>> + 's {
        self.rdns
            .iter()
            .flat_map(|r| r.attrs.iter())
            .filter(move |a| a.oid == oid)
    }
}

/// OpenSSL `B_ASN1_*` bits: string types allowed by a mask.
pub mod string_type {
    /// `B_ASN1_NUMERICSTRING`.
    pub const NUMERIC: u32 = 0x0001;
    /// `B_ASN1_PRINTABLESTRING`.
    pub const PRINTABLE: u32 = 0x0002;
    /// `B_ASN1_T61STRING`.
    pub const T61: u32 = 0x0004;
    /// `B_ASN1_IA5STRING`.
    pub const IA5: u32 = 0x0010;
    /// `B_ASN1_UNIVERSALSTRING`.
    pub const UNIVERSAL: u32 = 0x0100;
    /// `B_ASN1_BMPSTRING`.
    pub const BMP: u32 = 0x0800;
    /// `B_ASN1_UTF8STRING`.
    pub const UTF8: u32 = 0x2000;
    /// `DIRSTRING_TYPE` (X.520 `DirectoryString`).
    pub const DIRSTRING: u32 = PRINTABLE | T61 | BMP | UTF8;
    /// `PKCS9STRING_TYPE`.
    pub const PKCS9STRING: u32 = DIRSTRING | IA5;
}

/// Global string-type mask (`string_mask` of `openssl.cnf`,
/// `ASN1_STRING_set_default_mask`).
///
/// The OpenSSL 1.1+ default is [`StringMask::UTF8ONLY`]: any text value of
/// an attribute without its own constraint is encoded as `UTF8String`
/// (RFC 5280 §4.1.2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringMask(pub u32);

impl StringMask {
    /// `utf8only` (default).
    pub const UTF8ONLY: Self = Self(string_type::UTF8);
    /// `pkix`: everything except `T61String`.
    pub const PKIX: Self = Self(!string_type::T61);
    /// `nombstr`: neither `BMPString` nor `UTF8String`.
    pub const NOMBSTR: Self = Self(!(string_type::BMP | string_type::UTF8));
    /// `default`: all types.
    pub const DEFAULT: Self = Self(u32::MAX);

    /// Parses a `string_mask` value (`default`, `nombstr`, `pkix`, `utf8only`,
    /// `MASK:<n>` in decimal, octal `0…` or hex `0x…`, like
    /// `strtoul(…, 0)`).
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "default" => Some(Self::DEFAULT),
            "nombstr" => Some(Self::NOMBSTR),
            "pkix" => Some(Self::PKIX),
            "utf8only" => Some(Self::UTF8ONLY),
            _ => {
                let n = s.strip_prefix("MASK:")?;
                let v = if let Some(h) = n.strip_prefix("0x").or_else(|| n.strip_prefix("0X")) {
                    u32::from_str_radix(h, 16).ok()?
                } else if n.len() > 1 && n.starts_with('0') {
                    u32::from_str_radix(n.get(1..)?, 8).ok()?
                } else {
                    n.parse().ok()?
                };
                Some(Self(v))
            }
        }
    }
}

impl Default for StringMask {
    fn default() -> Self {
        Self::UTF8ONLY
    }
}

/// `tbl_standard` entry (`crypto/asn1/tbl_standard.h`): bounds in
/// characters (`-1`: none), allowed types, global mask ignored.
struct StringTableEntry {
    /// Attribute type.
    oid: Oid,
    /// Minimum number of characters (`-1`: none).
    min: i32,
    /// Maximum number of characters (`-1`: none).
    max: i32,
    /// Allowed types (`B_ASN1_*`).
    mask: u32,
    /// `STABLE_NO_MASK`: the global mask does not apply.
    no_mask: bool,
}

/// Shorthand constructor for [`StringTableEntry`].
const fn ste(dotted: &str, min: i32, max: i32, mask: u32, no_mask: bool) -> StringTableEntry {
    StringTableEntry {
        oid: Oid::from_dotted(dotted),
        min,
        max,
        mask,
        no_mask,
    }
}

/// OpenSSL 4.0 string-constraint table (X.520 `ub-*` bounds).
const STRING_TABLE: [StringTableEntry; 23] = {
    use string_type::{BMP, DIRSTRING, IA5, NUMERIC, PKCS9STRING, PRINTABLE, UTF8};
    [
        ste("2.5.4.3", 1, 64, DIRSTRING, false),
        ste("2.5.4.6", 2, 2, PRINTABLE, true),
        ste("2.5.4.7", 1, 128, DIRSTRING, false),
        ste("2.5.4.8", 1, 128, DIRSTRING, false),
        ste("2.5.4.10", 1, 64, DIRSTRING, false),
        ste("2.5.4.11", 1, 64, DIRSTRING, false),
        ste("1.2.840.113549.1.9.1", 1, 128, IA5, true),
        ste("1.2.840.113549.1.9.2", 1, -1, PKCS9STRING, false),
        ste("1.2.840.113549.1.9.7", 1, -1, PKCS9STRING, false),
        ste("1.2.840.113549.1.9.8", 1, -1, DIRSTRING, false),
        ste("2.5.4.42", 1, 32768, DIRSTRING, false),
        ste("2.5.4.4", 1, 32768, DIRSTRING, false),
        ste("2.5.4.43", 1, 32768, DIRSTRING, false),
        ste("2.5.4.5", 1, 64, PRINTABLE, true),
        ste("1.2.840.113549.1.9.20", -1, -1, BMP, true),
        ste("2.5.4.41", 1, 32768, DIRSTRING, false),
        ste("2.5.4.46", -1, -1, PRINTABLE, true),
        ste("0.9.2342.19200300.100.1.25", 1, -1, IA5, true),
        ste("1.3.6.1.4.1.311.17.1", -1, -1, BMP, true),
        ste("1.2.643.3.131.1.1", 1, 12, NUMERIC, true),
        ste("1.2.643.100.1", 1, 13, NUMERIC, true),
        ste("1.2.643.100.3", 1, 11, NUMERIC, true),
        ste("1.3.6.1.5.5.7.8.9", 1, 128, UTF8, true),
    ]
};

/// Character bounds (`minsize`, `maxsize`, `-1`: none) imposed on the text
/// value of an attribute of type `oid` (OpenSSL's `tbl_standard` table);
/// they accompany [`Error::StringTooShort`] and [`Error::StringTooLong`] in
/// C ABI messages.
#[must_use]
pub fn attribute_limits(oid: ObjectIdentifier<'_>) -> (i32, i32) {
    STRING_TABLE
        .iter()
        .find(|e| oid == e.oid)
        .map_or((-1, -1), |e| (e.min, e.max))
}

/// Encodes the text value `text` of an attribute of type `oid` (full DER
/// element), choosing the string type like OpenSSL's
/// `ASN1_STRING_set_by_NID` + `ASN1_mbstring_ncopy`: table bounds in
/// characters, then the first type allowed by the mask and by every
/// character, in the order `NumericString`, `PrintableString`, `IA5String`,
/// `T61String` (Latin-1), `BMPString`, `UniversalString`, `UTF8String`.
///
/// Documented port (§1.7 item 4): the chosen type is an observable byte of
/// the DN (and hence of `x509 -hash` and signatures).
///
/// # Errors
///
/// [`Error::StringTooShort`], [`Error::StringTooLong`];
/// [`Error::IllegalCharacters`] if no allowed type fits (e.g. `C=FRA`,
/// non-ASCII `emailAddress`); encoding error.
pub fn encode_attribute_value(
    oid: ObjectIdentifier<'_>,
    text: &str,
    global: StringMask,
) -> Result<Vec<u8>, Error> {
    use string_type::{BMP, IA5, NUMERIC, PRINTABLE, T61, UNIVERSAL};
    let entry = STRING_TABLE.iter().find(|e| oid == e.oid);
    let (min, max, mut mask) = match entry {
        Some(e) if e.no_mask => (e.min, e.max, e.mask),
        Some(e) => (e.min, e.max, e.mask & global.0),
        None => (-1, -1, string_type::DIRSTRING & global.0),
    };
    let nchar = text.chars().count();
    if usize::try_from(min).is_ok_and(|m| m > 0 && nchar < m) {
        return Err(Error::StringTooShort);
    }
    if usize::try_from(max).is_ok_and(|m| m > 0 && nchar > m) {
        return Err(Error::StringTooLong);
    }
    for c in text.chars() {
        let v = u32::from(c);
        if mask & NUMERIC != 0 && !(c.is_ascii_digit() || c == ' ') {
            mask &= !NUMERIC;
        }
        if mask & PRINTABLE != 0
            && !(c.is_ascii() && string::is_printable(c.encode_utf8(&mut [0; 4])))
        {
            mask &= !PRINTABLE;
        }
        if mask & IA5 != 0 && !c.is_ascii() {
            mask &= !IA5;
        }
        if mask & T61 != 0 && v > 0xFF {
            mask &= !T61;
        }
        if mask & BMP != 0 && v > 0xFFFF {
            mask &= !BMP;
        }
        // UTF8: every Rust `char` is a valid Unicode scalar value.
        if mask == 0 {
            return Err(Error::IllegalCharacters);
        }
    }
    let (tag, content): (u8, Vec<u8>) = if mask & NUMERIC != 0 {
        (0x12, text.as_bytes().to_vec())
    } else if mask & PRINTABLE != 0 {
        (0x13, text.as_bytes().to_vec())
    } else if mask & IA5 != 0 {
        (0x16, text.as_bytes().to_vec())
    } else if mask & T61 != 0 {
        // Every character ≤ 0xFF (checked above): Latin-1.
        (
            0x14,
            text.chars()
                .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
                .collect(),
        )
    } else if mask & BMP != 0 {
        (
            0x1E,
            text.chars()
                .flat_map(|c| u16::try_from(u32::from(c)).unwrap_or(0xFFFD).to_be_bytes())
                .collect(),
        )
    } else if mask & UNIVERSAL != 0 {
        (
            0x1C,
            text.chars()
                .flat_map(|c| u32::from(c).to_be_bytes())
                .collect(),
        )
    } else {
        (0x0C, text.as_bytes().to_vec())
    };
    crate::encode_tlv(Tag(tag), &content)
}

/// Distinguished name builder (`X509_NAME_add_entry_by_*`).
///
/// Attributes are added from most general to most specific (order of
/// `-subj /C=…/O=…/CN=…`); a multi-valued attribute joins the previous RDN
/// (`+` in `-subj`). When encoding, each RDN's attributes are sorted (DER
/// SET OF, X.690 §11.6), as OpenSSL does.
#[derive(Clone, Debug, Default)]
pub struct NameBuilder {
    /// Global string-type mask.
    mask: StringMask,
    /// RDNs: encoded `AttributeTypeAndValue`s.
    rdns: Vec<Vec<Vec<u8>>>,
}

impl NameBuilder {
    /// Empty name, with mask `mask`.
    #[must_use]
    pub fn new(mask: StringMask) -> Self {
        Self {
            mask,
            rdns: Vec::new(),
        }
    }

    /// Adds attribute `oid` with text value `value` (type chosen by
    /// [`encode_attribute_value`]); `multi` puts it in the previous RDN if
    /// there is one.
    ///
    /// # Errors
    ///
    /// As [`encode_attribute_value`].
    pub fn push(
        &mut self,
        oid: ObjectIdentifier<'_>,
        value: &str,
        multi: bool,
    ) -> Result<&mut Self, Error> {
        let v = encode_attribute_value(oid, value, self.mask)?;
        self.push_der(oid, &v, multi)
    }

    /// Adds attribute `oid` whose value is the DER element `value` (RFC 4514
    /// `#…` value, type imposed).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidName`] if `value` is not exactly one DER element;
    /// encoding error.
    pub fn push_der(
        &mut self,
        oid: ObjectIdentifier<'_>,
        value: &[u8],
        multi: bool,
    ) -> Result<&mut Self, Error> {
        let mut r = Reader::new(value);
        r.read_tlv().map_err(|_| Error::InvalidName)?;
        r.finish().map_err(|_| Error::InvalidName)?;
        let mut content = crate::encode_tlv(Tag(0x06), oid.as_bytes())?;
        content.extend_from_slice(value);
        let atv = crate::encode_tlv(Tag::SEQUENCE, &content)?;
        match self.rdns.last_mut() {
            Some(rdn) if multi => rdn.push(atv),
            _ => self.rdns.push(vec![atv]),
        }
        Ok(self)
    }

    /// True if no attribute was added.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rdns.is_empty()
    }

    /// DER encoding of the name (`Name`).
    ///
    /// # Errors
    ///
    /// Encoding error (size).
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        let mut seq = Vec::new();
        for rdn in &self.rdns {
            let mut atvs: Vec<&[u8]> = rdn.iter().map(Vec::as_slice).collect();
            atvs.sort_unstable();
            seq.extend_from_slice(&crate::encode_tlv(Tag::SET, &atvs.concat())?);
        }
        crate::encode_tlv(Tag::SEQUENCE, &seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use formats_store::oid::Oid;

    #[test]
    fn parse_and_refuse_empty_rdn() {
        // SEQUENCE { SET { SEQUENCE { OID cn, UTF8 "a" } } }
        let der = [
            0x30, 0x0E, 0x31, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x03, b'a',
            b'b', b'c',
        ];
        let n = Name::parse(&der).unwrap();
        assert_eq!(n.rdns.len(), 1);
        let cn = Oid::from_dotted("2.5.4.3");
        assert_eq!(
            n.attributes(cn).next().unwrap().text().as_deref(),
            Some("abc")
        );
        assert!(Name::parse(&[0x30, 0x02, 0x31, 0x00]).is_err());
        assert!(Name::parse(&[0x30, 0x00]).unwrap().is_empty());
    }
}
