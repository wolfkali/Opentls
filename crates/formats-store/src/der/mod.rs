//! ASN.1 DER (ITU-T X.690 §8 and §10): zero-copy reading and writing
//! in a single allocation.
//!
//! ## Choices (decisions.md §1.7)
//!
//! - **Strict DER when reading**: minimal lengths, no indefinite
//!   length, minimal INTEGER, BOOLEAN `00`/`FF`, BIT STRING with zero
//!   unused bits, simple universal types always primitive and
//!   SEQUENCE/SET always constructed. This is BoringSSL's rule
//!   (`CBS_get_asn1`) and that of the RFC 5280 profile. BER, needed by some
//!   historical PKCS#7/PKCS#12 files, would have its own module, normalising
//!   to DER before calling this reader.
//! - **Single-byte tags** (number < 31): no PKIX, PKCS or CMS structure
//!   uses the long form; it is refused
//!   ([`Asn1Error::UnsupportedTag`]), which removes a class of parsing
//!   bugs.
//! - **Lengths on at most 4 bytes**, at most [`MAX_ELEMENT_LEN`] (64 MiB),
//!   and always bounded by the remaining data, with checked arithmetic.
//! - **Bounded width** ([`MAX_ELEMENTS`] elements per level): callers
//!   that collect one item per element cannot be driven into huge
//!   allocations.
//! - **Bounded depth** ([`MAX_DEPTH`]): reading a nested structure
//!   cannot exhaust the stack.
//! - **Two-pass writing** ([`Encode`]): the exact size is
//!   computed before the single allocation, then writing fills the
//!   buffer. Secret DER (private key) is thus written directly into
//!   a [`SecretBytes`], with no reallocation that would leave copies.
//!
//! ## Constant time
//!
//! Parsing branches on the **structure** (tags, lengths), which is public
//! in every format handled. The minimality checks of a secret INTEGER
//! (components of an RSA key) read only its first two bytes and
//! reveal only its length, already visible in the header.
//!
//! Validation: module tests; `tests/der_oracles.rs` (full tree
//! compared with `openssl asn1parse` on ephemeral certificates and keys,
//! refused encodings).
//!
//! [`SecretBytes`]: crypto_core::secret::SecretBytes
//! [`Asn1Error::UnsupportedTag`]: crate::Asn1Error::UnsupportedTag

mod reader;
pub mod string;
mod time;
mod writer;

pub use reader::{BitString, Integer, MAX_DEPTH, MAX_ELEMENT_LEN, MAX_ELEMENTS, Reader, Tlv};
pub use time::{DateTime, Time, TimeDer};
pub use writer::{
    BitStringOctets, Boolean, Constructed, Encode, Null, OctetString, Primitive, Raw, SmallUint,
    UintBytes, Wrapped, Writer, header_len, tlv_len, to_secret, to_vec,
};

use core::fmt;

/// Single-byte ASN.1 tag (class, form, number < 31).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tag(pub u8);

/// Class of a tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// Universal (basic ASN.1 types).
    Universal,
    /// Application.
    Application,
    /// Context-specific (`[n]`).
    Context,
    /// Private.
    Private,
}

impl Tag {
    /// BOOLEAN.
    pub const BOOLEAN: Self = Self(0x01);
    /// INTEGER.
    pub const INTEGER: Self = Self(0x02);
    /// BIT STRING.
    pub const BIT_STRING: Self = Self(0x03);
    /// OCTET STRING.
    pub const OCTET_STRING: Self = Self(0x04);
    /// NULL.
    pub const NULL: Self = Self(0x05);
    /// OBJECT IDENTIFIER.
    pub const OID: Self = Self(0x06);
    /// ENUMERATED.
    pub const ENUMERATED: Self = Self(0x0A);
    /// UTF8String.
    pub const UTF8_STRING: Self = Self(0x0C);
    /// PrintableString.
    pub const PRINTABLE_STRING: Self = Self(0x13);
    /// TeletexString (T61String).
    pub const TELETEX_STRING: Self = Self(0x14);
    /// IA5String.
    pub const IA5_STRING: Self = Self(0x16);
    /// UTCTime.
    pub const UTC_TIME: Self = Self(0x17);
    /// GeneralizedTime.
    pub const GENERALIZED_TIME: Self = Self(0x18);
    /// UniversalString.
    pub const UNIVERSAL_STRING: Self = Self(0x1C);
    /// BMPString.
    pub const BMP_STRING: Self = Self(0x1E);
    /// SEQUENCE / SEQUENCE OF (constructed).
    pub const SEQUENCE: Self = Self(0x30);
    /// SET / SET OF (constructed).
    pub const SET: Self = Self(0x31);

    /// "Constructed" bit.
    const CONSTRUCTED: u8 = 0x20;

    /// Context-specific tag `[n]`. `n` must be < 31 (it is
    /// reduced modulo 32, and 31 would give the long form, refused when
    /// reading: the error then shows up, without a panic).
    #[must_use]
    pub const fn context(n: u8, constructed: bool) -> Self {
        let c = if constructed { Self::CONSTRUCTED } else { 0 };
        Self(0x80 | c | (n & 0x1F))
    }

    /// True if the form is constructed.
    #[must_use]
    pub const fn is_constructed(self) -> bool {
        self.0 & Self::CONSTRUCTED != 0
    }

    /// Tag number (5 low-order bits).
    #[must_use]
    pub const fn number(self) -> u8 {
        self.0 & 0x1F
    }

    /// Class of the tag.
    #[must_use]
    pub const fn class(self) -> Class {
        match self.0 >> 6 {
            0 => Class::Universal,
            1 => Class::Application,
            2 => Class::Context,
            _ => Class::Private,
        }
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tag(0x{:02x})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Breakdown of a tag (class, form, number).
    #[test]
    fn tag_fields() {
        assert_eq!(Tag::SEQUENCE.class(), Class::Universal);
        assert!(Tag::SEQUENCE.is_constructed());
        assert_eq!(Tag::SEQUENCE.number(), 16);
        let t = Tag::context(3, true);
        assert_eq!(t.0, 0xA3);
        assert_eq!(t.class(), Class::Context);
        assert_eq!(Tag::context(0, false).0, 0x80);
        assert_eq!(Tag(0x41).class(), Class::Application);
        assert_eq!(Tag(0xC1).class(), Class::Private);
    }
}
