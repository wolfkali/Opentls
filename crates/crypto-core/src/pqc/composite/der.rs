//! Minimal strict DER for the classical components of composite signatures
//! (RFC 10073 §4): `RSAPublicKey`, `RSAPrivateKey` (RFC 8017 A.1),
//! `ECPrivateKey` (RFC 5915) and `Ecdsa-Sig-Value` (RFC 3279).
//!
//! `crypto-core` does not depend on `formats-store` (acyclic dependencies,
//! CLAUDE.md §0.1): this module reads and writes only these four
//! structures, made of `SEQUENCE`, `INTEGER`, `OCTET STRING`,
//! `OBJECT IDENTIFIER` and a context tag `[0]`. Strict reading (§0.2,
//! canonical DER): definite, minimal lengths, positive and minimal integers,
//! no trailing bytes.
//!
//! Validation: tests `der::tests` and the RFC 10073 vectors
//! (`tests/pqc_composite.rs`).

use crate::Error;
use crate::secret::SecretBytes;

/// `INTEGER`.
pub(super) const INTEGER: u8 = 0x02;
/// `OCTET STRING`.
pub(super) const OCTET_STRING: u8 = 0x04;
/// `OBJECT IDENTIFIER`.
pub(super) const OID: u8 = 0x06;
/// `SEQUENCE`.
pub(super) const SEQUENCE: u8 = 0x30;
/// Constructed `[0]` (`ECPrivateKey` parameters).
pub(super) const CONTEXT_0: u8 = 0xA0;

/// DER reader over a slice (any error: [`Error::InvalidInput`]).
pub(super) struct Reader<'a> {
    /// Remaining bytes.
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reader over `buf`.
    pub(super) const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Takes `n` bytes.
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, rest) = self.buf.split_at_checked(n).ok_or(Error::InvalidInput)?;
        self.buf = rest;
        Ok(head)
    }

    /// Takes one byte.
    fn byte(&mut self) -> Result<u8, Error> {
        let (&b, rest) = self.buf.split_first().ok_or(Error::InvalidInput)?;
        self.buf = rest;
        Ok(b)
    }

    /// DER length (short form, or minimal long form on 1 to 3 bytes).
    fn length(&mut self) -> Result<usize, Error> {
        let first = self.byte()?;
        if first < 0x80 {
            return Ok(usize::from(first));
        }
        let count = usize::from(first & 0x7F);
        // 0x80 (indefinite) and more than 3 bytes (> 16 MiB): refused.
        if count == 0 || count > 3 {
            return Err(Error::InvalidInput);
        }
        let bytes = self.take(count)?;
        if bytes.first() == Some(&0) {
            return Err(Error::InvalidInput);
        }
        let len = bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        if len < 0x80 {
            return Err(Error::InvalidInput);
        }
        Ok(len)
    }

    /// Element with tag `tag`: returns its content.
    pub(super) fn tlv(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        if self.byte()? != tag {
            return Err(Error::InvalidInput);
        }
        let len = self.length()?;
        self.take(len)
    }

    /// `SEQUENCE` (or other constructed element with tag `tag`): reader over its
    /// content.
    pub(super) fn nested(&mut self, tag: u8) -> Result<Self, Error> {
        self.tlv(tag).map(Self::new)
    }

    /// Non-negative minimal `INTEGER`: returns its big-endian value without the
    /// zero sign byte (at least one byte).
    pub(super) fn uint(&mut self) -> Result<&'a [u8], Error> {
        let v = self.tlv(INTEGER)?;
        match v {
            [] => Err(Error::InvalidInput),
            [b, ..] if b & 0x80 != 0 => Err(Error::InvalidInput),
            [0, next, ..] if next & 0x80 == 0 => Err(Error::InvalidInput),
            [0, rest @ ..] if !rest.is_empty() => Ok(rest),
            _ => Ok(v),
        }
    }

    /// `INTEGER` with value `expected` (version numbers).
    pub(super) fn version(&mut self, expected: u8) -> Result<(), Error> {
        if self.uint()? == [expected] {
            Ok(())
        } else {
            Err(Error::InvalidInput)
        }
    }

    /// Checks that everything was read.
    pub(super) fn finish(self) -> Result<(), Error> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::InvalidInput)
        }
    }
}

/// Header size (tag + length) for content of `len` bytes.
const fn header_len(len: usize) -> usize {
    if len < 0x80 {
        2
    } else if len <= 0xFF {
        3
    } else if len <= 0xFFFF {
        4
    } else {
        5
    }
}

/// Big-endian value without leading zeros (at least one byte).
fn trim(v: &[u8]) -> &[u8] {
    let start = v
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(v.len().saturating_sub(1));
    v.get(start..).unwrap_or(&[0])
}

/// Content size of a positive `INTEGER` with value `v`.
fn uint_content_len(v: &[u8]) -> usize {
    let t = trim(v);
    let pad = t.first().is_some_and(|b| b & 0x80 != 0);
    t.len() + usize::from(pad)
}

/// Total size of a positive `INTEGER` with value `v`.
pub(super) fn uint_len(v: &[u8]) -> usize {
    let c = uint_content_len(v);
    header_len(c) + c
}

/// Total size of an element with `content_len` bytes of content.
pub(super) const fn tlv_len(content_len: usize) -> usize {
    header_len(content_len) + content_len
}

/// DER writer into a buffer of exact, precomputed size: no reallocation,
/// hence no copy of a secret left in a freed buffer.
pub(super) struct Writer<'a> {
    /// Destination buffer.
    out: &'a mut [u8],
    /// Write position.
    pos: usize,
}

impl<'a> Writer<'a> {
    /// Writer over `out`.
    pub(super) fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    /// Writes `bytes`.
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(Error::InvalidLength)?;
        self.out
            .get_mut(self.pos..end)
            .ok_or(Error::InvalidLength)?
            .copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    /// Writes the header of an element with tag `tag` and content length `len`.
    pub(super) fn header(&mut self, tag: u8, len: usize) -> Result<(), Error> {
        let be = len.to_be_bytes();
        let t = trim(&be);
        if len < 0x80 {
            self.put(&[tag])?;
            self.put(t)
        } else {
            let n = u8::try_from(t.len()).map_err(|_| Error::InvalidLength)?;
            self.put(&[tag, 0x80 | n])?;
            self.put(t)
        }
    }

    /// Writes a complete element.
    pub(super) fn tlv(&mut self, tag: u8, content: &[u8]) -> Result<(), Error> {
        self.header(tag, content.len())?;
        self.put(content)
    }

    /// Writes a positive `INTEGER` with big-endian value `v`.
    pub(super) fn uint(&mut self, v: &[u8]) -> Result<(), Error> {
        let t = trim(v);
        self.header(INTEGER, uint_content_len(v))?;
        if t.first().is_some_and(|b| b & 0x80 != 0) {
            self.put(&[0])?;
        }
        self.put(t)
    }

    /// Checks that the buffer is exactly filled.
    pub(super) fn finish(self) -> Result<(), Error> {
        if self.pos == self.out.len() {
            Ok(())
        } else {
            Err(Error::InvalidLength)
        }
    }
}

/// Encodes `SEQUENCE { INTEGER... }` into a `Vec` (public data).
pub(super) fn uint_sequence(values: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let content: usize = values.iter().map(|v| uint_len(v)).sum();
    let mut out = vec![0u8; tlv_len(content)];
    let mut w = Writer::new(&mut out);
    w.header(SEQUENCE, content)?;
    for v in values {
        w.uint(v)?;
    }
    w.finish()?;
    Ok(out)
}

/// Encodes `SEQUENCE { INTEGER... }` into a wiped container (RSA private
/// key).
pub(super) fn uint_sequence_secret(values: &[&[u8]]) -> Result<SecretBytes, Error> {
    let content: usize = values.iter().map(|v| uint_len(v)).sum();
    let mut out = SecretBytes::zeroed(tlv_len(content));
    let mut w = Writer::new(out.expose_secret_mut());
    w.header(SEQUENCE, content)?;
    for v in values {
        w.uint(v)?;
    }
    w.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn integers_round_trip_and_reject_non_minimal() {
        for v in [
            &[0u8][..],
            &[1],
            &[0x7F],
            &[0x80],
            &[0, 0, 0x80, 1],
            &[0xFF; 300],
        ] {
            let der = uint_sequence(&[v]).unwrap();
            let mut r = Reader::new(&der);
            let mut s = r.nested(SEQUENCE).unwrap();
            assert_eq!(s.uint().unwrap(), trim(v));
            s.finish().unwrap();
            r.finish().unwrap();
        }
        // Negative, superfluous leading zero, empty content, non-minimal length.
        for bad in [
            &[0x02, 0x01, 0x80][..],
            &[0x02, 0x02, 0x00, 0x01],
            &[0x02, 0x00],
            &[0x02, 0x81, 0x01, 0x01],
            &[0x02, 0x80, 0x01, 0x00, 0x00],
        ] {
            assert!(Reader::new(bad).uint().is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn lengths_are_bounded() {
        assert!(
            Reader::new(&[0x30, 0x84, 1, 0, 0, 0])
                .tlv(SEQUENCE)
                .is_err()
        );
        assert!(Reader::new(&[0x30, 0x05, 1]).tlv(SEQUENCE).is_err());
        assert!(Reader::new(&[0x04, 0x00]).tlv(SEQUENCE).is_err());
    }
}
