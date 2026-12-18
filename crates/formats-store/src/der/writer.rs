//! Two-pass DER writing: computation of the exact size
//! ([`Encode::encoded_len`]), single allocation, then filling
//! ([`Encode::encode`]).
//!
//! Why not a growing `Vec`: each reallocation abandons the
//! old block **without wiping it**; for a private-key DER, those blocks
//! would remain readable on the heap (and then in a memory dump). Here the
//! secret output is a [`SecretBytes`] of the exact size ([`to_secret`]).
//!
//! The cost is a second pass over the tree for the lengths
//! (quadratic in the **depth**, always small), negligible next to
//! the cryptographic operations that produce these structures.
//!
//! Validation: module tests (byte-by-byte encodings, round trip
//! with the reader); `tests/der_oracles.rs`.

use crypto_core::secret::SecretBytes;

use super::Tag;
use crate::Error;

/// Header size (tag + length) for content of `len`
/// bytes.
#[must_use]
pub const fn header_len(len: usize) -> usize {
    if len < 0x80 {
        2
    } else {
        // 1 (tag) + 1 (0x8n) + n length bytes.
        let bytes = (usize::BITS - len.leading_zeros()).div_ceil(8) as usize;
        2 + bytes
    }
}

/// Total size of an element whose content is `len` bytes.
///
/// # Errors
///
/// [`Error::TooLarge`] if the length exceeds 4 bytes (reader limit)
/// or the addressable range.
pub const fn tlv_len(len: usize) -> Result<usize, Error> {
    if len > u32::MAX as usize {
        return Err(Error::TooLarge);
    }
    match header_len(len).checked_add(len) {
        Some(n) => Ok(n),
        None => Err(Error::TooLarge),
    }
}

/// Write cursor into a buffer of exact size.
pub struct Writer<'b> {
    /// Destination buffer.
    buf: &'b mut [u8],
    /// Next write position.
    pos: usize,
}

impl core::fmt::Debug for Writer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Writer(pos = {}, len = {})", self.pos, self.buf.len())
    }
}

impl<'b> Writer<'b> {
    /// Cursor at the start of `buf`.
    #[must_use]
    pub const fn new(buf: &'b mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes written so far.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Appends raw bytes.
    ///
    /// # Errors
    ///
    /// [`Error::OutputSize`] if the buffer is too small (inconsistent
    /// computed size: programming error, never a panic).
    pub fn bytes(&mut self, b: &[u8]) -> Result<(), Error> {
        let end = self.pos.checked_add(b.len()).ok_or(Error::OutputSize)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(Error::OutputSize)?;
        dst.copy_from_slice(b);
        self.pos = end;
        Ok(())
    }

    /// Appends one byte.
    ///
    /// # Errors
    ///
    /// As [`Writer::bytes`].
    pub fn byte(&mut self, b: u8) -> Result<(), Error> {
        self.bytes(&[b])
    }

    /// Writes the header of an element with content `len`.
    ///
    /// # Errors
    ///
    /// As [`Writer::bytes`]; [`Error::TooLarge`] beyond 4 GiB.
    pub fn header(&mut self, tag: Tag, len: usize) -> Result<(), Error> {
        tlv_len(len)?;
        self.byte(tag.0)?;
        if len < 0x80 {
            // `len < 0x80`: the conversion is exact.
            return self.byte(len as u8);
        }
        let be = len.to_be_bytes();
        let skip = be.iter().take_while(|&&b| b == 0).count();
        let digits = be.get(skip..).unwrap_or(&[]);
        // At most 4 bytes (checked by `tlv_len`).
        self.byte(0x80 | digits.len() as u8)?;
        self.bytes(digits)
    }

    /// Requires the buffer to be exactly filled.
    ///
    /// # Errors
    ///
    /// [`Error::OutputSize`].
    pub const fn finish(&self) -> Result<(), Error> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(Error::OutputSize)
        }
    }
}

/// Value encodable in DER.
pub trait Encode {
    /// Exact size of the full encoding (header included).
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`].
    fn encoded_len(&self) -> Result<usize, Error>;

    /// Writes the full encoding; must write exactly
    /// [`Encode::encoded_len`] bytes.
    ///
    /// # Errors
    ///
    /// [`Writer`] error.
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error>;
}

/// Encodes `value` into a `Vec` of the exact size (public data).
///
/// # Errors
///
/// Encoding error.
pub fn to_vec(value: &dyn Encode) -> Result<Vec<u8>, Error> {
    let mut v = vec![0u8; value.encoded_len()?];
    let mut w = Writer::new(&mut v);
    value.encode(&mut w)?;
    w.finish()?;
    Ok(v)
}

/// Encodes `value` into a [`SecretBytes`] of the exact size (DER of a
/// private key): no intermediate copy outside the protected area.
///
/// # Errors
///
/// Encoding error (the partial buffer is wiped on release).
pub fn to_secret(value: &dyn Encode) -> Result<SecretBytes, Error> {
    let mut s = SecretBytes::zeroed(value.encoded_len()?);
    let mut w = Writer::new(s.expose_secret_mut());
    value.encode(&mut w)?;
    w.finish()?;
    Ok(s)
}

/// Arbitrary primitive element: tag and raw content (implicit tagging
/// `[n] IMPLICIT`, character strings…).
#[derive(Clone, Copy)]
pub struct Primitive<'a> {
    /// Tag.
    pub tag: Tag,
    /// Content.
    pub content: &'a [u8],
}

impl Encode for Primitive<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.content.len())
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.header(self.tag, self.content.len())?;
        w.bytes(self.content)
    }
}

/// OCTET STRING.
#[derive(Clone, Copy)]
pub struct OctetString<'a>(pub &'a [u8]);

impl Encode for OctetString<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.0.len())
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.header(Tag::OCTET_STRING, self.0.len())?;
        w.bytes(self.0)
    }
}

/// NULL.
#[derive(Clone, Copy, Debug)]
pub struct Null;

impl Encode for Null {
    fn encoded_len(&self) -> Result<usize, Error> {
        Ok(2)
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.bytes(&[Tag::NULL.0, 0])
    }
}

/// BOOLEAN (DER: `0xFF` for true).
#[derive(Clone, Copy, Debug)]
pub struct Boolean(pub bool);

impl Encode for Boolean {
    fn encoded_len(&self) -> Result<usize, Error> {
        Ok(3)
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.bytes(&[Tag::BOOLEAN.0, 1, if self.0 { 0xFF } else { 0 }])
    }
}

/// Non-negative INTEGER given by its big-endian absolute value
/// (leading zeros ignored, sign byte added if needed).
///
/// For a secret component, stripping the leading zeros depends on
/// the number of leading zero bytes, i.e. on the encoded length,
/// which is public in the DER produced.
#[derive(Clone, Copy)]
pub struct UintBytes<'a>(pub &'a [u8]);

impl UintBytes<'_> {
    /// Value without leading zeros, and whether a sign byte is needed.
    fn parts(&self) -> (&[u8], bool) {
        let skip = self.0.iter().take_while(|&&b| b == 0).count();
        let mag = self.0.get(skip..).unwrap_or(&[]);
        let pad = mag.first().is_none_or(|b| b & 0x80 != 0);
        (mag, pad)
    }

    /// Content length.
    fn content_len(&self) -> usize {
        let (mag, pad) = self.parts();
        mag.len() + usize::from(pad)
    }
}

impl Encode for UintBytes<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.content_len())
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        let (mag, pad) = self.parts();
        w.header(Tag::INTEGER, self.content_len())?;
        if pad {
            w.byte(0)?;
        }
        w.bytes(mag)
    }
}

/// Small positive INTEGER (version, iterations…).
#[derive(Clone, Copy, Debug)]
pub struct SmallUint(pub u64);

impl Encode for SmallUint {
    fn encoded_len(&self) -> Result<usize, Error> {
        UintBytes(&self.0.to_be_bytes()).encoded_len()
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        UintBytes(&self.0.to_be_bytes()).encode(w)
    }
}

/// Already-encoded element (complete TLV), copied as is: received
/// certificate, `AlgorithmIdentifier` read, etc.
#[derive(Clone, Copy)]
pub struct Raw<'a>(pub &'a [u8]);

impl Encode for Raw<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        Ok(self.0.len())
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.bytes(self.0)
    }
}

/// Primitive element whose content is the encoding of another value:
/// OCTET STRING wrapping a DER (`privateKey` of PKCS#8) or BIT STRING
/// wrapping a DER (`subjectPublicKey`), then with the unused-bits byte
/// set to zero. The content is written **in place**: a secret inner DER
/// is never materialised separately.
#[derive(Clone, Copy)]
pub struct Wrapped<'a> {
    /// Tag (OCTET STRING, BIT STRING or implicit tagging).
    pub tag: Tag,
    /// Value encoded as content.
    pub inner: &'a dyn Encode,
}

impl Wrapped<'_> {
    /// True for a BIT STRING (unused-bits byte first).
    fn is_bits(&self) -> bool {
        self.tag == Tag::BIT_STRING
    }

    /// Content length.
    fn content_len(&self) -> Result<usize, Error> {
        self.inner
            .encoded_len()?
            .checked_add(usize::from(self.is_bits()))
            .ok_or(Error::TooLarge)
    }
}

impl Encode for Wrapped<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.content_len()?)
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.header(self.tag, self.content_len()?)?;
        if self.is_bits() {
            w.byte(0)?;
        }
        self.inner.encode(w)
    }
}

/// BIT STRING of a whole number of bytes (raw public key, signature).
#[derive(Clone, Copy)]
pub struct BitStringOctets<'a>(pub &'a [u8]);

impl Encode for BitStringOctets<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.0.len().checked_add(1).ok_or(Error::TooLarge)?)
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.header(Tag::BIT_STRING, self.0.len() + 1)?;
        w.byte(0)?;
        w.bytes(self.0)
    }
}

/// Constructed element (SEQUENCE, SET, `[n] EXPLICIT`): its elements are
/// written in the given order.
///
/// For a signed SET OF, the caller supplies the elements already sorted
/// (X.690 §11.6).
#[derive(Clone, Copy)]
pub struct Constructed<'a> {
    /// Tag (must have the "constructed" bit).
    pub tag: Tag,
    /// Elements, in write order.
    pub items: &'a [&'a dyn Encode],
}

impl Constructed<'_> {
    /// Sum of the element sizes.
    fn content_len(&self) -> Result<usize, Error> {
        self.items.iter().try_fold(0usize, |acc, it| {
            acc.checked_add(it.encoded_len()?).ok_or(Error::TooLarge)
        })
    }
}

impl Encode for Constructed<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.content_len()?)
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.header(self.tag, self.content_len()?)?;
        self.items.iter().try_for_each(|it| it.encode(w))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Reader;
    use super::*;

    /// Headers at the long-form boundaries.
    #[test]
    fn headers() {
        for (len, hl) in [(0, 2), (127, 2), (128, 3), (255, 3), (256, 4), (65_536, 5)] {
            assert_eq!(header_len(len), hl, "{len}");
            let content = vec![0u8; len];
            let der = to_vec(&OctetString(&content)).unwrap();
            assert_eq!(der.len(), hl + len);
            let t = Reader::new(&der).read_tlv().unwrap();
            assert_eq!((t.header_len, t.value.len()), (hl, len));
        }
        assert_eq!(tlv_len(usize::MAX), Err(Error::TooLarge));
    }

    /// INTEGER: leading zeros, sign byte, zero.
    #[test]
    fn integers() {
        let enc = |b: &[u8]| to_vec(&UintBytes(b)).unwrap();
        assert_eq!(enc(&[]), [2, 1, 0]);
        assert_eq!(enc(&[0, 0]), [2, 1, 0]);
        assert_eq!(enc(&[0x7F]), [2, 1, 0x7F]);
        assert_eq!(enc(&[0x80]), [2, 2, 0, 0x80]);
        assert_eq!(enc(&[0, 0, 1, 0]), [2, 2, 1, 0]);
        assert_eq!(to_vec(&SmallUint(65_537)).unwrap(), [2, 3, 1, 0, 1]);
        for v in [0u64, 1, 127, 128, 255, 256, u64::MAX] {
            let der = to_vec(&SmallUint(v)).unwrap();
            assert_eq!(Reader::new(&der).u64(), Ok(v));
        }
    }

    /// Nested structure written then read back; identical secret output.
    #[test]
    fn nested_round_trip() {
        let inner = Constructed {
            tag: Tag::context(0, true),
            items: &[&SmallUint(2)],
        };
        let seq = Constructed {
            tag: Tag::SEQUENCE,
            items: &[&inner, &Boolean(true), &Null, &OctetString(b"ab")],
        };
        let der = to_vec(&seq).unwrap();
        assert_eq!(
            der,
            [
                0x30, 0x0E, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x01, 0x01, 0xFF, 0x05, 0x00, 0x04, 0x02,
                b'a', b'b'
            ]
        );
        let secret = to_secret(&seq).unwrap();
        assert!(secret.ct_eq(&der));
        let mut r = Reader::new(&der);
        let mut s = r.sequence().unwrap();
        assert_eq!(s.explicit(0).unwrap().unwrap().u64(), Ok(2));
        assert_eq!(s.boolean(), Ok(true));
        s.null().unwrap();
        assert_eq!(s.octet_string(), Ok(&b"ab"[..]));
        s.finish().unwrap();
    }

    /// A buffer of the wrong size gives an error, not a panic.
    #[test]
    fn writer_bounds() {
        let mut small = [0u8; 2];
        let mut w = Writer::new(&mut small);
        assert_eq!(OctetString(b"abc").encode(&mut w), Err(Error::OutputSize));
        let mut big = [0u8; 8];
        let mut w = Writer::new(&mut big);
        Null.encode(&mut w).unwrap();
        assert_eq!(w.finish(), Err(Error::OutputSize));
    }
}
