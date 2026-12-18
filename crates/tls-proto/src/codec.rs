//! Reading and writing TLS structures (RFC 8446 §3).
//!
//! TLS has its own presentation (big-endian integers of 1 to 4 bytes,
//! vectors prefixed by a length of 1, 2 or 3 bytes), unrelated
//! to DER. The reader borrows the caller's buffer (no copy),
//! checks every length and the bounds of every vector, and refuses
//! trailing bytes (`decode_error`): a message has only one accepted
//! encoding.
//!
//! Validation: this module's tests (truncations, bounds, trailing bytes).

use crate::Error;

/// Reader over a borrowed buffer.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    /// Bytes left to read.
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reader over `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Are there bytes left?
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Number of bytes left.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// Takes the next `n` bytes.
    ///
    /// # Errors
    ///
    /// `decode_error` if the buffer is too short.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self
            .buf
            .split_at_checked(n)
            .ok_or(Error::decode("truncated message"))?;
        self.buf = tail;
        Ok(head)
    }

    /// Takes all remaining bytes.
    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.buf)
    }

    /// Array of `N` bytes.
    ///
    /// # Errors
    ///
    /// `decode_error` if the buffer is too short.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let s = self.take(N)?;
        <[u8; N]>::try_from(s).map_err(|_| Error::decode("truncated message"))
    }

    /// 8-bit integer.
    ///
    /// # Errors
    ///
    /// `decode_error` if the buffer is too short.
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    /// 16-bit integer.
    ///
    /// # Errors
    ///
    /// `decode_error` if the buffer is too short.
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// 24-bit integer.
    ///
    /// # Errors
    ///
    /// `decode_error` if the buffer is too short.
    pub fn u24(&mut self) -> Result<u32, Error> {
        let [a, b, c] = self.array()?;
        Ok(u32::from_be_bytes([0, a, b, c]))
    }

    /// 32-bit integer.
    ///
    /// # Errors
    ///
    /// `decode_error` if the buffer is too short.
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Byte vector prefixed by a length of `prefix` (1, 2 or 3
    /// bytes), whose length must lie between `min` and `max`.
    ///
    /// # Errors
    ///
    /// `decode_error` if the length is out of bounds or the buffer too
    /// short.
    pub fn bytes(&mut self, prefix: LenPrefix, min: usize, max: usize) -> Result<&'a [u8], Error> {
        let len = match prefix {
            LenPrefix::U8 => usize::from(self.u8()?),
            LenPrefix::U16 => usize::from(self.u16()?),
            LenPrefix::U24 => {
                usize::try_from(self.u24()?).map_err(|_| Error::decode("longueur"))?
            }
        };
        if len < min || len > max {
            return Err(Error::decode("vector length out of bounds"));
        }
        self.take(len)
    }

    /// Like [`Reader::bytes`], but returns a reader over the content.
    ///
    /// # Errors
    ///
    /// See [`Reader::bytes`].
    pub fn sub(&mut self, prefix: LenPrefix, min: usize, max: usize) -> Result<Self, Error> {
        Ok(Self::new(self.bytes(prefix, min, max)?))
    }

    /// Checks that nothing is left to read.
    ///
    /// # Errors
    ///
    /// `decode_error` if bytes remain.
    pub fn finish(self) -> Result<(), Error> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::decode("trailing bytes"))
        }
    }
}

/// Size of a vector's length prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LenPrefix {
    /// 1 byte (vectors `<0..2^8-1>`).
    U8,
    /// 2 bytes (vectors `<0..2^16-1>`).
    U16,
    /// 3 bytes (vectors `<0..2^24-1>`).
    U24,
}

impl LenPrefix {
    /// Prefix size, in bytes.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U24 => 3,
        }
    }

    /// Maximum representable length.
    #[must_use]
    pub const fn max(self) -> usize {
        match self {
            Self::U8 => 0xff,
            Self::U16 => 0xffff,
            Self::U24 => 0xff_ffff,
        }
    }
}

/// Writer that appends to the end of a borrowed `Vec<u8>`.
#[derive(Debug)]
pub struct Writer<'a> {
    /// Output buffer.
    out: &'a mut Vec<u8>,
}

impl<'a> Writer<'a> {
    /// Writer that appends to the end of `out`.
    pub const fn new(out: &'a mut Vec<u8>) -> Self {
        Self { out }
    }

    /// Total number of bytes in the buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.out.len()
    }

    /// Is the buffer empty?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    /// Raw bytes.
    pub fn bytes(&mut self, b: &[u8]) {
        self.out.extend_from_slice(b);
    }

    /// 8-bit integer.
    pub fn u8(&mut self, v: u8) {
        self.out.push(v);
    }

    /// 16-bit integer.
    pub fn u16(&mut self, v: u16) {
        self.bytes(&v.to_be_bytes());
    }

    /// 24-bit integer (the 8 high-order bits of `v` are ignored).
    pub fn u24(&mut self, v: u32) {
        let [_, a, b, c] = v.to_be_bytes();
        self.bytes(&[a, b, c]);
    }

    /// 32-bit integer.
    pub fn u32(&mut self, v: u32) {
        self.bytes(&v.to_be_bytes());
    }

    /// Vector prefixed by its length.
    ///
    /// # Errors
    ///
    /// `internal_error` if `b` exceeds the representable length.
    pub fn vec(&mut self, prefix: LenPrefix, b: &[u8]) -> Result<(), Error> {
        self.nested(prefix, |w| {
            w.bytes(b);
            Ok(())
        })
    }

    /// Vector whose content is written by `f`, then prefixed by its
    /// length.
    ///
    /// # Errors
    ///
    /// Error from `f`, or `internal_error` if the content exceeds the
    /// representable length.
    pub fn nested(
        &mut self,
        prefix: LenPrefix,
        f: impl FnOnce(&mut Writer<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let start = self.out.len();
        self.out.resize(start + prefix.size(), 0);
        f(&mut Writer::new(self.out))?;
        let body = self.out.len() - start - prefix.size();
        if body > prefix.max() {
            return Err(Error::internal("vector too long for its prefix"));
        }
        let be = u32::try_from(body)
            .map_err(|_| Error::internal("vector too long"))?
            .to_be_bytes();
        let len_bytes = be
            .get(4 - prefix.size()..)
            .ok_or(Error::internal("prefix"))?;
        self.out
            .get_mut(start..start + prefix.size())
            .ok_or(Error::internal("prefix"))?
            .copy_from_slice(len_bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_and_vectors() {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.u8(1);
        w.u16(0x0203);
        w.u24(0x0004_0506);
        w.u32(0x0708_090a);
        w.vec(LenPrefix::U16, b"abc").unwrap();
        w.nested(LenPrefix::U24, |w| {
            w.vec(LenPrefix::U8, b"xy")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            out,
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 3, b'a', b'b', b'c', 0, 0, 3, 2, b'x', b'y'
            ]
        );
        let mut r = Reader::new(&out);
        assert_eq!(r.u8().unwrap(), 1);
        assert_eq!(r.u16().unwrap(), 0x0203);
        assert_eq!(r.u24().unwrap(), 0x0004_0506);
        assert_eq!(r.u32().unwrap(), 0x0708_090a);
        assert_eq!(r.bytes(LenPrefix::U16, 1, 3).unwrap(), b"abc");
        let mut s = r.sub(LenPrefix::U24, 0, 100).unwrap();
        assert_eq!(s.bytes(LenPrefix::U8, 0, 2).unwrap(), b"xy");
        s.finish().unwrap();
        r.finish().unwrap();
    }

    #[test]
    fn bounds_and_truncation() {
        assert!(Reader::new(&[0]).u16().is_err());
        assert!(
            Reader::new(&[0, 3, 1, 2])
                .bytes(LenPrefix::U16, 0, 9)
                .is_err()
        );
        assert!(Reader::new(&[2, 1, 2]).bytes(LenPrefix::U8, 3, 9).is_err());
        assert!(Reader::new(&[2, 1, 2]).bytes(LenPrefix::U8, 0, 1).is_err());
        let mut r = Reader::new(&[1, 2]);
        r.u8().unwrap();
        assert_eq!(r.finish(), Err(Error::decode("trailing bytes")));
    }

    #[test]
    fn nested_overflow_is_refused() {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        assert!(w.vec(LenPrefix::U8, &[0; 256]).is_err());
    }
}
