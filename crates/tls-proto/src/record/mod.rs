//! Record layer (RFC 8446 §5, RFC 5246 §6.2).
//!
//! - Headers: type, `legacy_record_version`, length. SSL versions
//!   (SSLv2 format, `0x0300`) are refused (`protocol_version`), any
//!   length beyond the accepted maximum is refused (`record_overflow`)
//!   before waiting for the remaining bytes (anti-DoS).
//! - [`split_record`] splits a complete record off the start of the
//!   caller's buffer, without copying.
//! - [`write_plaintext`] emits plaintext records (first
//!   handshake messages, fragmented at 2^14 bytes).
//! - [`RecordCipher`] protects and verifies encrypted records, in
//!   place.
//! - `inbuf::InBuffer`: input buffer of a connection, where received
//!   application data stays where it was decrypted until it is read.
//!
//! Validation: RFC 8448 records (`tests/rfc8448.rs`);
//! tests of this module and of `cipher`.

mod cipher;
pub(crate) mod inbuf;

pub use cipher::RecordCipher;

use crate::Error;
use crate::alert::AlertDescription;

/// Size of a record header.
pub const HEADER_LEN: usize = 5;

/// Maximum size of a plaintext fragment (2^14).
pub const MAX_PLAINTEXT_LEN: usize = 1 << 14;

/// Maximum size of a TLS 1.3 protected record (2^14 + 256).
pub const MAX_CIPHERTEXT_LEN_TLS13: usize = MAX_PLAINTEXT_LEN + 256;

/// Maximum size of a TLS 1.2 protected record (2^14 + 2048).
pub const MAX_CIPHERTEXT_LEN_TLS12: usize = MAX_PLAINTEXT_LEN + 2048;

/// `legacy_record_version` emitted (`0x0303`, RFC 8446 §5.1).
pub const LEGACY_RECORD_VERSION: u16 = 0x0303;

/// Content type of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentType {
    /// `change_cipher_spec` (20): compatibility in TLS 1.3, ignored.
    ChangeCipherSpec,
    /// `alert` (21).
    Alert,
    /// `handshake` (22).
    Handshake,
    /// `application_data` (23).
    ApplicationData,
}

impl ContentType {
    /// Type associated with `v`, if it is accepted (`heartbeat` is refused,
    /// decisions.md §1.18).
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            20 => Some(Self::ChangeCipherSpec),
            21 => Some(Self::Alert),
            22 => Some(Self::Handshake),
            23 => Some(Self::ApplicationData),
            _ => None,
        }
    }

    /// Wire value.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::ChangeCipherSpec => 20,
            Self::Alert => 21,
            Self::Handshake => 22,
            Self::ApplicationData => 23,
        }
    }
}

/// Validated record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    /// Content type (outer).
    pub content_type: ContentType,
    /// `legacy_record_version` received (`0x0301` to `0x0303`).
    pub version: u16,
    /// Content length.
    pub length: usize,
}

impl RecordHeader {
    /// Reads and validates a header at the start of `buf`; `Ok(None)` if
    /// bytes are missing. `max_len` bounds the advertised length.
    ///
    /// # Errors
    ///
    /// `protocol_version` for an SSL format, `unexpected_message` for an
    /// unknown type, `record_overflow` for an excessive length.
    pub fn parse(buf: &[u8], max_len: usize) -> Result<Option<Self>, Error> {
        let Some(&first) = buf.first() else {
            return Ok(None);
        };
        if first & 0x80 != 0 {
            return Err(Error::Prohibited {
                alert: AlertDescription::ProtocolVersion,
                what: "SSLv2",
                reason: "SSLv2 record format forbidden (CLAUDE.md §0.2)",
            });
        }
        let content_type =
            ContentType::from_u8(first).ok_or(Error::unexpected("unknown record type"))?;
        let Some(h) = buf.get(..HEADER_LEN) else {
            return Ok(None);
        };
        let (major, minor) = (
            h.get(1).copied().unwrap_or(0),
            h.get(2).copied().unwrap_or(0),
        );
        if major != 3 || !(1..=3).contains(&minor) {
            return Err(Error::Prohibited {
                alert: AlertDescription::ProtocolVersion,
                what: "record version",
                reason: "SSLv3 and unknown versions forbidden (CLAUDE.md §0.2)",
            });
        }
        let length = usize::from(u16::from_be_bytes([
            h.get(3).copied().unwrap_or(0),
            h.get(4).copied().unwrap_or(0),
        ]));
        if length > max_len {
            return Err(Error::protocol(
                AlertDescription::RecordOverflow,
                "record too long",
            ));
        }
        Ok(Some(Self {
            content_type,
            version: u16::from_be_bytes([major, minor]),
            length,
        }))
    }
}

/// Splits the first complete record off `buf`: returns its
/// header and its total size (header included), or `Ok(None)` if it
/// has not been fully received yet.
///
/// # Errors
///
/// See [`RecordHeader::parse`].
pub fn split_record(buf: &[u8], max_len: usize) -> Result<Option<(RecordHeader, usize)>, Error> {
    let Some(h) = RecordHeader::parse(buf, max_len)? else {
        return Ok(None);
    };
    let total = HEADER_LEN + h.length;
    Ok((buf.len() >= total).then_some((h, total)))
}

/// Writes `payload` into plaintext records of type
/// `content_type`, fragmented at [`MAX_PLAINTEXT_LEN`] bytes.
/// `version`: `0x0301` for the first `ClientHello` (compatibility),
/// [`LEGACY_RECORD_VERSION`] otherwise.
///
/// # Errors
///
/// `internal_error` for empty content (forbidden outside application
/// data, RFC 8446 §5.1) or for application data (never in
/// plaintext).
pub fn write_plaintext(
    content_type: ContentType,
    version: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    if payload.is_empty() || content_type == ContentType::ApplicationData {
        return Err(Error::internal("plaintext record forbidden"));
    }
    for chunk in payload.chunks(MAX_PLAINTEXT_LEN) {
        let len = u16::try_from(chunk.len()).map_err(|_| Error::internal("fragment"))?;
        out.push(content_type.to_u8());
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_parsing() {
        assert_eq!(RecordHeader::parse(&[], 100).unwrap(), None);
        assert_eq!(RecordHeader::parse(&[22, 3, 1], 100).unwrap(), None);
        let h = RecordHeader::parse(&[22, 3, 1, 0, 4], 100)
            .unwrap()
            .unwrap();
        assert_eq!(h.content_type, ContentType::Handshake);
        assert_eq!(h.length, 4);
        assert_eq!(h.version, 0x0301);
        // SSLv2, SSLv3, unknown type (heartbeat), excessive length.
        let alert = |b: &[u8]| RecordHeader::parse(b, 100).unwrap_err().alert();
        assert_eq!(
            alert(&[0x80, 0x2e, 1]),
            Some(AlertDescription::ProtocolVersion)
        );
        assert_eq!(
            alert(&[22, 3, 0, 0, 1]),
            Some(AlertDescription::ProtocolVersion)
        );
        assert_eq!(
            alert(&[22, 3, 4, 0, 1]),
            Some(AlertDescription::ProtocolVersion)
        );
        assert_eq!(
            alert(&[24, 3, 3, 0, 1]),
            Some(AlertDescription::UnexpectedMessage)
        );
        assert_eq!(
            alert(&[23, 3, 3, 0, 101]),
            Some(AlertDescription::RecordOverflow)
        );
        // The unknown type is refused from the first byte.
        assert!(RecordHeader::parse(&[24], 100).is_err());
    }

    #[test]
    fn split_waits_for_full_record() {
        let rec = [21, 3, 3, 0, 2, 1, 0, 0xff];
        assert_eq!(split_record(&rec[..6], 100).unwrap(), None);
        let (h, n) = split_record(&rec, 100).unwrap().unwrap();
        assert_eq!((h.content_type, n), (ContentType::Alert, 7));
    }

    #[test]
    fn plaintext_fragmentation() {
        let mut out = Vec::new();
        let payload = vec![7u8; MAX_PLAINTEXT_LEN + 3];
        write_plaintext(ContentType::Handshake, 0x0303, &payload, &mut out).unwrap();
        assert_eq!(out.len(), payload.len() + 2 * HEADER_LEN);
        let (h, n) = split_record(&out, MAX_PLAINTEXT_LEN).unwrap().unwrap();
        assert_eq!(h.length, MAX_PLAINTEXT_LEN);
        let (h2, _) = split_record(&out[n..], MAX_PLAINTEXT_LEN).unwrap().unwrap();
        assert_eq!(h2.length, 3);
        assert!(write_plaintext(ContentType::Handshake, 0x0303, &[], &mut out).is_err());
        assert!(write_plaintext(ContentType::ApplicationData, 0x0303, &[1], &mut out).is_err());
    }
}
