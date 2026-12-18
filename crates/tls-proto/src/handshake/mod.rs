//! Handshake messages (RFC 8446 §4, RFC 5246 §7.4).
//!
//! - [`HandshakeType`] and the `type ‖ length(24) ‖ body` framing.
//! - [`HandshakeJoiner`]: reassembles messages spread over several
//!   records (or several messages per record), with a
//!   maximum size per message (anti-DoS).
//! - [`ext`]: extensions (ordered raw list, duplicates refused, and
//!   typed decoders).
//! - [`msgs`]: typed messages, decoded without copying and re-encoded.
//! - [`msgs12`]: TLS 1.2-specific messages (hardened profile).
//!
//! Validation: RFC 8448 messages decoded then re-encoded byte for
//! byte (`tests/rfc8448.rs`); tests of this module.

pub mod ext;
pub mod msgs;
pub mod msgs12;

use crate::Error;
use crate::codec::{Reader, Writer};

/// Size of a handshake message header.
pub const HEADER_LEN: usize = 4;

/// Default maximum size of a handshake message (certificate
/// chain included).
pub const DEFAULT_MAX_MESSAGE_LEN: usize = 1 << 16;

/// Hard upper bound of the configurable maximum size of a handshake
/// message (1 MiB, anti-DoS: `with_max_message_len` clamps to it).
pub const HARD_MAX_MESSAGE_LEN: usize = 1 << 20;

/// Handshake message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandshakeType {
    /// `hello_request` (0, TLS 1.2: renegotiation, always refused).
    HelloRequest,
    /// `client_hello` (1).
    ClientHello,
    /// `server_hello` (2), `HelloRetryRequest` included.
    ServerHello,
    /// `new_session_ticket` (4).
    NewSessionTicket,
    /// `end_of_early_data` (5, 0-RTT: refused).
    EndOfEarlyData,
    /// `encrypted_extensions` (8).
    EncryptedExtensions,
    /// `certificate` (11).
    Certificate,
    /// `server_key_exchange` (12, TLS 1.2).
    ServerKeyExchange,
    /// `certificate_request` (13).
    CertificateRequest,
    /// `server_hello_done` (14, TLS 1.2).
    ServerHelloDone,
    /// `certificate_verify` (15).
    CertificateVerify,
    /// `client_key_exchange` (16, TLS 1.2).
    ClientKeyExchange,
    /// `finished` (20).
    Finished,
    /// `certificate_status` (22, TLS 1.2).
    CertificateStatus,
    /// `key_update` (24).
    KeyUpdate,
}

impl HandshakeType {
    /// Type associated with `v`, if it is known.
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::HelloRequest,
            1 => Self::ClientHello,
            2 => Self::ServerHello,
            4 => Self::NewSessionTicket,
            5 => Self::EndOfEarlyData,
            8 => Self::EncryptedExtensions,
            11 => Self::Certificate,
            12 => Self::ServerKeyExchange,
            13 => Self::CertificateRequest,
            14 => Self::ServerHelloDone,
            15 => Self::CertificateVerify,
            16 => Self::ClientKeyExchange,
            20 => Self::Finished,
            22 => Self::CertificateStatus,
            24 => Self::KeyUpdate,
            _ => return None,
        })
    }

    /// Wire value.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::HelloRequest => 0,
            Self::ClientHello => 1,
            Self::ServerHello => 2,
            Self::NewSessionTicket => 4,
            Self::EndOfEarlyData => 5,
            Self::EncryptedExtensions => 8,
            Self::Certificate => 11,
            Self::ServerKeyExchange => 12,
            Self::CertificateRequest => 13,
            Self::ServerHelloDone => 14,
            Self::CertificateVerify => 15,
            Self::ClientKeyExchange => 16,
            Self::Finished => 20,
            Self::CertificateStatus => 22,
            Self::KeyUpdate => 24,
        }
    }
}

/// Frames a message: writes the header then the body produced by `body`.
///
/// # Errors
///
/// Error from `body`, or `internal_error` for a body of more than 2^24 − 1
/// bytes.
pub fn encode_message(
    typ: HandshakeType,
    out: &mut Vec<u8>,
    body: impl FnOnce(&mut Writer<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut w = Writer::new(out);
    w.u8(typ.to_u8());
    w.nested(crate::codec::LenPrefix::U24, body)
}

/// Splits the header off a complete message: `(type, body)`.
///
/// # Errors
///
/// `unexpected_message` for an unknown type, `decode_error` for an
/// inconsistent length.
pub fn split_message(msg: &[u8]) -> Result<(HandshakeType, &[u8]), Error> {
    let mut r = Reader::new(msg);
    let typ = HandshakeType::from_u8(r.u8()?)
        .ok_or(Error::unexpected("unknown handshake message type"))?;
    let len = usize::try_from(r.u24()?).map_err(|_| Error::decode("longueur"))?;
    let body = r.take(len)?;
    r.finish()?;
    Ok((typ, body))
}

/// Reassembly of handshake messages.
#[derive(Debug, Default)]
pub struct HandshakeJoiner {
    /// Bytes received but not yet consumed.
    buf: Vec<u8>,
    /// Maximum size of a message (header included).
    max_len: usize,
}

impl HandshakeJoiner {
    /// Reassembler accepting messages of at most `max_body` bytes of
    /// body.
    #[must_use]
    pub const fn new(max_body: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_len: max_body.saturating_add(HEADER_LEN),
        }
    }

    /// No fragment pending? (A key change must never
    /// split a message, RFC 8446 §5.1.)
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Adds the content of a record of type `handshake`.
    ///
    /// # Errors
    ///
    /// `unexpected_message` for an empty record (RFC 8446 §5.1).
    pub fn push(&mut self, fragment: &[u8]) -> Result<(), Error> {
        if fragment.is_empty() {
            return Err(Error::unexpected("empty handshake record"));
        }
        self.buf.extend_from_slice(fragment);
        // Early check of the advertised length (anti-DoS).
        self.peek_len()?;
        Ok(())
    }

    /// Total length of the next message, if the header is complete.
    fn peek_len(&self) -> Result<Option<usize>, Error> {
        let Some(h) = self.buf.get(..HEADER_LEN) else {
            return Ok(None);
        };
        let mut r = Reader::new(h);
        r.u8()?;
        let len = usize::try_from(r.u24()?).map_err(|_| Error::decode("longueur"))?;
        let total = len + HEADER_LEN;
        if total > self.max_len {
            return Err(Error::protocol(
                crate::alert::AlertDescription::RecordOverflow,
                "handshake message too long",
            ));
        }
        Ok(Some(total))
    }

    /// Next complete message (header included), if there is one.
    ///
    /// # Errors
    ///
    /// `record_overflow` for a message too long.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, Error> {
        match self.peek_len()? {
            Some(total) if self.buf.len() >= total => {
                let rest = self.buf.split_off(total);
                Ok(Some(core::mem::replace(&mut self.buf, rest)))
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_round_trip() {
        let mut out = Vec::new();
        encode_message(HandshakeType::Finished, &mut out, |w| {
            w.bytes(&[1, 2, 3]);
            Ok(())
        })
        .unwrap();
        assert_eq!(out, [20, 0, 0, 3, 1, 2, 3]);
        let (t, b) = split_message(&out).unwrap();
        assert_eq!((t, b), (HandshakeType::Finished, &[1u8, 2, 3][..]));
        assert!(split_message(&[20, 0, 0, 4, 1, 2, 3]).is_err());
        assert!(split_message(&[99, 0, 0, 0]).is_err());
    }

    #[test]
    fn joiner_reassembles_and_bounds() {
        let mut j = HandshakeJoiner::new(10);
        j.push(&[20, 0]).unwrap();
        assert_eq!(j.next_message().unwrap(), None);
        j.push(&[0, 2, 9]).unwrap();
        assert_eq!(j.next_message().unwrap(), None);
        // End of the first message and the whole second message.
        j.push(&[8, 2, 0, 0, 0]).unwrap();
        assert_eq!(j.next_message().unwrap(), Some(vec![20, 0, 0, 2, 9, 8]));
        assert_eq!(j.next_message().unwrap(), Some(vec![2, 0, 0, 0]));
        assert!(j.is_empty());
        assert!(j.push(&[]).is_err());
        assert!(j.push(&[11, 0, 0, 11]).is_err());
    }
}
