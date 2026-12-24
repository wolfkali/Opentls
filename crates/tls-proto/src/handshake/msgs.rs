//! Typed handshake messages (RFC 8446 §4).
//!
//! Each message is decoded from its **body** (without the 4-byte
//! header, see [`super::split_message`]) by borrowing the buffer, and is
//! re-encoded as a complete message. Decoding checks only the structure;
//! the negotiation rules (versions, suites, expected extensions)
//! are the job of the client and server state machines.
//!
//! Validation: RFC 8448 messages (`tests/rfc8448.rs`); tests of this
//! module.

use super::ext::Extensions;
use super::{HandshakeType, encode_message};
use crate::Error;
use crate::codec::{LenPrefix, Reader, Writer};

/// `random` of the `HelloRetryRequest` (SHA-256 of "HelloRetryRequest",
/// RFC 8446 §4.1.3).
pub const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Last bytes of the `random` of a TLS 1.3 server negotiating TLS 1.2
/// (downgrade protection, RFC 8446 §4.1.3).
pub const DOWNGRADE_TLS12: [u8; 8] = *b"DOWNGRD\x01";

/// Same for a negotiation of TLS 1.1 or earlier.
pub const DOWNGRADE_TLS11: [u8; 8] = *b"DOWNGRD\x00";

/// Reads an optional extensions block (absent if the message ends).
fn optional_extensions<'a>(r: &mut Reader<'a>) -> Result<Extensions<'a>, Error> {
    if r.is_empty() {
        Ok(Extensions::new())
    } else {
        Extensions::decode(r)
    }
}

/// `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello<'a> {
    /// `legacy_version` (`0x0303` expected).
    pub legacy_version: u16,
    /// Client random.
    pub random: [u8; 32],
    /// `legacy_session_id` (0 to 32 bytes).
    pub session_id: &'a [u8],
    /// `legacy_cookie` (DTLS only, RFC 9147 §5.3: empty in DTLS 1.3).
    pub cookie: Option<&'a [u8]>,
    /// Offered suites (raw values, unknown ones included).
    pub cipher_suites: Vec<u16>,
    /// `legacy_compression_methods`.
    pub compression_methods: &'a [u8],
    /// Extensions.
    pub extensions: Extensions<'a>,
}

impl<'a> ClientHello<'a> {
    /// Decodes the body of a `ClientHello`.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        Self::decode_mode(body, false)
    }

    /// Decodes the body of a DTLS `ClientHello` (`legacy_cookie` field).
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode_dtls(body: &'a [u8]) -> Result<Self, Error> {
        Self::decode_mode(body, true)
    }

    /// TLS or DTLS decoding.
    fn decode_mode(body: &'a [u8], dtls: bool) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let legacy_version = r.u16()?;
        let random = r.array()?;
        let session_id = r.bytes(LenPrefix::U8, 0, 32)?;
        let cookie = if dtls {
            Some(r.bytes(LenPrefix::U8, 0, 255)?)
        } else {
            None
        };
        let mut suites = r.sub(LenPrefix::U16, 2, 0xfffe)?;
        if suites.remaining() % 2 != 0 {
            return Err(Error::decode("suite list of odd length"));
        }
        let mut cipher_suites = Vec::with_capacity(suites.remaining() / 2);
        while !suites.is_empty() {
            cipher_suites.push(suites.u16()?);
        }
        let compression_methods = r.bytes(LenPrefix::U8, 1, 0xff)?;
        let extensions = optional_extensions(&mut r)?;
        r.finish()?;
        Ok(Self {
            legacy_version,
            random,
            session_id,
            cookie,
            cipher_suites,
            compression_methods,
            extensions,
        })
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a field too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::ClientHello, out, |w| {
            w.u16(self.legacy_version);
            w.bytes(&self.random);
            w.vec(LenPrefix::U8, self.session_id)?;
            if let Some(c) = self.cookie {
                w.vec(LenPrefix::U8, c)?;
            }
            super::ext::write_u16_list(w, LenPrefix::U16, &self.cipher_suites)?;
            w.vec(LenPrefix::U8, self.compression_methods)?;
            self.extensions.encode(w)
        })
    }
}

/// `ServerHello` (or `HelloRetryRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello<'a> {
    /// `legacy_version` (`0x0303` expected).
    pub legacy_version: u16,
    /// Server random ([`HELLO_RETRY_RANDOM`] for a
    /// `HelloRetryRequest`).
    pub random: [u8; 32],
    /// `legacy_session_id_echo`.
    pub session_id: &'a [u8],
    /// Chosen suite.
    pub cipher_suite: u16,
    /// `legacy_compression_method` (0 expected).
    pub compression_method: u8,
    /// Extensions.
    pub extensions: Extensions<'a>,
}

impl<'a> ServerHello<'a> {
    /// Decodes the body of a `ServerHello`.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let legacy_version = r.u16()?;
        let random = r.array()?;
        let session_id = r.bytes(LenPrefix::U8, 0, 32)?;
        let cipher_suite = r.u16()?;
        let compression_method = r.u8()?;
        let extensions = optional_extensions(&mut r)?;
        r.finish()?;
        Ok(Self {
            legacy_version,
            random,
            session_id,
            cipher_suite,
            compression_method,
            extensions,
        })
    }

    /// Is this a `HelloRetryRequest`?
    #[must_use]
    pub fn is_hello_retry(&self) -> bool {
        self.random == HELLO_RETRY_RANDOM
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a field too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::ServerHello, out, |w| {
            w.u16(self.legacy_version);
            w.bytes(&self.random);
            w.vec(LenPrefix::U8, self.session_id)?;
            w.u16(self.cipher_suite);
            w.u8(self.compression_method);
            self.extensions.encode(w)
        })
    }
}

/// Decodes a message whose body is only an extensions block.
fn extensions_only(body: &[u8]) -> Result<Extensions<'_>, Error> {
    let mut r = Reader::new(body);
    let e = Extensions::decode(&mut r)?;
    r.finish()?;
    Ok(e)
}

/// `EncryptedExtensions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedExtensions<'a> {
    /// Extensions.
    pub extensions: Extensions<'a>,
}

impl<'a> EncryptedExtensions<'a> {
    /// Decodes the body.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        Ok(Self {
            extensions: extensions_only(body)?,
        })
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a block too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::EncryptedExtensions, out, |w| {
            self.extensions.encode(w)
        })
    }
}

/// `CertificateRequest` (TLS 1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRequest<'a> {
    /// `certificate_request_context`.
    pub context: &'a [u8],
    /// Extensions (`signature_algorithms` mandatory).
    pub extensions: Extensions<'a>,
}

impl<'a> CertificateRequest<'a> {
    /// Decodes the body.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let context = r.bytes(LenPrefix::U8, 0, 0xff)?;
        let extensions = Extensions::decode(&mut r)?;
        r.finish()?;
        Ok(Self {
            context,
            extensions,
        })
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a field too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::CertificateRequest, out, |w| {
            w.vec(LenPrefix::U8, self.context)?;
            self.extensions.encode(w)
        })
    }
}

/// Entry of a `Certificate` chain (TLS 1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateEntry<'a> {
    /// X.509 certificate (DER).
    pub cert: &'a [u8],
    /// Entry extensions (stapled OCSP response, …).
    pub extensions: Extensions<'a>,
}

/// `Certificate` (TLS 1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate<'a> {
    /// `certificate_request_context` (empty for the server).
    pub context: &'a [u8],
    /// Chain, end-entity certificate first.
    pub entries: Vec<CertificateEntry<'a>>,
}

impl<'a> Certificate<'a> {
    /// Decodes the body.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let context = r.bytes(LenPrefix::U8, 0, 0xff)?;
        let mut list = r.sub(LenPrefix::U24, 0, 0xff_ffff)?;
        r.finish()?;
        let mut entries = Vec::new();
        while !list.is_empty() {
            let cert = list.bytes(LenPrefix::U24, 1, 0xff_ffff)?;
            let extensions = Extensions::decode(&mut list)?;
            entries.push(CertificateEntry { cert, extensions });
        }
        Ok(Self { context, entries })
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a field too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::Certificate, out, |w| {
            w.vec(LenPrefix::U8, self.context)?;
            w.nested(LenPrefix::U24, |w| {
                for e in &self.entries {
                    w.vec(LenPrefix::U24, e.cert)?;
                    e.extensions.encode(w)?;
                }
                Ok(())
            })
        })
    }
}

/// `CertificateVerify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateVerify<'a> {
    /// Signature scheme (raw value).
    pub scheme: u16,
    /// Signature.
    pub signature: &'a [u8],
}

impl<'a> CertificateVerify<'a> {
    /// Decodes the body.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let scheme = r.u16()?;
        let signature = r.bytes(LenPrefix::U16, 1, 0xffff)?;
        r.finish()?;
        Ok(Self { scheme, signature })
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a signature too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::CertificateVerify, out, |w| {
            w.u16(self.scheme);
            w.vec(LenPrefix::U16, self.signature)
        })
    }
}

/// Encodes a `Finished` (the body is the `verify_data`).
///
/// # Errors
///
/// `internal_error` (never in practice).
pub fn encode_finished(verify_data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    encode_message(HandshakeType::Finished, out, |w| {
        w.bytes(verify_data);
        Ok(())
    })
}

/// `NewSessionTicket` (TLS 1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSessionTicket<'a> {
    /// Lifetime, in seconds (at most 7 days).
    pub lifetime: u32,
    /// Ticket age mask.
    pub age_add: u32,
    /// Ticket nonce.
    pub nonce: &'a [u8],
    /// Ticket (opaque to the client).
    pub ticket: &'a [u8],
    /// Extensions (`early_data` ignored: no 0-RTT).
    pub extensions: Extensions<'a>,
}

impl<'a> NewSessionTicket<'a> {
    /// Maximum lifetime of a ticket (RFC 8446 §4.6.1).
    pub const MAX_LIFETIME: u32 = 604_800;

    /// Decodes the body.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message, `illegal_parameter` for
    /// a lifetime longer than 7 days.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let lifetime = r.u32()?;
        let age_add = r.u32()?;
        let nonce = r.bytes(LenPrefix::U8, 0, 0xff)?;
        let ticket = r.bytes(LenPrefix::U16, 1, 0xffff)?;
        let extensions = Extensions::decode(&mut r)?;
        r.finish()?;
        if lifetime > Self::MAX_LIFETIME {
            return Err(Error::illegal("ticket lifetime longer than 7 days"));
        }
        Ok(Self {
            lifetime,
            age_add,
            nonce,
            ticket,
            extensions,
        })
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a field too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::NewSessionTicket, out, |w| {
            w.u32(self.lifetime);
            w.u32(self.age_add);
            w.vec(LenPrefix::U8, self.nonce)?;
            w.vec(LenPrefix::U16, self.ticket)?;
            self.extensions.encode(w)
        })
    }
}

/// `KeyUpdate`: does the peer request an update in return?
///
/// # Errors
///
/// `decode_error` for an invalid length, `illegal_parameter` for
/// a value other than 0 or 1.
pub fn decode_key_update(body: &[u8]) -> Result<bool, Error> {
    let mut r = Reader::new(body);
    let v = r.u8()?;
    r.finish()?;
    match v {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::illegal("unknown KeyUpdate value")),
    }
}

/// Encodes a `KeyUpdate`.
///
/// # Errors
///
/// `internal_error` (never in practice).
pub fn encode_key_update(request_update: bool, out: &mut Vec<u8>) -> Result<(), Error> {
    encode_message(HandshakeType::KeyUpdate, out, |w: &mut Writer<'_>| {
        w.u8(u8::from(request_update));
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::split_message;

    #[test]
    fn hello_round_trips() {
        let ch = ClientHello {
            legacy_version: 0x0303,
            random: [1; 32],
            session_id: &[2; 32],
            cookie: None,
            cipher_suites: vec![0x1301, 0x1303],
            compression_methods: &[0],
            extensions: Extensions::new(),
        };
        let mut out = Vec::new();
        ch.encode(&mut out).unwrap();
        let (t, body) = split_message(&out).unwrap();
        assert_eq!(t, HandshakeType::ClientHello);
        assert_eq!(ClientHello::decode(body).unwrap(), ch);

        let sh = ServerHello {
            legacy_version: 0x0303,
            random: HELLO_RETRY_RANDOM,
            session_id: &[],
            cipher_suite: 0x1302,
            compression_method: 0,
            extensions: Extensions::new(),
        };
        let mut out = Vec::new();
        sh.encode(&mut out).unwrap();
        let d = ServerHello::decode(&out[4..]).unwrap();
        assert!(d.is_hello_retry());
        assert_eq!(d, sh);
    }

    /// RFC 9846 §4.4.2, §4.7.1 (syntax corrections): a `CertificateRequest`
    /// may carry an empty extensions block (0 bytes, then `missing_extension`
    /// in the state machine, not `decode_error`), and `NewSessionTicket`
    /// extensions go up to 2^16 − 1 bytes.
    #[test]
    fn corrected_extension_bounds() {
        let cr = CertificateRequest::decode(&[0, 0, 0]).unwrap();
        assert!(cr.context.is_empty() && cr.extensions.types().next().is_none());
        let mut body = vec![0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 1, 7];
        body.extend_from_slice(&0xffffu16.to_be_bytes());
        body.extend_from_slice(&0xfafau16.to_be_bytes());
        body.extend_from_slice(&0xfffbu16.to_be_bytes());
        body.extend_from_slice(&[0; 0xfffb]);
        let t = NewSessionTicket::decode(&body).unwrap();
        assert_eq!(t.extensions.get(0xfafa).map(<[u8]>::len), Some(0xfffb));
    }

    #[test]
    fn malformed_messages_are_refused() {
        // 33-byte session.
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.push(33);
        assert!(ClientHello::decode(&body).is_err());
        assert!(decode_key_update(&[2]).is_err());
        assert!(decode_key_update(&[1, 0]).is_err());
        assert!(decode_key_update(&[1]).unwrap());
        // Empty signature.
        assert!(CertificateVerify::decode(&[8, 4, 0, 0]).is_err());
        // Ticket with an excessive lifetime.
        let mut t = Vec::new();
        NewSessionTicket {
            lifetime: NewSessionTicket::MAX_LIFETIME + 1,
            age_add: 0,
            nonce: &[],
            ticket: &[1],
            extensions: Extensions::new(),
        }
        .encode(&mut t)
        .unwrap();
        assert!(NewSessionTicket::decode(&t[4..]).is_err());
    }
}
