//! TLS 1.2-specific handshake messages (RFC 5246 §7.4,
//! RFC 8422 §5, RFC 6066 §8, RFC 5077 §3.3), hardened profile only
//! (decisions.md §1.18).
//!
//! `ClientHello`, `ServerHello`, `CertificateVerify` and `Finished` have the
//! same format as in TLS 1.3 ([`super::msgs`]). Here: `Certificate` without
//! context or per-entry extensions, `CertificateStatus`,
//! ECDHE `ServerKeyExchange` (named curves only), ECDHE
//! `ClientKeyExchange`, `CertificateRequest`, `ServerHelloDone` and `NewSessionTicket`.
//! Decoding checks only the structure; negotiation is the job of the
//! state machines.
//!
//! Validation: this module's tests; in-memory handshakes and against
//! OpenSSL (`tests/tls12.rs`, `tests/openssl_interop.rs`).

use super::{HandshakeType, encode_message};
use crate::Error;
use crate::codec::{LenPrefix, Reader, Writer};

/// `ECCurveType.named_curve` (RFC 8422 §5.4): the only accepted form
/// (explicit curves forbidden, CLAUDE.md §0.2).
pub const NAMED_CURVE: u8 = 3;

/// `ClientCertificateType.rsa_sign`.
pub const CERT_TYPE_RSA_SIGN: u8 = 1;
/// `ClientCertificateType.ecdsa_sign` (also for EdDSA, RFC 8422 §5.5).
pub const CERT_TYPE_ECDSA_SIGN: u8 = 64;

/// `CertificateStatusType.ocsp`.
pub const STATUS_TYPE_OCSP: u8 = 1;

/// TLS 1.2 `Certificate`: chain, end entity first (empty on the client side
/// if it has nothing to present).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate12<'a> {
    /// DER certificates.
    pub certs: Vec<&'a [u8]>,
}

impl<'a> Certificate12<'a> {
    /// Decodes the body.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let mut list = r.sub(LenPrefix::U24, 0, 0xff_ffff)?;
        r.finish()?;
        let mut certs = Vec::new();
        while !list.is_empty() {
            certs.push(list.bytes(LenPrefix::U24, 1, 0xff_ffff)?);
        }
        Ok(Self { certs })
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a chain too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::Certificate, out, |w| {
            w.nested(LenPrefix::U24, |w| {
                for c in &self.certs {
                    w.vec(LenPrefix::U24, c)?;
                }
                Ok(())
            })
        })
    }
}

/// TLS 1.2 `Certificate` carrying a raw public key (RFC 7250 §3): the body
/// is `opaque ASN.1_subjectPublicKeyInfo<1..2^24-1>`, without the outer
/// list of the X.509 form; `None` writes a zero length (a client without a
/// key, as OpenSSL's `tls_output_rpk` does).
///
/// # Errors
///
/// `internal_error` for a key too long.
pub fn encode_raw_public_key_certificate(
    spki: Option<&[u8]>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    encode_message(HandshakeType::Certificate, out, |w| {
        w.vec(LenPrefix::U24, spki.unwrap_or_default())
    })
}

/// Decodes a TLS 1.2 raw public key `Certificate` (RFC 7250 §3): the DER
/// `SubjectPublicKeyInfo`, `None` for a zero length (no key).
///
/// # Errors
///
/// `decode_error` for a malformed message.
pub fn decode_raw_public_key_certificate(body: &[u8]) -> Result<Option<&[u8]>, Error> {
    let mut r = Reader::new(body);
    let spki = r.bytes(LenPrefix::U24, 0, 0xff_ffff)?;
    r.finish()?;
    Ok((!spki.is_empty()).then_some(spki))
}

/// `CertificateStatus` (OCSP): the DER response.
///
/// # Errors
///
/// `decode_error` for a malformed message or a type other than OCSP.
pub fn decode_certificate_status(body: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(body);
    if r.u8()? != STATUS_TYPE_OCSP {
        return Err(Error::decode("unknown CertificateStatus type"));
    }
    let resp = r.bytes(LenPrefix::U24, 1, 0xff_ffff)?;
    r.finish()?;
    Ok(resp)
}

/// Encodes a `CertificateStatus` (OCSP).
///
/// # Errors
///
/// `internal_error` for a response too long.
pub fn encode_certificate_status(response: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    encode_message(HandshakeType::CertificateStatus, out, |w| {
        w.u8(STATUS_TYPE_OCSP);
        w.vec(LenPrefix::U24, response)
    })
}

/// Signed ECDHE parameters (`ServerECDHParams`, RFC 8422 §5.4):
/// `named_curve ‖ group ‖ point`.
///
/// # Errors
///
/// `internal_error` for an empty or too long point.
pub fn encode_ecdh_params(group: u16, public: &[u8]) -> Result<Vec<u8>, Error> {
    let mut p = Vec::with_capacity(4 + public.len());
    let mut w = Writer::new(&mut p);
    w.u8(NAMED_CURVE);
    w.u16(group);
    if public.is_empty() {
        return Err(Error::internal("empty ECDHE point"));
    }
    w.vec(LenPrefix::U8, public)?;
    Ok(p)
}

/// Signed ECDHE `ServerKeyExchange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerKeyExchange<'a> {
    /// Raw `ServerECDHParams` (content signed with both randoms).
    pub params: &'a [u8],
    /// Named group.
    pub group: u16,
    /// Server public point.
    pub public: &'a [u8],
    /// Signature scheme (raw value).
    pub scheme: u16,
    /// Signature.
    pub signature: &'a [u8],
}

impl<'a> ServerKeyExchange<'a> {
    /// Decodes the body.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message; `illegal_parameter` for
    /// an explicit curve.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        if r.u8()? != NAMED_CURVE {
            return Err(Error::illegal("unnamed curve in ServerKeyExchange"));
        }
        let group = r.u16()?;
        let public = r.bytes(LenPrefix::U8, 1, 0xff)?;
        let params_len = body.len() - r.remaining();
        let params = body
            .get(..params_len)
            .ok_or(Error::decode("ServerKeyExchange"))?;
        let scheme = r.u16()?;
        let signature = r.bytes(LenPrefix::U16, 1, 0xffff)?;
        r.finish()?;
        Ok(Self {
            params,
            group,
            public,
            scheme,
            signature,
        })
    }

    /// Encodes the complete message from the already encoded parameters.
    ///
    /// # Errors
    ///
    /// `internal_error` for a signature too long.
    pub fn encode(
        params: &[u8],
        scheme: u16,
        signature: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        encode_message(HandshakeType::ServerKeyExchange, out, |w| {
            w.bytes(params);
            w.u16(scheme);
            w.vec(LenPrefix::U16, signature)
        })
    }
}

/// TLS 1.2 `CertificateRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRequest12<'a> {
    /// Accepted certificate types.
    pub types: &'a [u8],
    /// Accepted signature schemes (raw values).
    pub schemes: Vec<u16>,
    /// Distinguished names of the authorities (raw DER, not interpreted).
    pub authorities: &'a [u8],
}

impl<'a> CertificateRequest12<'a> {
    /// Decodes the body.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let types = r.bytes(LenPrefix::U8, 1, 0xff)?;
        let mut list = r.sub(LenPrefix::U16, 2, 0xfffe)?;
        if list.remaining() % 2 != 0 {
            return Err(Error::decode("scheme list of odd length"));
        }
        let mut schemes = Vec::with_capacity(list.remaining() / 2);
        while !list.is_empty() {
            schemes.push(list.u16()?);
        }
        let authorities = r.bytes(LenPrefix::U16, 0, 0xffff)?;
        r.finish()?;
        Ok(Self {
            types,
            schemes,
            authorities,
        })
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a field too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::CertificateRequest, out, |w| {
            w.vec(LenPrefix::U8, self.types)?;
            super::ext::write_u16_list(w, LenPrefix::U16, &self.schemes)?;
            w.vec(LenPrefix::U16, self.authorities)
        })
    }
}

/// ECDHE `ClientKeyExchange`: client public point.
///
/// # Errors
///
/// `decode_error` for a malformed message.
pub fn decode_client_key_exchange(body: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(body);
    let p = r.bytes(LenPrefix::U8, 1, 0xff)?;
    r.finish()?;
    Ok(p)
}

/// Encodes an ECDHE `ClientKeyExchange`.
///
/// # Errors
///
/// `internal_error` for an empty or too long point.
pub fn encode_client_key_exchange(public: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if public.is_empty() {
        return Err(Error::internal("empty ECDHE point"));
    }
    encode_message(HandshakeType::ClientKeyExchange, out, |w| {
        w.vec(LenPrefix::U8, public)
    })
}

/// Encodes a `ServerHelloDone`.
///
/// # Errors
///
/// `internal_error` (never in practice).
pub fn encode_server_hello_done(out: &mut Vec<u8>) -> Result<(), Error> {
    encode_message(HandshakeType::ServerHelloDone, out, |_| Ok(()))
}

/// TLS 1.2 `NewSessionTicket` (RFC 5077 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSessionTicket12<'a> {
    /// Indicative lifetime, in seconds (0: unspecified).
    pub lifetime_hint: u32,
    /// Opaque ticket (empty: no ticket).
    pub ticket: &'a [u8],
}

impl<'a> NewSessionTicket12<'a> {
    /// Decodes the body.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let lifetime_hint = r.u32()?;
        let ticket = r.bytes(LenPrefix::U16, 0, 0xffff)?;
        r.finish()?;
        Ok(Self {
            lifetime_hint,
            ticket,
        })
    }

    /// Encodes the complete message.
    ///
    /// # Errors
    ///
    /// `internal_error` for a ticket too long.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        encode_message(HandshakeType::NewSessionTicket, out, |w| {
            w.u32(self.lifetime_hint);
            w.vec(LenPrefix::U16, self.ticket)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::split_message;

    #[test]
    fn round_trips() {
        let mut out = Vec::new();
        Certificate12 {
            certs: vec![&[1, 2], &[3]],
        }
        .encode(&mut out)
        .unwrap();
        let (t, b) = split_message(&out).unwrap();
        assert_eq!(t, HandshakeType::Certificate);
        assert_eq!(
            Certificate12::decode(b).unwrap().certs,
            [&[1u8, 2][..], &[3]]
        );

        // RFC 7250 §3, TLS 1.2: the SPKI alone, without the outer list.
        let mut out = Vec::new();
        encode_raw_public_key_certificate(Some(&[0x30, 1, 2]), &mut out).unwrap();
        let (t, b) = split_message(&out).unwrap();
        assert_eq!(t, HandshakeType::Certificate);
        assert_eq!(b, [0, 0, 3, 0x30, 1, 2]);
        assert_eq!(
            decode_raw_public_key_certificate(b).unwrap(),
            Some(&[0x30u8, 1, 2][..])
        );
        let mut out = Vec::new();
        encode_raw_public_key_certificate(None, &mut out).unwrap();
        let (_, b) = split_message(&out).unwrap();
        assert_eq!(b, [0, 0, 0]);
        assert_eq!(decode_raw_public_key_certificate(b).unwrap(), None);
        assert!(decode_raw_public_key_certificate(&[0, 0, 3, 0x30]).is_err());
        assert!(decode_raw_public_key_certificate(&[0, 0, 1, 0x30, 0]).is_err());

        let params = encode_ecdh_params(0x1d, &[9; 32]).unwrap();
        let mut out = Vec::new();
        ServerKeyExchange::encode(&params, 0x0807, &[5; 64], &mut out).unwrap();
        let (_, b) = split_message(&out).unwrap();
        let ske = ServerKeyExchange::decode(b).unwrap();
        assert_eq!(ske.params, params.as_slice());
        assert_eq!(
            (ske.group, ske.public, ske.scheme),
            (0x1d, &[9u8; 32][..], 0x0807)
        );

        let mut out = Vec::new();
        CertificateRequest12 {
            types: &[CERT_TYPE_ECDSA_SIGN],
            schemes: vec![0x0403],
            authorities: &[],
        }
        .encode(&mut out)
        .unwrap();
        let (_, b) = split_message(&out).unwrap();
        assert_eq!(CertificateRequest12::decode(b).unwrap().schemes, [0x0403]);

        let mut out = Vec::new();
        NewSessionTicket12 {
            lifetime_hint: 7,
            ticket: &[1, 2, 3],
        }
        .encode(&mut out)
        .unwrap();
        let (_, b) = split_message(&out).unwrap();
        assert_eq!(NewSessionTicket12::decode(b).unwrap().ticket, &[1, 2, 3]);

        let mut out = Vec::new();
        encode_certificate_status(&[0x30, 0], &mut out).unwrap();
        let (_, b) = split_message(&out).unwrap();
        assert_eq!(decode_certificate_status(b).unwrap(), &[0x30, 0]);
    }

    #[test]
    fn malformed_are_refused() {
        // Explicit curve (type 1).
        assert_eq!(
            ServerKeyExchange::decode(&[1, 0, 0x1d, 1, 9, 8, 7, 0, 1, 1])
                .unwrap_err()
                .alert(),
            Some(crate::alert::AlertDescription::IllegalParameter)
        );
        assert!(decode_client_key_exchange(&[0]).is_err());
        assert!(decode_certificate_status(&[2, 0, 0, 1, 0]).is_err());
        assert!(Certificate12::decode(&[0, 0, 3, 0, 0, 0]).is_err());
    }
}
