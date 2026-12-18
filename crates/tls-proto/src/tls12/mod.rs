//! **Hardened TLS 1.2** profile (RFC 5246, decisions.md §1.18): key
//! schedule and client ([`client`]) and server ([`server`]) state
//! machines, plugged into the connections of [`crate::client`] and
//! [`crate::server`] when TLS 1.2 is negotiated.
//!
//! ```text
//! Full:       ClientHello ──▶ ServerHello Certificate [CertificateStatus]
//!                             ServerKeyExchange [CertificateRequest] ServerHelloDone
//!             ◀── [Certificate] ClientKeyExchange [CertificateVerify] CCS Finished
//!             ──▶ [NewSessionTicket] CCS Finished
//! Resumption: ClientHello(ticket) ──▶ ServerHello [NewSessionTicket] CCS Finished
//!             ◀── CCS Finished
//! ```
//!
//! - Master secret **always** through the *Extended Master Secret*
//!   (RFC 7627 §4): `PRF(pms, "extended master secret", Hash(messages
//!   up to ClientKeyExchange))`; without the extension, refused
//!   (`handshake_failure`).
//! - Key block (RFC 5246 §6.3): `PRF(master, "key expansion",
//!   server_random ‖ client_random)` split into client and server write
//!   keys then IVs (4 salt bytes for AES-GCM, 12 for
//!   ChaCha20-Poly1305, RFC 7905); no MAC key (AEAD only).
//! - `Finished` (RFC 5246 §7.4.9): 12 bytes of `PRF(master, "client
//!   finished" | "server finished", Hash(messages))`, compared in constant
//!   time.
//! - All intermediate secrets are `SecretBytes` wiped on
//!   release.
//!
//! Validation: PRF against `openssl kdf` (`crypto-core`); in-memory
//! handshakes (`tests/tls12.rs`) and against OpenSSL (`-tls1_2`,
//! `tests/openssl_interop.rs`).

pub(crate) mod client;
pub(crate) mod server;

use crate::Error;
use crate::alert::AlertDescription;
use crate::record::RecordCipher;
use crate::suites::{AeadAlgorithm, CipherSuite};
use crate::ticket::MASTER_SECRET_LEN;
use crate::transcript::{HashValue, Transcript};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::kdf::tls12_prf;
use crypto_core::secret::SecretBytes;

/// Size of `verify_data` (RFC 5246 §7.4.9).
const VERIFY_DATA_LEN: usize = 12;

/// Maximum size of the transcript kept in plaintext for a
/// `CertificateVerify` (anti-DoS).
const MAX_RAW_TRANSCRIPT: usize = 1 << 20;

/// Master secret through the *Extended Master Secret* (RFC 7627 §4).
pub(crate) fn master_secret(
    alg: DigestAlgorithm,
    pre_master: &[u8],
    session_hash: &HashValue,
) -> Result<SecretBytes, Error> {
    let mut m = SecretBytes::zeroed(MASTER_SECRET_LEN);
    tls12_prf(
        alg,
        pre_master,
        b"extended master secret",
        session_hash.as_slice(),
        m.expose_secret_mut(),
    )?;
    Ok(m)
}

/// Protections for both directions: `(client write, server
/// write)`.
pub(crate) fn record_ciphers(
    suite: CipherSuite,
    master: &SecretBytes,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> Result<(RecordCipher, RecordCipher), Error> {
    let aead = suite.aead();
    let key_len = aead.key_len();
    let iv_len = match aead {
        AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => 4,
        AeadAlgorithm::ChaCha20Poly1305 => 12,
    };
    let mut seed = [0u8; 64];
    for (d, s) in seed
        .iter_mut()
        .zip(server_random.iter().chain(client_random))
    {
        *d = *s;
    }
    let mut block = SecretBytes::zeroed(2 * (key_len + iv_len));
    tls12_prf(
        suite.hash(),
        master.expose_secret(),
        b"key expansion",
        &seed,
        block.expose_secret_mut(),
    )?;
    let b = block.expose_secret();
    let part =
        |from: usize, len: usize| b.get(from..from + len).ok_or(Error::internal("key block"));
    let client = RecordCipher::tls12(aead, part(0, key_len)?, part(2 * key_len, iv_len)?)?;
    let server = RecordCipher::tls12(
        aead,
        part(key_len, key_len)?,
        part(2 * key_len + iv_len, iv_len)?,
    )?;
    Ok((client, server))
}

/// `verify_data` of the client's (`client`) or the server's `Finished`.
pub(crate) fn verify_data(
    alg: DigestAlgorithm,
    master: &SecretBytes,
    client: bool,
    transcript: &HashValue,
) -> Result<SecretBytes, Error> {
    let label: &[u8] = if client {
        b"client finished"
    } else {
        b"server finished"
    };
    let mut v = SecretBytes::zeroed(VERIFY_DATA_LEN);
    tls12_prf(
        alg,
        master.expose_secret(),
        label,
        transcript.as_slice(),
        v.expose_secret_mut(),
    )?;
    Ok(v)
}

/// Verifies a received `Finished` in constant time.
pub(crate) fn check_verify_data(
    alg: DigestAlgorithm,
    master: &SecretBytes,
    client: bool,
    transcript: &HashValue,
    received: &[u8],
) -> Result<(), Error> {
    let expected = verify_data(alg, master, client, transcript)?;
    if expected.ct_eq(received) {
        Ok(())
    } else {
        Err(Error::protocol(
            AlertDescription::DecryptError,
            "invalid Finished",
        ))
    }
}

/// TLS 1.2 transcript: digest, and plaintext messages as long as a
/// `CertificateVerify` may need to sign or verify them (EdDSA
/// signs the messages themselves, RFC 8422 §5.10).
pub(crate) struct Transcript12 {
    /// Current digest.
    pub(crate) hash: Transcript,
    /// Plaintext messages (dropped as soon as they are no longer needed).
    pub(crate) raw: Option<Vec<u8>>,
    /// DTLS 1.2: message numbering (RFC 6347 §4.2.6).
    pub(crate) dtls: Option<DtlsSeq>,
}

/// DTLS 1.2 numbering of the transcript messages: each
/// message appears in it with the DTLS header (`message_seq`, single fragment,
/// RFC 6347 §4.2.6). The sender is inferred from the flights: the client
/// speaks up to its `ClientHello` or its `Finished`, the server up to its
/// `ServerHelloDone` or its `Finished`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DtlsSeq {
    /// Client's next number.
    client: u16,
    /// Server's next number.
    server: u16,
    /// Client's turn to speak.
    client_turn: bool,
}

impl DtlsSeq {
    /// Numbering starting from `start` on both sides (1 after a
    /// `HelloVerifyRequest`, RFC 6347 §4.2.2).
    pub(crate) const fn new(start: u16) -> Self {
        Self {
            client: start,
            server: start,
            client_turn: true,
        }
    }

    /// DTLS form of the TLS message `msg` (4-byte header).
    fn convert(&mut self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let typ = *msg.first().ok_or(Error::internal("empty message"))?;
        let len = msg.get(1..4).ok_or(Error::internal("truncated message"))?;
        let seq = if self.client_turn {
            &mut self.client
        } else {
            &mut self.server
        };
        let mut out = Vec::with_capacity(msg.len() + 8);
        out.push(typ);
        out.extend_from_slice(len);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(len);
        out.extend_from_slice(msg.get(4..).unwrap_or_default());
        *seq = seq.wrapping_add(1);
        // End of flight: ClientHello, ServerHelloDone, Finished.
        if matches!(typ, 1 | 14 | 20) {
            self.client_turn = !self.client_turn;
        }
        Ok(out)
    }
}

impl Transcript12 {
    /// Transcript hashed with `alg`, starting from `initial` (messages already
    /// exchanged), with or without keeping the messages.
    pub(crate) fn new(
        alg: DigestAlgorithm,
        initial: &[u8],
        keep_raw: bool,
        dtls: Option<DtlsSeq>,
    ) -> Result<Self, Error> {
        let mut t = Self {
            hash: Transcript::with_hash(alg),
            raw: keep_raw.then(Vec::new),
            dtls,
        };
        // Initial messages one by one (DTLS numbering).
        let mut rest = initial;
        while !rest.is_empty() {
            let len = rest
                .get(1..4)
                .ok_or(Error::internal("initial transcript"))?
                .iter()
                .fold(0usize, |a, b| (a << 8) | usize::from(*b));
            let m = rest
                .get(..4 + len)
                .ok_or(Error::internal("initial transcript"))?;
            t.add(m)?;
            rest = rest.get(4 + len..).unwrap_or_default();
        }
        Ok(t)
    }

    /// Adds a complete message (TLS form; converted to DTLS 1.2).
    pub(crate) fn add(&mut self, msg: &[u8]) -> Result<(), Error> {
        let converted;
        let msg = match &mut self.dtls {
            Some(d) => {
                converted = d.convert(msg)?;
                converted.as_slice()
            }
            None => msg,
        };
        self.hash.add(msg)?;
        if let Some(r) = &mut self.raw {
            if r.len() + msg.len() > MAX_RAW_TRANSCRIPT {
                return Err(Error::internal("kept transcript too long"));
            }
            r.extend_from_slice(msg);
        }
        Ok(())
    }

    /// Current digest.
    pub(crate) fn current_hash(&self) -> Result<HashValue, Error> {
        self.hash.current_hash()
    }
}

/// *Extended Master Secret* absent error (decisions.md §1.18).
pub(crate) const fn ems_required() -> Error {
    Error::protocol(
        AlertDescription::HandshakeFailure,
        "Extended Master Secret required in TLS 1.2 (decisions.md §1.18)",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{ContentType, split_record};

    #[test]
    fn key_block_layout_and_finished() {
        let master = SecretBytes::from_slice(&[3; 48]);
        let (cr, sr) = ([1u8; 32], [2u8; 32]);
        for suite in CipherSuite::TLS12 {
            let (mut cw, mut sw) = record_ciphers(suite, &master, &cr, &sr).unwrap();
            let (mut cw2, _) = record_ciphers(suite, &master, &cr, &sr).unwrap();
            let mut a = Vec::new();
            let mut b = Vec::new();
            cw.seal(ContentType::ApplicationData, b"x", 0, &mut a)
                .unwrap();
            sw.seal(ContentType::ApplicationData, b"x", 0, &mut b)
                .unwrap();
            assert_ne!(a, b, "{suite:?}");
            let mut c = Vec::new();
            cw2.seal(ContentType::ApplicationData, b"x", 0, &mut c)
                .unwrap();
            assert_eq!(a, c);
            let (_, n) = split_record(&a, 1 << 15).unwrap().unwrap();
            assert_eq!(n, a.len());
        }
        let th = HashValue::of(DigestAlgorithm::Sha256, b"m").unwrap();
        let v = verify_data(DigestAlgorithm::Sha256, &master, true, &th).unwrap();
        assert_eq!(v.expose_secret().len(), 12);
        check_verify_data(
            DigestAlgorithm::Sha256,
            &master,
            true,
            &th,
            v.expose_secret(),
        )
        .unwrap();
        assert!(
            check_verify_data(
                DigestAlgorithm::Sha256,
                &master,
                false,
                &th,
                v.expose_secret()
            )
            .is_err()
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod renegotiation_tests {
    use crate::Error;
    use crate::alert::{Alert, AlertDescription};
    use crate::client::ClientConnection;
    use crate::config::{ClientConfig, ServerConfig};
    use crate::handshake::{HandshakeType, encode_message};
    use crate::server::ServerConnection;
    use crate::sign::{CertifiedKey, LocalSigningKey, SingleCert};
    use crate::step::Step;
    use crate::suites::ProtocolVersion;
    use crate::verify::ServerCertVerifier;
    use crypto_core::curve25519::Ed25519PrivateKey;
    use formats_store::der::Time;
    use formats_store::key::PrivateKey;
    use pki_x509::issue::{CertBuilder, Issuer};
    use pki_x509::name::{NameBuilder, StringMask};
    use std::sync::Arc;

    /// Accepts any chain (the signature is still verified).
    struct AnyChain;
    impl ServerCertVerifier for AnyChain {
        fn verify_server_cert(
            &self,
            _: &[u8],
            _: &[&[u8]],
            _: &str,
            _: Option<&[u8]>,
        ) -> Result<Step<()>, Error> {
            Ok(Step::Ready(()))
        }
    }

    /// Self-signed Ed25519 certificate.
    fn self_signed() -> Arc<CertifiedKey> {
        let key = PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::generate().unwrap()));
        let mut n = NameBuilder::new(StringMask::default());
        let cn = formats_store::oid::from_openssl_name("CN").unwrap();
        n.push(
            formats_store::oid::ObjectIdentifier::from_content(&cn).unwrap(),
            "t",
            false,
        )
        .unwrap();
        let dn = n.to_der().unwrap();
        let spki = key.public_key().to_der().unwrap();
        let now = Time::now().unwrap().unix();
        let mut b = CertBuilder {
            serial: vec![1],
            issuer: dn.clone(),
            subject: dn,
            not_before: Time::from_unix(now - 60).unwrap(),
            not_after: Time::from_unix(now + 3600).unwrap(),
            spki: spki.clone(),
            extensions: Vec::new(),
            force_v1: false,
        };
        b.add_extensions(&[], Issuer::SelfIssued { issuer_spki: &spki })
            .unwrap();
        let cert = b.sign(&key, None).unwrap();
        Arc::new(
            CertifiedKey::new(
                vec![cert.der().to_vec()],
                Arc::new(LocalSigningKey::new(key).unwrap()),
            )
            .unwrap(),
        )
    }

    fn pump(c: &mut ClientConnection, s: &mut ServerConnection) {
        for _ in 0..16 {
            let a = c.take_tls();
            let b = s.take_tls();
            if a.is_empty() && b.is_empty() {
                return;
            }
            assert_eq!(s.read_tls(&a), a.len());
            s.process().unwrap();
            assert_eq!(c.read_tls(&b), b.len());
            c.process().unwrap();
        }
    }

    #[test]
    fn renegotiation_is_refused_with_a_warning() {
        let v = [ProtocolVersion::Tls12];
        let cc = ClientConfig::new(Arc::new(AnyChain))
            .with_protocol_versions(&v)
            .unwrap();
        let sc = ServerConfig::new(Arc::new(SingleCert(self_signed())))
            .with_protocol_versions(&v)
            .unwrap();
        let mut c = ClientConnection::new(Arc::new(cc), "t.example").unwrap();
        let mut s = ServerConnection::new(Arc::new(sc));
        pump(&mut c, &mut s);
        assert!(!c.is_handshaking() && !s.is_handshaking());

        // Server HelloRequest: no_renegotiation warning, the
        // connection stays usable.
        let mut hr = Vec::new();
        encode_message(HandshakeType::HelloRequest, &mut hr, |_| Ok(())).unwrap();
        s.core.send_handshake(&hr).unwrap();
        let wire = s.take_tls();
        c.read_tls(&wire);
        c.process().unwrap();
        let reply = c.take_tls();
        s.read_tls(&reply);
        // A warning other than close_notify / user_canceled is
        // treated as fatal by the core: the server observes it.
        assert_eq!(
            s.process(),
            Err(Error::AlertReceived(AlertDescription::NoRenegotiation))
        );
        c.send(b"again").unwrap();

        // Client ClientHello after the handshake: same on the server
        // side.
        let mut c = ClientConnection::new(
            Arc::new(
                ClientConfig::new(Arc::new(AnyChain))
                    .with_protocol_versions(&v)
                    .unwrap(),
            ),
            "t.example",
        )
        .unwrap();
        let mut s = ServerConnection::new(Arc::new(
            ServerConfig::new(Arc::new(SingleCert(self_signed())))
                .with_protocol_versions(&v)
                .unwrap(),
        ));
        pump(&mut c, &mut s);
        let mut ch = Vec::new();
        encode_message(HandshakeType::ClientHello, &mut ch, |w| {
            w.bytes(&[3, 3]);
            Ok(())
        })
        .unwrap();
        c.core.send_handshake(&ch).unwrap();
        s.read_tls(&c.take_tls());
        s.process().unwrap();
        let mut expected = Vec::new();
        Alert::warning(AlertDescription::NoRenegotiation)
            .encode(&mut crate::codec::Writer::new(&mut expected));
        assert_eq!(expected, [1, 100]);
        c.read_tls(&s.take_tls());
        assert_eq!(
            c.process(),
            Err(Error::AlertReceived(AlertDescription::NoRenegotiation))
        );
        s.send(b"again").unwrap();
    }
}
