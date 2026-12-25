//! Interface between the TLS 1.3 handshake and QUIC (RFC 9001 §4, §8).
//!
//! In QUIC mode, the TLS connection neither emits nor receives records:
//! - handshake messages are exchanged **per encryption
//!   level** ([`Level`]); QUIC carries them in CRYPTO frames
//!   (the connections' `read_handshake` / `write_handshake`);
//! - each traffic secret is handed to QUIC ([`KeyChange`]), which
//!   derives its packet keys from it (RFC 9001 §5) and keeps the 1-RTT
//!   secret for its key updates (`quic ku`);
//! - a fatal error produces no TLS alert: its code is returned
//!   for the `CONNECTION_CLOSE` frame (`CRYPTO_ERROR` = 0x0100 + alert,
//!   [`crypto_error_code`]);
//! - no `ChangeCipherSpec`, no `legacy_session_id` (§8.4), no TLS
//!   `KeyUpdate` (§6: `unexpected_message`), no `EndOfEarlyData`;
//! - 0-RTT (§4.6, decisions.md §1.20): the `c e traffic` secret is handed
//!   over separately (`quic_zero_rtt_key`); tickets advertise `0xffffffff`
//!   (§4.6.1) and the server accepts 0-RTT only if the context supplied
//!   by the QUIC stack (selected transport parameters,
//!   `ServerConnection::quic_set_zero_rtt_context`) is unchanged;
//! - the `quic_transport_parameters` extension (0x39, §8.2) is mandatory in
//!   the `ClientHello` and `EncryptedExtensions`; ALPN mandatory (§8.1).

use crate::alert::AlertDescription;
use crate::suites::CipherSuite;
use crypto_core::secret::SecretBytes;

/// Type of the `quic_transport_parameters` extension (RFC 9001 §8.2).
pub const TRANSPORT_PARAMETERS_EXT: u16 = 0x39;

/// Largest accepted transport parameters (anti-DoS).
pub const MAX_TRANSPORT_PARAMETERS_LEN: usize = 4096;

/// Encryption level (packet number space) of a handshake
/// message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// *Initial* packets (`ClientHello`, `ServerHello`).
    Initial,
    /// *Handshake* packets.
    Handshake,
    /// 1-RTT packets (`NewSessionTicket`).
    OneRtt,
}

impl Level {
    /// Index (0, 1, 2).
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Initial => 0,
            Self::Handshake => 1,
            Self::OneRtt => 2,
        }
    }

    /// Next level (installation of new keys).
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::Initial => Self::Handshake,
            Self::Handshake | Self::OneRtt => Self::OneRtt,
        }
    }
}

/// New traffic secret handed to QUIC.
pub struct KeyChange {
    /// Level protected by this secret.
    pub level: Level,
    /// Direction: `true` for packets sent, `false` for packets received.
    pub write: bool,
    /// Negotiated suite (AEAD and digest of the derivations).
    pub suite: CipherSuite,
    /// Traffic secret (wiped on release).
    pub secret: SecretBytes,
}

impl core::fmt::Debug for KeyChange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyChange")
            .field("level", &self.level)
            .field("write", &self.write)
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// QUIC `CRYPTO_ERROR` error code of a TLS alert (RFC 9001 §4.8).
#[must_use]
pub const fn crypto_error_code(alert: AlertDescription) -> u64 {
    0x0100 + alert.to_u8() as u64
}

/// Server transport parameters fixed on receipt of the client's
/// ([`crate::server::ServerConnection::new_quic_responder`]): the
/// QUIC stack chooses them from the client's (model of OpenSSL's
/// `got_transport_params` callback). Called once per selected `ClientHello`,
/// during `process`, before `EncryptedExtensions` is emitted.
pub trait TransportParametersResponder: Send + Sync {
    /// Receives the client's parameters; returns the server's (at most
    /// [`MAX_TRANSPORT_PARAMETERS_LEN`] bytes).
    ///
    /// # Errors
    ///
    /// Refusal by the QUIC stack (the handshake fails with the alert
    /// carried by the error, `internal_error` for an API error).
    fn respond(&self, client: &[u8]) -> Result<Vec<u8>, crate::Error>;
}

/// QUIC-mode-specific TLS state (in the connection core).
#[derive(Debug, Default)]
pub(crate) struct QuicTls {
    /// Local transport parameters (extension 0x39).
    pub(crate) local_params: Vec<u8>,
    /// Peer's transport parameters.
    pub(crate) peer_params: Option<Vec<u8>>,
    /// Current sending level.
    pub(crate) write_level: Option<Level>,
    /// Current receiving level.
    pub(crate) read_level: Option<Level>,
    /// Handshake data to emit, per level.
    pub(crate) out: [Vec<u8>; 3],
    /// Secrets to hand to QUIC, in order.
    pub(crate) keys: std::collections::VecDeque<KeyChange>,
    /// Alert of the fatal error (`CRYPTO_ERROR` code).
    pub(crate) alert: Option<AlertDescription>,
    /// 0-RTT secret (`c e traffic`) to hand to QUIC, and its suite.
    pub(crate) zero_rtt_key: Option<(CipherSuite, SecretBytes)>,
    /// 0-RTT context: selected transport parameters (server:
    /// placed in tickets and compared on resumption).
    pub(crate) zero_rtt_context: Vec<u8>,
    /// DTLS (not QUIC) messages mode: no transport parameters
    /// and no mandatory ALPN, DTLS versions on the wire.
    pub(crate) dtls: bool,
    /// DTLS 1.2: first `message_seq` of the transcript (1 after a
    /// `HelloVerifyRequest`).
    pub(crate) dtls12: Option<u16>,
    /// DTLS 1.2: sending protection enabled by our
    /// `ChangeCipherSpec` (epoch 1), to hand to the DTLS layer.
    pub(crate) dtls12_write: Option<crate::record::RecordCipher>,
    /// DTLS 1.2: receiving protection to enable at the peer's
    /// `ChangeCipherSpec`.
    pub(crate) dtls12_read: Option<crate::record::RecordCipher>,
    /// DTLS: connection ID we want to receive (RFC 9146 `connection_id`
    /// extension, decisions.md §1.35); `None`: extension not offered
    /// (client) or not accepted (server).
    pub(crate) cid_own: Option<Vec<u8>>,
    /// DTLS: connection ID the peer wants to receive, once both sides
    /// sent the extension (CIDs negotiated); `None`: not negotiated.
    pub(crate) cid_peer: Option<Vec<u8>>,
}

impl QuicTls {
    /// Fresh state with the local transport parameters.
    pub(crate) fn new(local_params: Vec<u8>) -> Self {
        Self {
            local_params,
            write_level: Some(Level::Initial),
            read_level: Some(Level::Initial),
            ..Self::default()
        }
    }
}
