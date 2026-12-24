//! I/O-free DTLS 1.3 (RFC 9147) and hardened DTLS 1.2 (RFC 6347), on top of
//! the TLS handshake in "messages" mode (like QUIC: decisions.md
//! §1.18, §1.20).
//!
//! DTLS 1.2 ([`DtlsVersion::Dtls12`], TLS 1.2-only configuration):
//! 13-byte headers at every epoch, epoch 1 enabled by
//! `ChangeCipherSpec`, the suite's AEAD (nonce `salt ‖ epoch ‖ number`
//! with AES-GCM, `IV ⊕ epoch ‖ number` with ChaCha20-Poly1305, DTLS
//! associated data), transcript with the DTLS headers (RFC 6347
//! §4.2.6); stateless server-side *cookie* through `HelloVerifyRequest`
//! (HMAC-SHA-256 of the client random and of the peer's address, if the
//! application supplies it, under the server-wide key
//! [`DtlsConfig::cookie_key`] or else a key private to the connection);
//! no ACK: the last handshake flight is
//! retransmitted only if the peer retransmits its own.
//!
//! The caller passes each received datagram ([`DtlsConnection::recv`]),
//! collects the datagrams to emit ([`DtlsConnection::poll_transmit`])
//! and wakes the connection when [`DtlsConnection::timeout`] expires.
//! No socket, no internal clock.
//!
//! - Key schedule: that of TLS 1.3 with the `"dtls13"` label prefix
//!   (§5.9, RFC 9846 §7.1) for every `HKDF-Expand-Label`: handshake and
//!   application secrets, `Finished`, binders, resumption, exporters,
//!   `key` / `iv` / `sn` and `traffic upd`.
//! - Records (§4): plaintext at epoch 0 (`DTLSPlaintext`), then the
//!   unified header `001CSLEE` (no CID, 16-bit number, length
//!   present); the suite's AEAD, nonce = IV ⊕ 64-bit sequence number
//!   of the epoch, associated data = header before encryption of the
//!   number; number encrypted with the `sn_key` mask (§4.2.3: AES-ECB
//!   of one block or ChaCha20, `QuicHeaderProtection` construction from
//!   `crypto-core`, bounded exception of decisions.md §1.19 extended by
//!   §1.20). Anti-replay window of 64 records per epoch (§4.5.1).
//!   Forged records are ignored up to the integrity limit of the key
//!   (2^36 failures, §4.5.3), then the connection closes
//!   (`bad_record_mac`); once the peer protects its records, plaintext
//!   alerts and ACKs are ignored (§4.5.2).
//!   Epochs: 0 (plaintext), 2 (handshake), 3 then 4, 5… (data,
//!   one per `KeyUpdate`); no 0-RTT (epoch 1).
//! - `KeyUpdate` (§8): [`DtlsConnection::key_update`] sends it at the current
//!   epoch; it must be acknowledged, and sending moves to the next
//!   epoch (`traffic upd`) only on its ACK; only one in progress. Received:
//!   next epoch installed for receiving (the last two kept
//!   for late records), ACK, and a response if the peer
//!   requests it. Automatic update before AES-GCM's confidentiality
//!   limit.
//! - Handshake (§5): DTLS header (`message_seq`, fragments) added
//!   to the TLS 1.3 messages; transcript without these fields; in-order
//!   reassembly, early messages kept (bounded), duplicates ignored.
//!   `ClientHello` in version `0xfefc`, empty `legacy_cookie`; return
//!   *cookie* (`HelloRetryRequest`) on the server side if configured (§5.1).
//! - Reliability (§5.8, §7): current flight retransmitted on timeout (1 s,
//!   doubled up to 60 s) or when the peer retransmits an already processed flight;
//!   ACK (type 26) of the handshake records of the client's last
//!   flight and of post-handshake messages; a fully
//!   acknowledged flight is no longer retransmitted.
//! - Application data: one datagram per record
//!   ([`DtlsConnection::send`], [`DtlsConnection::recv_datagram`]), no
//!   reliability (UDP).
//!
//! Validation: `tests/dtls.rs` (handshake, losses, reordering,
//! *cookie*, resumption, replay, tampered records).

use crate::Error;
use crate::alert::{Alert, AlertDescription};
use crate::client::ClientConnection;
use crate::config::{ClientConfig, ServerConfig};
use crate::quic::tls::{KeyChange, Level};
use crate::server::ServerConnection;
use crate::suites::{AeadAlgorithm, CipherSuite};
use crate::ticket::StoredSession;
use crypto_core::aead::{AesGcm, ChaCha20Poly1305, QuicHeaderProtection};
use crypto_core::cipher::Aes;
use crypto_core::secret::SecretArray;
use crypto_core::secret::SecretBytes;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Version offered by the `ClientHello` at the start of `datagram` (a
/// client's first datagram): DTLS 1.3 if `supported_versions` contains
/// `0xfefc`, DTLS 1.2 if the message is complete without it; `None` if this
/// is not a readable plaintext `ClientHello`, or if the first fragment
/// (`ClientHello` larger than the MTU) stops before
/// `supported_versions`. Lets a server that accepts both versions
/// create the right connection.
#[must_use]
pub fn client_hello_version(datagram: &[u8]) -> Option<DtlsVersion> {
    use crate::codec::{LenPrefix, Reader};
    let mut r = Reader::new(datagram);
    // DTLSPlaintext: type, version, epoch, number (48 bits), length.
    if r.u8().ok()? != 22 {
        return None;
    }
    let _version = r.u16().ok()?;
    if r.u16().ok()? != 0 {
        return None;
    }
    let _seq = r.take(6).ok()?;
    let mut rec = r.sub(LenPrefix::U16, 1, 0xffff).ok()?;
    // DTLS message header: type, length, number, fragment.
    if rec.u8().ok()? != 1 {
        return None;
    }
    let len = rec.u24().ok()?;
    let _seq = rec.u16().ok()?;
    if rec.u24().ok()? != 0 {
        return None;
    }
    let fragment = rec.bytes(LenPrefix::U24, 0, 0xff_ffff).ok()?;
    let complete = usize::try_from(len).ok() == Some(fragment.len());
    let mut ch = Reader::new(fragment);
    let _legacy = ch.u16().ok()?;
    let _random = ch.take(32).ok()?;
    let _session_id = ch.bytes(LenPrefix::U8, 0, 32).ok()?;
    let _cookie = ch.bytes(LenPrefix::U8, 0, 255).ok()?;
    let _suites = ch.bytes(LenPrefix::U16, 2, 0xfffe).ok()?;
    let _compression = ch.bytes(LenPrefix::U8, 1, 255).ok()?;
    if ch.is_empty() {
        return Some(DtlsVersion::Dtls12);
    }
    // Fragment: extensions read as long as they are complete.
    let _total = ch.u16().ok()?;
    let mut exts = Reader::new(ch.rest());
    while !exts.is_empty() {
        let (Ok(t), Ok(body)) = (exts.u16(), exts.bytes(LenPrefix::U16, 0, 0xffff)) else {
            break;
        };
        if t == 43 {
            let mut v = Reader::new(body);
            let mut list = v.sub(LenPrefix::U8, 2, 254).ok()?;
            while !list.is_empty() {
                if list.u16().ok()? == DTLS13_WIRE {
                    return Some(DtlsVersion::Dtls13);
                }
            }
        }
    }
    complete.then_some(DtlsVersion::Dtls12)
}

/// Does `datagram` start with a plaintext (epoch 0) handshake record
/// carrying a `ClientHello` or a fragment of one? Lets a server ignore,
/// before any `ClientHello` is accepted, datagrams that cannot start a
/// handshake (garbage, stray records) instead of creating state for them.
#[must_use]
pub fn is_client_hello(datagram: &[u8]) -> bool {
    use crate::codec::{LenPrefix, Reader};
    let mut r = Reader::new(datagram);
    let header = (|| {
        // DTLSPlaintext: type, version, epoch, number (48 bits), length.
        let typ = r.u8().ok()?;
        let _version = r.u16().ok()?;
        let epoch = r.u16().ok()?;
        let _seq = r.take(6).ok()?;
        let mut rec = r.sub(LenPrefix::U16, 1, 0xffff).ok()?;
        Some((typ, epoch, rec.u8().ok()?))
    })();
    header == Some((22, 0, 1))
}

/// Message number and `random` of the `ClientHello` whose first fragment
/// (offset 0) starts `datagram` (plaintext, epoch 0); `None` otherwise. A
/// server uses it before accepting a `ClientHello`: message number 0 with a
/// new `random` is a new start (not a retransmission), number 1 answers
/// its `HelloRetryRequest` / `HelloVerifyRequest`.
#[must_use]
pub fn client_hello_start(datagram: &[u8]) -> Option<(u16, [u8; 32])> {
    use crate::codec::{LenPrefix, Reader};
    let mut r = Reader::new(datagram);
    if r.u8().ok()? != 22 {
        return None;
    }
    let _version = r.u16().ok()?;
    if r.u16().ok()? != 0 {
        return None;
    }
    let _seq = r.take(6).ok()?;
    let mut rec = r.sub(LenPrefix::U16, 1, 0xffff).ok()?;
    if rec.u8().ok()? != 1 {
        return None;
    }
    let _len = rec.u24().ok()?;
    let message_seq = rec.u16().ok()?;
    if rec.u24().ok()? != 0 {
        return None;
    }
    let fragment = rec.bytes(LenPrefix::U24, 34, 0xff_ffff).ok()?;
    let random = <[u8; 32]>::try_from(fragment.get(2..34)?).ok()?;
    Some((message_seq, random))
}

/// Version DTLS 1.2 (champ `legacy_record_version`).
pub const DTLS12_WIRE: u16 = 0xfefd;

/// DTLS 1.3 version (`supported_versions`).
pub const DTLS13_WIRE: u16 = 0xfefc;

/// ACK content type (§7).
const CT_ACK: u8 = 26;
/// `change_cipher_spec` content type (DTLS 1.2).
const CT_CCS: u8 = 20;
/// `hello_verify_request` message type (DTLS 1.2).
const HELLO_VERIFY_REQUEST: u8 = 3;
/// Maximum number of `HelloVerifyRequest`s accepted by the client.
const MAX_HELLO_VERIFY: u8 = 3;
/// Alert content type.
const CT_ALERT: u8 = 21;
/// Handshake content type.
const CT_HANDSHAKE: u8 = 22;
/// Application data content type.
const CT_APP: u8 = 23;

/// Size of the `DTLSPlaintext` header.
const PLAIN_HEADER: usize = 13;
/// Size of the emitted unified header (`001 0 1 1 EE`, 16-bit number,
/// length).
const UNIFIED_HEADER: usize = 5;
/// Size of the DTLS handshake message header.
const HS_HEADER: usize = 12;
/// AEAD tag size.
const TAG: usize = 16;
/// Maximum number of early handshake messages kept.
const MAX_FUTURE_MESSAGES: usize = 16;
/// Longest accepted handshake message.
const MAX_MESSAGE: usize = 64 * 1024;
/// Largest number of received application datagrams not yet read.
const MAX_APP_QUEUE: usize = 256;
/// Type of the `KeyUpdate` message.
const KEY_UPDATE: u8 = 24;
/// AES-GCM records protected under one key before an automatic
/// update (confidentiality limit 2^23, RFC 9147 §4.5.3).
const AUTO_KEY_UPDATE: u64 = (1 << 23) - (1 << 16);
/// ACK entries kept after the handshake.
const MAX_ACK_LIST: usize = 32;
/// Records failing authentication accepted under one receive key
/// (integrity limit, RFC 9147 §4.5.3: 2^36 for AES-GCM and
/// ChaCha20-Poly1305); beyond it the connection is closed.
const INTEGRITY_LIMIT: u64 = 1 << 36;

/// DTLS version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DtlsVersion {
    /// DTLS 1.3 (RFC 9147).
    #[default]
    Dtls13,
    /// Hardened DTLS 1.2 (RFC 6347), on a TLS 1.2-only configuration.
    Dtls12,
}

/// Parameters of a DTLS connection.
#[derive(Debug, Clone)]
pub struct DtlsConfig {
    /// Version.
    pub version: DtlsVersion,
    /// Maximum size of emitted datagrams (PMTU supplied by the
    /// application).
    pub mtu: usize,
    /// Initial retransmission delay.
    pub initial_timeout: Duration,
    /// Maximum retransmission delay.
    pub max_timeout: Duration,
    /// Maximum duration of the handshake.
    pub handshake_timeout: Duration,
    /// Server: return *cookie* through `HelloRetryRequest` (§5.1), or
    /// through `HelloVerifyRequest` in DTLS 1.2.
    pub cookie: bool,
    /// DTLS 1.2 server: *cookie* key shared by every connection of the
    /// server, so that a `ClientHello` carrying a valid *cookie* is
    /// accepted by a connection object created on its receipt (truly
    /// stateless verification, `DTLSv1_listen`). Bind the *cookie* to the
    /// peer with [`DtlsConnection::set_cookie_context`]; rotate the key by
    /// replacing it in the configuration. `None`: random key private to
    /// the connection (the `HelloVerifyRequest` and the next
    /// `ClientHello` must reach the same object).
    pub cookie_key: Option<Arc<DtlsCookieKey>>,
}

/// Server-wide DTLS 1.2 *cookie* key (HMAC-SHA-256), wiped on release,
/// redacted `Debug`.
pub struct DtlsCookieKey(SecretArray<32>);

impl DtlsCookieKey {
    /// Random key.
    ///
    /// # Errors
    ///
    /// Random generator unavailable.
    pub fn generate() -> Result<Self, Error> {
        let mut k = SecretArray::<32>::zeroed();
        crypto_core::rand::bytes(k.expose_secret_mut())?;
        Ok(Self(k))
    }
}

impl core::fmt::Debug for DtlsCookieKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DtlsCookieKey(..)")
    }
}

/// Longest *cookie* context ([`DtlsConnection::set_cookie_context`]).
const MAX_COOKIE_CONTEXT: usize = 64;

impl Default for DtlsConfig {
    fn default() -> Self {
        Self {
            version: DtlsVersion::Dtls13,
            mtu: 1200,
            initial_timeout: Duration::from_secs(1),
            max_timeout: Duration::from_secs(60),
            handshake_timeout: Duration::from_secs(60),
            cookie: true,
            cookie_key: None,
        }
    }
}

/// AEAD context of a record key.
enum Aead {
    /// AES-GCM (128 or 256 bits).
    Gcm(Box<AesGcm>),
    /// ChaCha20-Poly1305.
    ChaCha(ChaCha20Poly1305),
}

/// AEAD key of a DTLS 1.3 epoch: nonce = IV ⊕ 64-bit number
/// (RFC 9147 §4), refused beyond the confidentiality limit (RFC 9147
/// §4.5.3: 2^23 records with AES-GCM).
struct RecordKey {
    /// AEAD context (key wiped on release by `crypto-core`).
    aead: Aead,
    /// Algorithm.
    alg: AeadAlgorithm,
    /// IV.
    iv: SecretArray<12>,
    /// Protected records.
    sealed: u64,
    /// Records that failed authentication (RFC 9147 §4.5.3).
    forged: u64,
}

impl RecordKey {
    /// Key `key` and IV `iv` for `alg`.
    fn new(alg: AeadAlgorithm, key: &[u8], iv: &[u8]) -> Result<Self, Error> {
        if key.len() != alg.key_len() {
            return Err(Error::internal("DTLS key size"));
        }
        let iv: [u8; 12] = iv
            .try_into()
            .map_err(|_| Error::internal("taille d'IV DTLS"))?;
        let aead = match alg {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => {
                Aead::Gcm(Box::new(AesGcm::new(Aes::new(key)?)))
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let k =
                    <&[u8; 32]>::try_from(key).map_err(|_| Error::internal("ChaCha20 key size"))?;
                Aead::ChaCha(ChaCha20Poly1305::new(k))
            }
        };
        Ok(Self {
            aead,
            alg,
            iv: SecretArray::new(iv),
            sealed: 0,
            forged: 0,
        })
    }

    /// Nonce of the record `seq`.
    fn nonce(&self, seq: u64) -> SecretArray<12> {
        let mut n = *self.iv.expose_secret();
        for (b, p) in n.iter_mut().skip(4).zip(seq.to_be_bytes()) {
            *b ^= p;
        }
        SecretArray::new(n)
    }

    /// Encrypts `payload` in place (associated data `header`); returns the
    /// tag.
    fn seal(&mut self, seq: u64, header: &[u8], payload: &mut [u8]) -> Result<[u8; TAG], Error> {
        let limit = match self.alg {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => 1 << 23,
            AeadAlgorithm::ChaCha20Poly1305 => u64::MAX,
        };
        if self.sealed >= limit {
            return Err(Error::internal("DTLS key confidentiality limit"));
        }
        let nonce = self.nonce(seq);
        let tag = match &self.aead {
            Aead::Gcm(g) => g.seal_in_place(nonce.expose_secret(), header, payload)?,
            Aead::ChaCha(c) => c.seal_in_place(nonce.expose_secret(), header, payload)?,
        };
        self.sealed += 1;
        Ok(tag)
    }

    /// Verifies and decrypts `payload` (ciphertext ‖ tag) in place; returns the
    /// plaintext length.
    fn open(&mut self, seq: u64, header: &[u8], payload: &mut [u8]) -> Result<usize, Error> {
        let n = payload
            .len()
            .checked_sub(TAG)
            .ok_or(Error::decode("DTLS record too short"))?;
        let (ct, tag) = payload.split_at_mut(n);
        let tag: [u8; TAG] = (&*tag).try_into().map_err(|_| Error::decode("tag"))?;
        let nonce = self.nonce(seq);
        let r = match &self.aead {
            Aead::Gcm(g) => g.open_in_place(nonce.expose_secret(), header, ct, &tag),
            Aead::ChaCha(c) => c.open_in_place(nonce.expose_secret(), header, ct, &tag),
        };
        if r.is_err() {
            self.forged = self.forged.saturating_add(1);
            return Err(Error::protocol(
                AlertDescription::BadRecordMac,
                "unauthenticated DTLS record",
            ));
        }
        Ok(n)
    }
}

/// Keys of one epoch in one direction.
struct EpochKeys {
    /// Payload protection.
    packet: RecordKey,
    /// Record number mask.
    sn: QuicHeaderProtection,
    /// Next number (sending).
    next: u64,
    /// Largest number received and anti-replay window (bit i: `max - i`).
    window: Option<(u64, u64)>,
}

impl EpochKeys {
    /// Keys derived from the traffic secret (RFC 9147 §4.2.3: `sn`; labels
    /// prefixed with `"dtls13"`, RFC 9147 §5.9).
    fn derive(suite: CipherSuite, secret: &[u8]) -> Result<Self, Error> {
        let alg = suite.aead();
        let hash = suite.hash();
        let expand = |label: &[u8], len: usize| -> Result<SecretBytes, Error> {
            let mut out = SecretBytes::zeroed(len);
            crypto_core::kdf::tls13_expand_label(
                hash,
                secret,
                crate::key_schedule::DTLS13_PREFIX,
                label,
                &[],
                out.expose_secret_mut(),
            )?;
            Ok(out)
        };
        let key = expand(b"key", alg.key_len())?;
        let iv = expand(b"iv", 12)?;
        let sn_key = expand(b"sn", alg.key_len())?;
        let sn = match alg {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => {
                QuicHeaderProtection::aes(sn_key.expose_secret())?
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let k = <&[u8; 32]>::try_from(sn_key.expose_secret())
                    .map_err(|_| Error::internal("sn_key"))?;
                QuicHeaderProtection::chacha20(k)
            }
        };
        Ok(Self {
            packet: RecordKey::new(alg, key.expose_secret(), iv.expose_secret())?,
            sn,
            next: 0,
            window: None,
        })
    }

    /// Full number closest to `expected` whose 16 low-order bits
    /// equal `low` (§4.2.2).
    fn reconstruct(&self, low: u16) -> u64 {
        let expected = self.window.map_or(0, |(m, _)| m.saturating_add(1));
        let win = 1u64 << 16;
        let candidate = (expected & !(win - 1)) | u64::from(low);
        if candidate + win / 2 <= expected {
            candidate + win
        } else if candidate > expected + win / 2 && candidate >= win {
            candidate - win
        } else {
            candidate
        }
    }
}

/// Number `seq` already received (or too old) for the window `window`
/// (largest number, bit i: `max - i` received)?
fn replayed(window: Option<(u64, u64)>, seq: u64) -> bool {
    match window {
        None => false,
        Some((max, bits)) => seq <= max && (max - seq >= 64 || bits & (1u64 << (max - seq)) != 0),
    }
}

/// Records the receipt of `seq` in `window`.
fn mark(window: &mut Option<(u64, u64)>, seq: u64) {
    *window = Some(match *window {
        None => (seq, 1),
        Some((max, bits)) if seq > max => {
            let shift = seq - max;
            let bits = if shift >= 64 { 0 } else { bits << shift };
            (seq, bits | 1)
        }
        Some((max, bits)) => (max, bits | (1u64 << (max - seq).min(63))),
    });
}

/// Handshake message of the current flight.
struct OutMessage {
    /// Sending epoch.
    epoch: u16,
    /// `message_seq`.
    seq: u16,
    /// TLS message (4-byte header included).
    msg: Vec<u8>,
    /// Records of its last emission `(epoch, number)`.
    records: Vec<(u16, u64)>,
    /// Acknowledged.
    acked: bool,
    /// DTLS 1.2: `ChangeCipherSpec` (no message).
    ccs: bool,
}

/// Message being reassembled.
struct Reassembly {
    /// Type.
    typ: u8,
    /// Body.
    body: Vec<u8>,
    /// Bytes received (intervals merged simply with a mask).
    have: Vec<bool>,
    /// Receiving epoch.
    epoch: u16,
}

/// TLS side.
enum Tls {
    /// Client.
    Client(Box<ClientConnection>),
    /// Server.
    Server(Box<ServerConnection>),
}

/// Calls `$e` on the TLS connection, whatever the side.
macro_rules! tls {
    ($s:expr, $t:ident => $e:expr) => {
        match $s {
            Tls::Client($t) => $e,
            Tls::Server($t) => $e,
        }
    };
}

/// Connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsState {
    /// Handshake in progress.
    Handshake,
    /// Established.
    Established,
    /// Closed (by the peer, locally or on error).
    Closed,
}

/// DTLS 1.3 connection.
pub struct DtlsConnection {
    /// TLS side (messages mode).
    tls: Tls,
    /// Parameters.
    config: DtlsConfig,
    /// State.
    state: DtlsState,
    /// Fatal error.
    error: Option<Error>,
    /// Sending keys per epoch (2, 3).
    tx: BTreeMap<u16, EpochKeys>,
    /// Receiving keys per epoch (2, 3).
    rx: BTreeMap<u16, EpochKeys>,
    /// Current sending epoch.
    tx_epoch: u16,
    /// Next plaintext record number (epoch 0, sending).
    plain_next: u64,
    /// Epoch 0 anti-replay window.
    plain_window: Option<(u64, u64)>,
    /// Next `message_seq` to emit.
    next_send_seq: u16,
    /// Next expected `message_seq`.
    next_recv_seq: u16,
    /// Current flight.
    flight: Vec<OutMessage>,
    /// The current flight is waiting to be (re)transmitted.
    flight_pending: bool,
    /// Retransmission deadline.
    retransmit_at: Option<Instant>,
    /// Current retransmission delay.
    rto: Duration,
    /// Received messages being reassembled or early.
    incoming: BTreeMap<u16, Reassembly>,
    /// Handshake records of the incoming flight to acknowledge.
    ack_list: Vec<(u16, u64)>,
    /// ACK to emit.
    ack_pending: bool,
    /// Alert to emit (then closure).
    alert_pending: Option<AlertDescription>,
    /// Datagrams to emit (application data).
    app_out: VecDeque<Vec<u8>>,
    /// Received application datagrams.
    app_in: VecDeque<Vec<u8>>,
    /// End of the time allowed for the handshake.
    deadline: Instant,
    /// `close_notify` received.
    peer_closed: bool,
    /// DTLS 1.2.
    v12: bool,
    /// DTLS 1.2, server: configuration (TLS connection created at the
    /// `ClientHello` with a valid *cookie*).
    server12: Option<Arc<ServerConfig>>,
    /// DTLS 1.2, server: *cookie* key (wiped on release).
    cookie_key: SecretArray<32>,
    /// DTLS 1.2, server: peer context bound into the *cookie* (address).
    cookie_context: Vec<u8>,
    /// DTLS 1.2: epoch 1 sending protection.
    tx12: Option<crate::record::RecordCipher>,
    /// DTLS 1.2: next epoch 1 sending number.
    tx12_next: u64,
    /// DTLS 1.2: epoch 1 receiving protection.
    rx12: Option<crate::record::RecordCipher>,
    /// DTLS 1.2: epoch 1 anti-replay window.
    rx12_window: Option<(u64, u64)>,
    /// DTLS 1.2, client: `HelloVerifyRequest`s received.
    hello_verify: u8,
    /// Current application traffic secrets (`KeyUpdate`).
    app_secrets: Option<AppSecrets>,
    /// Our `KeyUpdate` is waiting for its ACK.
    ku_in_flight: bool,
    /// The peer requested a `KeyUpdate` in return.
    ku_reply: bool,
    /// Integrity limit of a receive key reached (RFC 9147 §4.5.3).
    integrity_exceeded: bool,
}

/// Current application traffic secrets in both directions.
struct AppSecrets {
    /// Suite (hash function of the derivations).
    suite: CipherSuite,
    /// Sending.
    tx: Option<SecretBytes>,
    /// Receiving.
    rx: Option<SecretBytes>,
}

/// Next traffic secret (RFC 9846 §7.2: `traffic upd`, `"dtls13"` label
/// prefix of RFC 9147 §5.9).
fn next_secret(suite: CipherSuite, secret: &SecretBytes) -> Result<SecretBytes, Error> {
    let hash = suite.hash();
    let mut out = SecretBytes::zeroed(hash.output_len());
    crypto_core::kdf::tls13_expand_label(
        hash,
        secret.expose_secret(),
        crate::key_schedule::DTLS13_PREFIX,
        b"traffic upd",
        &[],
        out.expose_secret_mut(),
    )?;
    Ok(out)
}

impl core::fmt::Debug for DtlsConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DtlsConnection")
            .field("state", &self.state)
            .field("tx_epoch", &self.tx_epoch)
            .finish_non_exhaustive()
    }
}

impl DtlsConnection {
    /// Common connection.
    fn common(tls: Tls, config: DtlsConfig, now: Instant) -> Self {
        let rto = config.initial_timeout;
        let deadline = now + config.handshake_timeout;
        Self {
            tls,
            config,
            state: DtlsState::Handshake,
            error: None,
            tx: BTreeMap::new(),
            rx: BTreeMap::new(),
            tx_epoch: 0,
            plain_next: 0,
            plain_window: None,
            next_send_seq: 0,
            next_recv_seq: 0,
            flight: Vec::new(),
            flight_pending: false,
            retransmit_at: None,
            rto,
            incoming: BTreeMap::new(),
            ack_list: Vec::new(),
            ack_pending: false,
            alert_pending: None,
            app_out: VecDeque::new(),
            app_in: VecDeque::new(),
            deadline,
            peer_closed: false,
            v12: false,
            server12: None,
            cookie_key: SecretArray::zeroed(),
            cookie_context: Vec::new(),
            tx12: None,
            tx12_next: 0,
            rx12: None,
            rx12_window: None,
            hello_verify: 0,
            app_secrets: None,
            ku_in_flight: false,
            ku_reply: false,
            integrity_exceeded: false,
        }
    }

    /// Application data epoch.
    const fn app_epoch(&self) -> u16 {
        if self.v12 { 1 } else { 3 }
    }

    /// Client to `server_name`, with possible resumption of `session`.
    ///
    /// # Errors
    ///
    /// Configuration refused (TLS 1.2 enabled, MTU too small), invalid
    /// name, random unavailable.
    pub fn client(
        config: Arc<ClientConfig>,
        server_name: &str,
        dtls: DtlsConfig,
        session: Option<StoredSession>,
        now: Instant,
    ) -> Result<Self, Error> {
        check_mtu(&dtls)?;
        let v12 = dtls.version == DtlsVersion::Dtls12;
        let tls = if v12 {
            ClientConnection::new_dtls12(config, server_name, session)?
        } else {
            ClientConnection::new_dtls(config, server_name, session)?
        };
        let mut c = Self::common(Tls::Client(Box::new(tls)), dtls, now);
        c.v12 = v12;
        c.drain_tls(now)?;
        Ok(c)
    }

    /// Server (one connection per peer: the application routes the
    /// datagrams by address).
    ///
    /// # Errors
    ///
    /// Configuration refused (TLS 1.2 enabled, MTU too small), random
    /// unavailable.
    pub fn server(
        config: Arc<ServerConfig>,
        dtls: DtlsConfig,
        now: Instant,
    ) -> Result<Self, Error> {
        check_mtu(&dtls)?;
        if dtls.version == DtlsVersion::Dtls12 {
            // Provisional TLS connection: replaced at the selected ClientHello.
            let tls = ServerConnection::new_dtls12(Arc::clone(&config), 0)?;
            let mut c = Self::common(Tls::Server(Box::new(tls)), dtls, now);
            c.v12 = true;
            c.server12 = Some(config);
            match c.config.cookie_key.as_deref() {
                Some(k) => c.cookie_key = k.0.duplicate(),
                None => crypto_core::rand::bytes(c.cookie_key.expose_secret_mut())?,
            }
            return Ok(c);
        }
        let tls = ServerConnection::new_dtls(config, dtls.cookie)?;
        Ok(Self::common(Tls::Server(Box::new(tls)), dtls, now))
    }

    /// DTLS 1.2 server: binds the *cookie* to `context` (the peer's
    /// address, encoded by the application, at most 64 bytes), so that a
    /// *cookie* obtained from one address is refused from another one.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: context too long, or `ClientHello`
    /// already accepted.
    pub fn set_cookie_context(&mut self, context: &[u8]) -> Result<(), Error> {
        if context.len() > MAX_COOKIE_CONTEXT || (self.v12 && self.server12.is_none()) {
            return Err(Error::InvalidConfig("DTLS: invalid cookie context"));
        }
        context.clone_into(&mut self.cookie_context);
        Ok(())
    }

    // ----- Accessors -----

    /// State.
    #[must_use]
    pub const fn state(&self) -> DtlsState {
        self.state
    }

    /// Established?
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.state == DtlsState::Established
    }

    /// Closed?
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state == DtlsState::Closed
    }

    /// Fatal error.
    #[must_use]
    pub const fn error(&self) -> Option<&Error> {
        self.error.as_ref()
    }

    /// `close_notify` received?
    #[must_use]
    pub const fn peer_has_closed(&self) -> bool {
        self.peer_closed
    }

    /// Selected ALPN protocol.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        tls!(&self.tls, t => t.alpn_protocol())
    }

    /// Negotiated suite.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        tls!(&self.tls, t => t.cipher_suite())
    }

    /// Key exchange group.
    #[must_use]
    pub fn key_exchange_group(&self) -> Option<crate::kx::NamedGroup> {
        tls!(&self.tls, t => t.key_exchange_group())
    }

    /// The peer's certificates.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        tls!(&self.tls, t => t.peer_certificates())
    }

    /// The peer's raw public key (RFC 7250, DTLS 1.3).
    #[must_use]
    pub fn peer_raw_public_key(&self) -> Option<&[u8]> {
        tls!(&self.tls, t => t.peer_raw_public_key())
    }

    /// Negotiated server certificate type (RFC 7250).
    #[must_use]
    pub fn server_certificate_type(&self) -> crate::rpk::CertificateType {
        tls!(&self.tls, t => t.server_certificate_type())
    }

    /// Negotiated client certificate type (RFC 7250).
    #[must_use]
    pub fn client_certificate_type(&self) -> crate::rpk::CertificateType {
        tls!(&self.tls, t => t.client_certificate_type())
    }

    /// Scheme of the peer's verified signature.
    #[must_use]
    pub fn peer_signature_scheme(&self) -> Option<crate::sigs::SignatureScheme> {
        tls!(&self.tls, t => t.peer_signature_scheme())
    }

    /// Scheme of our signature.
    #[must_use]
    pub fn local_signature_scheme(&self) -> Option<crate::sigs::SignatureScheme> {
        tls!(&self.tls, t => t.local_signature_scheme())
    }

    /// Resumed with a ticket?
    #[must_use]
    pub fn is_resumed(&self) -> bool {
        tls!(&self.tls, t => t.is_resumed())
    }

    /// Server name received (server).
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        match &self.tls {
            Tls::Server(s) => s.server_name(),
            Tls::Client(_) => None,
        }
    }

    /// Server: a `ClientHello` has been selected (*cookie* checked if it
    /// is required) and the handshake has started with this client;
    /// before that, no state is kept for it (`DTLSv1_listen`). Always
    /// false for a client.
    #[must_use]
    pub fn hello_accepted(&self) -> bool {
        match &self.tls {
            Tls::Client(_) => false,
            Tls::Server(_) if self.v12 => self.server12.is_none(),
            // DTLS 1.3: the ServerHello installs the epoch 2 keys.
            Tls::Server(_) => self.tx_epoch >= 2 || self.state != DtlsState::Handshake,
        }
    }

    /// Connection version.
    #[must_use]
    pub const fn version(&self) -> DtlsVersion {
        if self.v12 {
            DtlsVersion::Dtls12
        } else {
            DtlsVersion::Dtls13
        }
    }

    /// Expected deferred operation (verification of the peer's certificate
    /// by the caller, module [`crate::step`]); while there is one,
    /// the handshake does not advance (received datagrams are kept).
    #[must_use]
    pub fn pending_operation(&self) -> Option<crate::step::PendingOperation<'_>> {
        if self.state == DtlsState::Closed {
            return None;
        }
        tls!(&self.tls, t => t.pending_operation())
    }

    /// Completes the deferred operation and resumes the handshake.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if no operation of this type is
    /// expected (nothing is changed); otherwise a fatal error (the connection
    /// emits its alert and closes).
    pub fn complete_operation(
        &mut self,
        now: Instant,
        completion: crate::step::Completion,
    ) -> Result<(), Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        match tls!(&mut self.tls, t => t.complete_operation(completion)) {
            Ok(()) => {}
            Err(e @ Error::InvalidConfig(_)) => return Err(e),
            Err(e) => {
                self.fail(e);
                return Err(e);
            }
        }
        if let Err(e) = self.drive_tls(now) {
            self.fail(e);
            return Err(e);
        }
        Ok(())
    }

    /// Client: received sessions (tickets).
    pub fn take_sessions(&mut self) -> Vec<StoredSession> {
        match &mut self.tls {
            Tls::Client(c) => c.take_sessions(),
            Tls::Server(_) => Vec::new(),
        }
    }

    /// Keying material exporter (RFC 8446 §7.5).
    ///
    /// # Errors
    ///
    /// Handshake not finished, invalid label.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        tls!(&self.tls, t => t.export_keying_material(label, context, out))
    }

    // ----- Application data -----

    /// Emits `data` in one record (one datagram), after the
    /// handshake.
    ///
    /// # Errors
    ///
    /// Connection not established or closed, data too large for the MTU.
    pub fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.state != DtlsState::Established {
            return Err(Error::InvalidConfig("DTLS: connection not established"));
        }
        if data.len() + UNIFIED_HEADER + 1 + TAG > self.config.mtu {
            return Err(Error::InvalidConfig("DTLS: data too large for the MTU"));
        }
        let mut out = Vec::new();
        self.seal_record(CT_APP, data, &mut out)?;
        self.app_out.push_back(out);
        let sealed = self.tx.get(&self.tx_epoch).map_or(0, |k| k.packet.sealed);
        if !self.v12 && sealed >= AUTO_KEY_UPDATE && self.key_update_possible() {
            self.key_update(false)?;
        }
        Ok(())
    }

    /// Current sending epoch (3 after the handshake in DTLS 1.3,
    /// plus one per acknowledged `KeyUpdate`).
    #[must_use]
    pub const fn write_epoch(&self) -> u16 {
        self.tx_epoch
    }

    /// Can a `KeyUpdate` be sent (DTLS 1.3 established, no message
    /// awaiting an ACK)?
    fn key_update_possible(&self) -> bool {
        !self.v12
            && self.state == DtlsState::Established
            && !self.ku_in_flight
            && self.flight.iter().all(|m| m.acked)
            && self.app_secrets.as_ref().is_some_and(|a| a.tx.is_some())
    }

    /// Sends a `KeyUpdate` (RFC 9147 §8); `request_peer` asks the peer
    /// to update its own keys. Sending moves to the next epoch
    /// when the peer acknowledges it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: DTLS 1.2, connection not established, previous
    /// message (including a `KeyUpdate`) not yet acknowledged, epochs
    /// exhausted.
    pub fn key_update(&mut self, request_peer: bool) -> Result<(), Error> {
        if !self.key_update_possible() {
            return Err(Error::InvalidConfig(
                "KeyUpdate: DTLS 1.3 established with no message awaiting an ACK",
            ));
        }
        if self.tx_epoch >= u16::MAX - 1 {
            return Err(Error::InvalidConfig("KeyUpdate: epochs exhausted"));
        }
        self.clear_flight();
        self.flight.push(OutMessage {
            epoch: self.tx_epoch,
            seq: self.next_send_seq,
            msg: vec![KEY_UPDATE, 0, 0, 1, u8::from(request_peer)],
            records: Vec::new(),
            acked: false,
            ccs: false,
        });
        self.next_send_seq = self.next_send_seq.wrapping_add(1);
        self.flight_pending = true;
        self.ku_in_flight = true;
        Ok(())
    }

    /// Our `KeyUpdate` acknowledged: sending at the next epoch.
    fn key_update_acked(&mut self) -> Result<(), Error> {
        let Some(a) = self.app_secrets.as_mut() else {
            return Err(Error::internal("application secrets absent"));
        };
        let cur = a.tx.as_ref().ok_or(Error::internal("sending secret"))?;
        let next = next_secret(a.suite, cur)?;
        let keys = EpochKeys::derive(a.suite, next.expose_secret())?;
        a.tx = Some(next);
        let old = self.tx_epoch;
        self.tx_epoch = old + 1;
        self.tx.insert(self.tx_epoch, keys);
        self.tx.remove(&old);
        self.ku_in_flight = false;
        self.clear_flight();
        Ok(())
    }

    /// `KeyUpdate` received at epoch `epoch`: receiving at the next epoch.
    fn key_update_received(&mut self, epoch: u16, body: &[u8]) -> Result<(), Error> {
        if self.state != DtlsState::Established || epoch < 3 {
            return Err(Error::unexpected(
                "KeyUpdate before the end of the handshake",
            ));
        }
        let request = match body {
            [0] => false,
            [1] => true,
            [_] => return Err(Error::illegal("KeyUpdate: unknown value")),
            _ => return Err(Error::decode("KeyUpdate : longueur")),
        };
        if self.rx.keys().next_back().is_some_and(|&e| e != epoch) || epoch >= u16::MAX - 1 {
            return Err(Error::illegal("KeyUpdate outside the current epoch"));
        }
        let Some(a) = self.app_secrets.as_mut() else {
            return Err(Error::internal("application secrets absent"));
        };
        let cur = a.rx.as_ref().ok_or(Error::internal("receiving secret"))?;
        let next = next_secret(a.suite, cur)?;
        let keys = EpochKeys::derive(a.suite, next.expose_secret())?;
        a.rx = Some(next);
        self.rx.insert(epoch + 1, keys);
        while self.rx.len() > 2 {
            let Some(&old) = self.rx.keys().next() else {
                break;
            };
            self.rx.remove(&old);
        }
        self.ku_reply |= request;
        Ok(())
    }

    /// Response to the `KeyUpdate` requested by the peer, as soon as it can be sent.
    fn reply_key_update(&mut self) -> Result<(), Error> {
        if self.ku_reply && self.key_update_possible() {
            self.ku_reply = false;
            self.key_update(false)?;
        }
        Ok(())
    }

    /// Next received application datagram.
    pub fn recv_datagram(&mut self) -> Option<Vec<u8>> {
        self.app_in.pop_front()
    }

    /// Closes the connection (`close_notify`).
    pub fn close(&mut self) {
        if self.state != DtlsState::Closed && self.alert_pending.is_none() {
            self.alert_pending = Some(AlertDescription::CloseNotify);
        }
    }

    // ----- Receiving -----

    /// Processes a received datagram.
    pub fn recv(&mut self, now: Instant, datagram: &[u8]) {
        if self.state == DtlsState::Closed {
            return;
        }
        let mut at = 0;
        let mut handshake = false;
        while at < datagram.len() {
            let rest = datagram.get(at..).unwrap_or_default();
            let Some((used, rec)) = self.open_record(rest) else {
                break;
            };
            at += used.max(1);
            if self.integrity_exceeded {
                self.fail(Error::protocol(
                    AlertDescription::BadRecordMac,
                    "DTLS integrity limit reached (RFC 9147 §4.5.3)",
                ));
                return;
            }
            if let Some((typ, epoch, seq, payload)) = rec {
                match self.handle_record(now, typ, epoch, seq, &payload) {
                    Ok(h) => handshake |= h,
                    Err(e) => {
                        self.fail(e);
                        return;
                    }
                }
            }
            if self.state == DtlsState::Closed {
                return;
            }
        }
        if handshake && let Err(e) = self.drive_tls(now) {
            self.fail(e);
            return;
        }
        if let Err(e) = self.reply_key_update() {
            self.fail(e);
        }
    }

    /// Splits and unprotects the record at the start of `buf`: size
    /// consumed and `(type, epoch, number, content)` (absent if
    /// the record is to be ignored); `None`: rest of the datagram
    /// unreadable.
    #[allow(clippy::type_complexity)]
    fn open_record(&mut self, buf: &[u8]) -> Option<(usize, Option<(u8, u16, u64, Vec<u8>)>)> {
        let first = *buf.first()?;
        if first & 0xe0 == 0x20 {
            // Unified header.
            if first & 0x10 != 0 {
                return None; // CID not negotiated
            }
            let long_seq = first & 0x08 != 0;
            let has_len = first & 0x04 != 0;
            let ee = u16::from(first & 3);
            let seq_len = if long_seq { 2 } else { 1 };
            let hdr_len = 1 + seq_len + if has_len { 2 } else { 0 };
            let body_len = if has_len {
                let l = buf.get(1 + seq_len..3 + seq_len)?;
                usize::from(u16::from_be_bytes([*l.first()?, *l.get(1)?]))
            } else {
                buf.len().checked_sub(hdr_len)?
            };
            let total = hdr_len.checked_add(body_len)?;
            let rec = buf.get(..total)?;
            // Epoch: the most recent receiving one whose 2 bits
            // match (2 or 3).
            let epoch = self.rx.keys().rev().copied().find(|e| e & 3 == ee);
            let Some(epoch) = epoch else {
                return Some((total, None));
            };
            let ct = rec.get(hdr_len..)?;
            if ct.len() < 16 + 1 {
                return Some((total, None));
            }
            let sample = <[u8; 16]>::try_from(ct.get(..16)?).ok()?;
            let k = self.rx.get_mut(&epoch)?;
            let mask = k.sn.mask(&sample);
            let mut header = rec.get(..hdr_len)?.to_vec();
            let low = if long_seq {
                let a = header.get(1).copied()? ^ mask[0];
                let b = header.get(2).copied()? ^ mask[1];
                *header.get_mut(1)? = a;
                *header.get_mut(2)? = b;
                u16::from_be_bytes([a, b])
            } else {
                let a = header.get(1).copied()? ^ mask[0];
                *header.get_mut(1)? = a;
                u16::from(a)
            };
            let seq = if long_seq {
                k.reconstruct(low)
            } else {
                // 8-bit number: reconstructed within a window of 256.
                let expected = k.window.map_or(0, |(m, _)| m + 1);
                let c = (expected & !0xff) | u64::from(low & 0xff);
                if c + 128 <= expected { c + 256 } else { c }
            };
            if replayed(k.window, seq) {
                return Some((total, None));
            }
            let mut payload = ct.to_vec();
            let Ok(n) = k.packet.open(seq, &header, &mut payload) else {
                // Forged records are ignored, up to the integrity limit
                // of the key.
                if k.packet.forged >= INTEGRITY_LIMIT {
                    self.integrity_exceeded = true;
                }
                return Some((total, None));
            };
            mark(&mut k.window, seq);
            payload.truncate(n);
            // DTLSInnerPlaintext: type = last non-zero byte.
            let t = payload.iter().rposition(|&b| b != 0)?;
            let typ = *payload.get(t)?;
            payload.truncate(t);
            return Some((total, Some((typ, epoch, seq, payload))));
        }
        // DTLSPlaintext (epoch 0; DTLS 1.2: all epochs).
        let h = buf.get(..PLAIN_HEADER)?;
        let typ = *h.first()?;
        let epoch = u16::from_be_bytes([*h.get(3)?, *h.get(4)?]);
        let seq = h
            .get(5..11)?
            .iter()
            .fold(0u64, |a, b| (a << 8) | u64::from(*b));
        let len = usize::from(u16::from_be_bytes([*h.get(11)?, *h.get(12)?]));
        let total = PLAIN_HEADER.checked_add(len)?;
        let body = buf.get(PLAIN_HEADER..total)?;
        if self.v12 && epoch == 1 {
            let Some(rx) = self.rx12.as_mut() else {
                return Some((total, None));
            };
            if replayed(self.rx12_window, seq) {
                return Some((total, None));
            }
            let Ok(plain) = rx.open_dtls12((1 << 48) | seq, typ, body) else {
                return Some((total, None));
            };
            mark(&mut self.rx12_window, seq);
            return Some((total, Some((typ, 1, seq, plain))));
        }
        let allowed = if self.v12 {
            matches!(typ, CT_HANDSHAKE | CT_ALERT | CT_CCS)
        } else {
            matches!(typ, CT_HANDSHAKE | CT_ALERT | CT_ACK)
        };
        if epoch != 0 || !allowed {
            return Some((total, None));
        }
        // Once the peer protects its records (DTLS 1.3 epoch 2 keys, DTLS
        // 1.2 after its `ChangeCipherSpec`), an unprotected alert or ACK
        // can only be forged by an off-path attacker: ignored (RFC 9147
        // §4.5.2, RFC 6347 §4.1.2.7), so that it can neither close the
        // connection nor acknowledge a flight.
        if typ != CT_HANDSHAKE && self.peer_protects() {
            return Some((total, None));
        }
        if replayed(self.plain_window, seq) {
            return Some((total, None));
        }
        mark(&mut self.plain_window, seq);
        Some((total, Some((typ, 0, seq, body.to_vec()))))
    }

    /// Does the peer already protect its records (receive keys of
    /// epoch 2 or more in DTLS 1.3, epoch 1 in DTLS 1.2)?
    fn peer_protects(&self) -> bool {
        if self.v12 {
            self.rx12.is_some()
        } else {
            !self.rx.is_empty()
        }
    }

    /// Processes an unprotected record; returns `true` if it contributed
    /// handshake data.
    fn handle_record(
        &mut self,
        now: Instant,
        typ: u8,
        epoch: u16,
        seq: u64,
        payload: &[u8],
    ) -> Result<bool, Error> {
        match typ {
            CT_HANDSHAKE if self.server12.is_some() => {
                self.server12_hello(now, seq, payload)?;
                Ok(false)
            }
            CT_HANDSHAKE => {
                self.handle_handshake(now, epoch, seq, payload)?;
                Ok(true)
            }
            CT_CCS if self.v12 => {
                if payload != [1] {
                    return Err(Error::unexpected("invalid change_cipher_spec"));
                }
                // Preceding messages processed first (pending keys).
                self.drive_tls(now)?;
                let c = tls!(&mut self.tls, t => t.core.dtls12_ccs_received());
                if let Ok(c) = c {
                    self.rx12 = Some(c);
                    self.rx12_window = None;
                }
                Ok(false)
            }
            CT_ACK if !self.v12 => {
                self.handle_ack(payload)?;
                Ok(false)
            }
            CT_ALERT => {
                let alert = Alert::decode(payload)?;
                if alert.description == AlertDescription::CloseNotify {
                    self.peer_closed = true;
                    self.state = DtlsState::Closed;
                    return Ok(false);
                }
                if alert.description == AlertDescription::UserCanceled {
                    return Ok(false);
                }
                self.error = Some(Error::AlertReceived(alert.description));
                self.state = DtlsState::Closed;
                Ok(false)
            }
            CT_APP
                if (epoch == self.app_epoch() || (!self.v12 && epoch > 3))
                    && self.state == DtlsState::Established =>
            {
                if self.app_in.len() < MAX_APP_QUEUE {
                    self.app_in.push_back(payload.to_vec());
                }
                Ok(false)
            }
            // Data before the end of the handshake: ignored (§4.2.1).
            CT_APP => Ok(false),
            _ => Err(Error::unexpected("unknown DTLS record type")),
        }
    }

    /// Handshake fragments of a record.
    fn handle_handshake(
        &mut self,
        now: Instant,
        epoch: u16,
        seq: u64,
        mut payload: &[u8],
    ) -> Result<(), Error> {
        let mut useful = false;
        let mut old = false;
        while !payload.is_empty() {
            let h = payload
                .get(..HS_HEADER)
                .ok_or(Error::decode("truncated DTLS fragment"))?;
            let typ = *h.first().unwrap_or(&0);
            let be = |r: core::ops::Range<usize>| {
                h.get(r)
                    .unwrap_or_default()
                    .iter()
                    .fold(0usize, |a, b| (a << 8) | usize::from(*b))
            };
            let len = be(1..4);
            let mseq = u16::try_from(be(4..6)).unwrap_or(u16::MAX);
            let off = be(6..9);
            let flen = be(9..12);
            let frag = payload
                .get(HS_HEADER..HS_HEADER + flen)
                .ok_or(Error::decode("truncated DTLS fragment"))?;
            payload = payload.get(HS_HEADER + flen..).unwrap_or_default();
            if len > MAX_MESSAGE || off.checked_add(flen).is_none_or(|e| e > len) {
                return Err(Error::decode("inconsistent DTLS fragment"));
            }
            if mseq < self.next_recv_seq {
                old = true;
                continue;
            }
            if usize::from(mseq - self.next_recv_seq) >= MAX_FUTURE_MESSAGES {
                continue;
            }
            let r = self.incoming.entry(mseq).or_insert_with(|| Reassembly {
                typ,
                body: vec![0; len],
                have: vec![false; len],
                epoch,
            });
            if r.typ != typ || r.body.len() != len || r.epoch != epoch {
                return Err(Error::illegal("inconsistent DTLS fragments"));
            }
            if let (Some(dst), Some(mark)) = (
                r.body.get_mut(off..off + flen),
                r.have.get_mut(off..off + flen),
            ) {
                dst.copy_from_slice(frag);
                mark.fill(true);
            }
            useful = true;
        }
        if useful {
            // Receipt of the next flight: ours is implicitly
            // acknowledged (§7), except after the handshake.
            if self.state == DtlsState::Handshake && !self.flight.is_empty() {
                self.clear_flight();
            }
            self.ack_list.push((epoch, seq));
            if self.state == DtlsState::Established && self.ack_list.len() > MAX_ACK_LIST {
                self.ack_list.remove(0);
            }
            self.feed_messages()?;
        } else if old && !self.flight.is_empty() && self.flight.iter().any(|m| !m.acked) {
            // The peer retransmits an already processed flight: ours was lost.
            self.flight_pending = true;
            self.retransmit_at = Some(now);
        } else if old && self.state == DtlsState::Established {
            // Client's last flight or post-handshake message
            // replayed: new ACK.
            self.ack_list.push((epoch, seq));
            self.ack_pending = true;
        }
        Ok(())
    }

    /// Hands complete messages to TLS in order.
    fn feed_messages(&mut self) -> Result<(), Error> {
        while let Some(r) = self.incoming.get(&self.next_recv_seq) {
            if !r.have.iter().all(|&b| b) {
                break;
            }
            let Some(r) = self.incoming.remove(&self.next_recv_seq) else {
                break;
            };
            if self.v12 && r.typ == HELLO_VERIFY_REQUEST {
                self.next_recv_seq = self.next_recv_seq.wrapping_add(1);
                self.hello_verify(&r.body)?;
                continue;
            }
            if !self.v12 && r.typ == KEY_UPDATE {
                self.next_recv_seq = self.next_recv_seq.wrapping_add(1);
                self.key_update_received(r.epoch, &r.body)?;
                continue;
            }
            let level = match (r.epoch, self.v12) {
                (0, _) => Level::Initial,
                (1, true) => Level::OneRtt,
                (2, _) => Level::Handshake,
                _ => Level::OneRtt,
            };
            let n = u32::try_from(r.body.len()).map_err(|_| Error::decode("message too long"))?;
            let mut msg = Vec::with_capacity(4 + r.body.len());
            msg.push(r.typ);
            msg.extend_from_slice(n.to_be_bytes().get(1..).unwrap_or_default());
            msg.extend_from_slice(&r.body);
            tls!(&mut self.tls, t => t.quic_read_handshake(level, &msg))?;
            self.next_recv_seq = self.next_recv_seq.wrapping_add(1);
        }
        Ok(())
    }

    /// DTLS 1.2, client: `HelloVerifyRequest` (RFC 6347 §4.2.1):
    /// new `ClientHello` with the *cookie*.
    fn hello_verify(&mut self, body: &[u8]) -> Result<(), Error> {
        if !matches!(self.tls, Tls::Client(_)) || self.hello_verify >= MAX_HELLO_VERIFY {
            return Err(Error::unexpected("unexpected HelloVerifyRequest"));
        }
        self.hello_verify += 1;
        let mut r = crate::codec::Reader::new(body);
        let version = r.u16()?;
        let cookie = r.bytes(crate::codec::LenPrefix::U8, 0, 255)?;
        r.finish()?;
        if version != DTLS12_WIRE && version != 0xfeff {
            return Err(Error::protocol(
                AlertDescription::ProtocolVersion,
                "HelloVerifyRequest: unknown version",
            ));
        }
        if let Tls::Client(c) = &mut self.tls {
            c.dtls12_hello_verify(cookie)?;
        }
        Ok(())
    }

    /// DTLS 1.2, server without a TLS connection: `ClientHello` (a single
    /// record); *cookie* checked, otherwise a stateless `HelloVerifyRequest`
    /// (RFC 6347 §4.2.1).
    fn server12_hello(&mut self, now: Instant, rec_seq: u64, payload: &[u8]) -> Result<(), Error> {
        let Some(h) = payload.get(..HS_HEADER) else {
            return Ok(());
        };
        let be = |r: core::ops::Range<usize>| {
            h.get(r)
                .unwrap_or_default()
                .iter()
                .fold(0usize, |a, b| (a << 8) | usize::from(*b))
        };
        let (typ, len, mseq, off, flen) = (be(0..1), be(1..4), be(4..6), be(6..9), be(9..12));
        let Some(body) = payload.get(HS_HEADER..HS_HEADER + flen) else {
            return Ok(());
        };
        // Fragmented or other message: ignored (the client will retry).
        if typ != 1 || off != 0 || flen != len || mseq > 8 {
            return Ok(());
        }
        let mseq = u16::try_from(mseq).unwrap_or(0);
        // Body: version(2) random(32) session(1+n) cookie(1+m) …
        let random = body.get(2..34).unwrap_or_default();
        let sid = usize::from(*body.get(34).unwrap_or(&0));
        let at = 35 + sid;
        let clen = usize::from(*body.get(at).unwrap_or(&0));
        let cookie = body.get(at + 1..at + 1 + clen).unwrap_or_default();
        // HMAC(key, len(context) ‖ context ‖ client random).
        let mut input = Vec::with_capacity(1 + self.cookie_context.len() + random.len());
        input.push(u8::try_from(self.cookie_context.len()).unwrap_or(u8::MAX));
        input.extend_from_slice(&self.cookie_context);
        input.extend_from_slice(random);
        let expected = crypto_core::mac::Hmac::<crypto_core::digest::Sha256>::mac(
            self.cookie_key.expose_secret(),
            &input,
        );
        let ok = !self.config.cookie || crypto_core::ct::eq(expected.as_ref(), cookie);
        if !ok {
            // HelloVerifyRequest: same numbers as the ClientHello.
            let mut hv = Vec::with_capacity(3 + 32);
            hv.extend_from_slice(&DTLS12_WIRE.to_be_bytes());
            hv.push(32);
            hv.extend_from_slice(expected.as_ref());
            let mut rec = Vec::new();
            let n = u32::try_from(hv.len()).unwrap_or(0).to_be_bytes();
            let mut frag = vec![HELLO_VERIFY_REQUEST];
            frag.extend_from_slice(n.get(1..).unwrap_or_default());
            frag.extend_from_slice(&mseq.to_be_bytes());
            frag.extend_from_slice(&[0, 0, 0]);
            frag.extend_from_slice(n.get(1..).unwrap_or_default());
            frag.extend_from_slice(&hv);
            let flen = u16::try_from(frag.len()).unwrap_or(0);
            rec.push(CT_HANDSHAKE);
            rec.extend_from_slice(&DTLS12_WIRE.to_be_bytes());
            rec.extend_from_slice(&0u16.to_be_bytes());
            rec.extend_from_slice(rec_seq.to_be_bytes().get(2..).unwrap_or_default());
            rec.extend_from_slice(&flen.to_be_bytes());
            rec.extend_from_slice(&frag);
            self.app_out.push_back(rec);
            return Ok(());
        }
        let Some(cfg) = self.server12.take() else {
            return Ok(());
        };
        self.tls = Tls::Server(Box::new(ServerConnection::new_dtls12(cfg, mseq)?));
        self.next_recv_seq = mseq.wrapping_add(1);
        self.next_send_seq = mseq;
        self.plain_next = self.plain_next.max(rec_seq + 1);
        let n = u32::try_from(len).unwrap_or(0).to_be_bytes();
        let mut msg = vec![1u8];
        msg.extend_from_slice(n.get(1..).unwrap_or_default());
        msg.extend_from_slice(body);
        tls!(&mut self.tls, t => t.quic_read_handshake(Level::Initial, &msg))?;
        self.drive_tls(now)
    }

    /// ACK received (§7.2).
    fn handle_ack(&mut self, payload: &[u8]) -> Result<(), Error> {
        let mut r = crate::codec::Reader::new(payload);
        let mut list = r.sub(crate::codec::LenPrefix::U16, 0, 0xffff)?;
        r.finish()?;
        let mut acked = Vec::new();
        while !list.is_empty() {
            let e = u64::from_be_bytes(list.array()?);
            let s = u64::from_be_bytes(list.array()?);
            acked.push((u16::try_from(e).unwrap_or(u16::MAX), s));
        }
        for m in &mut self.flight {
            if !m.records.is_empty() && m.records.iter().all(|r| acked.contains(r)) {
                m.acked = true;
            }
        }
        if self.flight.iter().all(|m| m.acked) {
            self.retransmit_at = None;
            self.rto = self.config.initial_timeout;
            if self.ku_in_flight {
                self.key_update_acked()?;
            }
        }
        Ok(())
    }

    /// Advances TLS and collects its outputs.
    fn drive_tls(&mut self, now: Instant) -> Result<(), Error> {
        tls!(&mut self.tls, t => t.process())?;
        self.drain_tls(now)?;
        let handshaking = tls!(&self.tls, t => t.is_handshaking());
        if !handshaking && self.state == DtlsState::Handshake {
            self.state = DtlsState::Established;
            if matches!(self.tls, Tls::Server(_)) && !self.v12 {
                // Client's last flight: explicit ACK (§7.1).
                self.ack_pending = true;
            }
        } else if self.state == DtlsState::Established && !self.ack_list.is_empty() && !self.v12 {
            // Post-handshake message (ticket): ACK.
            self.ack_pending = true;
        }
        Ok(())
    }

    /// Collects messages and secrets produced by TLS.
    fn drain_tls(&mut self, now: Instant) -> Result<(), Error> {
        let mut new_flight = false;
        loop {
            // Secrets before messages: a message follows the installation of
            // its sending keys.
            while let Some(k) = tls!(&mut self.tls, t => t.quic_next_key()) {
                self.install(k)?;
            }
            let Some((level, data)) = tls!(&mut self.tls, t => t.quic_write_handshake()) else {
                break;
            };
            let epoch = match (level, self.v12) {
                (Level::Initial, _) => 0,
                (_, true) => 1,
                (Level::Handshake, false) => 2,
                (Level::OneRtt, false) => 3,
            };
            if !new_flight {
                // New flight: the old one is implicitly acknowledged.
                self.clear_flight();
                new_flight = true;
            }
            if self.v12 && epoch == 1 && self.tx12.is_none() {
                // Our ChangeCipherSpec: epoch 1 from then on.
                let c = tls!(&mut self.tls, t => t
                    .core
                    .quic
                    .as_mut()
                    .and_then(|q| q.dtls12_write.take()));
                let c = c.ok_or(Error::internal("DTLS 1.2 protection absent"))?;
                self.flight.push(OutMessage {
                    epoch: 0,
                    seq: 0,
                    msg: Vec::new(),
                    records: Vec::new(),
                    acked: false,
                    ccs: true,
                });
                self.tx12 = Some(c);
                self.tx_epoch = 1;
            }
            for msg in split_messages(&data)? {
                self.flight.push(OutMessage {
                    epoch,
                    seq: self.next_send_seq,
                    msg,
                    records: Vec::new(),
                    acked: false,
                    ccs: false,
                });
                self.next_send_seq = self.next_send_seq.wrapping_add(1);
            }
        }
        if new_flight {
            self.flight_pending = true;
            // A handshake flight implicitly acknowledges the peer's; a
            // post-handshake one (tickets sent as the handshake completes)
            // does not: the client's final flight still needs its explicit
            // ACK (§7.1), so the records to acknowledge are kept.
            if tls!(&self.tls, t => t.is_handshaking()) {
                self.ack_list.clear();
            }
            // DTLS 1.2: the last handshake flight has no
            // timer (retransmitted when the peer retransmits).
            let last = self.v12 && !tls!(&self.tls, t => t.is_handshaking());
            self.retransmit_at = (!last).then(|| now + self.rto);
        }
        if let Some(a) = tls!(&self.tls, t => t.quic_alert()) {
            self.alert_pending.get_or_insert(a);
        }
        Ok(())
    }

    /// Installs a secret handed over by TLS.
    fn install(&mut self, k: KeyChange) -> Result<(), Error> {
        let epoch = match k.level {
            Level::Initial => return Ok(()),
            Level::Handshake => 2,
            Level::OneRtt => 3,
        };
        let keys = EpochKeys::derive(k.suite, k.secret.expose_secret())?;
        if epoch == 3 && !self.v12 {
            let a = self.app_secrets.get_or_insert(AppSecrets {
                suite: k.suite,
                tx: None,
                rx: None,
            });
            let s = Some(SecretBytes::from_slice(k.secret.expose_secret()));
            if k.write {
                a.tx = s;
            } else {
                a.rx = s;
            }
        }
        if k.write {
            self.tx.insert(epoch, keys);
            self.tx_epoch = epoch;
        } else {
            self.rx.insert(epoch, keys);
            // Old receiving epochs forgotten once the next one
            // is used (§4.2.1): we keep the last two.
            while self.rx.len() > 2 {
                let Some(&old) = self.rx.keys().next() else {
                    break;
                };
                self.rx.remove(&old);
            }
        }
        Ok(())
    }

    /// Forgets the current flight.
    fn clear_flight(&mut self) {
        self.flight.clear();
        self.flight_pending = false;
        self.retransmit_at = None;
    }

    /// Fatal error: alert then closure.
    fn fail(&mut self, e: Error) {
        if self.error.is_none() {
            self.error = Some(e);
        }
        let a = e
            .alert()
            .or_else(|| tls!(&self.tls, t => t.quic_alert()))
            .unwrap_or(AlertDescription::InternalError);
        self.alert_pending = Some(a);
    }

    // ----- Timers -----

    /// Next deadline.
    #[must_use]
    pub fn timeout(&self) -> Option<Instant> {
        if self.state == DtlsState::Closed {
            return None;
        }
        let hs = (self.state == DtlsState::Handshake).then_some(self.deadline);
        [self.retransmit_at, hs].into_iter().flatten().min()
    }

    /// Processes past deadlines.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.state == DtlsState::Handshake && now >= self.deadline {
            self.error = Some(Error::InvalidConfig("DTLS: handshake timeout exceeded"));
            self.state = DtlsState::Closed;
            return;
        }
        if self.retransmit_at.is_some_and(|t| now >= t) && self.flight.iter().any(|m| !m.acked) {
            self.flight_pending = true;
            self.rto = (self.rto * 2).min(self.config.max_timeout);
            self.retransmit_at = Some(now + self.rto);
        }
    }

    // ----- Sending -----

    /// Next datagram to emit into `out` (emptied first); returns its
    /// size.
    pub fn poll_transmit(&mut self, now: Instant, out: &mut Vec<u8>) -> Option<usize> {
        out.clear();
        if self.state == DtlsState::Closed && self.alert_pending.is_none() {
            return None;
        }
        if let Some(a) = self.alert_pending.take() {
            let mut body = Vec::with_capacity(2);
            Alert::fatal(a).encode(&mut crate::codec::Writer::new(&mut body));
            if a == AlertDescription::CloseNotify {
                body.clear();
                Alert::close_notify().encode(&mut crate::codec::Writer::new(&mut body));
            }
            let _ = self.seal_record(CT_ALERT, &body, out);
            self.state = DtlsState::Closed;
            return (!out.is_empty()).then_some(out.len());
        }
        if self.flight_pending {
            self.flight_pending = false;
            let last = self.v12 && !tls!(&self.tls, t => t.is_handshaking());
            if self.retransmit_at.is_none() && !last {
                self.retransmit_at = Some(now + self.rto);
            }
            self.emit_flight();
        }
        if self.ack_pending {
            self.ack_pending = false;
            let mut body = Vec::new();
            let mut list: Vec<(u16, u64)> = self.ack_list.clone();
            list.sort_unstable();
            list.dedup();
            let n = list.len().min((self.config.mtu.saturating_sub(64)) / 16);
            let _ =
                crate::codec::Writer::new(&mut body).nested(crate::codec::LenPrefix::U16, |w| {
                    for (e, s) in list.iter().take(n) {
                        w.bytes(&u64::from(*e).to_be_bytes());
                        w.bytes(&s.to_be_bytes());
                    }
                    Ok(())
                });
            let mut rec = Vec::new();
            if self.seal_record(CT_ACK, &body, &mut rec).is_ok() {
                self.app_out.push_front(rec);
            }
        }
        let d = self.app_out.pop_front()?;
        *out = d;
        Some(out.len())
    }

    /// Queues the datagrams of the current flight (unacknowledged
    /// messages, fragmented at the MTU).
    fn emit_flight(&mut self) {
        let mtu = self.config.mtu;
        let mut datagrams: Vec<Vec<u8>> = Vec::new();
        let mut cur: Vec<u8> = Vec::new();
        let n = self.flight.len();
        for i in 0..n {
            let Some(m) = self.flight.get(i) else {
                break;
            };
            if m.acked {
                continue;
            }
            if m.ccs {
                if cur.len() + PLAIN_HEADER + 1 > mtu {
                    datagrams.push(core::mem::take(&mut cur));
                }
                if self.seal_in_epoch(0, CT_CCS, &[1], &mut cur).is_err() {
                    return;
                }
                continue;
            }
            let (epoch, mseq, msg) = (m.epoch, m.seq, m.msg.clone());
            let body = msg.get(4..).unwrap_or_default();
            let overhead = match (epoch, self.v12) {
                (0, _) => PLAIN_HEADER + HS_HEADER,
                (_, true) => PLAIN_HEADER + HS_HEADER + 8 + TAG,
                _ => UNIFIED_HEADER + HS_HEADER + 1 + TAG,
            };
            let mut records = Vec::new();
            let mut off = 0;
            loop {
                let room = mtu.saturating_sub(cur.len() + overhead);
                if room < 32 && !cur.is_empty() {
                    datagrams.push(core::mem::take(&mut cur));
                    continue;
                }
                let take = (body.len() - off).min(room.max(1));
                let mut frag = Vec::with_capacity(HS_HEADER + take);
                frag.push(*msg.first().unwrap_or(&0));
                frag.extend_from_slice(msg.get(1..4).unwrap_or_default());
                frag.extend_from_slice(&mseq.to_be_bytes());
                let o = u32::try_from(off).unwrap_or(0).to_be_bytes();
                frag.extend_from_slice(o.get(1..).unwrap_or_default());
                let l = u32::try_from(take).unwrap_or(0).to_be_bytes();
                frag.extend_from_slice(l.get(1..).unwrap_or_default());
                frag.extend_from_slice(body.get(off..off + take).unwrap_or_default());
                let num = self.record_number(epoch);
                if self
                    .seal_in_epoch(epoch, CT_HANDSHAKE, &frag, &mut cur)
                    .is_err()
                {
                    return;
                }
                records.push((epoch, num));
                off += take;
                if off >= body.len() {
                    break;
                }
            }
            if let Some(m) = self.flight.get_mut(i) {
                m.records = records;
            }
        }
        if !cur.is_empty() {
            datagrams.push(cur);
        }
        for d in datagrams.into_iter().rev() {
            self.app_out.push_front(d);
        }
    }

    /// Number of the next record of epoch `epoch`.
    fn record_number(&self, epoch: u16) -> u64 {
        match (epoch, self.v12) {
            (0, _) => self.plain_next,
            (_, true) => self.tx12_next,
            _ => self.tx.get(&epoch).map_or(0, |k| k.next),
        }
    }

    /// Protects `content` of type `typ` at the current sending epoch.
    fn seal_record(&mut self, typ: u8, content: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let epoch = self.tx_epoch;
        self.seal_in_epoch(epoch, typ, content, out)
    }

    /// Protects `content` at epoch `epoch` and appends it to `out`.
    fn seal_in_epoch(
        &mut self,
        epoch: u16,
        typ: u8,
        content: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if epoch == 0 {
            let len = u16::try_from(content.len()).map_err(|_| Error::internal("record"))?;
            out.push(typ);
            out.extend_from_slice(&DTLS12_WIRE.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(self.plain_next.to_be_bytes().get(2..).unwrap_or_default());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(content);
            self.plain_next += 1;
            return Ok(());
        }
        if self.v12 {
            let seq = self.tx12_next;
            if seq >= 1 << 48 {
                return Err(Error::internal("DTLS record numbers exhausted"));
            }
            let c = self
                .tx12
                .as_mut()
                .ok_or(Error::internal("DTLS 1.2 sending keys"))?;
            let body = c.seal_dtls12((1 << 48) | seq, typ, content)?;
            let len = u16::try_from(body.len()).map_err(|_| Error::internal("record"))?;
            out.push(typ);
            out.extend_from_slice(&DTLS12_WIRE.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(seq.to_be_bytes().get(2..).unwrap_or_default());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&body);
            self.tx12_next += 1;
            return Ok(());
        }
        let k = self
            .tx
            .get_mut(&epoch)
            .ok_or(Error::internal("DTLS sending keys"))?;
        let seq = k.next;
        if seq >= 1 << 48 {
            return Err(Error::internal("DTLS record numbers exhausted"));
        }
        // DTLSInnerPlaintext; ciphertext of at least 16 bytes (§4.2.3).
        let mut inner = content.to_vec();
        inner.push(typ);
        if inner.len() + TAG < 16 {
            inner.resize(16 - TAG, 0);
        }
        let len = u16::try_from(inner.len() + TAG).map_err(|_| Error::internal("record"))?;
        let [s0, s1] = u16::try_from(seq & 0xffff).unwrap_or(0).to_be_bytes();
        let [l0, l1] = len.to_be_bytes();
        let ee = u8::try_from(epoch & 3).unwrap_or(0);
        let header = [0x2c | ee, s0, s1, l0, l1];
        let tag = k.packet.seal(seq, &header, &mut inner)?;
        inner.extend_from_slice(&tag);
        let sample = <[u8; 16]>::try_from(inner.get(..16).unwrap_or_default())
            .map_err(|_| Error::internal("DTLS sample"))?;
        let mask = k.sn.mask(&sample);
        k.next += 1;
        out.extend_from_slice(&[header[0], s0 ^ mask[0], s1 ^ mask[1], l0, l1]);
        out.extend_from_slice(&inner);
        Ok(())
    }
}

/// Usable MTU?
fn check_mtu(c: &DtlsConfig) -> Result<(), Error> {
    if c.mtu < 256 {
        return Err(Error::InvalidConfig("DTLS: MTU below 256 bytes"));
    }
    Ok(())
}

/// Splits a sequence of TLS messages (4-byte headers).
fn split_messages(mut data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let h = data
            .get(..4)
            .ok_or(Error::internal("truncated TLS message"))?;
        let len = h
            .get(1..4)
            .unwrap_or_default()
            .iter()
            .fold(0usize, |a, b| (a << 8) | usize::from(*b));
        let m = data
            .get(..4 + len)
            .ok_or(Error::internal("truncated TLS message"))?;
        out.push(m.to_vec());
        data = data.get(4 + len..).unwrap_or_default();
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// RFC 9147 §5.9 (RFC 9846 §7.1): DTLS 1.3 traffic secret update with
    /// the `"dtls13"` prefix, against an `HkdfLabel` built by hand and a
    /// single-block HKDF-Expand (RFC 5869 §2.3).
    #[test]
    fn traffic_update_uses_the_dtls13_prefix() {
        let secret = SecretBytes::from_slice(&[0x5a; 32]);
        let got = next_secret(CipherSuite::Tls13Aes128GcmSha256, &secret).unwrap();
        let mut info = vec![0, 32, 17];
        info.extend_from_slice(b"dtls13traffic upd");
        info.extend_from_slice(&[0, 1]);
        let mut mac = crypto_core::mac::HmacAny::new(
            crypto_core::digest::DigestAlgorithm::Sha256,
            &[0x5a; 32],
        )
        .unwrap();
        mac.update(&info);
        let mut want = [0u8; 32];
        mac.finalize_into(&mut want).unwrap();
        assert_eq!(got.expose_secret(), want);
    }

    /// RFC 9147 §4.5.3: forged records are ignored until the integrity
    /// limit of the receive key, then the connection closes.
    #[test]
    fn integrity_limit_closes_the_connection() {
        let verifier = Arc::new(crate::verify::WebPkiVerifier::new(
            pki_x509::verify::TrustStore::new(),
        ));
        let cfg = Arc::new(ClientConfig::new(verifier));
        let now = Instant::now();
        let mut c =
            DtlsConnection::client(cfg, "peer.example", DtlsConfig::default(), None, now).unwrap();
        let suite = CipherSuite::TLS13[0];
        let mut keys = EpochKeys::derive(suite, &[9; 32]).unwrap();
        keys.packet.forged = INTEGRITY_LIMIT - 2;
        c.rx.insert(2, keys);
        // Unified header, epoch 2, 16-bit number, length; junk ciphertext.
        let mut rec = vec![0x2e, 0, 1, 0, 32];
        rec.extend_from_slice(&[0x55; 32]);
        c.recv(now, &rec);
        assert!(c.error().is_none(), "below the limit: ignored");
        c.recv(now, &rec);
        assert_eq!(
            c.error().and_then(Error::alert),
            Some(AlertDescription::BadRecordMac)
        );
        let mut out = Vec::new();
        while c.poll_transmit(now, &mut out).is_some() {}
        assert!(c.is_closed());
    }
}
