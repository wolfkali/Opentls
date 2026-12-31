//! Common core of client and server connections (I/O-free).
//!
//! - Bounded input buffer ([`Core::read_tls`] accepts only what fits),
//!   records processed one by one; reassembled handshake messages
//!   are handed to the state machine, which may change the read keys
//!   before the next record is processed.
//! - `change_cipher_spec` (compatibility, RFC 8446 §5): a `01` record
//!   is ignored during the handshake, refused afterwards. In TLS 1.2
//!   it enables the read keys prepared by the state machine
//!   (never in the middle of a message), and only `Finished` may follow.
//! - Alerts: `close_notify` ends reading, `user_canceled` is
//!   ignored, any other is fatal; in TLS 1.3 a plaintext alert received
//!   after the read keys are enabled is refused (`unexpected_message`).
//! - Received application data kept until it is read; beyond
//!   a threshold, the following records stay pending
//!   (back-pressure, no unbounded growth).
//! - `KeyUpdate` (RFC 9846 §4.7.3): update of the read keys,
//!   response if the peer requests it; spontaneous update of the write
//!   keys before the confidentiality limit (RFC 9846 §5.5: a key is never
//!   used beyond it, the connection fails instead). No second
//!   `update_requested` before a `KeyUpdate` of the peer (a later request
//!   goes out as `update_not_requested`), at most 2^48 − 1 updates sent
//!   ([`MAX_KEY_UPDATES`], the peer's count is not limited); at that bound
//!   a request of the peer is ignored. TLS 1.2 has no update: an
//!   exhausted key ends the connection (fail-closed).
//! - Any fatal error sends its alert (best effort) and makes the connection
//!   permanently unusable.
//! - 0-RTT (RFC 8446 §4.2.10, decisions.md §1.20): the client protects its
//!   early data under the `c e traffic` keys within the ticket's limit;
//!   the server that accepts it stores it separately ([`EarlyDataStatus`],
//!   separate reading) up to `EndOfEarlyData`; beyond its limit:
//!   `unexpected_message`. When refused, it is skipped (undecryptable
//!   records, within a byte limit) until the first
//!   authenticated record.
//!
//! Validation: `tests/handshake.rs`.

use crate::Error;
use crate::alert::{Alert, AlertDescription};
use crate::handshake::HandshakeJoiner;
use crate::handshake::msgs::encode_key_update;
use crate::key_schedule::{Secret, TrafficKeys, next_traffic_secret};
use crate::keylog::{self, KeyLog};
use crate::quic::tls::{KeyChange, Level, QuicTls};
use crate::record::inbuf::InBuffer;
use crate::record::{
    ContentType, HEADER_LEN, LEGACY_RECORD_VERSION, MAX_CIPHERTEXT_LEN_TLS12,
    MAX_CIPHERTEXT_LEN_TLS13, MAX_PLAINTEXT_LEN, RecordCipher, split_record, write_plaintext,
};
use crate::suites::{AeadAlgorithm, CipherSuite};
use std::collections::VecDeque;
use std::sync::Arc;

/// Maximum number of bytes of refused early records the server skips
/// (RFC 8446 §4.2.10).
pub(crate) const EARLY_SKIP_LIMIT: usize = 64 * 1024 + 4 * MAX_CIPHERTEXT_LEN_TLS13;

/// Maximum number of `KeyUpdate`s sent on a connection (RFC 9846 §4.7.3:
/// the sender never lets the epoch exceed 2^48 − 1; receivers do not
/// enforce it).
pub(crate) const MAX_KEY_UPDATES: u64 = (1 << 48) - 1;

/// Outcome of a connection's early data (0-RTT).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EarlyDataStatus {
    /// No early data offered.
    #[default]
    NotOffered,
    /// Client: offered, server response not received yet.
    Offered,
    /// Accepted by the server.
    Accepted,
    /// Refused by the server (the client must resend it in 1-RTT if it
    /// cares about it).
    Rejected,
}

/// Externally visible state of a TLS connection ([`crate::client::ClientConnection::state`],
/// [`crate::server::ServerConnection::state`]).
///
/// No `KeyUpdatePending` state in TLS: a `KeyUpdate` switches the write
/// keys at once (RFC 8446 §4.6.3); in DTLS 1.3, where it waits for its
/// ACK, see [`crate::dtls::DtlsConnection::write_epoch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Handshake in progress (possibly suspended on a deferred
    /// operation).
    HandshakeInProgress,
    /// Handshake finished, data flows in both directions.
    Connected,
    /// `close_notify` sent or received (half-closed or closed).
    Closed,
    /// Fatal error: the connection is unusable.
    Error(Error),
}

/// Application keys for one direction, kept for `KeyUpdate`.
struct AppKeys {
    /// Current traffic secret.
    secret: Secret,
    /// AEAD algorithm.
    aead: AeadAlgorithm,
}

/// Cold part of [`Core`]: state used by the handshake, key updates,
/// diagnostics and 0-RTT, not by the protection of application records
/// (hot / cold split: the record path touches only [`Core`]'s own fields).
#[derive(Default)]
pub(crate) struct CoreCold {
    /// Application read keys (after the handshake).
    read_app: Option<AppKeys>,
    /// Application write keys.
    write_app: Option<AppKeys>,
    /// TLS 1.2: read keys enabled by the next
    /// `change_cipher_spec`.
    pending_read: Option<RecordCipher>,
    /// Secret log (disabled by default).
    pub(crate) key_log: Option<Arc<dyn KeyLog>>,
    /// Client random (secret log key).
    pub(crate) client_random: [u8; 32],
    /// Random of the final `ServerHello` (zeros before it; never that of a
    /// `HelloRetryRequest`, a fixed value).
    pub(crate) server_random: [u8; 32],
    /// Negotiated suite (QUIC mode: handed over with each secret).
    pub(crate) quic_suite: Option<CipherSuite>,
    /// Server: received early data not yet read.
    early_received: VecDeque<u8>,
    /// Observer of the protocol messages (`hooks::MessageObserver`).
    pub(crate) observer: Option<Arc<dyn crate::hooks::MessageObserver>>,
    /// `verify_data` of the last `Finished` sent.
    pub(crate) finished_sent: Vec<u8>,
    /// `verify_data` of the last `Finished` received.
    pub(crate) finished_received: Vec<u8>,
    /// Sending direction in the kernel: records and key changes to hand to
    /// the socket, in order (`crate::ktls`).
    ktls_out: VecDeque<crate::ktls::KtlsTx>,
    /// Receiving direction in the kernel: next receive key to install
    /// (`KeyUpdate` received).
    ktls_rx_rekey: Option<crate::ktls::KtlsKeys>,
    /// Sending direction in the kernel: AEAD and upper bound of the records
    /// sealed by the kernel under the current key (confidentiality limit).
    ktls_tx_records: Option<(AeadAlgorithm, u64)>,
}

/// Common state of a connection: the fields of the record path (hot); the
/// rest is boxed in [`CoreCold`].
pub(crate) struct Core {
    /// Bytes received: unprocessed records and, in place, the
    /// application data decrypted but not read yet.
    input: InBuffer,
    /// Bytes to emit.
    outgoing: Vec<u8>,
    /// Read protection.
    read: Option<RecordCipher>,
    /// Write protection.
    write: Option<RecordCipher>,
    /// Reassembly of handshake messages.
    joiner: HandshakeJoiner,
    /// Records in TLS 1.2 format.
    tls12: bool,
    /// TLS 1.2: `change_cipher_spec` received, `Finished` expected.
    ccs_received: bool,
    /// Application data allowed for reading.
    app_read: bool,
    /// Application data allowed for writing.
    app_write: bool,
    /// `change_cipher_spec` still tolerated.
    pub(crate) ccs_allowed: bool,
    /// Maximum size of an emitted fragment.
    pub(crate) max_fragment: usize,
    /// Largest accepted plaintext of a protected record (our
    /// `record_size_limit` once acknowledged by the peer, RFC 8449).
    pub(crate) max_recv_plaintext: usize,
    /// `max_fragment_length` negotiated (RFC 6066 §4): the limits also
    /// bind the unprotected records (TLS 1.2 handshake), unlike
    /// `record_size_limit`.
    limit_unprotected: bool,
    /// `close_notify` received.
    peer_closed: bool,
    /// `close_notify` sent.
    local_closed: bool,
    /// First fatal error.
    failed: Option<Error>,
    /// QUIC mode (RFC 9001): no records, messages and secrets
    /// exchanged per level with the QUIC layer.
    pub(crate) quic: Option<Box<QuicTls>>,
    /// Client: writing under the early keys, bytes still allowed.
    pub(crate) early_write: Option<usize>,
    /// Server: reading accepted early data, bytes still
    /// allowed.
    pub(crate) early_read: Option<usize>,
    /// Server: bytes of refused early records still to
    /// skip.
    pub(crate) skip_early: usize,
    /// Rarely used state (handshake, key updates, secret log, observer,
    /// early data received): kept out of the record path's cache lines.
    pub(crate) cold: Box<CoreCold>,
    /// `KeyUpdate`s sent (application write key generation).
    key_updates_sent: u64,
    /// Our `update_requested` not yet followed by a `KeyUpdate` of the
    /// peer (RFC 9846 §4.7.3: no second request meanwhile).
    key_update_requested: bool,
    /// Sending direction handed to the kernel (`crate::ktls`).
    ktls_tx: bool,
    /// Receiving direction handed to the kernel.
    ktls_rx: bool,
}

impl Core {
    /// QUIC mode (and not DTLS)?
    pub(crate) fn is_quic(&self) -> bool {
        self.quic.as_ref().is_some_and(|q| !q.dtls)
    }

    /// DTLS mode (1.2 or 1.3)?
    pub(crate) fn is_dtls(&self) -> bool {
        self.quic.as_ref().is_some_and(|q| q.dtls)
    }

    /// DTLS 1.2 mode?
    pub(crate) fn is_dtls12(&self) -> bool {
        self.quic.as_ref().is_some_and(|q| q.dtls12.is_some())
    }

    /// DTLS: did we offer (client) or are we ready to accept (server) the
    /// `connection_id` extension (RFC 9146 §3)?
    pub(crate) fn offered_cid(&self) -> bool {
        self.quic
            .as_ref()
            .is_some_and(|q| q.dtls && q.cid_own.is_some())
    }

    /// DTLS: the peer's `connection_id` extension `data` (if present);
    /// CIDs are negotiated when we offered ours. Client: only called after
    /// `check_only` has refused an extension we did not offer.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed extension.
    pub(crate) fn accept_peer_cid(&mut self, data: Option<&[u8]>) -> Result<(), Error> {
        let Some(d) = data else {
            return Ok(());
        };
        let cid = crate::handshake::ext::connection_id(d)?;
        if let Some(q) = self.quic.as_mut().filter(|q| q.dtls && q.cid_own.is_some()) {
            q.cid_peer = Some(cid.to_vec());
        }
        Ok(())
    }

    /// DTLS server: the client's `connection_id` extension `data`, if
    /// present and if we accept CIDs; returns our own CID to echo in the
    /// `ServerHello` (RFC 9146 §3), `None` if the extension is not answered.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed extension.
    pub(crate) fn answer_client_cid(
        &mut self,
        data: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(d) = data else {
            return Ok(None);
        };
        let cid = crate::handshake::ext::connection_id(d)?;
        match self.quic.as_mut().filter(|q| q.dtls) {
            Some(q) => match q.cid_own.clone() {
                Some(own) => {
                    q.cid_peer = Some(cid.to_vec());
                    Ok(Some(own))
                }
                None => Ok(None),
            },
            None => Ok(None),
        }
    }

    /// DTLS 1.2: transcript numbering.
    pub(crate) fn dtls12_seq(&self) -> Option<crate::tls12::DtlsSeq> {
        self.quic
            .as_ref()
            .and_then(|q| q.dtls12)
            .map(crate::tls12::DtlsSeq::new)
    }

    /// DTLS 1.2: the peer's `ChangeCipherSpec` received; returns the
    /// epoch 1 receive protection (the `Finished` must follow).
    pub(crate) fn dtls12_ccs_received(&mut self) -> Result<RecordCipher, Error> {
        if !self.joiner.is_empty() {
            return Err(Error::unexpected(
                "handshake message split by change_cipher_spec",
            ));
        }
        let q = self
            .quic
            .as_mut()
            .filter(|q| q.dtls12.is_some())
            .ok_or(Error::internal("mode DTLS 1.2"))?;
        let c = q
            .dtls12_read
            .take()
            .ok_or(Error::unexpected("unexpected change_cipher_spec"))?;
        q.read_level = Some(Level::OneRtt);
        self.ccs_received = true;
        Ok(c)
    }

    /// Hands `secret` to the secret log, if there is one.
    pub(crate) fn log_secret(&self, label: &'static str, secret: &[u8]) {
        if let Some(k) = &self.cold.key_log {
            k.log(label, &self.cold.client_random, secret);
        }
    }

    /// Secret log of the TLS 1.3 application secrets.
    pub(crate) fn log_app_secrets(&self, client: &Secret, server: &Secret, exporter: &Secret) {
        if self.cold.key_log.is_some() {
            self.log_secret(keylog::CLIENT_TRAFFIC_SECRET_0, client.expose_secret());
            self.log_secret(keylog::SERVER_TRAFFIC_SECRET_0, server.expose_secret());
            self.log_secret(keylog::EXPORTER_SECRET, exporter.expose_secret());
        }
    }

    /// Fresh connection; handshake messages of at most
    /// `max_message_len` bytes.
    pub(crate) fn new(max_message_len: usize) -> Self {
        Self {
            input: InBuffer::default(),
            outgoing: Vec::new(),
            read: None,
            write: None,
            joiner: HandshakeJoiner::new(max_message_len),
            cold: Box::default(),
            tls12: false,
            ccs_received: false,
            app_read: false,
            app_write: false,
            ccs_allowed: true,
            max_fragment: MAX_PLAINTEXT_LEN,
            max_recv_plaintext: MAX_PLAINTEXT_LEN,
            limit_unprotected: false,
            quic: None,
            early_write: None,
            early_read: None,
            skip_early: 0,
            key_updates_sent: 0,
            key_update_requested: false,
            ktls_tx: false,
            ktls_rx: false,
            peer_closed: false,
            local_closed: false,
            failed: None,
        }
    }

    /// Reports a protocol message to the observer; keeps the `verify_data`
    /// of `Finished` messages.
    fn observe(&mut self, sent: bool, content_type: u8, msg: &[u8]) {
        if content_type == crate::hooks::CONTENT_HANDSHAKE
            && msg.first() == Some(&crate::handshake::HandshakeType::Finished.to_u8())
        {
            let body = msg.get(4..).unwrap_or_default().to_vec();
            if sent {
                self.cold.finished_sent = body;
            } else {
                self.cold.finished_received = body;
            }
        }
        if let Some(o) = &self.cold.observer {
            o.message(sent, content_type, msg);
        }
    }

    /// Accepts at most what fits in the input buffer; returns the
    /// number of bytes taken.
    pub(crate) fn read_tls(&mut self, data: &[u8]) -> usize {
        if self.ktls_rx {
            return 0;
        }
        self.input.push(data)
    }

    /// Free space of the input buffer, where the transport writes received
    /// bytes directly (then [`Self::commit_tls_read`]): no intermediate
    /// copy. Empty when unprocessed records fill the buffer.
    pub(crate) fn tls_read_buffer(&mut self) -> &mut [u8] {
        if self.ktls_rx {
            return &mut [];
        }
        self.input.spare()
    }

    /// The first `n` bytes of [`Self::tls_read_buffer`] were received.
    pub(crate) fn commit_tls_read(&mut self, n: usize) {
        self.input.commit(n);
    }

    /// Fatal error already encountered.
    pub(crate) const fn failure(&self) -> Option<Error> {
        self.failed
    }

    /// Records the fatal error `e`, sends its alert and returns it.
    pub(crate) fn fail(&mut self, e: Error) -> Error {
        if self.failed.is_none() {
            if let Some(a) = e.alert() {
                // Best effort: a failure to emit the alert does not hide
                // the original error.
                let _ = self.send_alert(Alert::fatal(a));
            }
            self.failed = Some(e);
        }
        e
    }

    /// Next complete handshake message, processing the
    /// available records.
    pub(crate) fn next_handshake(&mut self) -> Result<Option<Vec<u8>>, Error> {
        loop {
            if let Some(m) = self.joiner.next_message()? {
                self.observe(false, crate::hooks::CONTENT_HANDSHAKE, &m);
                return Ok(Some(m));
            }
            if self.quic.is_some() {
                return Ok(None);
            }
            if self.peer_closed || self.input.backpressure() {
                return Ok(None);
            }
            if !self.process_one_record()? {
                return Ok(None);
            }
        }
    }

    /// Record limits negotiated by `max_fragment_length` (RFC 6066 §4) or
    /// `record_size_limit` (RFC 8449), for a record layer outside this
    /// connection (DTLS): largest plaintext to send, largest plaintext of a
    /// received protected record (TLS 1.3 inner content type not counted),
    /// and whether the receive limit also binds unprotected records
    /// (`max_fragment_length` only).
    pub(crate) const fn record_limits(&self) -> (usize, usize, bool) {
        (
            self.max_fragment,
            self.max_recv_plaintext,
            self.limit_unprotected,
        )
    }

    /// Applies the negotiated `max_fragment_length` (RFC 6066 §4) to both
    /// directions, from the next record on.
    pub(crate) fn apply_max_fragment_length(&mut self, l: crate::config::MaxFragmentLength) {
        self.max_fragment = l.bytes();
        self.max_recv_plaintext = l.bytes();
        self.limit_unprotected = true;
    }

    /// Processes a complete record if there is one.
    fn process_one_record(&mut self) -> Result<bool, Error> {
        let max = match (&self.read, self.tls12) {
            (None, _) => MAX_PLAINTEXT_LEN,
            (Some(_), false) => MAX_CIPHERTEXT_LEN_TLS13,
            (Some(_), true) => MAX_CIPHERTEXT_LEN_TLS12,
        };
        let Some((header, n)) = split_record(self.input.unprocessed(), max)? else {
            return Ok(false);
        };
        if self.read.is_none() && self.limit_unprotected && header.length > self.max_recv_plaintext
        {
            return Err(Error::protocol(
                AlertDescription::RecordOverflow,
                "record larger than the negotiated max_fragment_length",
            ));
        }
        let result = self.handle_record(header.content_type, n);
        self.input.consume_record(n);
        result.map(|()| true)
    }

    /// Processes the record in the first `n` unprocessed bytes of the
    /// input buffer (decrypted in place; application data stays there).
    fn handle_record(&mut self, outer: ContentType, n: usize) -> Result<(), Error> {
        let record = self
            .input
            .record_mut(n)
            .ok_or(Error::internal("input buffer"))?;
        let origin = record.as_ptr().addr();
        let body = record.get(HEADER_LEN..).unwrap_or_default();
        match outer {
            ContentType::ChangeCipherSpec if self.tls12 => {
                if body != [1] {
                    return Err(Error::unexpected("invalid change_cipher_spec"));
                }
                if let Some(o) = &self.cold.observer {
                    o.message(false, crate::hooks::CONTENT_CHANGE_CIPHER_SPEC, &[1]);
                }
                if !self.joiner.is_empty() {
                    return Err(Error::unexpected(
                        "handshake message split by change_cipher_spec",
                    ));
                }
                let next = self
                    .cold
                    .pending_read
                    .take()
                    .ok_or(Error::unexpected("unexpected change_cipher_spec"))?;
                self.read = Some(next);
                self.ccs_received = true;
                Ok(())
            }
            ContentType::ChangeCipherSpec => {
                if self.ccs_allowed && body == [1] {
                    Ok(())
                } else {
                    Err(Error::unexpected("unexpected change_cipher_spec"))
                }
            }
            // Protected records: all of them in TLS 1.2 once the keys are
            // active, outer `application_data` in TLS 1.3.
            _ if self.read.is_some() && (self.tls12 || outer == ContentType::ApplicationData) => {
                let cipher = self.read.as_mut().ok_or(Error::internal("read keys"))?;
                let (inner, plain) = match cipher.open(record) {
                    Ok(r) => r,
                    // 0-RTT refused: early record skipped.
                    Err(_) if self.skip_early >= n => {
                        self.skip_early -= n;
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                };
                self.skip_early = 0;
                if plain.len() > self.max_recv_plaintext && self.early_read.is_none() {
                    return Err(Error::protocol(
                        AlertDescription::RecordOverflow,
                        "record larger than the advertised record_size_limit \
                         or max_fragment_length",
                    ));
                }
                match inner {
                    ContentType::Handshake => self.joiner.push(plain),
                    ContentType::Alert => {
                        if let Some(o) = &self.cold.observer {
                            o.message(false, crate::hooks::CONTENT_ALERT, plain);
                        }
                        let alert = Alert::decode(plain)?;
                        self.handle_alert(alert)
                    }
                    ContentType::ApplicationData if self.early_read.is_some() => {
                        let left = self.early_read.unwrap_or(0);
                        if plain.len() > left || !self.joiner.is_empty() {
                            return Err(Error::unexpected(
                                "early data beyond the advertised limit",
                            ));
                        }
                        self.early_read = Some(left - plain.len());
                        self.cold.early_received.extend(plain.iter());
                        Ok(())
                    }
                    ContentType::ApplicationData => {
                        if !self.app_read || !self.joiner.is_empty() {
                            return Err(Error::unexpected("premature application data"));
                        }
                        // The plaintext stays in place (no copy) until read.
                        let at = plain.as_ptr().addr().wrapping_sub(origin);
                        let len = plain.len();
                        self.input.keep_plaintext(at, len);
                        Ok(())
                    }
                    ContentType::ChangeCipherSpec => {
                        Err(Error::unexpected("protected change_cipher_spec"))
                    }
                }
            }
            // TLS 1.3: once the read keys are enabled, every record
            // (alerts included) is protected (RFC 8446 §5, §6): a
            // plaintext alert could be injected off-path to close the
            // connection, so it is refused.
            ContentType::Alert if self.read.is_some() => {
                Err(Error::unexpected("plaintext alert after the key change"))
            }
            ContentType::Alert => {
                if let Some(o) = &self.cold.observer {
                    o.message(false, crate::hooks::CONTENT_ALERT, body);
                }
                let alert = Alert::decode(body)?;
                self.handle_alert(alert)
            }
            ContentType::Handshake if self.read.is_none() => self.joiner.push(body),
            // After a HelloRetryRequest: early data skipped.
            ContentType::ApplicationData if self.skip_early >= n => {
                self.skip_early -= n;
                Ok(())
            }
            ContentType::ApplicationData => Err(Error::unexpected("protected data without keys")),
            ContentType::Handshake => Err(Error::unexpected("plaintext handshake")),
        }
    }

    /// Alert received.
    fn handle_alert(&mut self, alert: Alert) -> Result<(), Error> {
        match alert.description {
            AlertDescription::CloseNotify => {
                self.peer_closed = true;
                Ok(())
            }
            AlertDescription::UserCanceled => Ok(()),
            d => Err(Error::AlertReceived(d)),
        }
    }

    /// Installs the TLS 1.3 handshake read secret:
    /// record protection, or handover to QUIC.
    pub(crate) fn install_read(
        &mut self,
        secret: &Secret,
        suite: CipherSuite,
    ) -> Result<(), Error> {
        if self.quic.is_some() {
            return self.quic_key(secret, suite, false);
        }
        self.set_read(&TrafficKeys::derive(secret, suite.aead())?)
    }

    /// Installs the TLS 1.3 handshake write secret.
    pub(crate) fn install_write(
        &mut self,
        secret: &Secret,
        suite: CipherSuite,
    ) -> Result<(), Error> {
        if self.quic.is_some() {
            return self.quic_key(secret, suite, true);
        }
        self.set_write(&TrafficKeys::derive(secret, suite.aead())?)
    }

    /// QUIC mode: moves to the next level in one direction and hands over the secret.
    fn quic_key(&mut self, secret: &Secret, suite: CipherSuite, write: bool) -> Result<(), Error> {
        if !write && !self.joiner.is_empty() {
            return Err(Error::unexpected(
                "handshake message split by a level change",
            ));
        }
        self.cold.quic_suite = Some(suite);
        let q = self.quic.as_mut().ok_or(Error::internal("mode QUIC"))?;
        let slot = if write {
            &mut q.write_level
        } else {
            &mut q.read_level
        };
        let level = slot.unwrap_or(Level::Initial).next();
        *slot = Some(level);
        q.keys.push_back(KeyChange {
            level,
            write,
            suite,
            secret: crypto_core::secret::SecretBytes::from_slice(secret.expose_secret()),
        });
        Ok(())
    }

    /// QUIC mode: handshake data received at level `level`
    /// (RFC 9001 §4.1.3: the level must be the current receive
    /// level).
    pub(crate) fn quic_receive(&mut self, level: Level, data: &[u8]) -> Result<(), Error> {
        let q = self
            .quic
            .as_ref()
            .ok_or(Error::InvalidConfig("connection not in QUIC mode"))?;
        if q.read_level != Some(level) {
            return Err(Error::unexpected(
                "handshake data at the wrong encryption level",
            ));
        }
        self.joiner.push(data)
    }

    /// Installs the read protection (no message may straddle
    /// the key change).
    pub(crate) fn set_read(&mut self, keys: &TrafficKeys) -> Result<(), Error> {
        if !self.joiner.is_empty() {
            return Err(Error::unexpected("handshake message split by a key change"));
        }
        if self.ktls_rx {
            // Key update received: the kernel waits for the next key.
            let c = RecordCipher::tls13(keys)?;
            self.cold.ktls_rx_rekey = Some(c.ktls_keys()?);
            return Ok(());
        }
        self.read = Some(RecordCipher::tls13(keys)?);
        Ok(())
    }

    /// Installs the write protection.
    pub(crate) fn set_write(&mut self, keys: &TrafficKeys) -> Result<(), Error> {
        if self.ktls_tx {
            // Key update sent: the kernel takes the next key after the
            // `KeyUpdate` record already queued.
            let c = RecordCipher::tls13(keys)?;
            self.cold.ktls_tx_records = Some((c.algorithm(), 0));
            self.cold
                .ktls_out
                .push_back(crate::ktls::KtlsTx::Rekey(c.ktls_keys()?));
            return Ok(());
        }
        self.write = Some(RecordCipher::tls13(keys)?);
        Ok(())
    }

    /// Switches to the application read keys `secret`.
    pub(crate) fn set_read_app(
        &mut self,
        secret: Secret,
        aead: AeadAlgorithm,
    ) -> Result<(), Error> {
        if self.quic.is_some() {
            let suite = self.cold.quic_suite.ok_or(Error::internal("suite QUIC"))?;
            self.quic_key(&secret, suite, false)?;
            self.app_read = true;
            return Ok(());
        }
        self.set_read(&TrafficKeys::derive(&secret, aead)?)?;
        self.cold.read_app = Some(AppKeys { secret, aead });
        self.app_read = true;
        Ok(())
    }

    /// Switches to the application write keys `secret`.
    pub(crate) fn set_write_app(
        &mut self,
        secret: Secret,
        aead: AeadAlgorithm,
    ) -> Result<(), Error> {
        if self.quic.is_some() {
            let suite = self.cold.quic_suite.ok_or(Error::internal("suite QUIC"))?;
            self.quic_key(&secret, suite, true)?;
            self.app_write = true;
            return Ok(());
        }
        self.set_write(&TrafficKeys::derive(&secret, aead)?)?;
        self.cold.write_app = Some(AppKeys { secret, aead });
        self.app_write = true;
        Ok(())
    }

    /// Current application write traffic secret (TLS 1.3, after the
    /// handshake): base key of a post-handshake `Finished` sent (RFC 8446
    /// §4.4).
    pub(crate) fn write_app_secret(&self) -> Option<&Secret> {
        self.cold.write_app.as_ref().map(|a| &a.secret)
    }

    /// Current application read traffic secret: base key of a
    /// post-handshake `Finished` received.
    pub(crate) fn read_app_secret(&self) -> Option<&Secret> {
        self.cold.read_app.as_ref().map(|a| &a.secret)
    }

    /// Switches to the TLS 1.2 record format (after a TLS 1.2
    /// `ServerHello`).
    pub(crate) fn enter_tls12(&mut self) {
        self.tls12 = true;
        self.ccs_allowed = false;
    }

    /// TLS 1.2: read keys to enable at the peer's next
    /// `change_cipher_spec`.
    pub(crate) fn set_pending_read(&mut self, cipher: RecordCipher) {
        if let Some(q) = self.quic.as_mut().filter(|q| q.dtls12.is_some()) {
            q.dtls12_read = Some(cipher);
            return;
        }
        self.cold.pending_read = Some(cipher);
    }

    /// TLS 1.2: emits `change_cipher_spec` then protects what follows with
    /// `cipher`.
    pub(crate) fn change_write_cipher(&mut self, cipher: RecordCipher) {
        if let Some(q) = self.quic.as_mut().filter(|q| q.dtls12.is_some()) {
            // DTLS 1.2: the DTLS layer emits the CCS and moves to epoch 1;
            // the following messages are at the 1-RTT level.
            q.dtls12_write = Some(cipher);
            q.write_level = Some(Level::OneRtt);
            return;
        }
        self.send_ccs();
        self.write = Some(cipher);
    }

    /// TLS 1.2: `change_cipher_spec` received since the last call?
    /// (`Finished` must follow it immediately.)
    pub(crate) fn take_ccs(&mut self) -> bool {
        core::mem::take(&mut self.ccs_received)
    }

    /// TLS 1.2: handshake finished, application data allowed.
    pub(crate) fn enable_app_data(&mut self) {
        self.app_read = true;
        self.app_write = true;
    }

    /// Emits a handshake message (protected if write keys
    /// are installed).
    pub(crate) fn send_handshake(&mut self, msg: &[u8]) -> Result<(), Error> {
        self.observe(true, crate::hooks::CONTENT_HANDSHAKE, msg);
        if let Some(q) = self.quic.as_mut() {
            let level = q.write_level.unwrap_or(Level::Initial);
            let out = q
                .out
                .get_mut(level.index())
                .ok_or(Error::internal("niveau QUIC"))?;
            out.extend_from_slice(msg);
            return Ok(());
        }
        self.send(ContentType::Handshake, msg)
    }

    /// Emits the first `ClientHello` (`legacy_record_version` 0x0301).
    pub(crate) fn send_initial_client_hello(&mut self, msg: &[u8]) -> Result<(), Error> {
        if self.quic.is_some() {
            return self.send_handshake(msg);
        }
        self.observe(true, crate::hooks::CONTENT_HANDSHAKE, msg);
        write_plaintext(ContentType::Handshake, 0x0301, msg, &mut self.outgoing)
    }

    /// Emits a compatibility `change_cipher_spec` (never in QUIC, RFC
    /// 9001 §8.4).
    pub(crate) fn send_ccs(&mut self) {
        if self.quic.is_some() {
            return;
        }
        if let Some(o) = &self.cold.observer {
            o.message(true, crate::hooks::CONTENT_CHANGE_CIPHER_SPEC, &[1]);
        }
        let [v0, v1] = LEGACY_RECORD_VERSION.to_be_bytes();
        self.outgoing.extend_from_slice(&[20, v0, v1, 0, 1, 1]);
    }

    /// Emits `payload` of type `typ`, fragmented.
    fn send(&mut self, typ: ContentType, payload: &[u8]) -> Result<(), Error> {
        if self.ktls_tx {
            if self.local_closed {
                return Err(Error::ConnectionClosed);
            }
            for chunk in payload.chunks(MAX_PLAINTEXT_LEN) {
                self.cold.ktls_out.push_back(crate::ktls::KtlsTx::Record {
                    content_type: typ,
                    data: chunk.to_vec(),
                });
            }
            return Ok(());
        }
        match self.write.as_mut() {
            Some(w) => {
                for chunk in payload.chunks(self.max_fragment.max(1)) {
                    w.seal(typ, chunk, 0, &mut self.outgoing)?;
                }
                Ok(())
            }
            // Write keys wiped after our close_notify: never in plaintext.
            None if self.local_closed => Err(Error::ConnectionClosed),
            None if payload.is_empty() => {
                write_plaintext(typ, LEGACY_RECORD_VERSION, payload, &mut self.outgoing)
            }
            // Unprotected records also honour the peer's limit
            // (`max_fragment_length`, RFC 6066 §4).
            None => {
                for chunk in payload.chunks(self.max_fragment.max(1)) {
                    write_plaintext(typ, LEGACY_RECORD_VERSION, chunk, &mut self.outgoing)?;
                }
                Ok(())
            }
        }
    }

    /// Emits an alert (nothing once our `close_notify` is sent: the write
    /// keys are wiped).
    pub(crate) fn send_alert(&mut self, alert: Alert) -> Result<(), Error> {
        if self.local_closed {
            return Ok(());
        }
        if let Some(q) = self.quic.as_mut() {
            // QUIC: the alert becomes a CRYPTO_ERROR code (RFC 9001 §4.8).
            if alert.description != AlertDescription::CloseNotify {
                q.alert.get_or_insert(alert.description);
            }
            return Ok(());
        }
        let mut p = Vec::with_capacity(2);
        alert.encode(&mut crate::codec::Writer::new(&mut p));
        if let Some(o) = &self.cold.observer {
            o.message(true, crate::hooks::CONTENT_ALERT, &p);
        }
        self.send(ContentType::Alert, &p)
    }

    /// Emits application data (spontaneous update of the write keys
    /// as they approach their limit).
    pub(crate) fn send_app(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.local_closed {
            return Err(Error::ConnectionClosed);
        }
        if self.quic.is_some() {
            return Err(Error::InvalidConfig(
                "QUIC: application data goes through the QUIC streams",
            ));
        }
        if !self.app_write {
            return Err(Error::InvalidConfig("handshake not finished"));
        }
        if self.ktls_tx {
            return Err(Error::InvalidConfig(
                "kernel TLS: application data is written to the socket",
            ));
        }
        // One reservation for all the records (header, inner type, tag,
        // TLS 1.2 explicit nonce: at most 30 bytes each): each record is
        // then copied once and encrypted in place, without reallocation.
        let fragment = self.max_fragment.max(1);
        self.outgoing
            .reserve(data.len() + data.len().div_ceil(fragment) * (HEADER_LEN + 1 + 16 + 8));
        for chunk in data.chunks(fragment) {
            // At the update bound, the key is used up to its limit, where
            // sealing fails and the connection closes (RFC 9846 §5.5).
            if !self.tls12
                && self.key_updates_sent < MAX_KEY_UPDATES
                && self
                    .write
                    .as_ref()
                    .is_some_and(RecordCipher::needs_key_update)
            {
                self.update_write_keys(false)?;
            }
            let w = self.write.as_mut().ok_or(Error::internal("write keys"))?;
            w.seal(ContentType::ApplicationData, chunk, 0, &mut self.outgoing)?;
        }
        Ok(())
    }

    /// Sends a `KeyUpdate` then switches to the next write keys;
    /// `request_peer` is dropped while an earlier request is unanswered
    /// (RFC 9846 §4.7.3).
    pub(crate) fn update_write_keys(&mut self, request_peer: bool) -> Result<(), Error> {
        if self.local_closed {
            return Err(Error::ConnectionClosed);
        }
        if self.tls12 {
            return Err(Error::InvalidConfig("KeyUpdate does not exist in TLS 1.2"));
        }
        if self.quic.is_some() {
            return Err(Error::InvalidConfig(
                "QUIC: key update by the QUIC layer (RFC 9001 §6)",
            ));
        }
        if self.key_updates_sent >= MAX_KEY_UPDATES {
            return Err(Error::InvalidConfig(
                "KeyUpdate: 2^48 - 1 updates already sent (RFC 9846 §4.7.3)",
            ));
        }
        let request = request_peer && !self.key_update_requested;
        let mut msg = Vec::new();
        encode_key_update(request, &mut msg)?;
        self.send_handshake(&msg)?;
        let app = self
            .cold
            .write_app
            .as_ref()
            .ok_or(Error::internal("application keys absent"))?;
        let next = next_traffic_secret(&app.secret)?;
        let aead = app.aead;
        self.set_write_app(next, aead)?;
        self.key_updates_sent += 1;
        self.key_update_requested |= request;
        Ok(())
    }

    /// `KeyUpdate` received: new read keys; response if requested.
    pub(crate) fn key_update_received(&mut self, update_requested: bool) -> Result<(), Error> {
        if self.quic.is_some() {
            return Err(Error::unexpected("TLS KeyUpdate forbidden in QUIC"));
        }
        let app = self.cold.read_app.as_ref().ok_or(Error::unexpected(
            "KeyUpdate before the end of the handshake",
        ))?;
        let next = next_traffic_secret(&app.secret)?;
        let aead = app.aead;
        self.set_read_app(next, aead)?;
        self.key_update_requested = false;
        // RFC 9846 §4.7.3: at the update bound, the request is ignored.
        if update_requested && !self.local_closed && self.key_updates_sent < MAX_KEY_UPDATES {
            self.update_write_keys(false)?;
        }
        Ok(())
    }

    /// Client: protects early data under the `c e traffic` keys
    /// already installed, within the ticket's limit; returns the number of bytes
    /// taken.
    pub(crate) fn send_early(&mut self, data: &[u8]) -> Result<usize, Error> {
        let Some(left) = self.early_write else {
            return Err(Error::InvalidConfig("no early data in progress"));
        };
        if self.quic.is_some() {
            return Err(Error::InvalidConfig(
                "QUIC: early data goes through the QUIC streams",
            ));
        }
        let take = data.len().min(left);
        let w = self.write.as_mut().ok_or(Error::internal("early keys"))?;
        for chunk in data
            .get(..take)
            .unwrap_or_default()
            .chunks(self.max_fragment.max(1))
        {
            w.seal(ContentType::ApplicationData, chunk, 0, &mut self.outgoing)?;
        }
        self.early_write = Some(left - take);
        Ok(take)
    }

    /// Client: early data abandoned (`HelloRetryRequest`): no more
    /// write protection until the handshake keys.
    pub(crate) fn abandon_early_write(&mut self) {
        if self.early_write.take().is_some() {
            self.write = None;
        }
    }

    /// Server: reads received early data.
    pub(crate) fn recv_early(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.cold.early_received.len());
        for (dst, src) in buf.iter_mut().zip(self.cold.early_received.drain(..n)) {
            *dst = src;
        }
        n
    }

    /// QUIC mode: hands the 0-RTT secret (`c e traffic`) to QUIC.
    pub(crate) fn quic_zero_rtt_key(
        &mut self,
        secret: &Secret,
        suite: CipherSuite,
    ) -> Result<(), Error> {
        let q = self.quic.as_mut().ok_or(Error::internal("mode QUIC"))?;
        q.zero_rtt_key = Some((
            suite,
            crypto_core::secret::SecretBytes::from_slice(secret.expose_secret()),
        ));
        Ok(())
    }

    /// Reads received application data (one copy, from where it was
    /// decrypted).
    pub(crate) fn recv(&mut self, buf: &mut [u8]) -> usize {
        self.input.read(buf)
    }

    /// Next contiguous received application data, without copy (empty:
    /// nothing pending); release it with [`Self::consume_plaintext`].
    pub(crate) fn peek_plaintext(&self) -> &[u8] {
        self.input.peek()
    }

    /// Marks `n` bytes of received application data as read.
    pub(crate) fn consume_plaintext(&mut self, n: usize) {
        self.input.consume(n);
    }

    /// Bytes pending emission?
    pub(crate) fn wants_write(&self) -> bool {
        !self.outgoing.is_empty()
    }

    /// Removes and returns the bytes to emit.
    pub(crate) fn take_tls(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outgoing)
    }

    /// Moves the bytes to emit to the end of `out`. An empty `out` is
    /// swapped with the internal buffer (no copy), and the capacity it
    /// brings back is reused by the next records.
    pub(crate) fn append_tls(&mut self, out: &mut Vec<u8>) {
        if out.is_empty() {
            out.clear();
            core::mem::swap(out, &mut self.outgoing);
        } else {
            out.extend_from_slice(&self.outgoing);
            self.outgoing.clear();
        }
    }

    /// Copies at most `buf.len()` bytes to emit into `buf`.
    pub(crate) fn write_tls(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.outgoing.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), self.outgoing.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.outgoing.drain(..n);
        n
    }

    /// Sends `close_notify` (only once).
    pub(crate) fn close(&mut self) -> Result<(), Error> {
        if self.quic.is_some() {
            return Err(Error::InvalidConfig(
                "QUIC: closure through the CONNECTION_CLOSE frame",
            ));
        }
        if !self.local_closed && self.failed.is_none() {
            self.send_alert(Alert::close_notify())?;
            self.local_closed = true;
        }
        Ok(())
    }

    /// `close_notify` received?
    pub(crate) const fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// `close_notify` sent?
    pub(crate) const fn local_closed(&self) -> bool {
        self.local_closed
    }

    /// Wipes the keys that can no longer be used (spec §3): write keys
    /// once our `close_notify` is sent or after a fatal error (its alert
    /// already emitted), read keys once both directions are closed.
    /// Returns `true` if the connection is over (both directions closed
    /// or failed): the caller then wipes its own secrets.
    pub(crate) fn wipe_closed_secrets(&mut self) -> bool {
        if self.local_closed || self.failed.is_some() {
            self.write = None;
            self.cold.write_app = None;
            self.early_write = None;
        }
        let over = self.failed.is_some() || (self.local_closed && self.peer_closed);
        if over {
            self.read = None;
            self.cold.read_app = None;
            self.cold.pending_read = None;
        }
        over
    }

    /// Exports the record protection state of `dir` for the kernel
    /// (`crate::ktls`), without changing anything.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] when the direction cannot be handed over
    /// exactly (see the `crate::ktls` module).
    pub(crate) fn ktls_export(
        &self,
        dir: crate::ktls::KtlsDirection,
    ) -> Result<crate::ktls::KtlsKeys, Error> {
        use crate::ktls::KtlsDirection;
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.quic.is_some() {
            return Err(Error::InvalidConfig("kernel TLS: not with DTLS or QUIC"));
        }
        let cipher = match dir {
            KtlsDirection::Tx => {
                if self.ktls_tx {
                    return Err(Error::InvalidConfig("kernel TLS: already sending"));
                }
                if !self.app_write || self.early_write.is_some() {
                    return Err(Error::InvalidConfig("kernel TLS: handshake not finished"));
                }
                if self.local_closed {
                    return Err(Error::ConnectionClosed);
                }
                if !self.outgoing.is_empty() {
                    return Err(Error::InvalidConfig("kernel TLS: bytes still to emit"));
                }
                if self.max_fragment < MAX_PLAINTEXT_LEN {
                    return Err(Error::InvalidConfig(
                        "kernel TLS: negotiated record size limit below 2^14 bytes",
                    ));
                }
                self.write.as_ref()
            }
            KtlsDirection::Rx => {
                if self.ktls_rx {
                    return Err(Error::InvalidConfig("kernel TLS: already receiving"));
                }
                if !self.app_read || self.early_read.is_some() || self.skip_early > 0 {
                    return Err(Error::InvalidConfig("kernel TLS: handshake not finished"));
                }
                if self.peer_closed {
                    return Err(Error::ConnectionClosed);
                }
                if !self.input.unprocessed().is_empty()
                    || !self.joiner.is_empty()
                    || self.cold.pending_read.is_some()
                {
                    return Err(Error::InvalidConfig(
                        "kernel TLS: received records not processed yet",
                    ));
                }
                self.read.as_ref()
            }
        };
        cipher
            .ok_or(Error::InvalidConfig("kernel TLS: no traffic keys"))?
            .ktls_keys()
    }

    /// The kernel took the state exported for `dir`: the connection drops its
    /// own key for that direction (wiped by `crypto-core`).
    ///
    /// # Errors
    ///
    /// As [`Self::ktls_export`] (the state must not have changed since).
    pub(crate) fn ktls_commit(&mut self, dir: crate::ktls::KtlsDirection) -> Result<(), Error> {
        use crate::ktls::KtlsDirection;
        let keys = self.ktls_export(dir)?;
        match dir {
            KtlsDirection::Tx => {
                self.write = None;
                self.ktls_tx = true;
                self.cold.ktls_tx_records = Some((keys.aead(), keys.sequence()));
            }
            KtlsDirection::Rx => {
                self.read = None;
                self.ktls_rx = true;
            }
        }
        Ok(())
    }

    /// Direction `dir` in the kernel?
    pub(crate) const fn ktls_offloaded(&self, dir: crate::ktls::KtlsDirection) -> bool {
        match dir {
            crate::ktls::KtlsDirection::Tx => self.ktls_tx,
            crate::ktls::KtlsDirection::Rx => self.ktls_rx,
        }
    }

    /// Next action for the kernel's sending direction.
    pub(crate) fn ktls_next_tx(&mut self) -> Option<crate::ktls::KtlsTx> {
        self.cold.ktls_out.pop_front()
    }

    /// Next receive key for the kernel (after a `KeyUpdate` received).
    pub(crate) fn take_ktls_rx_rekey(&mut self) -> Option<crate::ktls::KtlsKeys> {
        self.cold.ktls_rx_rekey.take()
    }

    /// A non-data record of type `content_type` delivered by the kernel.
    ///
    /// # Errors
    ///
    /// Receiving direction not in the kernel, invalid type, malformed alert,
    /// fatal alert received, handshake message too long.
    pub(crate) fn ktls_receive(&mut self, content_type: u8, data: &[u8]) -> Result<(), Error> {
        if !self.ktls_rx {
            return Err(Error::InvalidConfig("kernel TLS: not receiving"));
        }
        match ContentType::from_u8(content_type) {
            Some(ContentType::Handshake) if !self.tls12 => self.joiner.push(data),
            // TLS 1.2: no renegotiation, nothing after the handshake.
            Some(ContentType::Handshake) => Err(Error::unexpected(
                "TLS 1.2 handshake message after the handshake",
            )),
            Some(ContentType::Alert) => {
                if let Some(o) = &self.cold.observer {
                    o.message(false, crate::hooks::CONTENT_ALERT, data);
                }
                let alert = Alert::decode(data)?;
                self.handle_alert(alert)
            }
            _ => Err(Error::unexpected("unexpected record type from the kernel")),
        }
    }

    /// Bytes still to read from the transport to complete the partial record
    /// held in the input buffer (0: at a record boundary, or a complete
    /// record still to process).
    pub(crate) fn ktls_record_boundary_gap(&self) -> usize {
        let buf = self.input.unprocessed();
        match buf.get(3..5) {
            None => HEADER_LEN.saturating_sub(buf.len()) % HEADER_LEN,
            Some(l) => {
                let len = usize::from(u16::from_be_bytes([
                    l.first().copied().unwrap_or(0),
                    l.get(1).copied().unwrap_or(0),
                ]));
                (HEADER_LEN + len).saturating_sub(buf.len())
            }
        }
    }

    /// The kernel took `bytes` of application data: counts an upper bound of
    /// its records (one per write and per 2^14 bytes, plus one) and updates
    /// the sending key at 7/8 of its confidentiality limit (TLS 1.3); a TLS
    /// 1.2 key fails at the limit (fail-closed, as in user space).
    ///
    /// # Errors
    ///
    /// Exhausted TLS 1.2 key, failure to queue the key update.
    pub(crate) fn ktls_sent(&mut self, bytes: usize) -> Result<(), Error> {
        let Some((aead, records)) = self.cold.ktls_tx_records.as_mut() else {
            return Ok(());
        };
        let n = u64::try_from(bytes.div_ceil(MAX_PLAINTEXT_LEN)).unwrap_or(u64::MAX);
        *records = records.saturating_add(n).saturating_add(1);
        let limit = aead.confidentiality_limit();
        let used = *records;
        if self.tls12 {
            if used >= limit {
                return Err(self.fail(Error::internal("traffic key exhausted")));
            }
        } else if used >= limit - (limit >> 3) && self.key_updates_sent < MAX_KEY_UPDATES {
            self.update_write_keys(false)?;
        }
        Ok(())
    }

    /// Received application data not yet read.
    pub(crate) fn pending_plaintext(&self) -> usize {
        self.input.pending()
    }

    /// Heap capacity of the record buffers.
    pub(crate) fn buffer_capacity(&self) -> usize {
        self.input.capacity() + self.outgoing.capacity() + self.cold.early_received.capacity()
    }
}

/// Public methods common to [`crate::client::ClientConnection`] and
/// [`crate::server::ServerConnection`]; the type must have a
/// `core: Core` field, an `info: Negotiated` field and the methods
/// `handle(&mut self, Vec<u8>)`, `is_connected(&self)`,
/// `is_suspended(&self)`, `pending_op(&self)` and
/// `complete(&mut self, Completion)` (which changes nothing and returns
/// [`Error::InvalidConfig`] if the operation does not match what is expected).
macro_rules! connection_api {
    ($t:ty) => {
        impl $t {
            /// Connection in QUIC mode?
            #[must_use]
            pub const fn is_quic(&self) -> bool {
                self.core.quic.is_some()
            }

            /// QUIC: handshake data received in CRYPTO
            /// frames at level `level` (in order, without gaps); to be
            /// followed by [`Self::process`].
            ///
            /// # Errors
            ///
            /// Connection not in QUIC mode, level other than the current
            /// receive level (`unexpected_message`), message too long.
            pub fn quic_read_handshake(
                &mut self,
                level: crate::quic::tls::Level,
                data: &[u8],
            ) -> Result<(), Error> {
                if let Some(e) = self.core.failure() {
                    return Err(e);
                }
                self.core
                    .quic_receive(level, data)
                    .map_err(|e| self.core.fail(e))
            }

            /// QUIC: next handshake data to emit, with
            /// its level (increasing levels).
            pub fn quic_write_handshake(&mut self) -> Option<(crate::quic::tls::Level, Vec<u8>)> {
                use crate::quic::tls::Level;
                let q = self.core.quic.as_mut()?;
                [Level::Initial, Level::Handshake, Level::OneRtt]
                    .into_iter()
                    .find_map(|l| {
                        let out = q.out.get_mut(l.index())?;
                        (!out.is_empty()).then(|| (l, core::mem::take(out)))
                    })
            }

            /// QUIC: next traffic secret to install (in derivation
            /// order).
            pub fn quic_next_key(&mut self) -> Option<crate::quic::tls::KeyChange> {
                self.core.quic.as_mut()?.keys.pop_front()
            }

            /// QUIC: the peer's transport parameters (extension 0x39), once
            /// received.
            #[must_use]
            pub fn quic_peer_transport_parameters(&self) -> Option<&[u8]> {
                self.core.quic.as_ref()?.peer_params.as_deref()
            }

            /// QUIC: the local transport parameters (extension 0x39): those
            /// given at creation, or those chosen by the server's
            /// `TransportParametersResponder` once the client's arrived.
            #[must_use]
            pub fn quic_local_transport_parameters(&self) -> Option<&[u8]> {
                Some(self.core.quic.as_ref()?.local_params.as_slice())
            }

            /// QUIC: alert of the fatal error, for the `CRYPTO_ERROR` code
            /// of the `CONNECTION_CLOSE` frame
            /// ([`crate::quic::tls::crypto_error_code`]).
            #[must_use]
            pub fn quic_alert(&self) -> Option<crate::alert::AlertDescription> {
                self.core.quic.as_ref()?.alert
            }

            /// Passes bytes received from the network; returns the number of bytes
            /// accepted (the rest must be passed again after
            /// [`Self::process`]).
            pub fn read_tls(&mut self, data: &[u8]) -> usize {
                self.core.read_tls(data)
            }

            /// Processes the received bytes: advances the handshake, decrypts
            /// application data, reacts to alerts.
            ///
            /// # Errors
            ///
            /// Fatal error (the corresponding alert is queued for
            /// emission; the connection then stays unusable).
            pub fn process(&mut self) -> Result<(), Error> {
                if let Some(e) = self.core.failure() {
                    return Err(e);
                }
                let r = match self.process_inner() {
                    Ok(()) => Ok(()),
                    Err(e) => Err(self.core.fail(e)),
                };
                self.wipe_closed_secrets();
                r
            }

            /// Wipes the secrets of a finished connection (exporter,
            /// resumption secret, traffic keys).
            fn wipe_closed_secrets(&mut self) {
                if self.core.wipe_closed_secrets() {
                    self.info.exporter = None;
                    self.info.resumption = None;
                }
            }

            /// State of the connection.
            #[must_use]
            pub fn state(&self) -> crate::conn::ConnectionState {
                use crate::conn::ConnectionState;
                if let Some(e) = self.core.failure() {
                    ConnectionState::Error(e)
                } else if self.core.local_closed() || self.core.peer_closed() {
                    ConnectionState::Closed
                } else if self.is_connected() {
                    ConnectionState::Connected
                } else {
                    ConnectionState::HandshakeInProgress
                }
            }

            /// Handshake message processing loop
            /// (interrupted while an operation is pending).
            fn process_inner(&mut self) -> Result<(), Error> {
                while !self.is_suspended() {
                    let Some(msg) = self.core.next_handshake()? else {
                        break;
                    };
                    self.handle(msg)?;
                }
                Ok(())
            }

            /// Expected deferred operation (module [`crate::step`]);
            /// while there is one, the handshake does not advance.
            #[must_use]
            pub fn pending_operation(&self) -> Option<crate::step::PendingOperation<'_>> {
                if self.core.failure().is_some() {
                    return None;
                }
                self.pending_op()
            }

            /// `verify_data` of the last `Finished` sent (empty before).
            #[must_use]
            pub fn finished_sent(&self) -> &[u8] {
                &self.core.cold.finished_sent
            }

            /// `verify_data` of the last `Finished` received (empty before).
            #[must_use]
            pub fn finished_received(&self) -> &[u8] {
                &self.core.cold.finished_received
            }

            /// Random of the `ClientHello` (public value; with an accepted
            /// ECH, that of the inner one, the key of the secret log);
            /// zeros before it.
            #[must_use]
            pub fn client_random(&self) -> &[u8; 32] {
                &self.core.cold.client_random
            }

            /// Random of the `ServerHello` (public value); zeros before it.
            #[must_use]
            pub fn server_random(&self) -> &[u8; 32] {
                &self.core.cold.server_random
            }

            /// TLS 1.2 master secret, once the handshake is finished
            /// (`None` in TLS 1.3, and once the secrets are wiped).
            ///
            /// For `SSL_SESSION_get_master_key` only: whoever holds it
            /// decrypts the connection.
            #[must_use]
            pub fn tls12_master_secret(&self) -> Option<&crypto_core::secret::SecretBytes> {
                match &self.info.exporter {
                    Some(crate::conn::Exporter::Tls12 { master, .. }) => Some(master),
                    _ => None,
                }
            }

            /// Completes the deferred operation then resumes processing
            /// the received bytes (like [`Self::process`]).
            ///
            /// # Errors
            ///
            /// [`Error::InvalidConfig`] if no operation of this type
            /// is expected (nothing is changed); otherwise a fatal error
            /// (failure of the operation or of the rest of the
            /// handshake).
            pub fn complete_operation(
                &mut self,
                completion: crate::step::Completion,
            ) -> Result<(), Error> {
                if let Some(e) = self.core.failure() {
                    return Err(e);
                }
                match self.complete(completion) {
                    Ok(()) => self.process(),
                    Err(e @ Error::InvalidConfig(_)) => Err(e),
                    Err(e) => Err(self.core.fail(e)),
                }
            }

            /// Was the session resumed with a ticket (PSK)?
            #[must_use]
            pub const fn is_resumed(&self) -> bool {
                self.info.resumed
            }

            /// Scheme of the peer's signature verified during the
            /// handshake (`None`: no signature, resumption or PSK).
            #[must_use]
            pub const fn peer_signature_scheme(&self) -> Option<crate::sigs::SignatureScheme> {
                self.info.peer_signature
            }

            /// Scheme of our signature during the handshake.
            #[must_use]
            pub const fn local_signature_scheme(&self) -> Option<crate::sigs::SignatureScheme> {
                self.info.local_signature
            }

            /// The peer's delegated credential (encoded `DelegatedCredential`,
            /// RFC 9345), when it presented one that was validated and whose
            /// key verified its `CertificateVerify`.
            #[must_use]
            pub fn peer_delegated_credential(&self) -> Option<&[u8]> {
                self.info.peer_dc.as_deref()
            }

            /// Did our `CertificateVerify` use a delegated credential
            /// (RFC 9345)?
            #[must_use]
            pub const fn used_delegated_credential(&self) -> bool {
                self.info.local_dc
            }

            /// Identity of the selected external PSK (module [`crate::psk`]):
            /// the handshake took place without a certificate.
            #[must_use]
            pub fn external_psk_identity(&self) -> Option<&[u8]> {
                self.info.external_psk.as_deref()
            }

            /// Early data (0-RTT) outcome.
            #[must_use]
            pub const fn early_data_status(&self) -> crate::conn::EarlyDataStatus {
                self.info.early_data
            }

            /// QUIC: 0-RTT secret (`c e traffic`) and its suite, to install
            /// once (client: sending; server: receiving).
            pub fn quic_zero_rtt_key(
                &mut self,
            ) -> Option<(CipherSuite, crypto_core::secret::SecretBytes)> {
                self.core.quic.as_mut()?.zero_rtt_key.take()
            }

            /// Are bytes waiting to be emitted?
            #[must_use]
            pub fn wants_write(&self) -> bool {
                self.core.wants_write()
            }

            /// Removes the bytes to emit.
            pub fn take_tls(&mut self) -> Vec<u8> {
                self.core.take_tls()
            }

            /// Moves the bytes to emit to the end of `out`, without copying
            /// when `out` is empty (buffers swapped: the capacity of `out`
            /// serves the next records). Same bytes as
            /// [`take_tls`](Self::take_tls).
            pub fn append_tls(&mut self, out: &mut Vec<u8>) {
                self.core.append_tls(out);
            }

            /// Copies bytes to emit into `buf`; returns their number.
            pub fn write_tls(&mut self, buf: &mut [u8]) -> usize {
                self.core.write_tls(buf)
            }

            /// Is the handshake in progress?
            #[must_use]
            pub fn is_handshaking(&self) -> bool {
                !self.is_connected()
            }

            /// Sends application data.
            ///
            /// # Errors
            ///
            /// Handshake not finished, connection closed or failed.
            pub fn send(&mut self, data: &[u8]) -> Result<(), Error> {
                if let Some(e) = self.core.failure() {
                    return Err(e);
                }
                self.core.send_app(data).map_err(|e| match e {
                    Error::InvalidConfig(_) | Error::ConnectionClosed => e,
                    other => self.core.fail(other),
                })
            }

            /// Reads received application data; returns their number. The
            /// data is copied once, from the input buffer where its record
            /// was decrypted.
            pub fn recv(&mut self, buf: &mut [u8]) -> usize {
                self.core.recv(buf)
            }

            /// Next contiguous received application data (at most one
            /// record's worth), lent without copy from where it was
            /// decrypted; empty when nothing is pending. Release it with
            /// [`Self::consume_plaintext`]; more may follow
            /// ([`Self::pending_plaintext`]).
            #[must_use]
            pub fn peek_plaintext(&self) -> &[u8] {
                self.core.peek_plaintext()
            }

            /// Marks the first `n` bytes of received application data as
            /// read (at most what is pending).
            pub fn consume_plaintext(&mut self, n: usize) {
                self.core.consume_plaintext(n);
            }

            /// Free space of the input buffer, for the transport to write
            /// received bytes into directly (no intermediate buffer, then
            /// [`Self::commit_tls_read`] and [`Self::process`]). Empty when
            /// unprocessed records fill the buffer: process them (and read
            /// the application data) first.
            pub fn tls_read_buffer(&mut self) -> &mut [u8] {
                self.core.tls_read_buffer()
            }

            /// Records that the first `n` bytes of
            /// [`Self::tls_read_buffer`] hold received bytes (like
            /// [`Self::read_tls`] without the copy).
            pub fn commit_tls_read(&mut self, n: usize) {
                self.core.commit_tls_read(n);
            }

            /// Number of received application bytes not yet read.
            #[must_use]
            pub fn pending_plaintext(&self) -> usize {
                self.core.pending_plaintext()
            }

            /// Bytes of heap capacity held by the record buffers (input,
            /// output, received plaintext): memory measurement of the
            /// benchmarks, not a stable API.
            #[doc(hidden)]
            #[must_use]
            pub fn buffer_capacity(&self) -> usize {
                self.core.buffer_capacity()
            }

            /// Has the peer closed the connection (`close_notify`)?
            #[must_use]
            pub fn peer_has_closed(&self) -> bool {
                self.core.peer_closed()
            }

            /// Sends `close_notify`.
            ///
            /// # Errors
            ///
            /// Failure to protect the alert.
            pub fn close(&mut self) -> Result<(), Error> {
                let r = self.core.close();
                self.wipe_closed_secrets();
                r
            }

            /// Updates the write keys (`KeyUpdate`) and, if
            /// `request_peer`, asks the peer to do the same.
            ///
            /// # Errors
            ///
            /// Handshake not finished or connection failed.
            pub fn key_update(&mut self, request_peer: bool) -> Result<(), Error> {
                if let Some(e) = self.core.failure() {
                    return Err(e);
                }
                if !self.is_connected() {
                    return Err(Error::InvalidConfig("handshake not finished"));
                }
                self.core
                    .update_write_keys(request_peer)
                    .map_err(|e| match e {
                        Error::InvalidConfig(_) | Error::ConnectionClosed => e,
                        other => self.core.fail(other),
                    })
            }

            /// Kernel TLS: record protection state of `dir` to hand to the
            /// kernel (`crate::ktls`); changes nothing. Once the kernel took
            /// it, call [`Self::ktls_commit`]; if it refused, keep going in
            /// user space.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidConfig`] when the direction cannot be handed
            /// over exactly (handshake not finished, bytes still to emit,
            /// received records not processed, DTLS / QUIC, small record
            /// limit…), the fatal error, [`Error::ConnectionClosed`].
            pub fn ktls_export(
                &self,
                dir: crate::ktls::KtlsDirection,
            ) -> Result<crate::ktls::KtlsKeys, Error> {
                if !self.is_connected() {
                    return Err(Error::InvalidConfig("kernel TLS: handshake not finished"));
                }
                self.core.ktls_export(dir)
            }

            /// Kernel TLS: the kernel took the state of `dir` exported by
            /// [`Self::ktls_export`]; the connection drops its own key for
            /// that direction. Sending: handshake messages and alerts then
            /// come out of [`Self::ktls_next_tx`], application data is written
            /// to the socket ([`Self::send`] refuses it) and reported with
            /// [`Self::ktls_sent`]. Receiving: non-data records go through
            /// [`Self::ktls_receive_record`].
            ///
            /// # Errors
            ///
            /// As [`Self::ktls_export`] (nothing changed since).
            pub fn ktls_commit(&mut self, dir: crate::ktls::KtlsDirection) -> Result<(), Error> {
                if !self.is_connected() {
                    return Err(Error::InvalidConfig("kernel TLS: handshake not finished"));
                }
                self.core.ktls_commit(dir)
            }

            /// Kernel TLS: is `dir` in the kernel?
            #[must_use]
            pub const fn ktls_offloaded(&self, dir: crate::ktls::KtlsDirection) -> bool {
                self.core.ktls_offloaded(dir)
            }

            /// Kernel TLS (sending in the kernel): next record to send with
            /// its content type, or next key to install, in order.
            pub fn ktls_next_tx(&mut self) -> Option<crate::ktls::KtlsTx> {
                self.core.ktls_next_tx()
            }

            /// Kernel TLS (receiving in the kernel): next receive key, after a
            /// `KeyUpdate` received (the kernel pauses reception until it is
            /// installed).
            pub fn take_ktls_rx_rekey(&mut self) -> Option<crate::ktls::KtlsKeys> {
                self.core.take_ktls_rx_rekey()
            }

            /// Kernel TLS (receiving in the kernel): a record other than
            /// application data, delivered by the kernel with its content
            /// type (`NewSessionTicket`, `KeyUpdate`, post-handshake
            /// authentication, alerts); processed at once.
            ///
            /// # Errors
            ///
            /// Fatal error (its alert is queued), as [`Self::process`].
            pub fn ktls_receive_record(
                &mut self,
                content_type: u8,
                data: &[u8],
            ) -> Result<(), Error> {
                if let Some(e) = self.core.failure() {
                    return Err(e);
                }
                if let Err(e) = self.core.ktls_receive(content_type, data) {
                    let e = self.core.fail(e);
                    self.wipe_closed_secrets();
                    return Err(e);
                }
                self.process()
            }

            /// Kernel TLS (receiving in the kernel): the kernel refused a
            /// record (`EBADMSG`: `bad_record_mac`, `EMSGSIZE`:
            /// `record_overflow`); the connection fails and queues the alert.
            pub fn ktls_receive_failed(&mut self, alert: crate::alert::AlertDescription) -> Error {
                let e = self
                    .core
                    .fail(Error::protocol(alert, "record refused by kernel TLS"));
                self.wipe_closed_secrets();
                e
            }

            /// Kernel TLS: bytes still to read from the transport to complete
            /// the partial record in the input buffer, before exporting the
            /// receiving direction (0 at a record boundary). Read exactly that
            /// many bytes, pass them, [`Self::process`], and ask again.
            #[must_use]
            pub fn ktls_record_boundary_gap(&self) -> usize {
                self.core.ktls_record_boundary_gap()
            }

            /// Kernel TLS (sending in the kernel): `bytes` of application data
            /// written to the socket in one call; may queue a key update
            /// near the key's confidentiality limit (TLS 1.3).
            ///
            /// # Errors
            ///
            /// Exhausted TLS 1.2 key (fatal), as [`Self::key_update`].
            pub fn ktls_sent(&mut self, bytes: usize) -> Result<(), Error> {
                if let Some(e) = self.core.failure() {
                    return Err(e);
                }
                self.core.ktls_sent(bytes)
            }

            /// Negotiated protocol version.
            #[must_use]
            pub const fn protocol_version(&self) -> Option<crate::suites::ProtocolVersion> {
                self.info.version
            }

            /// Negotiated suite.
            #[must_use]
            pub const fn cipher_suite(&self) -> Option<CipherSuite> {
                self.info.suite
            }

            /// Negotiated key exchange group.
            #[must_use]
            pub const fn key_exchange_group(&self) -> Option<NamedGroup> {
                self.info.group
            }

            /// Negotiated ALPN protocol.
            #[must_use]
            pub fn alpn_protocol(&self) -> Option<&[u8]> {
                self.info.alpn.as_deref()
            }

            /// Negotiated `max_fragment_length` (RFC 6066 §4), if the server
            /// echoed the client's request.
            #[must_use]
            pub const fn max_fragment_length(&self) -> Option<crate::config::MaxFragmentLength> {
                self.info.max_fragment_length
            }

            /// The peer's certificate chain (DER, end entity first).
            #[must_use]
            pub fn peer_certificates(&self) -> &[Vec<u8>] {
                &self.info.peer_certs
            }

            /// Raw `SignedCertificateTimestampList` received in the
            /// server's `signed_certificate_timestamp` extension (client
            /// side, when SCTs were requested; RFC 6962 §3.3.1).
            #[must_use]
            pub fn peer_sct_list(&self) -> Option<&[u8]> {
                self.info.peer_sct_list.as_deref()
            }

            /// Certificate Transparency evaluation of the server
            /// certificate (client side, when a policy is configured:
            /// `ClientConfig::with_ct_policy`): every SCT found, its source
            /// and status.
            #[must_use]
            pub const fn certificate_transparency(&self) -> Option<&pki_x509::ct::CtEvaluation> {
                self.info.ct.as_ref()
            }

            /// The peer's raw public key (DER `SubjectPublicKeyInfo`,
            /// RFC 7250), when it presented one instead of a certificate.
            #[must_use]
            pub fn peer_raw_public_key(&self) -> Option<&[u8]> {
                self.info.peer_rpk.as_deref()
            }

            /// Negotiated server certificate type (RFC 7250): X.509 unless
            /// both sides agreed on a raw public key.
            #[must_use]
            pub const fn server_certificate_type(&self) -> crate::rpk::CertificateType {
                self.info.server_cert_type
            }

            /// Negotiated client certificate type (RFC 7250): X.509 unless
            /// the server requested a certificate and both sides agreed on
            /// a raw public key.
            #[must_use]
            pub const fn client_certificate_type(&self) -> crate::rpk::CertificateType {
                self.info.client_cert_type
            }

            /// Authorities (DER subject `Name`) named by the server in its
            /// `CertificateRequest` (`certificate_authorities`); empty on
            /// the server side, if no certificate was requested or if the
            /// server named none.
            #[must_use]
            pub fn peer_ca_names(&self) -> &[Vec<u8>] {
                &self.info.peer_ca_names
            }

            /// Keying material exporter (RFC 8446 §7.5; TLS 1.2:
            /// RFC 5705 with the *Extended Master Secret*, RFC 7627 §5.4).
            /// Absent and empty `context` differ only in TLS 1.2.
            ///
            /// # Errors
            ///
            /// Handshake not finished; reserved label or
            /// parameters out of bounds.
            pub fn export_keying_material(
                &self,
                label: &[u8],
                context: Option<&[u8]>,
                out: &mut [u8],
            ) -> Result<(), Error> {
                self.info
                    .exporter
                    .as_ref()
                    .ok_or(Error::InvalidConfig("handshake not finished"))?
                    .export(label, context, out)
            }
        }

        impl crate::stream::Connection for $t {
            fn read_tls(&mut self, data: &[u8]) -> usize {
                Self::read_tls(self, data)
            }
            fn process(&mut self) -> Result<(), Error> {
                Self::process(self)
            }
            fn wants_write(&self) -> bool {
                Self::wants_write(self)
            }
            fn write_tls(&mut self, buf: &mut [u8]) -> usize {
                Self::write_tls(self, buf)
            }
            fn send(&mut self, data: &[u8]) -> Result<(), Error> {
                Self::send(self, data)
            }
            fn recv(&mut self, buf: &mut [u8]) -> usize {
                Self::recv(self, buf)
            }
            fn tls_read_buffer(&mut self) -> Option<&mut [u8]> {
                Some(Self::tls_read_buffer(self))
            }
            fn commit_tls_read(&mut self, n: usize) {
                Self::commit_tls_read(self, n);
            }
            fn append_tls(&mut self, out: &mut Vec<u8>) {
                Self::append_tls(self, out);
            }
            fn peek_plaintext(&self) -> &[u8] {
                Self::peek_plaintext(self)
            }
            fn consume_plaintext(&mut self, n: usize) {
                Self::consume_plaintext(self, n);
            }
            fn is_handshaking(&self) -> bool {
                Self::is_handshaking(self)
            }
            fn peer_has_closed(&self) -> bool {
                Self::peer_has_closed(self)
            }
            fn close(&mut self) -> Result<(), Error> {
                Self::close(self)
            }
            fn pending_operation(&self) -> Option<crate::step::PendingOperation<'_>> {
                Self::pending_operation(self)
            }
            fn complete_operation(
                &mut self,
                completion: crate::step::Completion,
            ) -> Result<(), Error> {
                Self::complete_operation(self, completion)
            }
            fn ktls_export(
                &self,
                dir: crate::ktls::KtlsDirection,
            ) -> Result<crate::ktls::KtlsKeys, Error> {
                Self::ktls_export(self, dir)
            }
            fn ktls_commit(&mut self, dir: crate::ktls::KtlsDirection) -> Result<(), Error> {
                Self::ktls_commit(self, dir)
            }
            fn ktls_next_tx(&mut self) -> Option<crate::ktls::KtlsTx> {
                Self::ktls_next_tx(self)
            }
            fn take_ktls_rx_rekey(&mut self) -> Option<crate::ktls::KtlsKeys> {
                Self::take_ktls_rx_rekey(self)
            }
            fn ktls_receive_record(&mut self, content_type: u8, data: &[u8]) -> Result<(), Error> {
                Self::ktls_receive_record(self, content_type, data)
            }
            fn ktls_receive_failed(&mut self, alert: crate::alert::AlertDescription) -> Error {
                Self::ktls_receive_failed(self, alert)
            }
            fn ktls_record_boundary_gap(&self) -> usize {
                Self::ktls_record_boundary_gap(self)
            }
            fn ktls_sent(&mut self, bytes: usize) -> Result<(), Error> {
                Self::ktls_sent(self, bytes)
            }
        }
    };
}

pub(crate) use connection_api;

/// Exporter secret (RFC 8446 §7.5, RFC 5705).
pub(crate) enum Exporter {
    /// TLS 1.3: `exporter_master_secret`.
    Tls13(Secret),
    /// TLS 1.2: master secret and `client ‖ server` randoms.
    Tls12 {
        /// Master secret (48 bytes).
        master: crypto_core::secret::SecretBytes,
        /// PRF hash function.
        alg: crypto_core::digest::DigestAlgorithm,
        /// `client_random ‖ server_random`.
        randoms: [u8; 64],
        /// Master secret derived through the *Extended Master Secret*
        /// (RFC 7627): always `true` in the hardened profile (decisions.md
        /// §1.18), checked again by the exported authenticators (RFC 9261
        /// §5.1).
        extended_master_secret: bool,
    },
}

impl core::fmt::Debug for Exporter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Exporter(redacted)")
    }
}

/// Labels reserved by TLS 1.2 (RFC 5705 §4), refused like
/// OpenSSL (prefix comparison).
const RESERVED_LABELS: [&[u8]; 5] = [
    b"client finished",
    b"server finished",
    b"master secret",
    b"extended master secret",
    b"key expansion",
];

impl Exporter {
    /// Writes the exported material into `out`.
    pub(crate) fn export(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        match self {
            Self::Tls13(s) => crate::key_schedule::export_keying_material(
                s,
                label,
                context.unwrap_or_default(),
                out,
            ),
            Self::Tls12 {
                master,
                alg,
                randoms,
                ..
            } => {
                if RESERVED_LABELS.iter().any(|r| label.starts_with(r)) {
                    return Err(Error::InvalidConfig("reserved exporter label"));
                }
                let mut seed = randoms.to_vec();
                if let Some(c) = context {
                    let n = u16::try_from(c.len())
                        .map_err(|_| Error::InvalidConfig("context too long"))?;
                    seed.extend_from_slice(&n.to_be_bytes());
                    seed.extend_from_slice(c);
                }
                crypto_core::kdf::tls12_prf(*alg, master.expose_secret(), label, &seed, out)?;
                Ok(())
            }
        }
    }
}

/// Negotiated information, common to both sides.
#[derive(Debug, Default)]
pub(crate) struct Negotiated {
    /// Generation of the trust anchors of our verifier at the start of the
    /// handshake (stored with the sessions, §1.22).
    pub(crate) trust_generation: u64,
    /// Version.
    pub(crate) version: Option<crate::suites::ProtocolVersion>,
    /// Suite.
    pub(crate) suite: Option<crate::suites::CipherSuite>,
    /// Group.
    pub(crate) group: Option<crate::kx::NamedGroup>,
    /// ALPN protocol.
    pub(crate) alpn: Option<Vec<u8>>,
    /// Negotiated `max_fragment_length` (RFC 6066 §4).
    pub(crate) max_fragment_length: Option<crate::config::MaxFragmentLength>,
    /// The peer's certificates.
    pub(crate) peer_certs: Vec<Vec<u8>>,
    /// The peer's raw public key (DER `SubjectPublicKeyInfo`, RFC 7250).
    pub(crate) peer_rpk: Option<Vec<u8>>,
    /// Raw `signed_certificate_timestamp` list received from the server
    /// (client side, RFC 6962 §3.3.1).
    pub(crate) peer_sct_list: Option<Vec<u8>>,
    /// Certificate Transparency evaluation (client side, when a policy is
    /// configured, decisions.md §1.32).
    pub(crate) ct: Option<pki_x509::ct::CtEvaluation>,
    /// Negotiated server certificate type (RFC 7250; X.509 by default).
    pub(crate) server_cert_type: crate::rpk::CertificateType,
    /// Negotiated client certificate type (RFC 7250; X.509 by default).
    pub(crate) client_cert_type: crate::rpk::CertificateType,
    /// Authorities named by the server's `CertificateRequest` (DER `Name`,
    /// client side; empty if none was named or no certificate requested).
    pub(crate) peer_ca_names: Vec<Vec<u8>>,
    /// Exporter secret.
    pub(crate) exporter: Option<Exporter>,
    /// Resumption master secret (tickets).
    pub(crate) resumption: Option<Secret>,
    /// Session resumed with a PSK.
    pub(crate) resumed: bool,
    /// Identity of the selected external PSK.
    pub(crate) external_psk: Option<Vec<u8>>,
    /// Early data outcome.
    pub(crate) early_data: EarlyDataStatus,
    /// Scheme of the peer's verified signature (`CertificateVerify`, or
    /// `ServerKeyExchange` in TLS 1.2).
    pub(crate) peer_signature: Option<crate::sigs::SignatureScheme>,
    /// Scheme of our signature (`CertificateVerify`, `ServerKeyExchange`).
    pub(crate) local_signature: Option<crate::sigs::SignatureScheme>,
    /// Exported authenticators (RFC 9261): contexts and `ClientHello`
    /// schemes.
    pub(crate) exported_auth: crate::exported_auth::EaState,
    /// Validated delegated credential of the peer (encoded, RFC 9345).
    pub(crate) peer_dc: Option<Vec<u8>>,
    /// Did we sign the handshake with a delegated credential (RFC 9345)?
    pub(crate) local_dc: bool,
    /// Experimental: server's `AvailableTrustAnchorList` (client side,
    /// draft-ietf-tls-trust-anchor-ids-08 §5.6).
    pub(crate) peer_trust_anchors: Vec<Vec<u8>>,
    /// Experimental: the certificate path matched the peer's
    /// `trust_anchors` (client: signalled by the server; server: selected
    /// by it).
    pub(crate) trust_anchor_matched: bool,
    /// Experimental: the peer's certificate is a Merkle Tree certificate
    /// verified through a Merkle Tree CA (client: the server's; server: the
    /// client's).
    pub(crate) peer_mtc: bool,
    /// Experimental: trust anchor ID of the candidate path we sent
    /// (server side).
    pub(crate) local_trust_anchor: Option<Vec<u8>>,
    /// Experimental, server side: the client signalled that its
    /// certificate path matched our `CertificateRequest` `trust_anchors`.
    pub(crate) client_trust_anchor_matched: bool,
    /// Experimental, client side: trust anchor ID of the client candidate
    /// path sent because it matched the `CertificateRequest`.
    pub(crate) local_client_trust_anchor: Option<Vec<u8>>,
    /// Experimental, client side: trust anchor IDs a §5.6 retry must not
    /// select (the server's Merkle Tree certificate chained to a trusted
    /// CA but was refused).
    pub(crate) trust_anchor_exclusions: Vec<pki_x509::experimental::mtc::tai::TrustAnchorIdPattern>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crypto_core::digest::DigestAlgorithm;

    /// Writer and reader sharing the same TLS 1.3 application keys.
    fn pair() -> (Core, Core) {
        let secret = || Secret::from_slice(DigestAlgorithm::Sha256, &[7; 32]).unwrap();
        let mut w = Core::new(1 << 16);
        w.set_write_app(secret(), AeadAlgorithm::Aes128Gcm).unwrap();
        let mut r = Core::new(1 << 16);
        r.set_read_app(secret(), AeadAlgorithm::Aes128Gcm).unwrap();
        (w, r)
    }

    /// Lengths of the records of `wire`.
    fn record_lens(mut wire: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        while wire.len() >= HEADER_LEN {
            let n = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
            out.push(n);
            wire = &wire[HEADER_LEN + n..];
        }
        out
    }

    /// `append_tls` gives the same bytes as `take_tls`, swaps into an empty
    /// buffer (whose capacity comes back for the next records) and appends
    /// to a non-empty one.
    #[test]
    fn append_tls_moves_or_appends() {
        let (mut a, _) = pair();
        let (mut b, _) = pair();
        a.send_app(&[1; 3000]).unwrap();
        b.send_app(&[1; 3000]).unwrap();
        let expected = a.take_tls();
        let mut out = Vec::with_capacity(40_000);
        b.append_tls(&mut out);
        assert_eq!(out, expected);
        assert!(b.outgoing.is_empty());
        assert!(b.outgoing.capacity() >= 40_000);
        a.send_app(&[2; 100]).unwrap();
        b.send_app(&[2; 100]).unwrap();
        let more = a.take_tls();
        b.append_tls(&mut out);
        assert_eq!(out, [expected, more].concat());
        assert!(b.outgoing.is_empty());
    }

    /// Reads one `KeyUpdate` from `r`, moves `r` to the next read keys
    /// (without answering) and returns its `request_update` flag.
    fn read_key_update(r: &mut Core) -> bool {
        let m = r.next_handshake().unwrap().unwrap();
        assert_eq!(m[0], crate::handshake::HandshakeType::KeyUpdate.to_u8());
        let requested = crate::handshake::msgs::decode_key_update(&m[4..]).unwrap();
        let next = next_traffic_secret(&r.cold.read_app.as_ref().unwrap().secret).unwrap();
        r.set_read_app(next, AeadAlgorithm::Aes128Gcm).unwrap();
        requested
    }

    /// RFC 9846 §4.7.3: no second `update_requested` until a `KeyUpdate`
    /// of the peer arrives; the later updates go out as
    /// `update_not_requested`, and the flag comes back afterwards.
    #[test]
    fn key_update_request_waits_for_the_peer() {
        let (mut w, mut r) = pair();
        w.update_write_keys(true).unwrap();
        w.update_write_keys(true).unwrap();
        w.update_write_keys(false).unwrap();
        r.read_tls(&w.take_tls());
        assert!(read_key_update(&mut r));
        assert!(!read_key_update(&mut r));
        assert!(!read_key_update(&mut r));
        assert_eq!(w.key_updates_sent, 3);
        // KeyUpdate of the peer (whatever its flag): requests allowed again.
        let secret = || Secret::from_slice(DigestAlgorithm::Sha256, &[9; 32]).unwrap();
        let mut peer = Core::new(1 << 16);
        peer.set_write_app(secret(), AeadAlgorithm::Aes128Gcm)
            .unwrap();
        w.set_read_app(secret(), AeadAlgorithm::Aes128Gcm).unwrap();
        peer.update_write_keys(false).unwrap();
        w.read_tls(&peer.take_tls());
        let m = w.next_handshake().unwrap().unwrap();
        w.key_update_received(crate::handshake::msgs::decode_key_update(&m[4..]).unwrap())
            .unwrap();
        w.update_write_keys(true).unwrap();
        r.read_tls(&w.take_tls());
        assert!(read_key_update(&mut r));
    }

    /// RFC 9846 §4.7.3: at most 2^48 − 1 updates are sent; at the bound a
    /// request of the peer is ignored (no answer) and an explicit update is
    /// refused without failing the connection; the peer's own count is not
    /// limited.
    #[test]
    fn key_update_count_is_bounded_on_sending_only() {
        let (mut w, mut r) = pair();
        w.key_updates_sent = MAX_KEY_UPDATES - 1;
        w.update_write_keys(false).unwrap();
        assert_eq!(w.key_updates_sent, MAX_KEY_UPDATES);
        assert!(matches!(
            w.update_write_keys(false),
            Err(Error::InvalidConfig(_))
        ));
        assert!(w.failure().is_none());
        // The receiver accepts the 2^48 − 1-th update (it counts nothing).
        r.read_tls(&w.take_tls());
        assert!(!read_key_update(&mut r));
        // Peer request at the bound: read keys updated, no answer.
        let secret = || Secret::from_slice(DigestAlgorithm::Sha256, &[9; 32]).unwrap();
        let mut peer = Core::new(1 << 16);
        peer.set_write_app(secret(), AeadAlgorithm::Aes128Gcm)
            .unwrap();
        w.set_read_app(secret(), AeadAlgorithm::Aes128Gcm).unwrap();
        peer.update_write_keys(true).unwrap();
        w.read_tls(&peer.take_tls());
        let m = w.next_handshake().unwrap().unwrap();
        w.key_update_received(crate::handshake::msgs::decode_key_update(&m[4..]).unwrap())
            .unwrap();
        assert!(w.take_tls().is_empty());
        // Application data still flows under the last keys.
        w.send_app(b"data").unwrap();
        r.read_tls(&w.take_tls());
        assert!(r.next_handshake().unwrap().is_none());
        let mut buf = [0u8; 8];
        assert_eq!(r.recv(&mut buf), 4);
    }

    /// RFC 8449: the peer's limit is honoured when sending (inner type
    /// and tag on top of the fragment), and a record above our own limit
    /// is refused with `record_overflow`.
    #[test]
    fn record_size_limit_both_ways() {
        let (mut w, mut r) = pair();
        w.max_fragment = 255;
        w.send_app(&[0x5a; 1000]).unwrap();
        let wire = w.take_tls();
        assert!(record_lens(&wire).iter().all(|&n| n <= 255 + 1 + 16));
        r.max_recv_plaintext = 255;
        r.read_tls(&wire);
        assert!(r.next_handshake().unwrap().is_none());
        let mut buf = [0u8; 1000];
        assert_eq!(r.recv(&mut buf), 1000);
        // Peer ignoring our limit.
        let (mut w, mut r) = pair();
        w.send_app(&[0x5a; 300]).unwrap();
        r.max_recv_plaintext = 255;
        r.read_tls(&w.take_tls());
        assert_eq!(
            r.next_handshake().unwrap_err().alert(),
            Some(AlertDescription::RecordOverflow)
        );
    }

    /// RFC 6066 §4: `max_fragment_length` bounds protected and unprotected
    /// records alike, in both directions (TLS 1.3 inner type not counted).
    #[test]
    fn max_fragment_length_both_ways() {
        use crate::config::MaxFragmentLength;
        let (mut w, mut r) = pair();
        w.apply_max_fragment_length(MaxFragmentLength::L512);
        r.apply_max_fragment_length(MaxFragmentLength::L512);
        w.send_app(&[0x5a; 1300]).unwrap();
        assert_eq!(record_lens(&w.take_tls()), [529, 529, 293]);
        // Unprotected handshake records (TLS 1.2 flight) are fragmented too.
        let mut plain = Core::new(1 << 16);
        plain.apply_max_fragment_length(MaxFragmentLength::L512);
        plain.send_handshake(&[0x0b; 1100]).unwrap();
        assert_eq!(record_lens(&plain.take_tls()), [512, 512, 76]);
        // Peer ignoring the limit: protected, then unprotected record.
        let (mut w, _) = pair();
        w.send_app(&[0x5a; 513]).unwrap();
        r.read_tls(&w.take_tls());
        assert_eq!(
            r.next_handshake().unwrap_err().alert(),
            Some(AlertDescription::RecordOverflow)
        );
        let mut big = Core::new(1 << 16);
        big.send_handshake(&[0x0b; 600]).unwrap();
        let mut r = Core::new(1 << 16);
        r.apply_max_fragment_length(MaxFragmentLength::L512);
        r.read_tls(&big.take_tls());
        assert_eq!(
            r.next_handshake().unwrap_err().alert(),
            Some(AlertDescription::RecordOverflow)
        );
    }

    /// Writer and reader with application data enabled.
    fn data_pair() -> (Core, Core) {
        let (mut w, mut r) = pair();
        w.enable_app_data();
        r.enable_app_data();
        (w, r)
    }

    /// Feeds `wire` to `r` in `step`-byte pieces through `read_tls`,
    /// processing after each piece.
    fn feed(r: &mut Core, wire: &[u8], step: usize) {
        for piece in wire.chunks(step) {
            let mut off = 0;
            while off < piece.len() {
                off += r.read_tls(&piece[off..]);
                while r.next_handshake().unwrap().is_some() {}
            }
        }
    }

    /// Records split at every byte boundary are reassembled and decrypted
    /// in place; reading with a short buffer delivers everything in order.
    #[test]
    fn fragmented_records_and_short_reads() {
        let (mut w, mut r) = data_pair();
        let data: Vec<u8> = (0..40_000u32).map(|i| (i * 7 % 251) as u8).collect();
        w.send_app(&data).unwrap();
        let wire = w.take_tls();
        for step in [1, 7, 4096] {
            let (mut w2, mut r2) = data_pair();
            w2.send_app(&data).unwrap();
            let wire2 = w2.take_tls();
            assert_eq!(wire, wire2);
            let mut got = Vec::new();
            for piece in wire2.chunks(step) {
                let mut off = 0;
                while off < piece.len() {
                    off += r2.read_tls(&piece[off..]);
                    while r2.next_handshake().unwrap().is_some() {}
                    let mut buf = [0u8; 13];
                    loop {
                        let n = r2.recv(&mut buf);
                        if n == 0 {
                            break;
                        }
                        got.extend_from_slice(&buf[..n]);
                    }
                }
            }
            assert_eq!(got, data, "step {step}");
            assert_eq!(r2.pending_plaintext(), 0);
        }
        feed(&mut r, &wire, wire.len());
        assert_eq!(r.pending_plaintext(), data.len());
    }

    /// `peek_plaintext` lends each record's data without copy; a partial
    /// `consume_plaintext` keeps the rest; `recv` continues where it ends.
    #[test]
    fn peek_and_consume_plaintext() {
        let (mut w, mut r) = data_pair();
        w.send_app(b"first").unwrap();
        w.send_app(b"second").unwrap();
        feed(&mut r, &w.take_tls(), usize::MAX);
        assert_eq!(r.pending_plaintext(), 11);
        assert_eq!(r.peek_plaintext(), b"first");
        r.consume_plaintext(2);
        assert_eq!(r.peek_plaintext(), b"rst");
        r.consume_plaintext(3);
        assert_eq!(r.peek_plaintext(), b"second");
        let mut buf = [0u8; 4];
        assert_eq!(r.recv(&mut buf), 4);
        assert_eq!(&buf, b"seco");
        r.consume_plaintext(100);
        assert_eq!(r.pending_plaintext(), 0);
        assert!(r.peek_plaintext().is_empty());
    }

    /// The transport writes into the input buffer directly: same result as
    /// `read_tls`, bounded by the free room.
    #[test]
    fn receiving_into_the_input_buffer() {
        let (mut w, mut r) = data_pair();
        let data = vec![0x42u8; 50_000];
        w.send_app(&data).unwrap();
        let wire = w.take_tls();
        let mut off = 0;
        let mut got = Vec::new();
        while off < wire.len() {
            let space = r.tls_read_buffer();
            assert!(!space.is_empty());
            let n = space.len().min(wire.len() - off).min(5000);
            space[..n].copy_from_slice(&wire[off..off + n]);
            r.commit_tls_read(n);
            off += n;
            while r.next_handshake().unwrap().is_some() {}
            while !r.peek_plaintext().is_empty() {
                let p = r.peek_plaintext().to_vec();
                got.extend_from_slice(&p);
                r.consume_plaintext(p.len());
            }
        }
        assert_eq!(got, data);
        // Unprocessed bytes are bounded: once full, no more room.
        let (mut w, mut r) = data_pair();
        w.send_app(&[0u8; 100_000]).unwrap();
        let wire = w.take_tls();
        let taken = r.read_tls(&wire);
        assert!(taken < wire.len());
        assert!(r.tls_read_buffer().is_empty());
    }

    /// Unread data stays readable after `close_notify`, and data on both
    /// sides of a `KeyUpdate` (decrypted under two generations of keys)
    /// comes out in order.
    #[test]
    fn data_around_key_update_and_close_notify() {
        let (mut w, mut r) = data_pair();
        w.send_app(b"before ").unwrap();
        w.update_write_keys(false).unwrap();
        w.send_app(b"after").unwrap();
        w.close().unwrap();
        let wire = w.take_tls();
        r.read_tls(&wire);
        // The KeyUpdate message comes out between the two records.
        assert!(!read_key_update(&mut r));
        while r.next_handshake().unwrap().is_some() {}
        assert!(r.peer_closed());
        let mut buf = [0u8; 3];
        let mut got = Vec::new();
        loop {
            let n = r.recv(&mut buf);
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"before after");
    }

    /// Unread data pauses decryption (back-pressure) and the input buffer
    /// stays bounded while the reader never catches up completely.
    #[test]
    fn unread_data_applies_back_pressure() {
        let (mut w, mut r) = data_pair();
        let mut buf = vec![0u8; 1000];
        for _ in 0..50 {
            w.send_app(&[9u8; 40_000]).unwrap();
            let wire = w.take_tls();
            let mut off = 0;
            while off < wire.len() {
                let n = r.read_tls(&wire[off..]);
                off += n;
                while r.next_handshake().unwrap().is_some() {}
                assert!(r.pending_plaintext() <= 5 * MAX_PLAINTEXT_LEN);
                if n == 0 {
                    let _ = r.recv(&mut buf);
                }
            }
            assert!(r.buffer_capacity() < 512 * 1024);
        }
    }

    /// Hot / cold split: the record path's state stays compact (sizes on
    /// x86_64; a regression fails here). Before the split (2026-12):
    /// `Core` 792 B, `ClientConnection` 1608 B, `ServerConnection` 1576 B.
    #[test]
    fn hot_state_stays_compact() {
        use core::mem::size_of;
        let sizes = [
            ("Core", size_of::<Core>()),
            ("CoreCold", size_of::<CoreCold>()),
            ("Negotiated", size_of::<Negotiated>()),
            (
                "ClientConnection",
                size_of::<crate::client::ClientConnection>(),
            ),
            (
                "ServerConnection",
                size_of::<crate::server::ServerConnection>(),
            ),
        ];
        eprintln!("{sizes:?}");
        assert!(size_of::<Core>() <= 448, "{sizes:?}");
        assert!(
            size_of::<crate::client::ClientConnection>() <= 640,
            "{sizes:?}"
        );
        assert!(
            size_of::<crate::server::ServerConnection>() <= 640,
            "{sizes:?}"
        );
    }
}
