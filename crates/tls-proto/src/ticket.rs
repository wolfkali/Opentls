//! Session tickets: TLS 1.3 PSK resumption (RFC 8446 §2.2, §4.6.1) and
//! ticket resumption of the hardened TLS 1.2 profile (RFC 5077, bound to
//! the *Extended Master Secret*, RFC 7627 §5.3).
//!
//! - Stateless server: the session state (suite, resumption PSK,
//!   date, SNI, ALPN, client certificates) is encrypted into the ticket
//!   by a [`Ticketer`]. [`AeadTicketer`] encrypts with AES-256-GCM
//!   (16-byte key name in plaintext, 96-bit random nonce) under internal
//!   random keys rotated automatically every ticket lifetime, the
//!   previous key still opening for one more lifetime; keys supplied by
//!   the application ([`AeadTicketer::derived`], external [`Ticketer`])
//!   are never rotated by the library.
//! - Client: each `NewSessionTicket` received yields a [`StoredSession`],
//!   which the application retrieves and keeps itself (no shared
//!   cache and no lock in the library), then passes back to
//!   [`ClientConnection::with_session`](crate::client::ClientConnection::with_session).
//! - TLS 1.3: `psk_dhe_ke` mode only, resumption always redoes an
//!   (EC)DHE or hybrid exchange, forward secrecy is
//!   preserved.
//! - 0-RTT (decisions.md §1.20): a ticket issued by a server that
//!   accepts it carries `early_data` (maximum size); the encrypted state
//!   records that size, the ALPN and an application context (QUIC
//!   transport parameters). The server accepts early data only once
//!   per ticket ([`AntiReplay`], [`StrikeRegister`]) and within a
//!   freshness window on the ticket age.
//! - TLS 1.2: the ticket carries the master secret (always derived from
//!   the *Extended Master Secret*). TLS 1.2 resumption does not redo an
//!   ECDHE exchange (RFC 5246): the ticket lifetime bounds the exposure.
//! - Server-side sessions (optional, for the C ABI's session cache):
//!   a [`SessionStore`] kept by the application stores TLS 1.2 sessions
//!   under a session identifier (RFC 5246 §7.4.1.2) when no ticket is
//!   issued, and [`StatefulTicketer`] makes TLS 1.3 tickets plain
//!   identifiers of stored states. [`AeadTicketer::derived`] derives the
//!   ticket key from application key material (key callbacks of the C
//!   ABI). The library itself keeps no cache and takes no lock.
//! - Clock: [`Clock`] (milliseconds since the Unix epoch), replaceable
//!   in the configurations for tests.
//!
//! Validation: this module's tests; `tests/resumption.rs`.

mod der;
#[cfg(test)]
mod rotation_tests;

pub use der::MAX_SESSION_DER_LEN;

use crate::Error;
use crate::codec::{LenPrefix, Reader, Writer};
use crate::suites::CipherSuite;
use crypto_core::aead::AesGcm;
use crypto_core::cipher::Aes;
use crypto_core::secret::SecretBytes;

/// Clock: milliseconds since the Unix epoch.
pub type Clock = fn() -> u64;

/// System clock (0 if it is earlier than 1970).
#[must_use]
pub fn system_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Default lifetime of a ticket: 2 hours.
pub const DEFAULT_LIFETIME: u32 = 7200;

/// Default tolerated deviation on the advertised age of a ticket for 0-RTT
/// (ms).
pub const DEFAULT_EARLY_DATA_WINDOW_MS: u64 = 10_000;

/// 0-RTT anti-replay registry, server side (RFC 8446 §8.1): each
/// ticket must allow early data only once.
///
/// Shared by the connections of a single configuration (and, for a
/// distributed deployment, by all servers sharing the ticket
/// key). When in doubt (registry full, error), answer `false`: 0-RTT
/// is then refused and the connection carries on in 1-RTT.
pub trait AntiReplay: Send + Sync {
    /// First use of the identifier `id` (digest of the ticket)?
    /// Records it until `expires_ms` (end of the ticket's validity);
    /// `now_ms`: current time.
    fn first_use(&self, id: &[u8; 32], now_ms: u64, expires_ms: u64) -> bool;
}

/// In-memory anti-replay registry, bounded to `capacity` unexpired
/// tickets (beyond that: 0-RTT refused). Its lock is private to the registry
/// (one instance per configuration), not a global lock.
pub struct StrikeRegister {
    /// Identifiers seen and the end of their validity.
    seen: std::sync::Mutex<std::collections::HashMap<[u8; 32], u64>>,
    /// Largest number of identifiers kept.
    capacity: usize,
}

impl core::fmt::Debug for StrikeRegister {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StrikeRegister")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl StrikeRegister {
    /// Empty registry holding at most `capacity` tickets.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: std::sync::Mutex::new(std::collections::HashMap::new()),
            capacity,
        }
    }
}

impl AntiReplay for StrikeRegister {
    fn first_use(&self, id: &[u8; 32], now_ms: u64, expires_ms: u64) -> bool {
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        if seen.contains_key(id) {
            return false;
        }
        if seen.len() >= self.capacity {
            seen.retain(|_, &mut e| e > now_ms);
            if seen.len() >= self.capacity {
                return false;
            }
        }
        seen.insert(*id, expires_ms);
        true
    }
}

/// Ticket encryption, server side.
pub trait Ticketer: Send + Sync {
    /// Advertised ticket lifetime, in seconds (at most 7 days).
    fn lifetime(&self) -> u32;

    /// Encrypts the state `plain` into an opaque ticket.
    ///
    /// # Errors
    ///
    /// Encryption error (alert `internal_error`).
    fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>, Error>;

    /// Decrypts a ticket; `None` if it is not recognised (the server
    /// then performs a full handshake).
    fn decrypt(&self, ticket: &[u8]) -> Option<SecretBytes>;

    /// Like [`Ticketer::decrypt`], but able to abort the handshake (an
    /// application key callback that fails): `Ok(None)` for an unknown
    /// ticket. By default, [`Ticketer::decrypt`].
    ///
    /// # Errors
    ///
    /// Fatal failure (the handshake is aborted with its alert).
    fn decrypt_checked(&self, ticket: &[u8]) -> Result<Option<SecretBytes>, Error> {
        Ok(self.decrypt(ticket))
    }

    /// Number of tickets to issue after a resumption, out of `configured`
    /// (TLS 1.3; in TLS 1.2, RFC 5077 §3.3, a ticket is issued if it is
    /// not 0). By default `configured`; the C ABI follows OpenSSL (one
    /// ticket in TLS 1.3, none in TLS 1.2 unless the key callback renews).
    fn tickets_after_resumption(&self, tls13: bool, configured: u8) -> u8 {
        let _ = tls13;
        configured
    }
}

/// Key name length.
const KEY_NAME_LEN: usize = 16;
/// Nonce length.
const NONCE_LEN: usize = 12;
/// Tag length.
const TAG_LEN: usize = 16;

/// One ticket protection key: its public name (at the start of every
/// ticket it seals) and its AES-256-GCM key (wiped on release by
/// `crypto-core`).
struct TicketKey {
    /// Key name (plaintext prefix of the ticket, authenticated as AAD).
    name: [u8; KEY_NAME_LEN],
    /// AES-256-GCM key.
    aead: Box<AesGcm>,
}

impl TicketKey {
    /// Fresh random key and name from the crate DRBG.
    fn random() -> Result<Self, Error> {
        let mut name = [0u8; KEY_NAME_LEN];
        crypto_core::rand::bytes(&mut name)?;
        let mut key = SecretBytes::zeroed(32);
        crypto_core::rand::bytes(key.expose_secret_mut())?;
        Ok(Self {
            name,
            aead: Box::new(AesGcm::new(Aes::new(key.expose_secret())?)),
        })
    }

    /// Does the ticket name `name` designate this key? Constant time.
    fn named(&self, name: &[u8]) -> bool {
        crypto_core::ct::eq(name, &self.name)
    }

    /// Seals `plain`: `name || nonce || ciphertext || tag`.
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let mut nonce = [0u8; NONCE_LEN];
        crypto_core::rand::bytes(&mut nonce)?;
        let mut out = Vec::with_capacity(KEY_NAME_LEN + NONCE_LEN + plain.len() + TAG_LEN);
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plain);
        let body = out
            .get_mut(KEY_NAME_LEN + NONCE_LEN..)
            .ok_or(Error::internal("ticket"))?;
        let tag = self.aead.seal_in_place(&nonce, &self.name, body)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Opens a ticket whose name was matched against this key.
    fn open(&self, ticket: &[u8]) -> Option<SecretBytes> {
        let (name, rest) = ticket.split_at_checked(KEY_NAME_LEN)?;
        let (nonce, rest) = rest.split_at_checked(NONCE_LEN)?;
        let (ct, tag) = rest.split_at_checked(rest.len().checked_sub(TAG_LEN)?)?;
        let mut plain = SecretBytes::from_slice(ct);
        self.aead
            .open_in_place(nonce, name, plain.expose_secret_mut(), tag)
            .ok()?;
        Some(plain)
    }
}

/// Internal keys of a rotating [`AeadTicketer`]: the current key, which
/// seals, and the previous one, which still opens the tickets it sealed
/// until they have all expired.
struct KeyRing {
    /// Key sealing new tickets.
    current: TicketKey,
    /// Date the current key started sealing (ms since the epoch).
    current_since_ms: u64,
    /// Previous key and the date it stopped sealing (ms since the epoch).
    previous: Option<(TicketKey, u64)>,
}

impl KeyRing {
    /// Is a rotation due at `now_ms` (current key older than `period_ms`)?
    const fn rotation_due(&self, now_ms: u64, period_ms: u64) -> bool {
        now_ms.saturating_sub(self.current_since_ms) > period_ms
    }

    /// Does the previous key still open tickets at `now_ms` (retired at
    /// most `period_ms` ago: tickets it sealed may still be valid)?
    const fn previous_live(retired_ms: u64, now_ms: u64, period_ms: u64) -> bool {
        now_ms.saturating_sub(retired_ms) <= period_ms
    }
}

/// Keys of an [`AeadTicketer`].
enum TicketKeys {
    /// Key derived from application key material: never rotated here
    /// (the application controls the rotation).
    Fixed(TicketKey),
    /// Internal random keys, rotated automatically. The lock is private
    /// to the ticketer (one instance per configuration, like
    /// [`StrikeRegister`]), not a global lock; it is held only for the
    /// AEAD operation or the swap of keys.
    Rotating(std::sync::RwLock<KeyRing>),
}

/// Tickets encrypted with AES-256-GCM.
///
/// - [`AeadTicketer::new`]: internal random keys from the crate DRBG,
///   **rotated automatically**: a new key seals the tickets once the
///   current one has sealed for `lifetime` seconds; the previous key keeps
///   opening for one more `lifetime` (every ticket it sealed stays valid
///   until its own expiry), then is erased. A ticket sealed under a key
///   that has left the ring, or by another ticketer, is not recognised
///   (full handshake).
/// - [`AeadTicketer::derived`]: one key derived from application key
///   material, never rotated (the application rotates).
///
/// The ticket starts with the 16-byte public key name, which selects the
/// key (constant-time comparison), followed by a 96-bit random nonce.
pub struct AeadTicketer {
    /// Keys.
    keys: TicketKeys,
    /// Advertised lifetime (s), also the rotation period of internal keys.
    lifetime: u32,
    /// Clock driving the rotation.
    clock: Clock,
}

impl core::fmt::Debug for AeadTicketer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AeadTicketer(lifetime {} s, redacted)", self.lifetime)
    }
}

/// Checks a ticket lifetime (1 s to 7 days).
const fn check_lifetime(lifetime: u32) -> Result<(), Error> {
    if lifetime == 0 || lifetime > crate::handshake::msgs::NewSessionTicket::MAX_LIFETIME {
        return Err(Error::InvalidConfig(
            "ticket lifetime zero or longer than 7 days",
        ));
    }
    Ok(())
}

impl AeadTicketer {
    /// Internal random keys rotated every `lifetime` seconds (see the type
    /// docs); tickets valid for `lifetime` seconds.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for a zero lifetime or one longer than 7 days;
    /// random generator error.
    pub fn new(lifetime: u32) -> Result<Self, Error> {
        Self::with_clock(lifetime, system_clock)
    }

    /// Like [`AeadTicketer::new`], with the rotation driven by `clock`
    /// (tests).
    pub(crate) fn with_clock(lifetime: u32, clock: Clock) -> Result<Self, Error> {
        check_lifetime(lifetime)?;
        Ok(Self {
            keys: TicketKeys::Rotating(std::sync::RwLock::new(KeyRing {
                current: TicketKey::random()?,
                current_since_ms: clock(),
                previous: None,
            })),
            lifetime,
            clock,
        })
    }

    /// Ticket key named `name` derived from application key material
    /// `key_material` (HKDF-SHA-256, salt `name`): server-side rotation of
    /// keys shared between processes or machines (`libssl`'s ticket key
    /// callback). The tickets keep the [`AeadTicketer`] format
    /// (AES-256-GCM, `name` in plaintext at the start). This key is never
    /// rotated by the ticketer.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for key material shorter than 16 bytes, a
    /// zero lifetime or one longer than 7 days.
    pub fn derived(
        name: [u8; KEY_NAME_LEN],
        key_material: &[u8],
        lifetime: u32,
    ) -> Result<Self, Error> {
        check_lifetime(lifetime)?;
        if key_material.len() < 16 {
            return Err(Error::InvalidConfig(
                "ticket key material shorter than 16 bytes",
            ));
        }
        let mut key = SecretBytes::zeroed(32);
        crypto_core::kdf::hkdf(
            crypto_core::digest::DigestAlgorithm::Sha256,
            &name,
            key_material,
            b"OpenTLS session ticket key",
            key.expose_secret_mut(),
        )?;
        Ok(Self {
            keys: TicketKeys::Fixed(TicketKey {
                name,
                aead: Box::new(AesGcm::new(Aes::new(key.expose_secret())?)),
            }),
            lifetime,
            clock: system_clock,
        })
    }

    /// Rotation period (ms).
    fn period_ms(&self) -> u64 {
        u64::from(self.lifetime) * 1000
    }

    /// Rotates the internal keys when due at `now_ms` (no-op for a derived
    /// key). The key retired at the previous rotation is dropped, hence
    /// wiped, at the same time: it stopped sealing when the key now
    /// retiring started, more than one period ago, so every ticket it
    /// sealed has expired.
    ///
    /// # Errors
    ///
    /// Random generator error (the keys are then left unchanged).
    fn maintain(&self, now_ms: u64) -> Result<(), Error> {
        let TicketKeys::Rotating(lock) = &self.keys else {
            return Ok(());
        };
        let period = self.period_ms();
        // Fast path under the shared lock.
        if !lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rotation_due(now_ms, period)
        {
            return Ok(());
        }
        let mut ring = lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Re-checked: another connection may have rotated meanwhile.
        if ring.rotation_due(now_ms, period) {
            let fresh = TicketKey::random()?;
            let old = core::mem::replace(&mut ring.current, fresh);
            ring.current_since_ms = now_ms;
            ring.previous = Some((old, now_ms));
        }
        Ok(())
    }

    /// Name of the key sealing new tickets now (tests).
    #[cfg(test)]
    pub(crate) fn current_key_name(&self) -> [u8; KEY_NAME_LEN] {
        match &self.keys {
            TicketKeys::Fixed(k) => k.name,
            TicketKeys::Rotating(lock) => {
                lock.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .current
                    .name
            }
        }
    }

    /// Number of keys still opening tickets (tests).
    #[cfg(test)]
    pub(crate) fn live_keys(&self) -> usize {
        match &self.keys {
            TicketKeys::Fixed(_) => 1,
            TicketKeys::Rotating(lock) => {
                1 + usize::from(
                    lock.read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .previous
                        .is_some(),
                )
            }
        }
    }
}

/// Key name at the start of a ticket in the [`AeadTicketer`] format
/// (`None` if the ticket is too short).
#[must_use]
pub fn ticket_key_name(ticket: &[u8]) -> Option<[u8; KEY_NAME_LEN]> {
    ticket.get(..KEY_NAME_LEN)?.try_into().ok()
}

/// Session states kept by the server under an identifier (TLS 1.3
/// stateful tickets, [`StatefulTicketer`]; TLS 1.2 session identifiers,
/// [`ServerConfig::with_session_store`](crate::config::ServerConfig::with_session_store)).
/// The state is an opaque secret ([`ServerSession::decode`] reads it).
pub trait SessionStore: Send + Sync {
    /// Keeps `state` under `id` (new session).
    fn store(&self, id: &[u8], state: &[u8]);

    /// State kept under `id`, if any.
    fn find(&self, id: &[u8]) -> Option<SecretBytes>;
}

/// Identifier length of stateful sessions.
pub const SESSION_ID_LEN: usize = 32;

/// TLS 1.3 stateful tickets: the ticket is a random 32-byte identifier, the
/// state stays on the server in a [`SessionStore`] (application cache,
/// shared between processes if it wants).
pub struct StatefulTicketer {
    /// Store.
    store: std::sync::Arc<dyn SessionStore>,
    /// Advertised lifetime (s).
    lifetime: u32,
}

impl StatefulTicketer {
    /// Tickets kept in `store`, valid `lifetime` seconds.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for a zero lifetime or one longer than 7 days.
    pub fn new(store: std::sync::Arc<dyn SessionStore>, lifetime: u32) -> Result<Self, Error> {
        if lifetime == 0 || lifetime > crate::handshake::msgs::NewSessionTicket::MAX_LIFETIME {
            return Err(Error::InvalidConfig(
                "ticket lifetime zero or longer than 7 days",
            ));
        }
        Ok(Self { store, lifetime })
    }
}

impl Ticketer for StatefulTicketer {
    fn lifetime(&self) -> u32 {
        self.lifetime
    }

    fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let mut id = [0u8; SESSION_ID_LEN];
        crypto_core::rand::bytes(&mut id)?;
        self.store.store(&id, plain);
        Ok(id.to_vec())
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<SecretBytes> {
        if ticket.is_empty() || ticket.len() > SESSION_ID_LEN {
            return None;
        }
        self.store.find(ticket)
    }
}

/// Server-side session state (the plaintext a [`Ticketer`] or a
/// [`SessionStore`] receives), readable and adjustable by the application
/// (`SSL_SESSION` of a server).
pub struct ServerSession(pub(crate) ServerSessionState);

impl core::fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerSession")
            .field("suite", &self.0.suite)
            .field("lifetime", &self.0.lifetime)
            .finish_non_exhaustive()
    }
}

impl ServerSession {
    /// Decodes a state; `None` if it is malformed.
    #[must_use]
    pub fn decode(state: &[u8]) -> Option<Self> {
        ServerSessionState::decode(state).map(Self)
    }

    /// Encodes the state (secret).
    ///
    /// # Errors
    ///
    /// State too large.
    pub fn encode(&self) -> Result<SecretBytes, Error> {
        self.0.encode()
    }

    /// Suite of the session.
    #[must_use]
    pub const fn cipher_suite(&self) -> CipherSuite {
        self.0.suite
    }

    /// Session secret: resumption PSK (TLS 1.3) or master secret (TLS 1.2),
    /// as [`StoredSession::secret`].
    #[must_use]
    pub const fn secret(&self) -> &SecretBytes {
        &self.0.secret
    }

    /// Creation date (ms since the Unix epoch).
    #[must_use]
    pub const fn issued_ms(&self) -> u64 {
        self.0.issued_ms
    }

    /// Changes the creation date (the session expires `lifetime` after it).
    pub const fn set_issued_ms(&mut self, ms: u64) {
        self.0.issued_ms = ms;
    }

    /// Lifetime (s).
    #[must_use]
    pub const fn lifetime(&self) -> u32 {
        self.0.lifetime
    }

    /// Changes the lifetime (s).
    pub const fn set_lifetime(&mut self, seconds: u32) {
        self.0.lifetime = seconds;
    }

    /// Server name (SNI) of the original session.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.0.server_name.as_deref()
    }

    /// Client certificates (DER, end entity first) if it authenticated.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &self.0.peer_certs
    }

    /// ALPN protocol of the original session.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.0.alpn.as_deref()
    }

    /// Early data allowed by the session (0: none).
    #[must_use]
    pub const fn max_early_data(&self) -> u32 {
        self.0.max_early_data
    }
}

impl Ticketer for AeadTicketer {
    fn lifetime(&self) -> u32 {
        self.lifetime
    }

    fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        self.maintain((self.clock)())?;
        match &self.keys {
            TicketKeys::Fixed(k) => k.seal(plain),
            TicketKeys::Rotating(lock) => lock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current
                .seal(plain),
        }
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<SecretBytes> {
        let name = ticket.get(..KEY_NAME_LEN)?;
        match &self.keys {
            TicketKeys::Fixed(k) => k.named(name).then(|| k.open(ticket)).flatten(),
            TicketKeys::Rotating(lock) => {
                let now = (self.clock)();
                // A failed rotation (random generator) leaves the keys as
                // they are: they still open what they sealed.
                let _ = self.maintain(now);
                let ring = lock
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Both names compared in constant time, whatever matches.
                let current = ring.current.named(name);
                let previous = ring.previous.as_ref().filter(|&&(ref k, r)| {
                    let named = k.named(name);
                    named && KeyRing::previous_live(r, now, self.period_ms())
                });
                if current {
                    ring.current.open(ticket)
                } else {
                    previous.and_then(|(k, _)| k.open(ticket))
                }
            }
        }
    }
}

/// Version of the encrypted state format in tickets.
const STATE_VERSION: u8 = 3;

/// TLS 1.2 master secret size.
pub(crate) const MASTER_SECRET_LEN: usize = 48;

/// Expected size of the session secret of the suite `suite`: resumption
/// PSK (digest size) in TLS 1.3, master secret in TLS 1.2.
const fn secret_len(suite: CipherSuite) -> usize {
    match suite.version() {
        crate::suites::ProtocolVersion::Tls13 => suite.hash().output_len(),
        crate::suites::ProtocolVersion::Tls12 => MASTER_SECRET_LEN,
    }
}

/// State of a session, encrypted in a ticket (server side).
pub(crate) struct ServerSessionState {
    /// Suite of the original session (its version is that of the session).
    pub(crate) suite: CipherSuite,
    /// Resumption PSK (TLS 1.3) or master secret (TLS 1.2).
    pub(crate) secret: SecretBytes,
    /// Issue date (ms since the epoch).
    pub(crate) issued_ms: u64,
    /// Age mask.
    pub(crate) age_add: u32,
    /// Lifetime (s).
    pub(crate) lifetime: u32,
    /// SNI of the original session.
    pub(crate) server_name: Option<String>,
    /// Client certificates (DER, end entity first), if it authenticated.
    pub(crate) peer_certs: Vec<Vec<u8>>,
    /// Early data advertised in the ticket (0: no 0-RTT).
    pub(crate) max_early_data: u32,
    /// ALPN protocol of the original session (required identical for 0-RTT).
    pub(crate) alpn: Option<Vec<u8>>,
    /// Application context (QUIC: selected transport parameters),
    /// required identical for 0-RTT.
    pub(crate) context: Vec<u8>,
    /// Generation of the client-certificate verifier's anchors under
    /// which `peer_certs` were verified (§1.22).
    pub(crate) trust_generation: u64,
}

impl ServerSessionState {
    /// Encodes the state (the intermediate buffer is wiped).
    pub(crate) fn encode(&self) -> Result<SecretBytes, Error> {
        let mut v = Vec::new();
        let result = self.encode_into(&mut v);
        let s = SecretBytes::from_vec(v);
        result.map(|()| s)
    }

    /// Encodes into `v`.
    fn encode_into(&self, v: &mut Vec<u8>) -> Result<(), Error> {
        let mut w = Writer::new(v);
        w.u8(STATE_VERSION);
        w.u16(self.suite.to_u16());
        w.vec(LenPrefix::U8, self.secret.expose_secret())?;
        w.bytes(&self.issued_ms.to_be_bytes());
        w.u32(self.age_add);
        w.u32(self.lifetime);
        w.vec(
            LenPrefix::U8,
            self.server_name.as_deref().unwrap_or_default().as_bytes(),
        )?;
        w.nested(LenPrefix::U24, |w| {
            for c in &self.peer_certs {
                w.vec(LenPrefix::U24, c)?;
            }
            Ok(())
        })?;
        w.u32(self.max_early_data);
        match &self.alpn {
            Some(a) => {
                w.u8(1);
                w.vec(LenPrefix::U8, a)?;
            }
            None => w.u8(0),
        }
        w.vec(LenPrefix::U16, &self.context)?;
        w.bytes(&self.trust_generation.to_be_bytes());
        Ok(())
    }

    /// Decodes a state; `None` if it is malformed.
    pub(crate) fn decode(data: &[u8]) -> Option<Self> {
        let mut r = Reader::new(data);
        if r.u8().ok()? != STATE_VERSION {
            return None;
        }
        let suite = CipherSuite::from_u16(r.u16().ok()?)?;
        let raw = r.bytes(LenPrefix::U8, 32, 48).ok()?;
        if raw.len() != secret_len(suite) {
            return None;
        }
        let secret = SecretBytes::from_slice(raw);
        let issued_ms = u64::from_be_bytes(r.array().ok()?);
        let age_add = r.u32().ok()?;
        let lifetime = r.u32().ok()?;
        let name = r.bytes(LenPrefix::U8, 0, 255).ok()?;
        let server_name = if name.is_empty() {
            None
        } else {
            Some(core::str::from_utf8(name).ok()?.to_owned())
        };
        let mut certs = r.sub(LenPrefix::U24, 0, 0xff_ffff).ok()?;
        let mut peer_certs = Vec::new();
        while !certs.is_empty() {
            peer_certs.push(certs.bytes(LenPrefix::U24, 1, 0xff_ffff).ok()?.to_vec());
        }
        let max_early_data = r.u32().ok()?;
        let alpn = match r.u8().ok()? {
            0 => None,
            1 => Some(r.bytes(LenPrefix::U8, 1, 255).ok()?.to_vec()),
            _ => return None,
        };
        let context = r.bytes(LenPrefix::U16, 0, 0xffff).ok()?.to_vec();
        let trust_generation = u64::from_be_bytes(r.array().ok()?);
        r.finish().ok()?;
        Some(Self {
            suite,
            secret,
            issued_ms,
            age_add,
            lifetime,
            server_name,
            peer_certs,
            max_early_data,
            alpn,
            context,
            trust_generation,
        })
    }
}

/// Resumable session, client side (a ticket received).
///
/// Contains the resumption PSK (TLS 1.3) or the master secret (TLS 1.2),
/// wiped on release: to be kept like a secret and used
/// only once (RFC 8446 §C.4).
pub struct StoredSession {
    /// Suite of the original session (its version is that of the session).
    pub(crate) suite: CipherSuite,
    /// Resumption PSK (TLS 1.3) or master secret (TLS 1.2).
    pub(crate) secret: SecretBytes,
    /// Opaque ticket (empty for a TLS 1.2 session resumed by identifier).
    pub(crate) ticket: Vec<u8>,
    /// TLS 1.2 session identifier issued by the server (RFC 5246
    /// §7.4.1.2), when it sent no ticket.
    pub(crate) session_id: Vec<u8>,
    /// Age mask.
    pub(crate) age_add: u32,
    /// Lifetime (s).
    pub(crate) lifetime: u32,
    /// Receipt date (ms since the epoch).
    pub(crate) received_ms: u64,
    /// Server name of the original session.
    pub(crate) server_name: String,
    /// ALPN protocol of the original session.
    pub(crate) alpn: Option<Vec<u8>>,
    /// Server certificates (DER, end entity first).
    pub(crate) peer_certs: Vec<Vec<u8>>,
    /// Server raw public key (RFC 7250), kept in memory only (not in the
    /// DER session format).
    pub(crate) peer_rpk: Option<Vec<u8>>,
    /// Early data allowed by the ticket (0: no 0-RTT;
    /// `0xffff_ffff` in QUIC, RFC 9001 §4.6.1).
    pub(crate) max_early_data: u32,
    /// QUIC: server transport parameters of the original session
    /// (limits applied to 0-RTT, RFC 9000 §7.4.1).
    pub(crate) quic_params: Option<Vec<u8>>,
    /// Generation of the verifier's anchors under which `peer_certs`
    /// were verified (§1.22; 0 for a session read from DER: unknown,
    /// not checked on resumption).
    pub(crate) trust_generation: u64,
}

impl core::fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StoredSession")
            .field("suite", &self.suite)
            .field("server_name", &self.server_name)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

impl StoredSession {
    /// The server's raw public key (RFC 7250) of the original session.
    #[must_use]
    pub fn peer_raw_public_key(&self) -> Option<&[u8]> {
        self.peer_rpk.as_deref()
    }

    /// Session secret: resumption PSK (TLS 1.3) or master secret (TLS 1.2).
    ///
    /// For `SSL_SESSION_get_master_key` only: whoever holds a TLS 1.2 one
    /// decrypts the original connection, and either resumes the session.
    #[must_use]
    pub const fn secret(&self) -> &SecretBytes {
        &self.secret
    }

    /// Does the session carry a ticket (otherwise a TLS 1.2 session
    /// identifier, RFC 5246 §7.4.1.2)?
    #[must_use]
    pub const fn has_ticket(&self) -> bool {
        !self.ticket.is_empty()
    }

    /// Suite of the original session.
    #[must_use]
    pub const fn cipher_suite(&self) -> CipherSuite {
        self.suite
    }

    /// Explicit copy (the secret is duplicated into a new buffer
    /// wiped on release): a session should still be used
    /// for only one resumption (`libssl` keeps a copy of it for
    /// `SSL_get1_session`).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            suite: self.suite,
            secret: self.secret.duplicate(),
            ticket: self.ticket.clone(),
            session_id: self.session_id.clone(),
            age_add: self.age_add,
            lifetime: self.lifetime,
            received_ms: self.received_ms,
            server_name: self.server_name.clone(),
            alpn: self.alpn.clone(),
            peer_certs: self.peer_certs.clone(),
            peer_rpk: self.peer_rpk.clone(),
            max_early_data: self.max_early_data,
            quic_params: self.quic_params.clone(),
            trust_generation: self.trust_generation,
        }
    }

    /// Early data (0-RTT) allowed by the ticket (0: none).
    #[must_use]
    pub const fn max_early_data(&self) -> u32 {
        self.max_early_data
    }

    /// QUIC: server transport parameters in the original session
    /// (peer encoding), whose limits the QUIC stack keeps for
    /// 0-RTT (RFC 9000 §7.4.1).
    #[must_use]
    pub fn quic_transport_parameters(&self) -> Option<&[u8]> {
        self.quic_params.as_deref()
    }

    /// Protocol version of the session (resumption happens only in
    /// the same version).
    #[must_use]
    pub const fn protocol_version(&self) -> crate::suites::ProtocolVersion {
        self.suite.version()
    }

    /// Server name the session relates to.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// ALPN protocol negotiated by the original session.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// Is the ticket still valid at the date `now_ms`?
    #[must_use]
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        now_ms >= self.received_ms && now_ms - self.received_ms <= u64::from(self.lifetime) * 1000
    }

    /// Obfuscated age of the ticket at the date `now_ms` (RFC 8446 §4.2.11.1).
    pub(crate) fn obfuscated_age(&self, now_ms: u64) -> u32 {
        let age = now_ms.saturating_sub(self.received_ms);
        // Truncation modulo 2^32 required by the RFC.
        #[allow(clippy::cast_possible_truncation)]
        (age as u32).wrapping_add(self.age_add)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ticket_round_trip_and_tampering() {
        let t = AeadTicketer::new(60).unwrap();
        let ticket = t.encrypt(b"state").unwrap();
        assert_eq!(t.decrypt(&ticket).unwrap().expose_secret(), b"state");
        let mut bad = ticket.clone();
        if let Some(b) = bad.last_mut() {
            *b ^= 1;
        }
        assert!(t.decrypt(&bad).is_none());
        assert!(t.decrypt(&ticket[..20]).is_none());
        assert!(AeadTicketer::new(60).unwrap().decrypt(&ticket).is_none());
        assert!(AeadTicketer::new(0).is_err());
        assert!(AeadTicketer::new(604_801).is_err());
    }

    /// Mock clock of `rotation_ring_and_grace` (ms).
    static ROTATION_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn rotation_clock() -> u64 {
        ROTATION_NOW.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn set_rotation_clock(ms: u64) {
        ROTATION_NOW.store(ms, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn rotation_ring_and_grace() {
        // Lifetime 10 s: rotation once the current key has sealed for more
        // than 10 s, previous key kept for 10 s more.
        set_rotation_clock(1_000_000);
        let t = AeadTicketer::with_clock(10, rotation_clock).unwrap();
        let k0 = t.current_key_name();
        let a = t.encrypt(b"a").unwrap();
        assert_eq!(ticket_key_name(&a), Some(k0));
        // Still the first key at exactly one period.
        set_rotation_clock(1_010_000);
        let b = t.encrypt(b"b").unwrap();
        assert_eq!(ticket_key_name(&b), Some(k0));
        assert_eq!(t.live_keys(), 1);
        // Rotation: new tickets under a new key, old ones still open.
        set_rotation_clock(1_010_001);
        let c = t.encrypt(b"c").unwrap();
        let k1 = t.current_key_name();
        assert_ne!(k0, k1);
        assert_eq!(ticket_key_name(&c), Some(k1));
        assert_eq!(t.live_keys(), 2);
        assert_eq!(t.decrypt(&b).unwrap().expose_secret(), b"b");
        assert_eq!(t.decrypt(&c).unwrap().expose_secret(), b"c");
        // End of the grace period of k0: `b` (sealed at 1_010_000) may
        // be valid until 1_020_000 included.
        set_rotation_clock(1_020_001);
        assert_eq!(t.decrypt(&a).unwrap().expose_secret(), b"a");
        assert_eq!(t.current_key_name(), k1);
        // One period later: k1 is due for rotation (done by the lookup
        // itself), k0 is erased and its tickets refused.
        set_rotation_clock(1_020_002);
        assert!(t.decrypt(&a).is_none());
        assert!(t.decrypt(&b).is_none());
        let k2 = t.current_key_name();
        assert!(k2 != k1 && k2 != k0);
        assert_eq!(t.live_keys(), 2);
        assert_eq!(t.decrypt(&c).unwrap().expose_secret(), b"c");
        let d = t.encrypt(b"d").unwrap();
        assert_eq!(ticket_key_name(&d), Some(k2));
        // Long idle period: the next use rotates; k2 stays readable for one
        // period after it retires (`d` itself expired long ago: the server
        // refuses it on its age), then is erased at the next rotation.
        set_rotation_clock(1_100_000);
        let e0 = t.encrypt(b"e0").unwrap();
        let k3 = t.current_key_name();
        assert!(k3 != k2 && k3 != k1);
        assert!(t.decrypt(&c).is_none());
        assert_eq!(t.decrypt(&d).unwrap().expose_secret(), b"d");
        set_rotation_clock(1_110_000);
        assert_eq!(t.decrypt(&d).unwrap().expose_secret(), b"d");
        assert_eq!(t.current_key_name(), k3);
        set_rotation_clock(1_110_001);
        assert!(t.decrypt(&d).is_none());
        assert_eq!(t.decrypt(&e0).unwrap().expose_secret(), b"e0");
        let k4 = t.current_key_name();
        // A clock going backwards never rotates nor fails.
        set_rotation_clock(0);
        let e = t.encrypt(b"e").unwrap();
        assert_eq!(ticket_key_name(&e), Some(k4));
        assert_eq!(t.decrypt(&e).unwrap().expose_secret(), b"e");
        // Ticket of another ticketer with the same clock: refused.
        let other = AeadTicketer::with_clock(10, rotation_clock).unwrap();
        assert!(other.decrypt(&e).is_none());
        assert!(t.decrypt(&other.encrypt(b"x").unwrap()).is_none());
    }

    #[test]
    fn derived_key_never_rotates() {
        let t = AeadTicketer::derived([5; 16], &[9; 32], 1).unwrap();
        let a = t.encrypt(b"a").unwrap();
        assert_eq!(ticket_key_name(&a), Some([5; 16]));
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let b = t.encrypt(b"b").unwrap();
        assert_eq!(ticket_key_name(&b), Some([5; 16]));
        assert_eq!(t.current_key_name(), [5; 16]);
        assert_eq!(t.decrypt(&a).unwrap().expose_secret(), b"a");
        // Same material, same name: same key (shared between servers).
        let twin = AeadTicketer::derived([5; 16], &[9; 32], 1).unwrap();
        assert_eq!(twin.decrypt(&b).unwrap().expose_secret(), b"b");
        assert!(
            AeadTicketer::derived([6; 16], &[9; 32], 1)
                .unwrap()
                .decrypt(&b)
                .is_none()
        );
    }

    #[test]
    fn state_round_trip() {
        let s = ServerSessionState {
            suite: CipherSuite::Tls13Aes256GcmSha384,
            secret: SecretBytes::from_slice(&[7; 48]),
            issued_ms: 1_700_000_000_000,
            age_add: 0xdead_beef,
            lifetime: 3600,
            server_name: Some("a.example".to_owned()),
            peer_certs: vec![vec![1, 2, 3], vec![4]],
            max_early_data: 16_384,
            alpn: Some(b"h3".to_vec()),
            context: vec![9, 9],
            trust_generation: 7,
        };
        let enc = s.encode().unwrap();
        let d = ServerSessionState::decode(enc.expose_secret()).unwrap();
        assert_eq!(d.suite, s.suite);
        assert_eq!(d.secret.expose_secret(), s.secret.expose_secret());
        assert_eq!(d.issued_ms, s.issued_ms);
        assert_eq!(d.age_add, s.age_add);
        assert_eq!(d.server_name, s.server_name);
        assert_eq!(d.peer_certs, s.peer_certs);
        assert_eq!(d.max_early_data, 16_384);
        assert_eq!(d.alpn, s.alpn);
        assert_eq!(d.context, s.context);
        assert_eq!(d.trust_generation, 7);
        assert!(ServerSessionState::decode(&enc.expose_secret()[1..]).is_none());
        // Secret of a size inconsistent with the suite.
        let bad = ServerSessionState {
            suite: CipherSuite::EcdheEcdsaAes128GcmSha256,
            secret: SecretBytes::from_slice(&[7; 32]),
            ..s
        };
        assert!(ServerSessionState::decode(bad.encode().unwrap().expose_secret()).is_none());
    }

    #[test]
    fn strike_register_single_use() {
        let r = StrikeRegister::new(2);
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        assert!(r.first_use(&a, 0, 100));
        assert!(!r.first_use(&a, 1, 100));
        assert!(r.first_use(&b, 2, 50));
        // Full: refused as long as nothing has expired, then space freed.
        assert!(!r.first_use(&c, 10, 100));
        assert!(r.first_use(&c, 60, 100));
        assert!(!r.first_use(&a, 61, 100));
    }

    #[test]
    fn stored_session_age() {
        let s = StoredSession {
            suite: CipherSuite::Tls13Aes128GcmSha256,
            secret: SecretBytes::from_slice(&[1; 32]),
            ticket: vec![1],
            age_add: u32::MAX,
            lifetime: 10,
            received_ms: 1000,
            server_name: "a".to_owned(),
            alpn: None,
            peer_certs: Vec::new(),
            peer_rpk: None,
            max_early_data: 0,
            quic_params: None,
            trust_generation: 0,
            session_id: Vec::new(),
        };
        assert_eq!(s.obfuscated_age(1002), 1);
        assert!(s.is_valid_at(11_000));
        assert!(!s.is_valid_at(11_001));
        assert!(!s.is_valid_at(999));
    }
}
