//! Client and server configurations (≈ `SSL_CTX`).
//!
//! Immutable once built and shared between connections
//! (`Arc<…>`, `Send + Sync`). Each setting is validated when it is set:
//! non-empty lists, at least one suite (and, for TLS 1.2, one classical
//! group) per enabled version, ALPN names of 1 to 255 bytes.
//!
//! Defaults (decisions.md §1.18): **TLS 1.3 only**; hardened TLS 1.2
//! only after [`ClientConfig::with_protocol_versions`] /
//! [`ServerConfig::with_protocol_versions`]. Suites AES-128-GCM,
//! AES-256-GCM, ChaCha20-Poly1305 (and the six ECDHE suites of the
//! TLS 1.2 profile, used only if TLS 1.2 is enabled); hybrid groups
//! first; first `ClientHello` with two shares, `X25519MLKEM768` and
//! `X25519`. The server issues session tickets only if a
//! [`Ticketer`] is configured.
//!
//! Validation: this module's tests; `tests/handshake.rs`.

use crate::Error;
use crate::ech::{EchConfigList, EchKey};
use crate::handshake::{DEFAULT_MAX_MESSAGE_LEN, HARD_MAX_MESSAGE_LEN};
use crate::hooks::{ClientHelloHook, MessageObserver};
use crate::keylog::KeyLog;
use crate::kx::NamedGroup;
use crate::rpk::CertificateType;
use crate::sign::{CertifiedKey, ResolvesServerCert};
use crate::sigs::SignatureScheme;
use crate::suites::{CipherSuite, ProtocolVersion};
use crate::ticket::{
    AntiReplay, Clock, DEFAULT_EARLY_DATA_WINDOW_MS, SessionStore, Ticketer, system_clock,
};
use crate::verify::{ClientCertVerifier, ServerCertVerifier};
use std::sync::Arc;

/// Default suites: TLS 1.3 then the hardened TLS 1.2 profile.
fn default_suites() -> Vec<CipherSuite> {
    CipherSuite::TLS13
        .into_iter()
        .chain(CipherSuite::TLS12)
        .collect()
}

/// `groups` without repetition, first occurrence kept (RFC 9846 §4.3.7:
/// `named_group_list` MUST NOT contain duplicate entries).
fn dedup_groups(groups: &[NamedGroup]) -> Vec<NamedGroup> {
    let mut out: Vec<NamedGroup> = Vec::with_capacity(groups.len());
    for g in groups {
        if !out.contains(g) {
            out.push(*g);
        }
    }
    out
}

/// Consistency check: each enabled version has at least one suite,
/// and TLS 1.2 a classical group (no hybrid in TLS 1.2).
fn check_coherence(
    versions: &[ProtocolVersion],
    suites: &[CipherSuite],
    groups: &[NamedGroup],
) -> Result<(), Error> {
    if versions.is_empty() || suites.is_empty() || groups.is_empty() {
        return Err(Error::InvalidConfig("empty versions, suites or groups"));
    }
    for v in versions {
        if !suites.iter().any(|s| s.version() == *v) {
            return Err(Error::InvalidConfig("version enabled without a suite"));
        }
    }
    if versions.contains(&ProtocolVersion::Tls12) && groups.iter().all(|g| g.is_hybrid()) {
        return Err(Error::InvalidConfig(
            "TLS 1.2 enabled without a classical group",
        ));
    }
    Ok(())
}

/// Check of a version list (no duplicates, at most two).
fn check_versions(versions: &[ProtocolVersion]) -> Result<Vec<ProtocolVersion>, Error> {
    let mut v = versions.to_vec();
    v.sort_unstable();
    v.dedup();
    if v.is_empty() || v.len() != versions.len() {
        return Err(Error::InvalidConfig("empty or duplicate version list"));
    }
    // Preference: the most recent first.
    v.reverse();
    Ok(v)
}

/// Check of an ALPN list.
fn check_alpn(protocols: &[&[u8]]) -> Result<Vec<Vec<u8>>, Error> {
    if protocols.iter().any(|p| p.is_empty() || p.len() > 255) {
        return Err(Error::InvalidConfig("empty or too long ALPN name"));
    }
    Ok(protocols.iter().map(|p| p.to_vec()).collect())
}

/// Maximum plaintext fragment length negotiated with the
/// `max_fragment_length` extension (RFC 6066 §4): the code sent on the
/// wire and the length it stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaxFragmentLength {
    /// 2^9 bytes (code 1).
    L512,
    /// 2^10 bytes (code 2).
    L1024,
    /// 2^11 bytes (code 3).
    L2048,
    /// 2^12 bytes (code 4).
    L4096,
}

impl MaxFragmentLength {
    /// Value from its wire code (1 to 4).
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::L512),
            2 => Some(Self::L1024),
            3 => Some(Self::L2048),
            4 => Some(Self::L4096),
            _ => None,
        }
    }

    /// Wire code (1 to 4).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::L512 => 1,
            Self::L1024 => 2,
            Self::L2048 => 3,
            Self::L4096 => 4,
        }
    }

    /// Maximum plaintext length of a record, in bytes (the TLS 1.3 inner
    /// content type and padding are not counted).
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::L512 => 512,
            Self::L1024 => 1024,
            Self::L2048 => 2048,
            Self::L4096 => 4096,
        }
    }
}

/// Client: checks the `max_fragment_length` echoed by the server (RFC 6066
/// §4: the requested code; RFC 8449 §5: never together with
/// `record_size_limit`).
///
/// # Errors
///
/// `decode_error` for malformed content, `illegal_parameter` otherwise.
pub(crate) fn check_echoed_max_fragment_length(
    data: &[u8],
    requested: MaxFragmentLength,
    with_record_size_limit: bool,
) -> Result<MaxFragmentLength, Error> {
    let got = crate::handshake::ext::max_fragment_length(data)?;
    if got != requested {
        return Err(Error::illegal(
            "max_fragment_length echoed with another code than requested",
        ));
    }
    if with_record_size_limit {
        return Err(Error::illegal(
            "max_fragment_length echoed together with record_size_limit",
        ));
    }
    Ok(got)
}

/// Server: `max_fragment_length` requested by a `ClientHello`, unless it
/// also carries `record_size_limit`, which takes precedence (RFC 8449 §5).
///
/// # Errors
///
/// `decode_error` for malformed content, `illegal_parameter` for an
/// invalid code.
pub(crate) fn requested_max_fragment_length(
    e: &crate::handshake::ext::Extensions,
) -> Result<Option<MaxFragmentLength>, Error> {
    use crate::handshake::ext::typ;
    let Some(d) = e.get(typ::MAX_FRAGMENT_LENGTH) else {
        return Ok(None);
    };
    // Malformed or invalid codes are refused even when ignored.
    let l = crate::handshake::ext::max_fragment_length(d)?;
    Ok((!e.contains(typ::RECORD_SIZE_LIMIT)).then_some(l))
}

/// Refuses a configured `signature_algorithms` list holding a scheme that
/// may not sign a `CertificateVerify` (the RSASSA-PKCS1-v1_5 composites,
/// draft-ietf-tls-composite-mldsa-01 §3).
fn check_handshake_schemes(schemes: &[SignatureScheme]) -> Result<(), Error> {
    if schemes.iter().all(|s| s.allowed_in_certificate_verify()) {
        Ok(())
    } else {
        Err(Error::InvalidConfig(
            "signature scheme not usable in CertificateVerify",
        ))
    }
}

/// Client configuration.
#[derive(Clone)]
pub struct ClientConfig {
    /// Offered versions (the most recent first).
    pub(crate) versions: Vec<ProtocolVersion>,
    /// Offered suites, by preference.
    pub(crate) suites: Vec<CipherSuite>,
    /// Accepted groups, by preference.
    pub(crate) groups: Vec<NamedGroup>,
    /// Parallelism of the hybrid key exchange halves
    /// (`with_parallelism`).
    pub(crate) parallelism: crate::kx::Parallelism,
    /// Groups of the shares in the first `ClientHello`.
    pub(crate) initial_shares: Vec<NamedGroup>,
    /// Accepted signature schemes.
    pub(crate) schemes: Vec<SignatureScheme>,
    /// Offered ALPN protocols.
    pub(crate) alpn: Vec<Vec<u8>>,
    /// Verification of the server certificate.
    pub(crate) verifier: Arc<dyn ServerCertVerifier>,
    /// Client certificates, if the server requests one (chosen by
    /// the requested authorities and schemes).
    pub(crate) client_auth: Vec<Arc<CertifiedKey>>,
    /// Client certificate chosen on receipt of the `CertificateRequest`
    /// (used when `client_auth` is empty).
    pub(crate) client_cert_resolver: Option<Arc<dyn crate::sign::ResolvesClientCert>>,
    /// Request a stapled OCSP response.
    pub(crate) request_ocsp: bool,
    /// Request SCTs (`signed_certificate_timestamp`, RFC 6962 §3.3.1).
    pub(crate) request_scts: bool,
    /// Certificate Transparency policy applied after chain verification
    /// (none by default, decisions.md §1.32).
    pub(crate) ct_policy: Option<Arc<pki_x509::ct::CtPolicy>>,
    /// Maximum size of a received handshake message.
    pub(crate) max_message_len: usize,
    /// Clock (ticket age).
    pub(crate) clock: Clock,
    /// Secret log (none by default).
    pub(crate) key_log: Option<Arc<dyn KeyLog>>,
    /// Early data (0-RTT) allowed on resumption
    /// (decisions.md §1.20; disabled by default).
    pub(crate) early_data: bool,
    /// Encrypted Client Hello (none by default).
    pub(crate) ech: Option<EchMode>,
    /// Offered external PSK (TLS 1.3, none by default).
    pub(crate) external_psk: Option<Arc<crate::psk::ExternalPsk>>,
    /// External PSK imported per RFC 9258 (TLS 1.3 / DTLS 1.3, none by
    /// default).
    pub(crate) imported_psk: Option<Arc<crate::psk::ImporterPsk>>,
    /// Advertised `record_size_limit` (RFC 8449, none by default).
    pub(crate) record_size_limit: Option<u16>,
    /// Requested `max_fragment_length` (RFC 6066 §4, none by default).
    pub(crate) max_fragment_length: Option<MaxFragmentLength>,
    /// Observer of the protocol messages (none by default).
    pub(crate) observer: Option<Arc<dyn MessageObserver>>,
    /// Offer post-handshake client authentication (RFC 8446 §4.2.6,
    /// disabled by default).
    pub(crate) post_handshake_auth: bool,
    /// Certificate types accepted from the server, by preference
    /// (`server_certificate_type`, RFC 7250); `None`: extension not sent,
    /// X.509 only.
    pub(crate) server_cert_types: Option<Vec<CertificateType>>,
    /// Certificate types the client can present, by preference
    /// (`client_certificate_type`, RFC 7250); `None`: extension not sent,
    /// X.509 only.
    pub(crate) client_cert_types: Option<Vec<CertificateType>>,
    /// Schemes accepted for a server delegated credential's
    /// `dc_cert_verify_algorithm` (RFC 9345 §4.1.1, `delegated_credential`
    /// extension); `None`: extension not sent, credentials refused.
    pub(crate) dc_schemes: Option<Vec<SignatureScheme>>,
    /// Experimental: Merkle Tree CAs and requested trust anchor IDs
    /// (module [`crate::trust_anchors`]); `None`: extension not sent, MTC
    /// certificates go to the X.509 verifier (and fail there).
    pub(crate) mtc: Option<Arc<crate::trust_anchors::MtcClientTrust>>,
    /// Experimental: client certification paths selected by the trust
    /// anchor IDs of a `CertificateRequest` (module
    /// [`crate::trust_anchors`]); `None`: extension ignored.
    pub(crate) client_trust_anchor_candidates:
        Option<Arc<[crate::trust_anchors::TrustAnchorCandidate]>>,
}

/// Client-side ECH.
#[derive(Debug, Clone)]
pub(crate) enum EchMode {
    /// Server configurations (the first usable one is used).
    Configs(EchConfigList),
    /// Extension factice (GREASE, RFC 9849 §6.2).
    Grease,
}

impl core::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("versions", &self.versions)
            .field("suites", &self.suites)
            .field("groups", &self.groups)
            .field("initial_shares", &self.initial_shares)
            .field("client_auth", &self.client_auth.len())
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    /// Default configuration with the verifier `verifier`.
    #[must_use]
    pub fn new(verifier: Arc<dyn ServerCertVerifier>) -> Self {
        Self {
            versions: vec![ProtocolVersion::Tls13],
            suites: default_suites(),
            groups: NamedGroup::DEFAULT.to_vec(),
            parallelism: crate::kx::Parallelism::Auto,
            initial_shares: vec![NamedGroup::X25519MlKem768, NamedGroup::X25519],
            schemes: SignatureScheme::DEFAULT.to_vec(),
            alpn: Vec::new(),
            verifier,
            client_auth: Vec::new(),
            client_cert_resolver: None,
            request_ocsp: false,
            request_scts: false,
            ct_policy: None,
            max_message_len: DEFAULT_MAX_MESSAGE_LEN,
            clock: system_clock,
            key_log: None,
            early_data: false,
            ech: None,
            external_psk: None,
            imported_psk: None,
            record_size_limit: None,
            max_fragment_length: None,
            observer: None,
            post_handshake_auth: false,
            server_cert_types: None,
            client_cert_types: None,
            dc_schemes: None,
            mtc: None,
            client_trust_anchor_candidates: None,
        }
    }

    /// Replaces the verifier of the server's certificate, keeping every
    /// other setting (a per-destination verifier, such as one carrying the
    /// destination's DANE TLSA records, on a copy of a shared
    /// configuration).
    #[must_use]
    pub fn with_verifier(mut self, verifier: Arc<dyn ServerCertVerifier>) -> Self {
        self.verifier = verifier;
        self
    }

    /// Certificate types accepted from the server, by preference
    /// (`server_certificate_type`, RFC 7250, TLS 1.3 and hardened TLS
    /// 1.2; module [`crate::rpk`]): with [`CertificateType::RawPublicKey`],
    /// the server may present a raw public key, checked by
    /// [`ServerCertVerifier::verify_server_raw_public_key`]. A server that
    /// ignores the extension presents X.509.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty or duplicate list.
    pub fn with_server_certificate_types(
        mut self,
        types: &[CertificateType],
    ) -> Result<Self, Error> {
        self.server_cert_types = Some(crate::rpk::check_list(types)?);
        Ok(self)
    }

    /// Certificate types the client can present, by preference
    /// (`client_certificate_type`, RFC 7250, TLS 1.3 and hardened TLS
    /// 1.2): with [`CertificateType::RawPublicKey`] negotiated, the client
    /// answers a `CertificateRequest` with the raw key of its certificate
    /// (or of a [`CertifiedKey::raw_public_key`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty or duplicate list.
    pub fn with_client_certificate_types(
        mut self,
        types: &[CertificateType],
    ) -> Result<Self, Error> {
        self.client_cert_types = Some(crate::rpk::check_list(types)?);
        Ok(self)
    }

    /// Reports each protocol message sent or received to `observer`
    /// (module [`crate::hooks`]).
    #[must_use]
    pub fn with_message_observer(mut self, observer: Arc<dyn MessageObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Advertises `record_size_limit` (RFC 8449, decisions.md §1.18):
    /// largest protected record plaintext the client accepts, inner
    /// content type included in TLS 1.3 (64 to 16385). Once the server
    /// acknowledges the extension, a larger received record is refused
    /// (`record_overflow`); the limit advertised by the server is always
    /// honoured when sending. TLS and DTLS (applied by the DTLS record
    /// layer together with the MTU, module [`crate::dtls`]); not sent in
    /// QUIC (no TLS records).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for a limit outside 64..=16385.
    pub fn with_record_size_limit(mut self, limit: u16) -> Result<Self, Error> {
        if !(64..=0x4001).contains(&limit) {
            return Err(Error::InvalidConfig("record_size_limit outside 64..=16385"));
        }
        self.record_size_limit = Some(limit);
        Ok(self)
    }

    /// Requests the `max_fragment_length` extension (RFC 6066 §4): once the
    /// server echoes the same code, records carry at most `len` plaintext
    /// bytes in both directions (`record_overflow` beyond). A server that
    /// echoes another code, or echoes it together with `record_size_limit`
    /// (RFC 8449 §5), is refused with `illegal_parameter`; a server that
    /// ignores it leaves the default limit (2^14). TLS and DTLS (whose
    /// record layer also fits handshake fragments in it, module
    /// [`crate::dtls`]); not sent in QUIC. When `record_size_limit` is also
    /// configured, both are offered and the one the server acknowledges
    /// applies.
    #[must_use]
    pub const fn with_max_fragment_length(mut self, len: MaxFragmentLength) -> Self {
        self.max_fragment_length = Some(len);
        self
    }

    /// Offers the external PSK `psk` (TLS 1.3, `psk_dhe_ke` mode; module
    /// [`crate::psk`]). If the server does not select it, its certificate is
    /// verified as usual.
    #[must_use]
    pub fn with_external_psk(mut self, psk: crate::psk::ExternalPsk) -> Self {
        self.external_psk = Some(Arc::new(psk));
        self
    }

    /// Offers the external PSK `importer` through the RFC 9258 importer
    /// (module [`crate::psk`]): one imported PSK per target KDF whose hash
    /// function has an offered TLS 1.3 suite, for the connection's
    /// protocol (TLS 1.3 or DTLS 1.3), after the ticket and the external
    /// PSK used as is, if any. Same rules as [`Self::with_external_psk`]
    /// (`psk_dhe_ke`, no 0-RTT; certificate verified if not selected).
    #[must_use]
    pub fn with_imported_psk(mut self, importer: crate::psk::ImporterPsk) -> Self {
        self.imported_psk = Some(Arc::new(importer));
        self
    }

    /// Offers post-handshake client authentication (RFC 8446 §4.2.6,
    /// decisions.md §1.28): empty `post_handshake_auth` extension in the
    /// TLS 1.3 `ClientHello` (never in QUIC, RFC 9001 §4.4, nor in DTLS).
    /// A server may then send a `CertificateRequest` at any time after the
    /// handshake; the client answers it with the certificates of
    /// [`Self::with_client_auth`] / [`Self::with_client_cert_resolver`]
    /// (empty `Certificate` if none fits). Without this option, such a
    /// request is refused (`unexpected_message`).
    #[must_use]
    pub const fn with_post_handshake_auth(mut self) -> Self {
        self.post_handshake_auth = true;
        self
    }

    /// Allows sending early data (0-RTT, RFC 8446 §2.3) when
    /// resuming a session whose ticket allows it. This data is
    /// neither replay-protected nor *forward secret*: put only
    /// idempotent requests in it (decisions.md §1.20).
    #[must_use]
    pub const fn with_early_data(mut self) -> Self {
        self.early_data = true;
        self
    }

    /// Hands each connection's secrets to `key_log` (`SSLKEYLOGFILE`
    /// format, debugging only: see [`crate::keylog`]).
    #[must_use]
    pub fn with_key_log(mut self, key_log: Arc<dyn KeyLog>) -> Self {
        self.key_log = Some(key_log);
        self
    }

    /// Encrypts the `ClientHello` (ECH, decisions.md §1.20) with the first
    /// usable configuration of `config_list` (`ECHConfigList` published
    /// by the server, DNS `HTTPS` or `retry_configs`). TLS 1.3 only; no
    /// early data with ECH.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: malformed list or one without a supported
    /// configuration.
    pub fn with_ech(mut self, config_list: &[u8]) -> Result<Self, Error> {
        let list = EchConfigList::decode(config_list)
            .map_err(|_| Error::InvalidConfig("malformed ECHConfigList"))?;
        if list.configs.is_empty() {
            return Err(Error::InvalidConfig("no usable ECH configuration"));
        }
        self.ech = Some(EchMode::Configs(list));
        Ok(self)
    }

    /// Sends a dummy ECH extension (GREASE) without a configuration.
    #[must_use]
    pub fn with_ech_grease(mut self) -> Self {
        self.ech = Some(EchMode::Grease);
        self
    }

    /// Enabled versions, the most recent first (as set by
    /// `with_protocol_versions`).
    #[must_use]
    pub fn protocol_versions(&self) -> &[ProtocolVersion] {
        &self.versions
    }

    /// Offered versions: `[Tls13]` by default; `[Tls13, Tls12]` enables
    /// the hardened TLS 1.2 profile (decisions.md §1.18), downgrade
    /// protection remaining active.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty or duplicate list, or a
    /// version without a usable suite or group.
    pub fn with_protocol_versions(mut self, versions: &[ProtocolVersion]) -> Result<Self, Error> {
        let v = check_versions(versions)?;
        check_coherence(&v, &self.suites, &self.groups)?;
        self.versions = v;
        Ok(self)
    }

    /// Offered suites (only those of the enabled versions are
    /// sent).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list or an enabled version
    /// without a suite.
    pub fn with_cipher_suites(mut self, suites: &[CipherSuite]) -> Result<Self, Error> {
        check_coherence(&self.versions, suites, &self.groups)?;
        self.suites = suites.to_vec();
        Ok(self)
    }

    /// Parallelism of the key exchange inside one handshake: the halves of
    /// a hybrid group on two threads ([`crate::kx`] module documentation).
    /// [`Parallelism::Auto`](crate::kx::Parallelism::Auto) by default:
    /// only where the estimated saving exceeds the thread cost (the HQC
    /// groups with X448); `Sequential` never starts a thread. Same shares,
    /// secrets and errors in every mode. Chain verification has its own
    /// setting, `pki_x509::verify::VerifyParams::parallelism` (see
    /// `WebPkiVerifier::with_parallelism`).
    #[must_use]
    pub fn with_parallelism(mut self, parallelism: crate::kx::Parallelism) -> Self {
        self.parallelism = parallelism;
        self
    }

    /// Accepted groups; the shares of the first `ClientHello` are taken
    /// from `initial_shares` (one or two groups of the list). Repeated
    /// groups are kept once, at their first position: `supported_groups`
    /// never carries a duplicate (RFC 9846 §4.3.7).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list, more than two shares or
    /// a share outside the list.
    pub fn with_groups(
        mut self,
        groups: &[NamedGroup],
        initial_shares: &[NamedGroup],
    ) -> Result<Self, Error> {
        if groups.is_empty() || initial_shares.is_empty() || initial_shares.len() > 2 {
            return Err(Error::InvalidConfig("invalid groups or key shares"));
        }
        if initial_shares.iter().any(|g| !groups.contains(g)) {
            return Err(Error::InvalidConfig(
                "key share outside the accepted groups",
            ));
        }
        check_coherence(&self.versions, &self.suites, groups)?;
        self.groups = dedup_groups(groups);
        self.initial_shares = dedup_groups(initial_shares);
        Ok(self)
    }

    /// Accepted signature schemes. The experimental composite ML-DSA schemes
    /// ([`crate::sigs::COMPOSITE_SCHEMES`], decisions.md §1.35) are offered
    /// only when listed here (TLS 1.3 only).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list or a scheme that cannot
    /// sign a `CertificateVerify` (RSASSA-PKCS1-v1_5 composites).
    pub fn with_signature_schemes(mut self, schemes: &[SignatureScheme]) -> Result<Self, Error> {
        if schemes.is_empty() {
            return Err(Error::InvalidConfig("no signature scheme"));
        }
        check_handshake_schemes(schemes)?;
        self.schemes = schemes.to_vec();
        Ok(self)
    }

    /// Offered ALPN protocols, by preference.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty name or one longer than 255 bytes.
    pub fn with_alpn(mut self, protocols: &[&[u8]]) -> Result<Self, Error> {
        self.alpn = check_alpn(protocols)?;
        Ok(self)
    }

    /// Certificate presented if the server requests one (replaces the
    /// previous ones).
    #[must_use]
    pub fn with_client_auth(mut self, cert: Arc<CertifiedKey>) -> Self {
        self.client_auth = vec![cert];
        self
    }

    /// Certificates presented if the server requests one: the first whose
    /// key suits the requested schemes and whose chain is issued by (or
    /// contains) one of the authorities of the `CertificateRequest`
    /// (`certificate_authorities`); failing such a match, or if the server
    /// names no authority, the first whose key suits (replaces the
    /// previous ones).
    #[must_use]
    pub fn with_client_certs(mut self, certs: Vec<Arc<CertifiedKey>>) -> Self {
        self.client_auth = certs;
        self
    }

    /// Client certificate chosen when the server requests one, on receipt
    /// of its `CertificateRequest` (authorities and schemes known), if no
    /// certificate is set by [`Self::with_client_auth`] /
    /// [`Self::with_client_certs`].
    #[must_use]
    pub fn with_client_cert_resolver(
        mut self,
        resolver: Arc<dyn crate::sign::ResolvesClientCert>,
    ) -> Self {
        self.client_cert_resolver = Some(resolver);
        self
    }

    /// Requests a stapled OCSP response (`status_request`).
    #[must_use]
    pub const fn with_ocsp_stapling(mut self) -> Self {
        self.request_ocsp = true;
        self
    }

    /// Requests signed certificate timestamps (empty
    /// `signed_certificate_timestamp` extension, RFC 6962 §3.3.1) without
    /// judging them: the received list is readable with `peer_sct_list`
    /// (the C ABI's `SSL_enable_ct` applies its own callback).
    #[must_use]
    pub const fn with_sct_request(mut self) -> Self {
        self.request_scts = true;
        self
    }

    /// Certificate Transparency (decisions.md §1.32): requests SCTs and,
    /// once the server chain is verified, evaluates those of the TLS
    /// extension, of the certificate and of the stapled OCSP response
    /// (if [`Self::with_ocsp_stapling`] is set) against `policy`; fewer
    /// valid SCTs from distinct logs than required ends the handshake
    /// ([`CertificateError::CtPolicy`](crate::error::CertificateError::CtPolicy),
    /// `handshake_failure`). The evaluation is readable with
    /// `certificate_transparency`. Disabled by default.
    #[must_use]
    pub fn with_ct_policy(mut self, policy: pki_x509::ct::CtPolicy) -> Self {
        self.request_scts = true;
        self.ct_policy = Some(Arc::new(policy));
        self
    }

    /// Maximum size of a received handshake message (anti-DoS), clamped
    /// to [`HARD_MAX_MESSAGE_LEN`] (1 MiB).
    #[must_use]
    pub const fn with_max_message_len(mut self, len: usize) -> Self {
        self.max_message_len = if len > HARD_MAX_MESSAGE_LEN {
            HARD_MAX_MESSAGE_LEN
        } else {
            len
        };
        self
    }

    /// Clock used for ticket age (tests).
    #[must_use]
    pub const fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Accepts server delegated credentials (RFC 9345, TLS 1.3 only):
    /// sends the `delegated_credential` extension listing `schemes`, the
    /// accepted `dc_cert_verify_algorithm` values. A received credential is
    /// validated (module [`crate::delegated_credential`]) and its key then
    /// verifies the server's `CertificateVerify`. Disabled by default.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list or a scheme refused for
    /// credentials (`rsa_pss_rsae_*`, RSASSA-PKCS1-v1_5 composites).
    pub fn with_delegated_credentials(
        mut self,
        schemes: &[SignatureScheme],
    ) -> Result<Self, Error> {
        self.dc_schemes = Some(check_dc_schemes(schemes)?);
        Ok(self)
    }

    /// **Experimental** (no semver promise, module
    /// [`crate::trust_anchors`]): sends the `trust_anchors` extension
    /// (`draft-ietf-tls-trust-anchor-ids-08`, TLS 1.3 only) with
    /// `trust`'s requested IDs and verifies Merkle Tree end-entity
    /// certificates through its CAs (`draft-ietf-plants-merkle-tree-certs-09`
    /// §7.2); other certificates still go to the X.509 verifier. Off by
    /// default.
    #[doc(hidden)]
    #[must_use]
    pub fn with_mtc_trust(mut self, trust: crate::trust_anchors::MtcClientTrust) -> Self {
        self.mtc = Some(Arc::new(trust));
        self
    }

    /// **Experimental** (no semver promise, module
    /// [`crate::trust_anchors`]): client certification paths taking part in
    /// trust anchor negotiation (`draft-ietf-tls-trust-anchor-ids-08` §5,
    /// TLS 1.3 only), in preference order. When a `CertificateRequest`
    /// carries `trust_anchors`, the first candidate it matches is sent;
    /// otherwise the ordinary client certificate selection applies. Off by
    /// default (extension ignored).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list.
    #[doc(hidden)]
    pub fn with_client_trust_anchor_candidates(
        mut self,
        candidates: Vec<crate::trust_anchors::TrustAnchorCandidate>,
    ) -> Result<Self, Error> {
        if candidates.is_empty() {
            return Err(Error::InvalidConfig("no trust anchor candidate"));
        }
        self.client_trust_anchor_candidates = Some(candidates.into());
        Ok(self)
    }
}

/// Checks a list of accepted `dc_cert_verify_algorithm` schemes (RFC 9345
/// §4): non-empty, no `rsa_pss_rsae_*`, no PKCS#1 v1.5 composite.
fn check_dc_schemes(schemes: &[SignatureScheme]) -> Result<Vec<SignatureScheme>, Error> {
    if schemes.is_empty() {
        return Err(Error::InvalidConfig("no delegated credential scheme"));
    }
    if !schemes
        .iter()
        .all(|s| crate::delegated_credential::dc_scheme_allowed(*s))
    {
        return Err(Error::InvalidConfig(
            "scheme refused for delegated credentials (RFC 9345 §4)",
        ));
    }
    Ok(schemes.to_vec())
}

/// Decision of an [`AlpnSelector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlpnChoice {
    /// Selected protocol (must be one of those offered).
    Selected(Vec<u8>),
    /// No protocol: the handshake carries on without ALPN.
    NoAck,
    /// Refusal: `no_application_protocol`.
    Refuse,
}

/// ALPN protocol choice by the application (`libssl`'s
/// `SSL_CTX_set_alpn_select_cb` callback), instead of the configuration's
/// list.
pub trait AlpnSelector: Send + Sync {
    /// Chooses among the client's `offered` protocols (in its order).
    fn select(&self, offered: &[&[u8]]) -> AlpnChoice;
}

/// ALPN protocol selected by the server for the client's `offered` list.
pub(crate) fn choose_alpn(cfg: &ServerConfig, offered: &[&[u8]]) -> Result<Option<Vec<u8>>, Error> {
    let refuse = Error::protocol(
        crate::alert::AlertDescription::NoApplicationProtocol,
        "no common ALPN protocol",
    );
    if let Some(sel) = &cfg.alpn_selector {
        return match sel.select(offered) {
            AlpnChoice::Selected(p) if offered.contains(&p.as_slice()) => Ok(Some(p)),
            AlpnChoice::NoAck => Ok(None),
            AlpnChoice::Selected(_) | AlpnChoice::Refuse => Err(refuse),
        };
    }
    if cfg.alpn.is_empty() {
        return Ok(None);
    }
    cfg.alpn
        .iter()
        .find(|p| offered.contains(&p.as_slice()))
        .cloned()
        .map(Some)
        .ok_or(refuse)
}

/// Server configuration.
#[derive(Clone)]
pub struct ServerConfig {
    /// ALPN choice by the application.
    pub(crate) alpn_selector: Option<Arc<dyn AlpnSelector>>,
    /// Accepted versions (the most recent first).
    pub(crate) versions: Vec<ProtocolVersion>,
    /// Accepted suites, by server preference.
    pub(crate) suites: Vec<CipherSuite>,
    /// Accepted groups, by server preference.
    pub(crate) groups: Vec<NamedGroup>,
    /// Parallelism of the hybrid key exchange halves
    /// (`with_parallelism`).
    pub(crate) parallelism: crate::kx::Parallelism,
    /// Certificate choice.
    pub(crate) resolver: Arc<dyn ResolvesServerCert>,
    /// Accepted ALPN protocols, by preference.
    pub(crate) alpn: Vec<Vec<u8>>,
    /// Client authentication.
    pub(crate) client_verifier: Option<Arc<dyn ClientCertVerifier>>,
    /// Maximum size of a received handshake message.
    pub(crate) max_message_len: usize,
    /// Ticket encryption (no tickets without it).
    pub(crate) ticketer: Option<Arc<dyn Ticketer>>,
    /// Number of tickets issued after each handshake.
    pub(crate) ticket_count: u8,
    /// Clock (ticket validity).
    pub(crate) clock: Clock,
    /// Secret log (none by default).
    pub(crate) key_log: Option<Arc<dyn KeyLog>>,
    /// Early data accepted per connection (0: 0-RTT refused).
    pub(crate) max_early_data: u32,
    /// Ticket anti-replay registry (0-RTT refused without it).
    pub(crate) anti_replay: Option<Arc<dyn AntiReplay>>,
    /// 0-RTT advertised in tickets but refused on this configuration.
    pub(crate) early_data_refused: bool,
    /// Suite chosen in the client's preference order (default: server
    /// order).
    pub(crate) client_suite_order: bool,
    /// Tolerated deviation on the advertised age of a ticket (ms).
    pub(crate) early_data_window_ms: u64,
    /// ECH keys (none: ECH ignored).
    pub(crate) ech_keys: Vec<Arc<EchKey>>,
    /// Accepted external PSKs (none by default).
    pub(crate) psk_store: Option<Arc<dyn crate::psk::PskStore>>,
    /// OCSP response supplied on demand (otherwise the certificate's).
    pub(crate) ocsp_responder: Option<Arc<dyn crate::sign::OcspResponder>>,
    /// `record_size_limit` returned to a client that offers the
    /// extension (RFC 8449); `None`: the protocol maximum.
    pub(crate) record_size_limit: Option<u16>,
    /// Authorities (DER `Name`) named in the `CertificateRequest`.
    pub(crate) client_ca_names: Vec<Vec<u8>>,
    /// Signature schemes requested from the client (`CertificateRequest`)
    /// and accepted in its `CertificateVerify`.
    pub(crate) client_schemes: Vec<SignatureScheme>,
    /// Schemes accepted for a client delegated credential's
    /// `dc_cert_verify_algorithm` (RFC 9345 §4.1.2, extension in the
    /// in-handshake `CertificateRequest`); `None`: not requested.
    pub(crate) client_dc_schemes: Option<Vec<SignatureScheme>>,
    /// Inspection of the received `ClientHello` (none by default).
    pub(crate) client_hello_hook: Option<Arc<dyn ClientHelloHook>>,
    /// Observer of the protocol messages (none by default).
    pub(crate) observer: Option<Arc<dyn MessageObserver>>,
    /// TLS 1.2 session identifiers (RFC 5246 §7.4.1.2) kept by the
    /// application (none by default: tickets only).
    pub(crate) session_store: Option<Arc<dyn SessionStore>>,
    /// TLS 1.2 tickets issued (RFC 5077) when a [`Ticketer`] is set.
    pub(crate) tls12_tickets: bool,
    /// TLS 1.3: no `CertificateRequest` during the handshake, client
    /// certificates only through post-handshake authentication.
    pub(crate) client_auth_post_handshake: bool,
    /// Certificate types the server can present, by preference
    /// (`server_certificate_type`, RFC 7250); `None`: extension ignored,
    /// X.509 only.
    pub(crate) server_cert_types: Option<Vec<CertificateType>>,
    /// Certificate types accepted from the client, by preference
    /// (`client_certificate_type`, RFC 7250); `None`: extension ignored,
    /// X.509 only.
    pub(crate) client_cert_types: Option<Vec<CertificateType>>,
    /// Experimental: certification paths selected by the client's trust
    /// anchor IDs (module [`crate::trust_anchors`]); `None`: extension
    /// ignored.
    pub(crate) trust_anchor_candidates: Option<Arc<[crate::trust_anchors::TrustAnchorCandidate]>>,
    /// Experimental: Merkle Tree CAs trusted for client certificates and
    /// the trust anchor IDs sent in the `CertificateRequest` (module
    /// [`crate::trust_anchors`]); `None`: extension not sent.
    pub(crate) client_mtc: Option<Arc<crate::trust_anchors::MtcClientTrust>>,
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("versions", &self.versions)
            .field("suites", &self.suites)
            .field("groups", &self.groups)
            .field("client_auth", &self.client_verifier.is_some())
            .field("tickets", &self.ticket_count)
            .finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// Default configuration serving the certificates of `resolver`.
    #[must_use]
    pub fn new(resolver: Arc<dyn ResolvesServerCert>) -> Self {
        Self {
            alpn_selector: None,
            versions: vec![ProtocolVersion::Tls13],
            suites: default_suites(),
            groups: NamedGroup::DEFAULT.to_vec(),
            parallelism: crate::kx::Parallelism::Auto,
            resolver,
            alpn: Vec::new(),
            client_verifier: None,
            max_message_len: DEFAULT_MAX_MESSAGE_LEN,
            ticketer: None,
            ticket_count: 0,
            clock: system_clock,
            key_log: None,
            max_early_data: 0,
            anti_replay: None,
            early_data_refused: false,
            client_suite_order: false,
            ocsp_responder: None,
            record_size_limit: None,
            client_ca_names: Vec::new(),
            client_schemes: SignatureScheme::DEFAULT.to_vec(),
            client_dc_schemes: None,
            client_auth_post_handshake: false,
            early_data_window_ms: DEFAULT_EARLY_DATA_WINDOW_MS,
            ech_keys: Vec::new(),
            psk_store: None,
            client_hello_hook: None,
            observer: None,
            session_store: None,
            tls12_tickets: true,
            server_cert_types: None,
            client_cert_types: None,
            trust_anchor_candidates: None,
            client_mtc: None,
        }
    }

    /// **Experimental** (no semver promise, module
    /// [`crate::trust_anchors`]): sends `trust`'s requested IDs in the
    /// TLS 1.3 `CertificateRequest` (`trust_anchors`,
    /// `draft-ietf-tls-trust-anchor-ids-08` §5) and verifies Merkle Tree
    /// client certificates through its CAs
    /// (`draft-ietf-plants-merkle-tree-certs-09` §7.2; `clientAuth` usage
    /// when `extendedKeyUsage` is present). Other client certificates still
    /// go to the [`Self::with_client_auth`] verifier, which is required to
    /// request a certificate at all. Off by default.
    #[doc(hidden)]
    #[must_use]
    pub fn with_client_mtc_trust(mut self, trust: crate::trust_anchors::MtcClientTrust) -> Self {
        self.client_mtc = Some(Arc::new(trust));
        self
    }

    /// **Experimental** (no semver promise, module
    /// [`crate::trust_anchors`]): certification paths taking part in trust
    /// anchor negotiation (`draft-ietf-tls-trust-anchor-ids-08`, TLS 1.3
    /// only), in preference order — typically landmark-relative then
    /// standalone Merkle Tree certificates. A client whose `trust_anchors`
    /// matches one gets it; otherwise the resolver's certificate is sent
    /// (X.509 fallback). Off by default (extension ignored).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list.
    #[doc(hidden)]
    pub fn with_trust_anchor_candidates(
        mut self,
        candidates: Vec<crate::trust_anchors::TrustAnchorCandidate>,
    ) -> Result<Self, Error> {
        if candidates.is_empty() {
            return Err(Error::InvalidConfig("no trust anchor candidate"));
        }
        self.trust_anchor_candidates = Some(candidates.into());
        Ok(self)
    }

    /// Certificate types the server can present, by preference
    /// (`server_certificate_type`, RFC 7250, TLS 1.3 and hardened TLS
    /// 1.2; module [`crate::rpk`]): the first one the client also offers is
    /// used; a
    /// client offering none of them is refused (`unsupported_certificate`);
    /// a client without the extension gets X.509. With
    /// [`CertificateType::RawPublicKey`] the server sends the
    /// `SubjectPublicKeyInfo` of the resolved [`CertifiedKey`] (its
    /// certificate's key, or a [`CertifiedKey::raw_public_key`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty or duplicate list.
    pub fn with_server_certificate_types(
        mut self,
        types: &[CertificateType],
    ) -> Result<Self, Error> {
        self.server_cert_types = Some(crate::rpk::check_list(types)?);
        Ok(self)
    }

    /// Certificate types accepted from the client, by preference
    /// (`client_certificate_type`, RFC 7250, TLS 1.3 and hardened TLS
    /// 1.2): when a certificate is requested, the first type of the client's list that is also here
    /// is used (no common type: `unsupported_certificate`); a raw key is
    /// checked by [`ClientCertVerifier::verify_client_raw_public_key`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty or duplicate list.
    pub fn with_client_certificate_types(
        mut self,
        types: &[CertificateType],
    ) -> Result<Self, Error> {
        self.client_cert_types = Some(crate::rpk::check_list(types)?);
        Ok(self)
    }

    /// TLS 1.2: no ticket issued nor accepted even if a [`Ticketer`] is set
    /// (it then serves TLS 1.3 only, e.g. stateful tickets); resumption by
    /// session identifier stays possible with
    /// [`ServerConfig::with_session_store`].
    #[must_use]
    pub const fn without_tls12_tickets(mut self) -> Self {
        self.tls12_tickets = false;
        self
    }

    /// Calls `hook` on each received `ClientHello`, before any negotiation
    /// (module [`crate::hooks`]).
    #[must_use]
    pub fn with_client_hello_hook(mut self, hook: Arc<dyn ClientHelloHook>) -> Self {
        self.client_hello_hook = Some(hook);
        self
    }

    /// Reports each protocol message sent or received to `observer`
    /// (module [`crate::hooks`]).
    #[must_use]
    pub fn with_message_observer(mut self, observer: Arc<dyn MessageObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// TLS 1.2: resumption by session identifier (RFC 5246 §7.4.1.2) through
    /// `store`, for clients that do not use tickets. A full handshake
    /// without a ticket issues a random 32-byte identifier and hands the
    /// session state to [`SessionStore::store`]; a `ClientHello` carrying a
    /// known identifier resumes it (same checks as a ticket). TLS 1.3 uses
    /// tickets only: see [`crate::ticket::StatefulTicketer`].
    #[must_use]
    pub fn with_session_store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.session_store = Some(store);
        self
    }

    /// `record_size_limit` returned to clients that offer the extension
    /// (RFC 8449, decisions.md §1.18; 64 to 16385, inner content type
    /// included in TLS 1.3; by default the protocol maximum): a larger
    /// received protected record is refused (`record_overflow`, early
    /// data excepted). The client's limit is always honoured when
    /// sending.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for a limit outside 64..=16385.
    pub fn with_record_size_limit(mut self, limit: u16) -> Result<Self, Error> {
        if !(64..=0x4001).contains(&limit) {
            return Err(Error::InvalidConfig("record_size_limit outside 64..=16385"));
        }
        self.record_size_limit = Some(limit);
        Ok(self)
    }

    /// Accepts the external PSKs of `store` (TLS 1.3, `psk_dhe_ke` mode;
    /// module [`crate::psk`]): a known identity whose binder is
    /// correct authenticates the client and the server without a certificate.
    #[must_use]
    pub fn with_external_psks(mut self, store: Arc<dyn crate::psk::PskStore>) -> Self {
        self.psk_store = Some(store);
        self
    }

    /// Hands each connection's secrets to `key_log` (`SSLKEYLOGFILE`
    /// format, debugging only: see [`crate::keylog`]).
    #[must_use]
    pub fn with_key_log(mut self, key_log: Arc<dyn KeyLog>) -> Self {
        self.key_log = Some(key_log);
        self
    }

    /// Enabled versions, the most recent first (as set by
    /// `with_protocol_versions`).
    #[must_use]
    pub fn protocol_versions(&self) -> &[ProtocolVersion] {
        &self.versions
    }

    /// Accepted versions: `[Tls13]` by default; `[Tls13, Tls12]`
    /// also accepts the hardened TLS 1.2 profile (decisions.md §1.18), with
    /// the downgrade sentinels.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty or duplicate list, or a
    /// version without a usable suite or group.
    pub fn with_protocol_versions(mut self, versions: &[ProtocolVersion]) -> Result<Self, Error> {
        let v = check_versions(versions)?;
        check_coherence(&v, &self.suites, &self.groups)?;
        self.versions = v;
        Ok(self)
    }

    /// Accepted suites, by preference.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list or an enabled version
    /// without a suite.
    pub fn with_cipher_suites(mut self, suites: &[CipherSuite]) -> Result<Self, Error> {
        check_coherence(&self.versions, suites, &self.groups)?;
        self.suites = suites.to_vec();
        Ok(self)
    }

    /// Parallelism of the key exchange inside one handshake: the halves of
    /// a hybrid group on two threads ([`crate::kx`] module documentation).
    /// [`Parallelism::Auto`](crate::kx::Parallelism::Auto) by default:
    /// only where the estimated saving exceeds the thread cost (the HQC
    /// groups with X448); `Sequential` never starts a thread. Same shares,
    /// secrets and errors in every mode. Chain verification has its own
    /// setting, `pki_x509::verify::VerifyParams::parallelism` (see
    /// `WebPkiVerifier::with_parallelism`).
    #[must_use]
    pub fn with_parallelism(mut self, parallelism: crate::kx::Parallelism) -> Self {
        self.parallelism = parallelism;
        self
    }

    /// Accepted groups, by preference (repeated groups kept once, at
    /// their first position).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list, or one without a classical
    /// group if TLS 1.2 is enabled.
    pub fn with_groups(mut self, groups: &[NamedGroup]) -> Result<Self, Error> {
        check_coherence(&self.versions, &self.suites, groups)?;
        self.groups = dedup_groups(groups);
        Ok(self)
    }

    /// Accepted ALPN protocols: if the client offers some and none
    /// suits, the handshake fails (`no_application_protocol`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty name or one longer than 255 bytes.
    pub fn with_alpn(mut self, protocols: &[&[u8]]) -> Result<Self, Error> {
        self.alpn = check_alpn(protocols)?;
        Ok(self)
    }

    /// Delegates the ALPN choice to `selector` (replaces the list of
    /// [`Self::with_alpn`]).
    #[must_use]
    pub fn with_alpn_selector(mut self, selector: Arc<dyn AlpnSelector>) -> Self {
        self.alpn_selector = Some(selector);
        self
    }

    /// Requests (or requires, depending on `verifier`) a client certificate.
    #[must_use]
    pub fn with_client_auth(mut self, verifier: Arc<dyn ClientCertVerifier>) -> Self {
        self.client_verifier = Some(verifier);
        self
    }

    /// Requests no client certificate: cancels [`Self::with_client_auth`],
    /// [`Self::with_client_ca_names`] and
    /// [`Self::with_post_handshake_client_auth_only`] (configuration derived
    /// from another one, see
    /// [`ClientHelloHook::reconfigure`]).
    #[must_use]
    pub fn without_client_auth(mut self) -> Self {
        self.client_verifier = None;
        self.client_ca_names = Vec::new();
        self.client_auth_post_handshake = false;
        self
    }

    /// No ALPN: cancels [`Self::with_alpn`] and
    /// [`Self::with_alpn_selector`].
    #[must_use]
    pub fn without_alpn(mut self) -> Self {
        self.alpn = Vec::new();
        self.alpn_selector = None;
        self
    }

    /// Lowers the early data limit of [`Self::with_early_data`] to `max`
    /// (never raises it); 0 disables 0-RTT.
    #[must_use]
    pub fn with_early_data_at_most(mut self, max: u32) -> Self {
        self.max_early_data = self.max_early_data.min(max);
        if self.max_early_data == 0 {
            self.anti_replay = None;
        }
        self
    }

    /// TLS 1.3: the [`Self::with_client_auth`] verifier is not used during
    /// the handshake (no `CertificateRequest`); client certificates are
    /// requested only after it, by
    /// [`ServerConnection::request_client_auth`](crate::server::ServerConnection::request_client_auth)
    /// (OpenSSL's `SSL_VERIFY_POST_HANDSHAKE`). TLS 1.2 is unaffected (the
    /// certificate is requested in the handshake: no renegotiation).
    #[must_use]
    pub const fn with_post_handshake_client_auth_only(mut self) -> Self {
        self.client_auth_post_handshake = true;
        self
    }

    /// Signature schemes requested from the client in the
    /// `CertificateRequest` (TLS 1.3 `signature_algorithms`, TLS 1.2
    /// `supported_signature_algorithms`: those allowed in TLS 1.2) and the
    /// only ones accepted in its `CertificateVerify`. Default:
    /// [`SignatureScheme::DEFAULT`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list or a scheme that cannot
    /// sign a `CertificateVerify` (RSASSA-PKCS1-v1_5 composites). The
    /// experimental composite ML-DSA schemes are requested only when listed
    /// here (decisions.md §1.35).
    pub fn with_client_signature_schemes(
        mut self,
        schemes: &[SignatureScheme],
    ) -> Result<Self, Error> {
        if schemes.is_empty() {
            return Err(Error::InvalidConfig("no client signature scheme"));
        }
        check_handshake_schemes(schemes)?;
        self.client_schemes = schemes.to_vec();
        Ok(self)
    }

    /// Accepts client delegated credentials (RFC 9345 §4.1.2, TLS 1.3, in
    /// the in-handshake client authentication only): the
    /// `CertificateRequest` carries the `delegated_credential` extension
    /// listing `schemes` (accepted `dc_cert_verify_algorithm` values).
    /// Disabled by default.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list or a scheme refused for
    /// credentials (`rsa_pss_rsae_*`, RSASSA-PKCS1-v1_5 composites).
    pub fn with_client_delegated_credentials(
        mut self,
        schemes: &[SignatureScheme],
    ) -> Result<Self, Error> {
        self.client_dc_schemes = Some(check_dc_schemes(schemes)?);
        Ok(self)
    }

    /// Authorities (DER subject `Name` of each accepted CA) named in the
    /// `CertificateRequest` (TLS 1.3 `certificate_authorities` extension,
    /// TLS 1.2 `certificate_authorities` field), to help the client choose
    /// its certificate; the verification itself stays with the
    /// [`ClientCertVerifier`]. Empty list: no name sent (default).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for a name that is not a DER `Name`, or a
    /// list longer than 2^16 − 1 bytes once encoded.
    pub fn with_client_ca_names(mut self, names: &[&[u8]]) -> Result<Self, Error> {
        let mut total = 0usize;
        for n in names {
            pki_x509::name::Name::parse(n)
                .map_err(|_| Error::InvalidConfig("client CA name is not a DER Name"))?;
            total += 2 + n.len();
        }
        if total > 0xffff - 4 {
            return Err(Error::InvalidConfig("client CA name list too long"));
        }
        self.client_ca_names = names.iter().map(|n| n.to_vec()).collect();
        Ok(self)
    }

    /// Maximum size of a received handshake message (anti-DoS), clamped
    /// to [`HARD_MAX_MESSAGE_LEN`] (1 MiB).
    #[must_use]
    pub const fn with_max_message_len(mut self, len: usize) -> Self {
        self.max_message_len = if len > HARD_MAX_MESSAGE_LEN {
            HARD_MAX_MESSAGE_LEN
        } else {
            len
        };
        self
    }

    /// Issues `count` tickets (1 to 8) encrypted by `ticketer` after each
    /// handshake, and accepts resumption (`psk_dhe_ke`) with these
    /// tickets.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for a number outside 1 to 8.
    pub fn with_session_tickets(
        mut self,
        ticketer: Arc<dyn Ticketer>,
        count: u8,
    ) -> Result<Self, Error> {
        if !(1..=8).contains(&count) {
            return Err(Error::InvalidConfig("number of tickets outside 1 to 8"));
        }
        self.ticketer = Some(ticketer);
        self.ticket_count = count;
        Ok(self)
    }

    /// Clock used for ticket validity (tests).
    #[must_use]
    pub const fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Accepts up to `max` bytes of early data (0-RTT) per
    /// resumed connection, advertised in the tickets, with the anti-replay
    /// registry `anti_replay` (each ticket is used only once for
    /// 0-RTT, RFC 8446 §8.1). Requires tickets
    /// ([`Self::with_session_tickets`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: `max` zero.
    pub fn with_early_data(
        mut self,
        max: u32,
        anti_replay: Arc<dyn AntiReplay>,
    ) -> Result<Self, Error> {
        if max == 0 {
            return Err(Error::InvalidConfig("zero early data size"));
        }
        self.max_early_data = max;
        self.anti_replay = Some(anti_replay);
        Ok(self)
    }

    /// OCSP response to staple supplied by `responder` at each handshake
    /// where the client asks for it (see [`crate::sign::OcspResponder`]).
    #[must_use]
    pub fn with_ocsp_responder(mut self, responder: Arc<dyn crate::sign::OcspResponder>) -> Self {
        self.ocsp_responder = Some(responder);
        self
    }

    /// Chooses the suite in the client's preference order among those
    /// of the configuration (OpenSSL's default behaviour, without
    /// `SSL_OP_CIPHER_SERVER_PREFERENCE`); the server's order otherwise. An
    /// external PSK always imposes its hash function.
    #[must_use]
    pub const fn with_client_suite_order(mut self) -> Self {
        self.client_suite_order = true;
        self
    }

    /// Suites in common with the client's `offered` list, in the chosen
    /// preference order.
    pub(crate) fn common_suites(&self, offered: &[u16]) -> Vec<CipherSuite> {
        if self.client_suite_order {
            offered
                .iter()
                .filter_map(|&v| self.suites.iter().copied().find(|s| s.to_u16() == v))
                .collect()
        } else {
            self.suites
                .iter()
                .copied()
                .filter(|s| offered.contains(&s.to_u16()))
                .collect()
        }
    }

    /// Like [`Self::with_ech_keys`], with already shared keys (key
    /// store reused from one connection to the next).
    #[must_use]
    pub fn with_shared_ech_keys(mut self, keys: Vec<Arc<EchKey>>) -> Self {
        self.ech_keys = keys;
        self
    }

    /// Advertises 0-RTT in the tickets issued ([`Self::with_early_data`])
    /// but refuses the early data offered on the connections of
    /// this configuration: it is ignored and the client sees it
    /// refused ([`EarlyDataStatus::Rejected`](crate::EarlyDataStatus)).
    /// For an application that does not read early data on this
    /// connection (`libssl`: no call to `SSL_read_early_data`).
    #[must_use]
    pub const fn with_early_data_refused(mut self) -> Self {
        self.early_data_refused = true;
        self
    }

    /// Accepts ECH with the keys `keys` (decisions.md §1.20); those
    /// marked `retry` are sent back to the client on refusal.
    #[must_use]
    pub fn with_ech_keys(mut self, keys: Vec<EchKey>) -> Self {
        self.ech_keys = keys.into_iter().map(Arc::new).collect();
        self
    }

    /// Tolerated deviation between the ticket age advertised by the client and
    /// the one measured by the server (0-RTT freshness window, RFC 8446
    /// §8.3; 10 s by default).
    #[must_use]
    pub const fn with_early_data_window(mut self, ms: u64) -> Self {
        self.early_data_window_ms = ms;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_message_len_is_clamped() {
        let c = ClientConfig::new(Arc::new(Refuse)).with_max_message_len(usize::MAX);
        assert_eq!(c.max_message_len, HARD_MAX_MESSAGE_LEN);
        let c = ClientConfig::new(Arc::new(Refuse)).with_max_message_len(4096);
        assert_eq!(c.max_message_len, 4096);
    }

    struct Refuse;
    impl ServerCertVerifier for Refuse {
        fn verify_server_cert(
            &self,
            _: &[u8],
            _: &[&[u8]],
            _: &str,
            _: Option<&[u8]>,
        ) -> Result<crate::step::Step<()>, Error> {
            Err(Error::internal("refusal"))
        }
    }

    #[test]
    fn settings_are_validated() {
        let c = ClientConfig::new(Arc::new(Refuse));
        assert!(c.clone().with_cipher_suites(&[]).is_err());
        // TLS 1.3 only by default: a TLS 1.2-only list leaves it without a
        // suite.
        assert!(
            c.clone()
                .with_cipher_suites(&[CipherSuite::EcdheRsaAes128GcmSha256])
                .is_err()
        );
        let both = c
            .clone()
            .with_protocol_versions(&[ProtocolVersion::Tls12, ProtocolVersion::Tls13])
            .unwrap();
        assert_eq!(
            both.versions,
            [ProtocolVersion::Tls13, ProtocolVersion::Tls12]
        );
        assert_eq!(c.protocol_versions(), [ProtocolVersion::Tls13]);
        assert_eq!(
            both.protocol_versions(),
            [ProtocolVersion::Tls13, ProtocolVersion::Tls12]
        );
        assert!(
            both.clone()
                .with_cipher_suites(&CipherSuite::TLS13)
                .is_err()
        );
        assert!(
            both.clone()
                .with_groups(&[NamedGroup::X25519MlKem768], &[NamedGroup::X25519MlKem768])
                .is_err()
        );
        assert!(
            c.clone()
                .with_protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls13])
                .is_err()
        );
        assert!(c.clone().with_alpn(&[b""]).is_err());
        assert!(
            c.clone()
                .with_groups(&[NamedGroup::X25519], &[NamedGroup::X448])
                .is_err()
        );
        assert!(
            c.with_groups(&[NamedGroup::X25519], &[NamedGroup::X25519])
                .is_ok()
        );
    }
}
