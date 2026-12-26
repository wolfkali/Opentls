//! Client and server configurations.
//!
//! Built once with a builder, then shared by every connection (cheap
//! [`Clone`], `Send + Sync`). Builder setters never fail: every value is
//! checked by `build()`, which reports the first problem as
//! [`ErrorKind::Config`](crate::ErrorKind::Config).
//!
//! Defaults are `tls-proto`'s (decisions.md §1.18, §1.30): TLS 1.3 only,
//! hybrid post-quantum groups first, the three TLS 1.3 AEAD suites, GREASE,
//! no 0-RTT. One façade default differs: a server issues session tickets
//! unless [`ServerConfigBuilder::session_tickets`] turns them off. The peer's
//! chain is always verified against the configured [`TrustStore`] (or
//! [`SharedTrustStore`], replaceable while in service) with the RFC 9525
//! host name check: there is no setting that disables verification.
//!
//! A server can hold several identities chosen by the name the client asks
//! for (SNI, [`ServerConfigBuilder::add_sni_identity`]).
//!
//! Raw public keys (RFC 7250, TLS 1.3 and hardened TLS 1.2, DTLS
//! included): a client trusting
//! [`ClientConfigBuilder::trusted_raw_public_keys`] accepts a server
//! presenting one of these keys without certificate (and, with trust
//! anchors as well, an X.509 chain as usual); a server built with
//! [`ServerConfig::builder_raw_public_key`] presents its key alone. Client
//! authentication by raw key: [`ClientAuth::RequiredRawPublicKeys`] and a
//! key-only client [`Identity`] ([`Identity::from_key_pem`]). A raw key
//! carries no name: it is trusted for whatever server name was asked.
//!
//! Security profiles ([`SecurityProfile`], decisions.md §1.34) restrict
//! the key exchange groups and cipher suites of both sides
//! ([`ClientConfigBuilder::security_profile`],
//! [`ServerConfigBuilder::security_profile`]); a peer that cannot meet them
//! fails the handshake with [`ErrorKind::Policy`](crate::ErrorKind::Policy).
//! An [`AuditHook`] sees the parameters of every completed handshake.
//!
//! Validation: this module's tests; `tests/loopback.rs`, `tests/profiles.rs`.

use crate::dtls::DtlsSettings;
use crate::error::{Error, Facade, Result};
use crate::info::AuditHook;
use crate::params::{KeyExchangeGroup, MaxFragmentLength, ProtocolVersions};
use crate::pki::{Identity, RawPublicKey, SharedTrustStore, TrustStore};
use crate::profile::SecurityProfile;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tls_proto::kx::NamedGroup;
use tls_proto::rpk::CertificateType;
use tls_proto::sign::{CertifiedKey, ResolvesServerCert, SingleCert};
use tls_proto::sigs::SignatureScheme;
use tls_proto::suites::CipherSuite as CoreSuite;
use tls_proto::ticket::{AeadTicketer, StrikeRegister};
use tls_proto::verify::{RawPublicKeyVerifier, WebPkiVerifier};

/// Lifetime of the session tickets issued by a server (2 hours; the
/// internal ticket key rotates at the same period, decisions.md §1.30).
const TICKET_LIFETIME_S: u32 = 2 * 3600;
/// Number of tickets issued after each full handshake.
const TICKETS_PER_HANDSHAKE: u8 = 2;
/// Capacity of the 0-RTT anti-replay registry (unexpired tickets).
const ANTI_REPLAY_CAPACITY: usize = 65_536;

/// Groups of the first `ClientHello` key shares: the first preferred
/// group, plus the first classical one when the first is post-quantum (the
/// core's default pair `X25519MLKEM768` + `X25519`).
fn initial_shares(groups: &[NamedGroup]) -> Vec<NamedGroup> {
    let mut shares: Vec<NamedGroup> = groups.first().copied().into_iter().collect();
    if shares.first().is_some_and(|g| g.is_hybrid()) {
        shares.extend(groups.iter().copied().find(|g| !g.is_hybrid()));
    }
    shares
}

/// ALPN names as slices.
fn alpn_refs(alpn: &[Vec<u8>]) -> Vec<&[u8]> {
    alpn.iter().map(Vec::as_slice).collect()
}

/// Groups of the core, refusing an empty list.
fn core_groups(groups: &[KeyExchangeGroup]) -> Result<Vec<NamedGroup>> {
    if groups.is_empty() {
        return Err(Error::config("empty key exchange group list"));
    }
    Ok(groups.iter().map(|g| g.to_core()).collect())
}

/// Hybrid post-quantum groups, by preference
/// ([`SecurityProfile::PostQuantumHybrid`]).
const HYBRID_GROUPS: [KeyExchangeGroup; 4] = [
    KeyExchangeGroup::X25519MlKem768,
    KeyExchangeGroup::SecP256r1MlKem768,
    KeyExchangeGroup::SecP384r1MlKem1024,
    KeyExchangeGroup::MlKem1024X448,
];
/// Category 5 hybrid groups ([`SecurityProfile::SovereignPqc`]).
const SOVEREIGN_GROUPS: [KeyExchangeGroup; 2] = [
    KeyExchangeGroup::SecP384r1MlKem1024,
    KeyExchangeGroup::MlKem1024X448,
];
/// AES-256 suites ([`SecurityProfile::SovereignPqc`], TLS 1.3 only).
const SOVEREIGN_SUITES: [CoreSuite; 1] = [CoreSuite::Tls13Aes256GcmSha384];

/// Groups allowed by `profile` (`None`: no restriction).
const fn profile_groups(profile: SecurityProfile) -> Option<&'static [KeyExchangeGroup]> {
    match profile {
        SecurityProfile::Standard => None,
        SecurityProfile::PostQuantumHybrid => Some(&HYBRID_GROUPS),
        SecurityProfile::SovereignPqc => Some(&SOVEREIGN_GROUPS),
    }
}

/// Groups and suites of a configuration (`None`: the core's defaults).
type ProfileParameters = (Option<Vec<NamedGroup>>, Option<&'static [CoreSuite]>);

/// Key exchange groups and cipher suites of a configuration under
/// `profile` (`None`: the core's defaults), given the groups and versions
/// the application set. A setting that contradicts the profile is a
/// configuration error, never silently widened nor narrowed.
fn profile_parameters(
    profile: SecurityProfile,
    groups: Option<&[KeyExchangeGroup]>,
    versions: ProtocolVersions,
) -> Result<ProfileParameters> {
    let Some(allowed) = profile_groups(profile) else {
        return Ok((groups.map(core_groups).transpose()?, None));
    };
    if versions != ProtocolVersions::Tls13Only {
        return Err(Error::config(
            "the security profile requires TLS 1.3 (post-quantum key exchange)",
        ));
    }
    let groups = match groups {
        Some(g) if g.iter().any(|g| !allowed.contains(g)) => {
            return Err(Error::config(
                "key exchange group not allowed by the security profile",
            ));
        }
        Some(g) => core_groups(g)?,
        None => core_groups(allowed)?,
    };
    let suites = match profile {
        SecurityProfile::SovereignPqc => Some(&SOVEREIGN_SUITES[..]),
        _ => None,
    };
    Ok((Some(groups), suites))
}

/// Optional audit hook of a configuration (`Debug` without content).
#[derive(Clone, Default)]
pub(crate) struct HookSlot(pub(crate) Option<Arc<dyn AuditHook>>);

impl core::fmt::Debug for HookSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Some(AuditHook)"
        } else {
            "None"
        })
    }
}

/// Anchors of a verifier: fixed or shared (hot-swappable).
#[derive(Debug, Clone)]
enum Anchors {
    /// Fixed when the configuration is built.
    Fixed(TrustStore),
    /// Replaceable while in service.
    Shared(SharedTrustStore),
}

impl Anchors {
    /// Current set of anchors.
    fn current(&self) -> TrustStore {
        match self {
            Self::Fixed(a) => a.clone(),
            Self::Shared(s) => s.current(),
        }
    }

    /// Verifier of the core over these anchors; `what` names them in the
    /// error for an empty set.
    fn verifier(&self, what: &'static str) -> Result<WebPkiVerifier> {
        if self.current().is_empty() {
            return Err(Error::config(what));
        }
        Ok(match self {
            Self::Fixed(a) => WebPkiVerifier::new(a.store().clone()),
            Self::Shared(s) => WebPkiVerifier::with_shared_store(s.shared()),
        })
    }
}

/// Client configuration (shared, cheap to clone).
#[derive(Clone)]
pub struct ClientConfig {
    /// Configuration of the TLS stack.
    pub(crate) inner: Arc<tls_proto::config::ClientConfig>,
    /// Verifier over the trust anchors, if any (base of the per-connection
    /// DANE verifier, [`crate::ClientConnection::with_dane`]).
    pub(crate) anchors: Option<WebPkiVerifier>,
    /// Security profile.
    pub(crate) profile: SecurityProfile,
    /// Audit hook.
    pub(crate) audit: HookSlot,
    /// DTLS settings.
    pub(crate) dtls: DtlsSettings,
}

impl core::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConfig").finish_non_exhaustive()
    }
}

impl ClientConfig {
    /// Starts a client configuration.
    pub fn builder() -> ClientConfigBuilder {
        ClientConfigBuilder::default()
    }
}

/// Builder of a [`ClientConfig`].
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct ClientConfigBuilder {
    /// Anchors used to verify the server (required).
    anchors: Option<Anchors>,
    /// Offered ALPN protocols.
    alpn: Vec<Vec<u8>>,
    /// Client certificate for mTLS.
    identity: Option<Identity>,
    /// Offered versions.
    versions: ProtocolVersions,
    /// Accepted groups (`None`: the core's defaults).
    groups: Option<Vec<KeyExchangeGroup>>,
    /// Parallelism inside one handshake.
    parallelism: crate::HandshakeParallelism,
    /// `ECHConfigList` of the server.
    ech: Option<Vec<u8>>,
    /// 0-RTT on resumption.
    early_data: bool,
    /// Request a stapled OCSP response.
    ocsp: bool,
    /// Server keys trusted as raw public keys (RFC 7250).
    raw_keys: Vec<RawPublicKey>,
    /// Requested `max_fragment_length`.
    max_fragment_length: Option<MaxFragmentLength>,
    /// Certificate Transparency policy.
    ct: Option<crate::CtPolicy>,
    /// Security profile.
    profile: SecurityProfile,
    /// Audit hook.
    audit: HookSlot,
    /// DTLS settings.
    pub(crate) dtls: DtlsSettings,
    /// Imported external PSK offered (RFC 9258).
    pub(crate) imported_psk: Option<crate::ImportedPsk>,
    /// Accept server delegated credentials (RFC 9345).
    pub(crate) delegated_credentials: bool,
    /// Offer the experimental composite ML-DSA schemes.
    pub(crate) composite: bool,
    /// Experimental FN-DSA (provisional identifiers, decisions.md §1.36):
    /// schemes offered and FN-DSA server chains accepted.
    pub(crate) experimental_fn_dsa: bool,
    /// Experimental Merkle Tree trust (module `experimental`).
    pub(crate) experimental_mtc: Option<tls_proto::trust_anchors::MtcClientTrust>,
    /// Experimental client trust anchor candidates (module `experimental`).
    pub(crate) experimental_client_trust_anchors:
        Vec<tls_proto::trust_anchors::TrustAnchorCandidate>,
}

/// `v`, accepting FN-DSA chains when `fn_dsa` (experimental opt-in,
/// decisions.md §1.36), with the chain parallelism `par`.
fn fn_dsa_verifier(
    v: WebPkiVerifier,
    fn_dsa: bool,
    par: crate::HandshakeParallelism,
) -> WebPkiVerifier {
    let v = v.with_parallelism(par.to_core());
    if fn_dsa { v.experimental_fn_dsa() } else { v }
}

/// Raw-key verifier over `keys`, delegating X.509 chains to `x509`.
fn raw_key_verifier(
    keys: &[RawPublicKey],
    x509: Option<WebPkiVerifier>,
) -> Result<RawPublicKeyVerifier> {
    let refs: Vec<&[u8]> = keys.iter().map(RawPublicKey::der).collect();
    let v = RawPublicKeyVerifier::new(&refs).map_err(config_error)?;
    Ok(match x509 {
        Some(x) => v.with_x509(x),
        None => v,
    })
}

impl ClientConfigBuilder {
    /// Anchors that the server's chain must lead to (required).
    pub fn trust_anchors(mut self, anchors: TrustStore) -> Self {
        self.anchors = Some(Anchors::Fixed(anchors));
        self
    }

    /// Like [`Self::trust_anchors`], with anchors that can be replaced while
    /// the configuration serves ([`SharedTrustStore::replace`]): each new
    /// handshake verifies the server against the anchors current at that
    /// time. Replaces any [`Self::trust_anchors`] setting.
    pub fn shared_trust_anchors(mut self, anchors: SharedTrustStore) -> Self {
        self.anchors = Some(Anchors::Shared(anchors));
        self
    }

    /// ALPN protocols offered, by preference (for example `b"h2"`,
    /// `b"http/1.1"`).
    pub fn alpn_protocols<I, P>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.alpn = protocols.into_iter().map(|p| p.as_ref().to_vec()).collect();
        self
    }

    /// Accepts a server presenting one of `keys` as a raw public key
    /// (RFC 7250, TLS 1.3 and hardened TLS 1.2) instead of a certificate
    /// chain. With trust
    /// anchors as well, a server may still present an X.509 chain (raw key
    /// preferred); without, [`Self::build`] needs no anchors and only raw
    /// keys are accepted. Replaces any previous list.
    pub fn trusted_raw_public_keys<I>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = RawPublicKey>,
    {
        self.raw_keys = keys.into_iter().collect();
        self
    }

    /// Certificate and key presented when the server requests client
    /// authentication (mTLS). A key-only identity
    /// ([`Identity::from_key_pem`]) is presented as a raw public key
    /// (RFC 7250), to servers that accept one.
    pub fn client_identity(mut self, identity: Identity) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Offered versions (TLS 1.3 only by default).
    pub const fn protocol_versions(mut self, versions: ProtocolVersions) -> Self {
        self.versions = versions;
        self
    }

    /// Parallelism inside one handshake ([`crate::HandshakeParallelism`]):
    /// key exchange halves and chain signatures (client certificates for a
    /// server). [`HandshakeParallelism::Auto`](crate::HandshakeParallelism::Auto)
    /// by default; same outcome in every mode.
    pub const fn handshake_parallelism(mut self, parallelism: crate::HandshakeParallelism) -> Self {
        self.parallelism = parallelism;
        self
    }

    /// Accepted key exchange groups, by preference. The first
    /// `ClientHello` carries a key share for the first group, plus one for
    /// the first classical group when the first is post-quantum.
    pub fn key_exchange_groups(mut self, groups: &[KeyExchangeGroup]) -> Self {
        self.groups = Some(groups.to_vec());
        self
    }

    /// Encrypts the `ClientHello` (ECH, RFC 9849) with the server's
    /// `ECHConfigList` (from DNS `HTTPS` records or
    /// [`EchKey::config_list`]). TLS 1.3 only.
    pub fn ech_config_list(mut self, config_list: &[u8]) -> Self {
        self.ech = Some(config_list.to_vec());
        self
    }

    /// Allows sending early data (0-RTT) when resuming a session whose
    /// ticket allows it ([`ClientConnection::write_early_data`](crate::ClientConnection::write_early_data)).
    /// Early data is neither replay-protected nor forward secret: send only
    /// idempotent requests in it.
    pub const fn enable_early_data(mut self) -> Self {
        self.early_data = true;
        self
    }

    /// Requests a stapled OCSP response from the server; with a must-staple
    /// server certificate (RFC 7633), a missing response then fails the
    /// handshake.
    pub const fn request_ocsp_stapling(mut self) -> Self {
        self.ocsp = true;
        self
    }

    /// Asks the server to limit records to `len` plaintext bytes in both
    /// directions (`max_fragment_length`, RFC 6066 §4), for memory
    /// constrained clients. A server that does not support the extension
    /// keeps the default (16 KiB) records; the negotiated value is reported
    /// by [`ClientConnection::max_fragment_length`](crate::ClientConnection::max_fragment_length)
    /// (and the DTLS connections' `max_fragment_length`). TLS and DTLS,
    /// not QUIC. A server echoing another value fails the handshake.
    pub const fn max_fragment_length(mut self, len: MaxFragmentLength) -> Self {
        self.max_fragment_length = Some(len);
        self
    }

    /// Requires Certificate Transparency (RFC 6962): after chain
    /// verification, at least `policy.min_scts` valid SCTs from distinct
    /// logs of `policy.logs` (certificate extension, TLS extension, stapled
    /// OCSP response); otherwise the handshake fails with
    /// [`CertificateError::CertificateTransparency`](crate::CertificateError::CertificateTransparency).
    /// The SCTs and their status are reported by
    /// [`ClientConnection::peer_signed_certificate_timestamps`](crate::ClientConnection::peer_signed_certificate_timestamps).
    pub fn certificate_transparency(mut self, policy: crate::CtPolicy) -> Self {
        self.ct = Some(policy);
        self
    }

    /// Security profile ([`SecurityProfile::Standard`] by default).
    /// [`SecurityProfile::PostQuantumHybrid`] offers hybrid post-quantum
    /// groups only; [`SecurityProfile::SovereignPqc`] offers
    /// `SecP384r1MLKEM1024` and `MLKEM1024X448` only, with AES-256 suites
    /// only. Both require TLS 1.3. A server that cannot meet the profile
    /// fails the handshake with [`ErrorKind::Policy`](crate::ErrorKind::Policy).
    /// [`Self::key_exchange_groups`] may narrow the profile's groups, never
    /// widen them ([`Self::build`] refuses).
    ///
    /// ```no_run
    /// # fn main() -> opentls::Result<()> {
    /// let config = opentls::ClientConfig::builder()
    ///     .trust_anchors(opentls::TrustStore::from_pem_file("ca.pem")?)
    ///     .security_profile(opentls::SecurityProfile::PostQuantumHybrid)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub const fn security_profile(mut self, profile: SecurityProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Calls `hook` once per completed handshake of every connection of the
    /// configuration, with its [`ConnectionInfo`](crate::ConnectionInfo)
    /// (see [`AuditHook`]). Replaces any previous hook.
    pub fn audit_hook<H: AuditHook + 'static>(mut self, hook: H) -> Self {
        self.audit = HookSlot(Some(Arc::new(hook)));
        self
    }

    /// Maximum size of the DTLS datagrams this configuration's connections
    /// produce, in bytes: the path MTU available to DTLS (default 1200,
    /// safe everywhere). `build()` refuses a value outside 256 to 16,384
    /// with [`ErrorKind::Config`](crate::ErrorKind::Config). No effect on
    /// TLS and QUIC.
    pub const fn dtls_max_datagram_size(mut self, bytes: usize) -> Self {
        self.dtls.max_datagram_size = bytes;
        self
    }

    /// DTLS retransmission timer: a lost flight is sent again after
    /// `initial` (default 1 s), the delay doubling up to `max` (default
    /// 60 s). `build()` refuses `initial` outside 100 ms to 10 s, or `max`
    /// below `initial` or above 120 s, with
    /// [`ErrorKind::Config`](crate::ErrorKind::Config). The 60-second limit
    /// on the whole handshake is unchanged.
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// let store = opentls::TrustStore::new();
    /// let refused = opentls::ClientConfig::builder()
    ///     .trust_anchors(store)
    ///     .dtls_retransmission_timeout(Duration::from_millis(10), Duration::from_secs(1))
    ///     .build();
    /// assert_eq!(refused.unwrap_err().kind(), opentls::ErrorKind::Config);
    /// ```
    pub const fn dtls_retransmission_timeout(mut self, initial: Duration, max: Duration) -> Self {
        self.dtls.initial_timeout = initial;
        self.dtls.max_timeout = max;
        self
    }

    /// Checks the settings and builds the configuration.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Config`](crate::ErrorKind::Config): DTLS settings out of
    /// bounds, no or empty trust
    /// anchors (shared anchors: empty when `build` runs) and no trusted raw
    /// key, empty group list, TLS 1.2 enabled with only post-quantum
    /// groups, invalid ALPN name (empty or longer than 255 bytes), malformed
    /// or unsupported `ECHConfigList`; with a post-quantum security profile,
    /// TLS 1.2 enabled or a group outside the profile.
    pub fn build(self) -> Result<ClientConfig> {
        self.dtls.check()?;
        let (groups, suites) =
            profile_parameters(self.profile, self.groups.as_deref(), self.versions)?;
        let x509 = match &self.anchors {
            Some(a) => Some(fn_dsa_verifier(
                a.verifier("empty trust anchors")?,
                self.experimental_fn_dsa,
                self.parallelism,
            )),
            None if self.raw_keys.is_empty() => {
                return Err(Error::config("no trust anchors configured"));
            }
            None => None,
        };
        let anchors = x509.clone();
        let mut c = if self.raw_keys.is_empty() {
            let verifier = x509.ok_or_else(|| Error::config("no trust anchors configured"))?;
            tls_proto::config::ClientConfig::new(Arc::new(verifier))
        } else {
            let types: &[CertificateType] = if x509.is_some() {
                &[CertificateType::RawPublicKey, CertificateType::X509]
            } else {
                &[CertificateType::RawPublicKey]
            };
            tls_proto::config::ClientConfig::new(Arc::new(raw_key_verifier(&self.raw_keys, x509)?))
                .with_server_certificate_types(types)
                .map_err(config_error)?
        };
        c = c
            .with_protocol_versions(&self.versions.to_core())
            .map_err(config_error)?
            .with_parallelism(self.parallelism.to_core());
        if let Some(groups) = &groups {
            c = c
                .with_groups(groups, &initial_shares(groups))
                .map_err(config_error)?;
        }
        if let Some(suites) = suites {
            c = c.with_cipher_suites(suites).map_err(config_error)?;
        }
        if !self.alpn.is_empty() {
            c = c.with_alpn(&alpn_refs(&self.alpn)).map_err(config_error)?;
        }
        if let Some(id) = self.identity {
            if !id.has_certificate() {
                c = c
                    .with_client_certificate_types(&[CertificateType::RawPublicKey])
                    .map_err(config_error)?;
            }
            c = c.with_client_auth(id.certified);
        }
        if let Some(list) = &self.ech {
            c = c.with_ech(list).map_err(config_error)?;
        }
        if self.early_data {
            c = c.with_early_data();
        }
        if self.ocsp {
            c = c.with_ocsp_stapling();
        }
        if let Some(l) = self.max_fragment_length {
            c = c.with_max_fragment_length(l.to_core());
        }
        if let Some(p) = &self.ct {
            c = c.with_ct_policy(p.to_core());
        }
        if let Some(schemes) =
            crate::delegated::handshake_schemes(self.composite, self.experimental_fn_dsa)
        {
            c = c.with_signature_schemes(&schemes).map_err(config_error)?;
        }
        if self.delegated_credentials {
            c = c
                .with_delegated_credentials(&crate::delegated::credential_schemes(
                    self.composite,
                    self.experimental_fn_dsa,
                ))
                .map_err(config_error)?;
        }
        if let Some(psk) = &self.imported_psk {
            c = c.with_imported_psk((*psk.inner).clone());
        }
        c = crate::experimental::apply_client(
            c,
            self.experimental_mtc,
            self.experimental_client_trust_anchors,
        )?;
        Ok(ClientConfig {
            inner: Arc::new(c),
            anchors,
            profile: self.profile,
            audit: self.audit,
            dtls: self.dtls,
        })
    }
}

/// Core configuration error as a façade configuration error.
fn config_error(e: tls_proto::Error) -> Error {
    Error::tls(e).into_config()
}

/// Client authentication requested by a server.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ClientAuth {
    /// A client certificate issued under these anchors is required; a
    /// client without one is refused (`certificate_required`).
    Required(TrustStore),
    /// A client certificate is requested and, if presented, verified
    /// against these anchors; a client without one is accepted.
    Optional(TrustStore),
    /// As [`Self::Required`], with anchors replaceable while the
    /// configuration serves. The authorities named in the
    /// `CertificateRequest` are those current when the configuration is
    /// built.
    RequiredShared(SharedTrustStore),
    /// As [`Self::Optional`], with anchors replaceable while the
    /// configuration serves (authority names as for
    /// [`Self::RequiredShared`]).
    OptionalShared(SharedTrustStore),
    /// The client must present one of these keys as a raw public key
    /// (RFC 7250, TLS 1.3 and hardened TLS 1.2); a client without one is
    /// refused.
    RequiredRawPublicKeys(Vec<RawPublicKey>),
    /// As [`Self::RequiredRawPublicKeys`], a client without a key being
    /// accepted.
    OptionalRawPublicKeys(Vec<RawPublicKey>),
}

/// Who may authenticate a client.
enum ClientTrust {
    /// Certificate chains under these anchors.
    Anchors(Anchors),
    /// Raw public keys.
    RawKeys(Vec<RawPublicKey>),
}

impl ClientAuth {
    /// Trusted credentials and whether one is required.
    fn parts(&self) -> (ClientTrust, bool) {
        match self {
            Self::Required(a) => (ClientTrust::Anchors(Anchors::Fixed(a.clone())), true),
            Self::Optional(a) => (ClientTrust::Anchors(Anchors::Fixed(a.clone())), false),
            Self::RequiredShared(s) => (ClientTrust::Anchors(Anchors::Shared(s.clone())), true),
            Self::OptionalShared(s) => (ClientTrust::Anchors(Anchors::Shared(s.clone())), false),
            Self::RequiredRawPublicKeys(k) => (ClientTrust::RawKeys(k.clone()), true),
            Self::OptionalRawPublicKeys(k) => (ClientTrust::RawKeys(k.clone()), false),
        }
    }
}

/// A server's Encrypted Client Hello key (HPKE X25519): its private key and
/// the configuration to publish.
#[derive(Clone)]
pub struct EchKey {
    /// Key of the TLS stack.
    inner: Arc<tls_proto::ech::EchKey>,
}

impl core::fmt::Debug for EchKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EchKey")
            .field("config_id", &self.inner.config.config_id)
            .field("key", &"redacted")
            .finish_non_exhaustive()
    }
}

impl EchKey {
    /// New random key with configuration identifier `config_id` and public
    /// name `public_name` (the name sent in clear in the outer
    /// `ClientHello`; the server must hold a certificate for it).
    ///
    /// # Errors
    ///
    /// Invalid public name; random generator failure.
    pub fn generate(config_id: u8, public_name: &str) -> Result<Self> {
        let k = tls_proto::ech::EchKey::generate(config_id, public_name).facade()?;
        Ok(Self { inner: Arc::new(k) })
    }

    /// Key in the `openssl ech` PEM format (`PRIVATE KEY` followed by
    /// `ECHCONFIG`).
    ///
    /// # Errors
    ///
    /// Invalid PEM, missing block, unsupported key or configuration.
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        let k = tls_proto::ech::EchKey::from_pem(pem).facade()?;
        Ok(Self { inner: Arc::new(k) })
    }

    /// `ECHConfigList` with this key's configuration, to publish (DNS
    /// `HTTPS` record) or to give to [`ClientConfigBuilder::ech_config_list`].
    ///
    /// # Errors
    ///
    /// Encoding error (in practice none).
    pub fn config_list(&self) -> Result<Vec<u8>> {
        self.inner.config_list().facade()
    }
}

/// Server configuration (shared, cheap to clone).
#[derive(Clone)]
pub struct ServerConfig {
    /// Configuration of the TLS stack.
    pub(crate) inner: Arc<tls_proto::config::ServerConfig>,
    /// Security profile.
    pub(crate) profile: SecurityProfile,
    /// Audit hook.
    pub(crate) audit: HookSlot,
    /// DTLS settings.
    pub(crate) dtls: DtlsSettings,
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConfig").finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// Starts a server configuration serving `identity` (the default
    /// identity when SNI identities are added).
    pub fn builder(identity: Identity) -> ServerConfigBuilder {
        ServerConfigBuilder {
            raw_key: false,
            identity,
            sni: Vec::new(),
            alpn: Vec::new(),
            client_auth: None,
            tickets: true,
            early_data: None,
            versions: ProtocolVersions::default(),
            groups: None,
            parallelism: crate::HandshakeParallelism::Auto,
            ech_keys: Vec::new(),
            profile: SecurityProfile::Standard,
            audit: HookSlot::default(),
            dtls: DtlsSettings::default(),
            imported_psks: Vec::new(),
            client_delegated_credentials: false,
            composite: false,
            experimental_fn_dsa: false,
            experimental_trust_anchors: Vec::new(),
            experimental_client_mtc: None,
        }
    }

    /// Starts a server configuration presenting `identity`'s public key
    /// alone (raw public key, RFC 7250, TLS 1.3 and hardened TLS 1.2) to
    /// clients that accept
    /// one. `identity` may be key-only ([`Identity::from_key_pem`]); if it
    /// holds a certificate, clients that do not accept raw keys get its
    /// chain as usual.
    pub fn builder_raw_public_key(identity: Identity) -> ServerConfigBuilder {
        ServerConfigBuilder {
            raw_key: true,
            ..Self::builder(identity)
        }
    }
}

/// Builder of a [`ServerConfig`].
#[derive(Debug, Clone)]
#[must_use]
pub struct ServerConfigBuilder {
    /// Present the key as a raw public key (RFC 7250).
    raw_key: bool,
    /// Served certificate chain and key (default).
    identity: Identity,
    /// Identities chosen by server name (SNI).
    sni: Vec<(String, Identity)>,
    /// Accepted ALPN protocols.
    alpn: Vec<Vec<u8>>,
    /// Client authentication.
    client_auth: Option<ClientAuth>,
    /// Issue session tickets (on by default).
    tickets: bool,
    /// Maximum 0-RTT bytes accepted.
    early_data: Option<u32>,
    /// Accepted versions.
    versions: ProtocolVersions,
    /// Accepted groups (`None`: the core's defaults).
    groups: Option<Vec<KeyExchangeGroup>>,
    /// Parallelism inside one handshake.
    parallelism: crate::HandshakeParallelism,
    /// ECH keys.
    ech_keys: Vec<EchKey>,
    /// Security profile.
    profile: SecurityProfile,
    /// Audit hook.
    audit: HookSlot,
    /// DTLS settings.
    pub(crate) dtls: DtlsSettings,
    /// Imported external PSKs accepted (RFC 9258).
    pub(crate) imported_psks: Vec<crate::ImportedPsk>,
    /// Accept client delegated credentials (RFC 9345).
    pub(crate) client_delegated_credentials: bool,
    /// Request the experimental composite ML-DSA schemes from clients.
    pub(crate) composite: bool,
    /// Experimental FN-DSA (provisional identifiers, decisions.md §1.36):
    /// schemes requested and FN-DSA client chains accepted.
    pub(crate) experimental_fn_dsa: bool,
    /// Experimental trust anchor candidates (module `experimental`).
    pub(crate) experimental_trust_anchors: Vec<tls_proto::trust_anchors::TrustAnchorCandidate>,
    /// Experimental Merkle Tree trust for client certificates (module
    /// `experimental`).
    pub(crate) experimental_client_mtc: Option<tls_proto::trust_anchors::MtcClientTrust>,
}

impl ServerConfigBuilder {
    /// ALPN protocols accepted, by server preference. A client offering
    /// ALPN without any of them is refused (`no_application_protocol`).
    pub fn alpn_protocols<I, P>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.alpn = protocols.into_iter().map(|p| p.as_ref().to_vec()).collect();
        self
    }

    /// Requests (or requires) client certificates (mTLS). The subjects of
    /// the anchors are named in the `CertificateRequest` to help the client
    /// choose its certificate.
    pub fn client_auth(mut self, auth: ClientAuth) -> Self {
        self.client_auth = Some(auth);
        self
    }

    /// Issues session tickets after each full handshake and accepts
    /// resumption with them (on by default; `false` turns them off). Tickets
    /// are sealed with an internal key that rotates every ticket lifetime
    /// (2 hours), so a ticket is accepted for at most twice that time.
    pub const fn session_tickets(mut self, enabled: bool) -> Self {
        self.tickets = enabled;
        self
    }

    /// Accepts up to `max_bytes` of early data (0-RTT) per resumed
    /// connection, each ticket being usable only once for 0-RTT
    /// (anti-replay registry). Requires session tickets.
    pub const fn early_data(mut self, max_bytes: u32) -> Self {
        self.early_data = Some(max_bytes);
        self
    }

    /// Accepted versions (TLS 1.3 only by default).
    pub const fn protocol_versions(mut self, versions: ProtocolVersions) -> Self {
        self.versions = versions;
        self
    }

    /// Parallelism inside one handshake ([`crate::HandshakeParallelism`]):
    /// key exchange halves and chain signatures (client certificates for a
    /// server). [`HandshakeParallelism::Auto`](crate::HandshakeParallelism::Auto)
    /// by default; same outcome in every mode.
    pub const fn handshake_parallelism(mut self, parallelism: crate::HandshakeParallelism) -> Self {
        self.parallelism = parallelism;
        self
    }

    /// Accepted key exchange groups, by server preference.
    pub fn key_exchange_groups(mut self, groups: &[KeyExchangeGroup]) -> Self {
        self.groups = Some(groups.to_vec());
        self
    }

    /// Serves `identity` to clients that ask for `server_name` (SNI);
    /// other clients, and clients without SNI, get the default identity.
    ///
    /// `server_name` is a DNS name (`www.example.com`, matched exactly,
    /// ignoring ASCII case) or a wildcard `*.example.com` (matching any
    /// single label in its place, as in certificates). An exact name wins
    /// over a wildcard; adding a name twice keeps the last identity.
    /// `build()` checks that the identity's certificate covers the name.
    pub fn add_sni_identity(mut self, server_name: impl Into<String>, identity: Identity) -> Self {
        self.sni.push((server_name.into(), identity));
        self
    }

    /// Accepts Encrypted Client Hello with these keys.
    pub fn ech_keys(mut self, keys: Vec<EchKey>) -> Self {
        self.ech_keys = keys;
        self
    }

    /// Security profile ([`SecurityProfile::Standard`] by default): the
    /// groups and suites accepted, as for
    /// [`ClientConfigBuilder::security_profile`]. A client that cannot meet
    /// it fails the handshake with [`ErrorKind::Policy`](crate::ErrorKind::Policy)
    /// on the server side (the client receives `handshake_failure`).
    ///
    /// ```no_run
    /// # fn main() -> opentls::Result<()> {
    /// let identity = opentls::Identity::from_pem_files("chain.pem", "key.pem", None)?;
    /// let config = opentls::ServerConfig::builder(identity)
    ///     .security_profile(opentls::SecurityProfile::SovereignPqc)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub const fn security_profile(mut self, profile: SecurityProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Calls `hook` once per completed handshake, as
    /// [`ClientConfigBuilder::audit_hook`].
    pub fn audit_hook<H: AuditHook + 'static>(mut self, hook: H) -> Self {
        self.audit = HookSlot(Some(Arc::new(hook)));
        self
    }

    /// Maximum size of the DTLS datagrams, as
    /// [`ClientConfigBuilder::dtls_max_datagram_size`].
    pub const fn dtls_max_datagram_size(mut self, bytes: usize) -> Self {
        self.dtls.max_datagram_size = bytes;
        self
    }

    /// DTLS retransmission timer, as
    /// [`ClientConfigBuilder::dtls_retransmission_timeout`].
    pub const fn dtls_retransmission_timeout(mut self, initial: Duration, max: Duration) -> Self {
        self.dtls.initial_timeout = initial;
        self.dtls.max_timeout = max;
        self
    }

    /// Checks the settings and builds the configuration.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Config`](crate::ErrorKind::Config): DTLS settings out of
    /// bounds, empty group list,
    /// TLS 1.2 enabled with only post-quantum groups, invalid ALPN name,
    /// empty client-authentication anchors, early data without session
    /// tickets or with a zero size, SNI identity whose certificate does not
    /// cover its name, key-only identity outside
    /// [`ServerConfig::builder_raw_public_key`], empty raw key list; with a
    /// post-quantum security profile, TLS 1.2 enabled or a group outside the
    /// profile; random generator failure for the ticket key.
    pub fn build(self) -> Result<ServerConfig> {
        self.dtls.check()?;
        let (groups, suites) =
            profile_parameters(self.profile, self.groups.as_deref(), self.versions)?;
        if !self.raw_key && !self.identity.has_certificate() {
            return Err(Error::config(
                "a key-only identity is served with ServerConfig::builder_raw_public_key",
            ));
        }
        let server_types: Option<&[CertificateType]> =
            match (self.raw_key, self.identity.has_certificate()) {
                (false, _) => None,
                (true, true) => Some(&[CertificateType::RawPublicKey, CertificateType::X509]),
                (true, false) => Some(&[CertificateType::RawPublicKey]),
            };
        let resolver: Arc<dyn ResolvesServerCert> = if self.sni.is_empty() {
            Arc::new(SingleCert(self.identity.certified))
        } else {
            Arc::new(SniCerts::new(self.identity, &self.sni)?)
        };
        let mut c = tls_proto::config::ServerConfig::new(resolver)
            .with_protocol_versions(&self.versions.to_core())
            .map_err(config_error)?
            .with_parallelism(self.parallelism.to_core());
        if let Some(groups) = &groups {
            c = c.with_groups(groups).map_err(config_error)?;
        }
        if let Some(suites) = suites {
            c = c.with_cipher_suites(suites).map_err(config_error)?;
        }
        if !self.alpn.is_empty() {
            c = c.with_alpn(&alpn_refs(&self.alpn)).map_err(config_error)?;
        }
        if let Some(types) = server_types {
            c = c
                .with_server_certificate_types(types)
                .map_err(config_error)?;
        }
        if let Some(auth) = &self.client_auth {
            c = match auth.parts() {
                (ClientTrust::Anchors(anchors), required) => {
                    let mut verifier = fn_dsa_verifier(
                        anchors.verifier("empty client authentication anchors")?,
                        self.experimental_fn_dsa,
                        self.parallelism,
                    );
                    if !required {
                        verifier = verifier.optional();
                    }
                    let names = anchor_subjects(&anchors.current())?;
                    c.with_client_auth(Arc::new(verifier))
                        .with_client_ca_names(&names.iter().map(Vec::as_slice).collect::<Vec<_>>())
                        .map_err(config_error)?
                }
                (ClientTrust::RawKeys(keys), required) => {
                    let mut verifier = raw_key_verifier(&keys, None)?;
                    if !required {
                        verifier = verifier.optional();
                    }
                    c.with_client_auth(Arc::new(verifier))
                        .with_client_certificate_types(&[CertificateType::RawPublicKey])
                        .map_err(config_error)?
                }
            };
        }
        if self.tickets {
            let ticketer = AeadTicketer::new(TICKET_LIFETIME_S).map_err(config_error)?;
            c = c
                .with_session_tickets(Arc::new(ticketer), TICKETS_PER_HANDSHAKE)
                .map_err(config_error)?;
        }
        if let Some(max) = self.early_data {
            if !self.tickets {
                return Err(Error::config("early data requires session tickets"));
            }
            c = c
                .with_early_data(max, Arc::new(StrikeRegister::new(ANTI_REPLAY_CAPACITY)))
                .map_err(config_error)?;
        }
        if !self.ech_keys.is_empty() {
            c = c
                .with_shared_ech_keys(self.ech_keys.iter().map(|k| Arc::clone(&k.inner)).collect());
        }
        if let Some(schemes) =
            crate::delegated::handshake_schemes(self.composite, self.experimental_fn_dsa)
        {
            c = c
                .with_client_signature_schemes(&schemes)
                .map_err(config_error)?;
        }
        if self.client_delegated_credentials {
            c = c
                .with_client_delegated_credentials(&crate::delegated::credential_schemes(
                    self.composite,
                    self.experimental_fn_dsa,
                ))
                .map_err(config_error)?;
        }
        if !self.imported_psks.is_empty() {
            let store = self
                .imported_psks
                .iter()
                .fold(tls_proto::psk::ImportedPskStore::new(), |store, psk| {
                    store.with_importer((*psk.inner).clone())
                });
            c = c.with_external_psks(Arc::new(store));
        }
        c = crate::experimental::apply_server(
            c,
            self.experimental_trust_anchors,
            self.experimental_client_mtc,
        )?;
        Ok(ServerConfig {
            inner: Arc::new(c),
            profile: self.profile,
            audit: self.audit,
            dtls: self.dtls,
        })
    }
}

/// Server identities chosen by SNI: a lookup by name, the default identity
/// otherwise (the names were checked against the certificates by the core's
/// RFC 9525 matching when the configuration was built).
struct SniCerts {
    /// Identity for clients without a matching name.
    default: Arc<CertifiedKey>,
    /// Identities by lower-case name (`www.example.com`, `*.example.com`).
    by_name: HashMap<String, Arc<CertifiedKey>>,
}

impl SniCerts {
    /// Resolver over `default` and the `(name, identity)` pairs.
    fn new(default: Identity, sni: &[(String, Identity)]) -> Result<Self> {
        let mut by_name = HashMap::with_capacity(sni.len());
        for (name, identity) in sni {
            let name = name.to_ascii_lowercase();
            if !covers(&identity.certified, &name)? {
                return Err(Error::config(
                    "the SNI identity's certificate does not cover its server name",
                ));
            }
            by_name.insert(name, Arc::clone(&identity.certified));
        }
        Ok(Self {
            default: default.certified,
            by_name,
        })
    }

    /// Identity for `server_name`: exact entry, then the wildcard entry of
    /// its parent domain.
    fn lookup(&self, server_name: &str) -> Option<&Arc<CertifiedKey>> {
        let name = server_name.to_ascii_lowercase();
        self.by_name.get(&name).or_else(|| {
            let (_, parent) = name.split_once('.')?;
            self.by_name.get(&format!("*.{parent}"))
        })
    }
}

/// Does the end-entity certificate of `certified` carry `name` (DNS name,
/// possibly the wildcard `*.example.com`)? `pki-x509`'s matching.
fn covers(certified: &CertifiedKey, name: &str) -> Result<bool> {
    if name.is_empty() || pki_x509::hostname::parse_ip(name.as_bytes()).is_some() {
        return Ok(false);
    }
    let leaf = certified
        .chain()
        .first()
        .ok_or_else(|| Error::config("empty certificate chain"))?;
    let cert = pki_x509::Certificate::parse(leaf).facade()?;
    Ok(pki_x509::hostname::check_dns(&cert, name.as_bytes(), 0).is_some())
}

impl ResolvesServerCert for SniCerts {
    fn resolve(
        &self,
        server_name: Option<&str>,
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        server_name
            .and_then(|n| self.lookup(n))
            .filter(|c| c.choose_scheme(schemes).is_some())
            .or_else(|| Some(&self.default).filter(|c| c.choose_scheme(schemes).is_some()))
            .map(Arc::clone)
    }
}

/// DER subject names of the anchors.
pub(crate) fn anchor_subjects(anchors: &TrustStore) -> Result<Vec<Vec<u8>>> {
    anchors
        .store()
        .certificates()
        .map(|x| Ok(x.cert().facade()?.subject.raw.to_vec()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_shares_follow_the_preference() {
        assert_eq!(
            initial_shares(&NamedGroup::DEFAULT),
            vec![NamedGroup::X25519MlKem768, NamedGroup::X25519]
        );
        assert_eq!(
            initial_shares(&[NamedGroup::Secp384r1, NamedGroup::X25519]),
            vec![NamedGroup::Secp384r1]
        );
        assert_eq!(
            initial_shares(&[NamedGroup::MlKem768]),
            vec![NamedGroup::MlKem768]
        );
        assert!(initial_shares(&[]).is_empty());
    }

    #[test]
    fn client_config_requires_anchors() {
        let e = ClientConfig::builder().build().err();
        assert_eq!(e.map(|e| e.kind()), Some(crate::ErrorKind::Config));
        let e = ClientConfig::builder()
            .trust_anchors(TrustStore::new())
            .build()
            .err();
        assert_eq!(e.map(|e| e.kind()), Some(crate::ErrorKind::Config));
    }

    #[test]
    fn ech_key_round_trips_through_pem() {
        let core = tls_proto::ech::EchKey::generate(7, "public.example");
        let Ok(core) = core else {
            return;
        };
        let Ok(pem) = core.to_pem() else {
            return;
        };
        let key = EchKey::from_pem(pem.expose_secret());
        assert!(key.is_ok());
        let list = key.and_then(|k| k.config_list());
        assert_eq!(list.ok(), core.config_list().ok());
        assert!(format!("{:?}", EchKey::generate(1, "public.example")).contains("redacted"));
    }

    #[test]
    fn profiles_map_to_groups_and_suites() {
        let v = ProtocolVersions::Tls13Only;
        assert_eq!(
            profile_parameters(SecurityProfile::Standard, None, v).ok(),
            Some((None, None))
        );
        let (g, s) = profile_parameters(SecurityProfile::PostQuantumHybrid, None, v)
            .ok()
            .unwrap_or_default();
        assert!(g.is_some_and(|g| g.len() == 4 && g.iter().all(|g| g.is_hybrid())));
        assert!(s.is_none());
        let (g, s) = profile_parameters(SecurityProfile::SovereignPqc, None, v)
            .ok()
            .unwrap_or_default();
        assert_eq!(
            g,
            Some(vec![
                NamedGroup::SecP384r1MlKem1024,
                NamedGroup::MlKem1024X448
            ])
        );
        assert_eq!(s, Some(&SOVEREIGN_SUITES[..]));
        // Narrowing is allowed, widening is not.
        let narrow = [KeyExchangeGroup::MlKem1024X448];
        assert!(profile_parameters(SecurityProfile::SovereignPqc, Some(&narrow), v).is_ok());
        let wide = [KeyExchangeGroup::X25519MlKem768];
        let e = profile_parameters(SecurityProfile::SovereignPqc, Some(&wide), v).err();
        assert_eq!(e.map(|e| e.kind()), Some(crate::ErrorKind::Config));
        let classical = [KeyExchangeGroup::X25519];
        let e = profile_parameters(SecurityProfile::PostQuantumHybrid, Some(&classical), v).err();
        assert_eq!(e.map(|e| e.kind()), Some(crate::ErrorKind::Config));
        let e = profile_parameters(
            SecurityProfile::PostQuantumHybrid,
            None,
            ProtocolVersions::Tls13AndHardenedTls12,
        )
        .err();
        assert_eq!(e.map(|e| e.kind()), Some(crate::ErrorKind::Config));
        // Standard keeps the application's choice, including TLS 1.2.
        assert!(
            profile_parameters(
                SecurityProfile::Standard,
                Some(&classical),
                ProtocolVersions::Tls13AndHardenedTls12
            )
            .is_ok()
        );
        assert_eq!(format!("{:?}", HookSlot::default()), "None");
    }
}
