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
//! chain is always verified against the configured [`TrustAnchors`] (or
//! [`SharedTrustAnchors`], replaceable while in service) with the RFC 9525
//! host name check: there is no setting that disables verification.
//!
//! A server can hold several identities chosen by the name the client asks
//! for (SNI, [`ServerConfigBuilder::add_sni_identity`]).
//!
//! Validation: this module's tests; `tests/loopback.rs`.

use crate::error::{Error, Facade, Result};
use crate::params::{KeyExchangeGroup, MaxFragmentLength, ProtocolVersions};
use crate::pki::{Identity, SharedTrustAnchors, TrustAnchors};
use std::collections::HashMap;
use std::sync::Arc;
use tls_proto::kx::NamedGroup;
use tls_proto::sign::{CertifiedKey, ResolvesServerCert, SingleCert};
use tls_proto::sigs::SignatureScheme;
use tls_proto::ticket::{AeadTicketer, StrikeRegister};
use tls_proto::verify::WebPkiVerifier;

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

/// Anchors of a verifier: fixed or shared (hot-swappable).
#[derive(Debug, Clone)]
enum Anchors {
    /// Fixed when the configuration is built.
    Fixed(TrustAnchors),
    /// Replaceable while in service.
    Shared(SharedTrustAnchors),
}

impl Anchors {
    /// Current set of anchors.
    fn current(&self) -> TrustAnchors {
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
    /// `ECHConfigList` of the server.
    ech: Option<Vec<u8>>,
    /// 0-RTT on resumption.
    early_data: bool,
    /// Request a stapled OCSP response.
    ocsp: bool,
    /// Requested `max_fragment_length`.
    max_fragment_length: Option<MaxFragmentLength>,
}

impl ClientConfigBuilder {
    /// Anchors that the server's chain must lead to (required).
    pub fn trust_anchors(mut self, anchors: TrustAnchors) -> Self {
        self.anchors = Some(Anchors::Fixed(anchors));
        self
    }

    /// Like [`Self::trust_anchors`], with anchors that can be replaced while
    /// the configuration serves ([`SharedTrustAnchors::replace`]): each new
    /// handshake verifies the server against the anchors current at that
    /// time. Replaces any [`Self::trust_anchors`] setting.
    pub fn shared_trust_anchors(mut self, anchors: SharedTrustAnchors) -> Self {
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

    /// Certificate and key presented when the server requests client
    /// authentication (mTLS).
    pub fn client_identity(mut self, identity: Identity) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Offered versions (TLS 1.3 only by default).
    pub const fn protocol_versions(mut self, versions: ProtocolVersions) -> Self {
        self.versions = versions;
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
    /// by [`ClientConnection::max_fragment_length`](crate::ClientConnection::max_fragment_length).
    /// A server echoing another value fails the handshake.
    pub const fn max_fragment_length(mut self, len: MaxFragmentLength) -> Self {
        self.max_fragment_length = Some(len);
        self
    }

    /// Checks the settings and builds the configuration.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Config`](crate::ErrorKind::Config): no or empty trust
    /// anchors (shared anchors: empty when `build` runs), empty group list, TLS 1.2 enabled with only post-quantum
    /// groups, invalid ALPN name (empty or longer than 255 bytes), malformed
    /// or unsupported `ECHConfigList`.
    pub fn build(self) -> Result<ClientConfig> {
        let verifier = self
            .anchors
            .as_ref()
            .ok_or_else(|| Error::config("no trust anchors configured"))?
            .verifier("empty trust anchors")?;
        let mut c = tls_proto::config::ClientConfig::new(Arc::new(verifier))
            .with_protocol_versions(&self.versions.to_core())
            .map_err(config_error)?;
        if let Some(groups) = &self.groups {
            let groups = core_groups(groups)?;
            c = c
                .with_groups(&groups, &initial_shares(&groups))
                .map_err(config_error)?;
        }
        if !self.alpn.is_empty() {
            c = c.with_alpn(&alpn_refs(&self.alpn)).map_err(config_error)?;
        }
        if let Some(id) = self.identity {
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
        Ok(ClientConfig { inner: Arc::new(c) })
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
    Required(TrustAnchors),
    /// A client certificate is requested and, if presented, verified
    /// against these anchors; a client without one is accepted.
    Optional(TrustAnchors),
    /// As [`Self::Required`], with anchors replaceable while the
    /// configuration serves. The authorities named in the
    /// `CertificateRequest` are those current when the configuration is
    /// built.
    RequiredShared(SharedTrustAnchors),
    /// As [`Self::Optional`], with anchors replaceable while the
    /// configuration serves (authority names as for
    /// [`Self::RequiredShared`]).
    OptionalShared(SharedTrustAnchors),
}

impl ClientAuth {
    /// Anchors and whether a certificate is required.
    fn parts(&self) -> (Anchors, bool) {
        match self {
            Self::Required(a) => (Anchors::Fixed(a.clone()), true),
            Self::Optional(a) => (Anchors::Fixed(a.clone()), false),
            Self::RequiredShared(s) => (Anchors::Shared(s.clone()), true),
            Self::OptionalShared(s) => (Anchors::Shared(s.clone()), false),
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
            identity,
            sni: Vec::new(),
            alpn: Vec::new(),
            client_auth: None,
            tickets: true,
            early_data: None,
            versions: ProtocolVersions::default(),
            groups: None,
            ech_keys: Vec::new(),
        }
    }
}

/// Builder of a [`ServerConfig`].
#[derive(Debug, Clone)]
#[must_use]
pub struct ServerConfigBuilder {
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
    /// ECH keys.
    ech_keys: Vec<EchKey>,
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

    /// Checks the settings and builds the configuration.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Config`](crate::ErrorKind::Config): empty group list,
    /// TLS 1.2 enabled with only post-quantum groups, invalid ALPN name,
    /// empty client-authentication anchors, early data without session
    /// tickets or with a zero size, SNI identity whose certificate does not
    /// cover its name; random generator failure for the ticket key.
    pub fn build(self) -> Result<ServerConfig> {
        let resolver: Arc<dyn ResolvesServerCert> = if self.sni.is_empty() {
            Arc::new(SingleCert(self.identity.certified))
        } else {
            Arc::new(SniCerts::new(self.identity, &self.sni)?)
        };
        let mut c = tls_proto::config::ServerConfig::new(resolver)
            .with_protocol_versions(&self.versions.to_core())
            .map_err(config_error)?;
        if let Some(groups) = &self.groups {
            c = c.with_groups(&core_groups(groups)?).map_err(config_error)?;
        }
        if !self.alpn.is_empty() {
            c = c.with_alpn(&alpn_refs(&self.alpn)).map_err(config_error)?;
        }
        if let Some(auth) = &self.client_auth {
            let (anchors, required) = auth.parts();
            let mut verifier = anchors.verifier("empty client authentication anchors")?;
            if !required {
                verifier = verifier.optional();
            }
            let names = anchor_subjects(&anchors.current())?;
            c = c
                .with_client_auth(Arc::new(verifier))
                .with_client_ca_names(&names.iter().map(Vec::as_slice).collect::<Vec<_>>())
                .map_err(config_error)?;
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
        Ok(ServerConfig { inner: Arc::new(c) })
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
fn anchor_subjects(anchors: &TrustAnchors) -> Result<Vec<Vec<u8>>> {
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
            .trust_anchors(TrustAnchors::new())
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
}
