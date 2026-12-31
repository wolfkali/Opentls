//! Signing keys and choice of the local certificate (RFC 8446 §4.4.2–4.4.3).
//!
//! - [`SigningKey`]: signing trait; an external implementation
//!   (HSM, service) can plug into it and defer its answer
//!   ([`Step::Deferred`], module [`step`](crate::step)).
//!   [`LocalSigningKey`] signs with a `formats-store` private key
//!   (wiped on release).
//! - [`CertifiedKey`]: certificate chain (DER, end entity first),
//!   associated key and OCSP response to staple.
//! - [`ResolvesServerCert`]: certificate choice according to the SNI and the
//!   client's schemes; [`SingleCert`] always serves the same one.
//!
//! Validation: `tests/handshake.rs` (ECDSA, Ed25519, ML-DSA).

use crate::Error;
use crate::sigs::SignatureScheme;
use crate::step::Step;
use formats_store::key::{PrivateKey, PublicKey};
use std::sync::Arc;

/// Handshake signing key.
pub trait SigningKey: Send + Sync {
    /// Schemes the key can produce, in order of preference.
    fn schemes(&self) -> &[SignatureScheme];

    /// Signs `message` according to `scheme`, immediately or later.
    ///
    /// # Errors
    ///
    /// Signing error (alert `internal_error`).
    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Step<Vec<u8>>, Error>;

    /// Public key of the signing key, when it is known locally: lets
    /// [`CertifiedKey::new`] check that the key is the certificate's (as
    /// OpenSSL's `X509_check_private_key` does). Default `None` (external
    /// key, HSM): only the key family is checked then.
    fn public_key(&self) -> Option<PublicKey> {
        None
    }
}

/// In-memory private key.
pub struct LocalSigningKey {
    /// Key (secrets wiped on release by `crypto-core`).
    key: PrivateKey,
    /// Schemes accepted for this key.
    schemes: Vec<SignatureScheme>,
}

impl core::fmt::Debug for LocalSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LocalSigningKey({:?}, redacted)", self.schemes)
    }
}

impl LocalSigningKey {
    /// Wraps `key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if no accepted TLS scheme suits the
    /// key (RSA PKCS#1 only, X25519, ML-KEM, SLH-DSA, …).
    pub fn new(key: PrivateKey) -> Result<Self, Error> {
        let schemes = SignatureScheme::for_key(&key.public_key());
        if schemes.is_empty() {
            return Err(Error::InvalidConfig(
                "key without an accepted TLS signature scheme",
            ));
        }
        Ok(Self { key, schemes })
    }
}

impl SigningKey for LocalSigningKey {
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }

    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Step<Vec<u8>>, Error> {
        if !self.schemes.contains(&scheme) {
            return Err(Error::internal("scheme not accepted for this key"));
        }
        self.key
            .sign(&scheme.algorithm(), message)
            .map(Step::Ready)
            .map_err(|_| Error::internal("signing failed"))
    }

    fn public_key(&self) -> Option<PublicKey> {
        Some(self.key.public_key())
    }
}

/// Certificate chain and associated key, or a key alone presented as a raw
/// public key (RFC 7250, [`CertifiedKey::raw_public_key`]).
#[derive(Clone)]
pub struct CertifiedKey {
    /// DER certificates, end entity first (empty for a raw key alone).
    chain: Vec<Vec<u8>>,
    /// DER `SubjectPublicKeyInfo` presented when a raw public key is
    /// negotiated: the end-entity certificate's, or the key's.
    spki: Vec<u8>,
    /// Signing key.
    key: Arc<dyn SigningKey>,
    /// OCSP response (DER) to staple, if any.
    ocsp: Option<Vec<u8>>,
    /// SCT list to send (`signed_certificate_timestamp`), if any.
    scts: Option<(Vec<u8>, SctDelivery)>,
    /// Delegated credential presented with the chain (RFC 9345), if any.
    dc: Option<Arc<DcAttachment>>,
}

/// Delegated credential attached to a [`CertifiedKey`] (RFC 9345).
struct DcAttachment {
    /// Side the credential authenticates (from its signature's context).
    role: crate::delegated_credential::Role,
    /// Encoded `DelegatedCredential` (extension content).
    encoded: Vec<u8>,
    /// `dc_cert_verify_algorithm`.
    scheme: SignatureScheme,
    /// `algorithm` (signature by the certificate key).
    algorithm: SignatureScheme,
    /// Expiry (Unix seconds).
    expiry: i64,
    /// Credential signing key.
    key: Arc<dyn SigningKey>,
    /// Sent unconditionally, without any check (negative tests only,
    /// [`CertifiedKey::with_unchecked_delegated_credential`]).
    forced: bool,
}

/// Delegated credential chosen for a handshake: encoded credential, the
/// `CertificateVerify` scheme and the key that signs it.
pub(crate) struct DcUse<'a> {
    /// Encoded `DelegatedCredential`.
    pub(crate) encoded: &'a [u8],
    /// `dc_cert_verify_algorithm`.
    pub(crate) scheme: SignatureScheme,
    /// Credential signing key.
    pub(crate) key: &'a dyn SigningKey,
}

/// Where a configured SCT list is sent (OpenSSL's serverinfo contexts):
/// only to a client that requested SCTs, never with a raw public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SctDelivery {
    /// In the end-entity `CertificateEntry` (TLS 1.3, RFC 8446 §4.4.2).
    pub tls13_certificate: bool,
    /// In the `ServerHello` (TLS 1.2, RFC 6962 §3.3.1), not on resumption.
    pub tls12_server_hello: bool,
}

impl Default for SctDelivery {
    fn default() -> Self {
        Self {
            tls13_certificate: true,
            tls12_server_hello: true,
        }
    }
}

impl core::fmt::Debug for CertifiedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CertifiedKey({} certificate(s))", self.chain.len())
    }
}

impl CertifiedKey {
    /// Associates `chain` (end entity first) and `key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty chain, an unreadable
    /// certificate or a key none of whose schemes suits the certificate's
    /// public key; [`Error::KeyMismatch`] when the key's public key
    /// ([`SigningKey::public_key`], if known) differs from the end-entity
    /// certificate's `subjectPublicKey` (OpenSSL's
    /// `X509_check_private_key`, `KEY_VALUES_MISMATCH`).
    pub fn new(chain: Vec<Vec<u8>>, key: Arc<dyn SigningKey>) -> Result<Self, Error> {
        let leaf = chain
            .first()
            .ok_or(Error::InvalidConfig("empty certificate chain"))?;
        let cert = pki_x509::Certificate::parse(leaf)
            .map_err(|_| Error::InvalidConfig("unreadable certificate"))?;
        let public = cert
            .public_key()
            .map_err(|_| Error::InvalidConfig("unsupported certificate key"))?;
        if !key.schemes().iter().any(|s| s.matches_key(&public)) {
            return Err(Error::InvalidConfig(
                "the key does not match the certificate",
            ));
        }
        if let Some(own) = key.public_key() {
            // Public values only: an ordinary comparison is enough.
            let same = matches!(
                (public.key_bytes(), own.key_bytes()),
                (Ok(a), Ok(b)) if a == b
            );
            if !same {
                return Err(Error::KeyMismatch);
            }
        }
        Ok(Self {
            spki: cert.spki.to_vec(),
            chain,
            key,
            ocsp: None,
            scts: None,
            dc: None,
        })
    }

    /// Key presented only as a raw public key (RFC 7250, no certificate):
    /// usable when the peer negotiates `RawPublicKey`, ignored (or the
    /// handshake fails, for a server) when X.509 is negotiated. OpenSSL's
    /// `SSL_use_PrivateKey` without a certificate.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] when the key's public key is unknown
    /// ([`SigningKey::public_key`] gives `None`) or cannot be encoded.
    pub fn raw_public_key(key: Arc<dyn SigningKey>) -> Result<Self, Error> {
        let public = key.public_key().ok_or(Error::InvalidConfig(
            "raw public key: the key's public part is unknown",
        ))?;
        if !key.schemes().iter().any(|s| s.matches_key(&public)) {
            return Err(Error::InvalidConfig(
                "raw public key: no TLS 1.3 signature scheme for this key",
            ));
        }
        let spki = public
            .to_der()
            .map_err(|_| Error::InvalidConfig("raw public key: unencodable key"))?;
        Ok(Self {
            chain: Vec::new(),
            spki,
            key,
            ocsp: None,
            scts: None,
            dc: None,
        })
    }

    /// Attaches the delegated credential `dc` (RFC 9345) and its signing
    /// key `key`: sent in the end-entity `CertificateEntry` (TLS 1.3, X.509
    /// only) to a peer that offered the `delegated_credential` extension
    /// with its `dc_cert_verify_algorithm` and whose `signature_algorithms`
    /// hold its `algorithm`, while it is valid (not expired, at most 7 days
    /// left); `key` then signs the `CertificateVerify`. The side (server or
    /// client) is the one the credential's signature was made for
    /// ([`crate::delegated_credential::issue`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] without a certificate, for a credential not
    /// signed by the end-entity key for either side, a certificate without
    /// `DelegationUsage` / `digitalSignature`, a refused scheme, or a `key`
    /// unable to produce `dc_cert_verify_algorithm`; [`Error::KeyMismatch`]
    /// when the public key of `key` (if known) is not the credential's.
    pub fn with_delegated_credential(
        mut self,
        dc: &crate::delegated_credential::DelegatedCredential,
        key: Arc<dyn SigningKey>,
    ) -> Result<Self, Error> {
        use crate::delegated_credential::{Role, dc_scheme_allowed, delegation_allowed};
        let bad = Error::InvalidConfig;
        let leaf = self
            .chain
            .first()
            .ok_or(bad("delegated credential without a certificate"))?;
        let cert = pki_x509::Certificate::parse(leaf).map_err(|_| bad("unreadable certificate"))?;
        if !delegation_allowed(&cert) {
            return Err(bad(
                "certificate without DelegationUsage or digitalSignature (RFC 9345 §4.2)",
            ));
        }
        let scheme = SignatureScheme::from_u16(dc.dc_cert_verify_algorithm)
            .filter(|s| dc_scheme_allowed(*s) && key.schemes().contains(s))
            .ok_or(bad(
                "delegated credential scheme refused or not supported by the key",
            ))?;
        let algorithm = SignatureScheme::from_u16(dc.algorithm)
            .ok_or(bad("unknown delegated credential algorithm"))?;
        let public = cert
            .public_key()
            .map_err(|_| bad("unsupported certificate key"))?;
        if !algorithm.matches_key(&public) {
            return Err(bad(
                "delegated credential algorithm unsuited to the certificate",
            ));
        }
        let signed_for = |role| {
            dc.signed_content(role, leaf).is_ok_and(|m| {
                public
                    .verify(&algorithm.algorithm(), &m, &dc.signature)
                    .is_ok()
            })
        };
        let role = if signed_for(Role::Server) {
            Role::Server
        } else if signed_for(Role::Client) {
            Role::Client
        } else {
            return Err(bad(
                "delegated credential not signed by the certificate key",
            ));
        };
        let dc_public = PublicKey::from_der(&dc.spki)
            .map_err(|_| bad("unreadable delegated credential key"))?;
        if !scheme.matches_key(&dc_public) {
            return Err(bad("delegated credential scheme unsuited to its key"));
        }
        if let Some(own) = key.public_key() {
            let same = matches!(
                (dc_public.key_bytes(), own.key_bytes()),
                (Ok(a), Ok(b)) if a == b
            );
            if !same {
                return Err(Error::KeyMismatch);
            }
        }
        self.dc = Some(Arc::new(DcAttachment {
            role,
            encoded: dc.encode()?,
            scheme,
            algorithm,
            expiry: dc.expiry(cert.not_before.unix()),
            key,
            forced: false,
        }));
        Ok(self)
    }

    /// **Tests only**: attaches `dc` without any check and sends it as
    /// `role` in every TLS 1.3 X.509 handshake, offered or not, signing the
    /// `CertificateVerify` with `key` under `dc_cert_verify_algorithm` (or
    /// the first scheme of `key` if it cannot produce that one). Lets tests check that a
    /// peer refuses invalid or unsolicited credentials (RFC 9345 §4.1.3).
    ///
    /// # Errors
    ///
    /// `internal_error` for an unencodable credential or a key without
    /// schemes.
    #[doc(hidden)]
    pub fn with_unchecked_delegated_credential(
        mut self,
        role: crate::delegated_credential::Role,
        dc: &crate::delegated_credential::DelegatedCredential,
        key: Arc<dyn SigningKey>,
    ) -> Result<Self, Error> {
        let scheme = SignatureScheme::from_u16(dc.dc_cert_verify_algorithm)
            .filter(|s| key.schemes().contains(s))
            .or_else(|| key.schemes().first().copied())
            .ok_or(Error::internal("key without schemes"))?;
        let algorithm = SignatureScheme::from_u16(dc.algorithm).unwrap_or(scheme);
        self.dc = Some(Arc::new(DcAttachment {
            role,
            encoded: dc.encode()?,
            scheme,
            algorithm,
            expiry: i64::MAX,
            key,
            forced: true,
        }));
        Ok(self)
    }

    /// Delegated credential to present as `role` to a peer that accepts the
    /// credential schemes `dc_schemes` (its `delegated_credential` list,
    /// `None` if it sent none)
    /// and the signature schemes `sig_schemes`, at `now` (Unix seconds).
    pub(crate) fn delegated_for(
        &self,
        role: crate::delegated_credential::Role,
        dc_schemes: Option<&[SignatureScheme]>,
        sig_schemes: &[SignatureScheme],
        now: u64,
    ) -> Option<DcUse<'_>> {
        let d = self.dc.as_deref()?;
        if d.forced && d.role == role && !self.chain.is_empty() {
            return Some(DcUse {
                encoded: &d.encoded,
                scheme: d.scheme,
                key: d.key.as_ref(),
            });
        }
        let dc_schemes = dc_schemes?;
        let now = i64::try_from(now).ok()?;
        let max = i64::try_from(crate::delegated_credential::MAX_VALIDITY).ok()?;
        let usable = d.role == role
            && !self.chain.is_empty()
            && dc_schemes.contains(&d.scheme)
            && sig_schemes.contains(&d.algorithm)
            && now < d.expiry
            && d.expiry <= now.saturating_add(max);
        usable.then_some(DcUse {
            encoded: &d.encoded,
            scheme: d.scheme,
            key: d.key.as_ref(),
        })
    }

    /// DER `SubjectPublicKeyInfo` sent when a raw public key is negotiated.
    #[must_use]
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// Does it hold a certificate chain (otherwise a raw key alone)?
    #[must_use]
    pub fn has_certificate(&self) -> bool {
        !self.chain.is_empty()
    }

    /// Adds an OCSP response to staple.
    #[must_use]
    pub fn with_ocsp(mut self, response: Vec<u8>) -> Self {
        self.ocsp = Some(response);
        self
    }

    /// Adds a `SignedCertificateTimestampList` (TLS encoding, RFC 6962
    /// §3.3) sent to clients that request SCTs, as `delivery` says.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for a malformed or empty list.
    pub fn with_sct_list(mut self, list: Vec<u8>, delivery: SctDelivery) -> Result<Self, Error> {
        match pki_x509::ct::parse_sct_list(&list) {
            Ok(v) if !v.is_empty() => {
                self.scts = Some((list, delivery));
                Ok(self)
            }
            _ => Err(Error::InvalidConfig("malformed or empty SCT list")),
        }
    }

    /// SCT list to send, and where.
    #[must_use]
    pub fn sct_list(&self) -> Option<(&[u8], SctDelivery)> {
        self.scts.as_ref().map(|(l, d)| (l.as_slice(), *d))
    }

    /// Chain (DER).
    #[must_use]
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// Signing key.
    #[must_use]
    pub fn key(&self) -> &dyn SigningKey {
        self.key.as_ref()
    }

    /// OCSP response to staple.
    #[must_use]
    pub fn ocsp(&self) -> Option<&[u8]> {
        self.ocsp.as_deref()
    }
}

/// Supplies the OCSP response to staple at handshake time, in
/// place of the one fixed by [`CertifiedKey::with_ocsp`] (response
/// refreshed by the application, `libssl`'s `SSL_CTX_set_tlsext_status_cb`
/// callback). Called only if the client asks for stapling
/// (`status_request`) and a certificate is sent.
pub trait OcspResponder: Send + Sync {
    /// Response (DER) for `certified`, or `None` to staple nothing.
    ///
    /// # Errors
    ///
    /// Fatal error (alert of the error): the handshake fails.
    fn response(&self, certified: &CertifiedKey) -> Result<Option<Vec<u8>>, crate::Error>;
}

impl CertifiedKey {
    /// Response to staple for a client that asks for it: the one from
    /// `responder` if there is one, otherwise the fixed response.
    pub(crate) fn staple(
        &self,
        responder: Option<&dyn OcspResponder>,
    ) -> Result<Option<Vec<u8>>, crate::Error> {
        match responder {
            Some(r) => r.response(self),
            None => Ok(self.ocsp.clone()),
        }
    }

    /// Is the chain issued by (or does it contain) one of the
    /// `authorities` (raw DER `Name`)?
    #[must_use]
    pub fn issued_by_any(&self, authorities: &[&[u8]]) -> bool {
        self.chain.iter().any(|der| {
            pki_x509::Certificate::parse(der).is_ok_and(|c| {
                authorities
                    .iter()
                    .any(|a| *a == c.issuer.raw || *a == c.subject.raw)
            })
        })
    }

    /// First scheme of the key that the peer accepts.
    #[must_use]
    pub fn choose_scheme(&self, peer: &[SignatureScheme]) -> Option<SignatureScheme> {
        self.key
            .schemes()
            .iter()
            .copied()
            .find(|s| peer.contains(s))
    }
}

/// Choice of the client certificate when the server requests one, made
/// on receipt of the `CertificateRequest` (like `libssl`'s
/// `client_cert_cb`): used when the configuration holds no certificate
/// ([`crate::config::ClientConfig::with_client_cert_resolver`]).
pub trait ResolvesClientCert: Send + Sync {
    /// Certificate for the authorities named by the server (DER `Name`,
    /// possibly none) and the schemes it requests; `None`: no certificate
    /// (an empty `Certificate` is sent, the server decides).
    fn resolve(
        &self,
        authorities: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>>;

    /// Like [`Self::resolve`], for a resolver that can also abort the
    /// handshake (`libssl`'s `cert_cb` returning 0).
    ///
    /// # Errors
    ///
    /// Refusal by the resolver: the handshake fails with its alert.
    fn resolve_checked(
        &self,
        authorities: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Result<Option<Arc<CertifiedKey>>, Error> {
        Ok(self.resolve(authorities, schemes))
    }
}

/// Candidate client certificates: those of the configuration, otherwise
/// the resolver's answer.
///
/// # Errors
///
/// Refusal by the resolver ([`ResolvesClientCert::resolve_checked`]).
pub(crate) fn client_candidates(
    config: &crate::config::ClientConfig,
    authorities: &[&[u8]],
    schemes: &[SignatureScheme],
) -> Result<Vec<Arc<CertifiedKey>>, Error> {
    if !config.client_auth.is_empty() {
        return Ok(config.client_auth.clone());
    }
    let resolved = match &config.client_cert_resolver {
        Some(r) => r.resolve_checked(authorities, schemes)?,
        None => None,
    };
    Ok(resolved.into_iter().collect())
}

/// Choice of the server certificate.
pub trait ResolvesServerCert: Send + Sync {
    /// Certificate for the name `server_name` (SNI) and the schemes accepted
    /// by the client; `None`: handshake failure.
    fn resolve(
        &self,
        server_name: Option<&str>,
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>>;

    /// Like [`Self::resolve`], with the error (and hence the alert) to
    /// return on failure: `handshake_failure` by default; a
    /// resolver can refuse an unknown name with `unrecognized_name`
    /// (`libssl`'s SNI callback).
    ///
    /// # Errors
    ///
    /// No certificate for this client.
    fn resolve_checked(
        &self,
        server_name: Option<&str>,
        schemes: &[SignatureScheme],
    ) -> Result<Arc<CertifiedKey>, Error> {
        self.resolve(server_name, schemes).ok_or(Error::protocol(
            crate::alert::AlertDescription::HandshakeFailure,
            "no certificate for this client",
        ))
    }
}

/// Always the same certificate.
#[derive(Debug, Clone)]
pub struct SingleCert(pub Arc<CertifiedKey>);

impl ResolvesServerCert for SingleCert {
    fn resolve(
        &self,
        _server_name: Option<&str>,
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.0.choose_scheme(schemes).map(|_| Arc::clone(&self.0))
    }
}

/// Entries of a TLS 1.3 `Certificate` message without extensions: the
/// `SubjectPublicKeyInfo` alone when a raw public key is negotiated
/// (`rpk`, RFC 7250 §3), the chain otherwise.
pub(crate) fn certificate_entries(
    c: &CertifiedKey,
    rpk: bool,
) -> Vec<crate::handshake::msgs::CertificateEntry<'_>> {
    if rpk {
        vec![entry(c.spki())]
    } else {
        c.chain().iter().map(|d| entry(d)).collect()
    }
}

/// `Certificate` entry `d` without extensions.
const fn entry(d: &[u8]) -> crate::handshake::msgs::CertificateEntry<'_> {
    crate::handshake::msgs::CertificateEntry {
        cert: d,
        extensions: crate::handshake::ext::Extensions::new(),
    }
}

/// Client certificate for a `CertificateRequest`: among `certs`, those for
/// which `usable` gives a scheme; the first issued by one of the
/// `authorities`, otherwise the first usable one.
pub(crate) fn choose_client_cert(
    certs: &[Arc<CertifiedKey>],
    authorities: &[&[u8]],
    usable: impl Fn(&CertifiedKey) -> Option<SignatureScheme>,
) -> Option<(Arc<CertifiedKey>, SignatureScheme)> {
    let mut fallback = None;
    for c in certs {
        let Some(s) = usable(c) else {
            continue;
        };
        if authorities.is_empty() || c.issued_by_any(authorities) {
            return Some((Arc::clone(c), s));
        }
        fallback.get_or_insert_with(|| (Arc::clone(c), s));
    }
    fallback
}

/// One extension of an OpenSSL serverinfo block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerInfoEntry<'a> {
    /// `SSL_EXT_*` contexts (v2); for v1, OpenSSL's synthesised context
    /// (`ClientHello` and TLS 1.2 `ServerHello`, TLS 1.2 and earlier only).
    pub context: u32,
    /// Extension type.
    pub extension_type: u16,
    /// Extension data.
    pub data: &'a [u8],
}

/// `SSL_EXT_TLS1_2_AND_BELOW_ONLY | SSL_EXT_CLIENT_HELLO |
/// SSL_EXT_TLS1_2_SERVER_HELLO | SSL_EXT_IGNORE_ON_RESUMPTION`: context of
/// a v1 serverinfo entry.
pub const SERVERINFO_V1_CONTEXT: u32 = 0x0004 | 0x0080 | 0x0100 | 0x0010;

/// Parses an OpenSSL serverinfo block (`SSL_CTX_use_serverinfo_ex`):
/// version 1 entries `{type u16, length u16, data}`, version 2 entries
/// `{context u32, type u16, length u16, data}`, back to back.
///
/// # Errors
///
/// [`Error::InvalidConfig`]: unknown version, empty or truncated block.
pub fn parse_serverinfo(version: u32, mut data: &[u8]) -> Result<Vec<ServerInfoEntry<'_>>, Error> {
    let bad = |(): ()| Error::InvalidConfig("invalid serverinfo data");
    if data.is_empty() || !(1..=2).contains(&version) {
        return Err(bad(()));
    }
    let mut out = Vec::new();
    while !data.is_empty() {
        let mut r = crate::codec::Reader::new(data);
        let context = if version == 2 {
            r.u32().map_err(|_| bad(()))?
        } else {
            SERVERINFO_V1_CONTEXT
        };
        let extension_type = r.u16().map_err(|_| bad(()))?;
        let d = r
            .bytes(crate::codec::LenPrefix::U16, 0, 0xffff)
            .map_err(|_| bad(()))?;
        out.push(ServerInfoEntry {
            context,
            extension_type,
            data: d,
        });
        data = r.rest();
    }
    Ok(out)
}
